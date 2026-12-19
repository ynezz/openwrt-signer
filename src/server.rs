use crate::backend::{
    ApkBackend, BackendError, CardInfo, CardInspector, GpgAgentCardInspector, GpgBackend,
    GpgCliBackend, SignOutput, build_apk_backend,
};
use crate::config::DaemonConfig;
use crate::crypto::{ADB_SIGN_V0_INPUT_LEN, hex_encode, validate_apk_payload};
use crate::protocol::{
    ErrorCode, Op, ParsedRequest, ProtoError, read_frame_body_and_eof, read_frame_header,
    sanitize_error_line, validate_request_headers, write_frame,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io;
use std::net::Shutdown;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static PROCESS_SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    PROCESS_SHUTDOWN.store(true, Ordering::Release);
}

/// Install `SIGTERM` and `SIGINT` handlers that request graceful daemon shutdown.
pub fn install_shutdown_signal_handlers() -> io::Result<()> {
    PROCESS_SHUTDOWN.store(false, Ordering::Release);
    for sig in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: `libc::sigaction` is a C POD struct valid when zero-initialized.
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = handle_shutdown_signal as *const () as libc::sighandler_t;
        sa.sa_flags = libc::SA_RESTART;
        // SAFETY: `sa.sa_mask` is a valid mutable `sigset_t` field inside `sa`.
        unsafe {
            libc::sigemptyset(&mut sa.sa_mask);
        }
        // SAFETY: `handle_shutdown_signal` is an async-signal-safe `extern "C"` handler
        // performing only an atomic store, and `sa` is initialized for the duration of the call.
        if unsafe { libc::sigaction(sig, &sa, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct PeerCred {
    uid: u32,
    gid: u32,
    pid: i32,
}

fn get_peer_cred(stream: &UnixStream) -> io::Result<PeerCred> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `stream` holds an open Unix domain socket fd, and `cred`/`len` match `SO_PEERCRED`'s `libc::ucred` layout.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len != std::mem::size_of::<libc::ucred>() as libc::socklen_t {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected SO_PEERCRED payload length",
        ));
    }
    Ok(PeerCred {
        uid: cred.uid,
        gid: cred.gid,
        pid: cred.pid,
    })
}

/// Timed hardware serialization gate — NEVER held during client socket reads or writes.
pub struct HardwareGate {
    busy: Mutex<bool>,
    cv: Condvar,
}

pub struct HardwareGuard<'a> {
    gate: &'a HardwareGate,
}

impl Drop for HardwareGuard<'_> {
    fn drop(&mut self) {
        let mut locked = self.gate.busy.lock().unwrap_or_else(|e| e.into_inner());
        *locked = false;
        self.gate.cv.notify_one();
    }
}

impl Default for HardwareGate {
    fn default() -> Self {
        Self::new()
    }
}

impl HardwareGate {
    pub fn new() -> Self {
        Self {
            busy: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    pub fn acquire_until(&self, deadline: Instant) -> Result<HardwareGuard<'_>, BackendError> {
        let mut locked = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        while *locked {
            let now = Instant::now();
            if now >= deadline {
                return Err(BackendError::new(
                    ErrorCode::Overloaded,
                    "timed out waiting for signing hardware lock",
                ));
            }
            let rem = deadline.duration_since(now);
            let (guard, wait_res) = self
                .cv
                .wait_timeout(locked, rem)
                .unwrap_or_else(|e| e.into_inner());
            locked = guard;
            if *locked && wait_res.timed_out() {
                return Err(BackendError::new(
                    ErrorCode::Overloaded,
                    "timed out waiting for signing hardware lock",
                ));
            }
        }
        *locked = true;
        Ok(HardwareGuard { gate: self })
    }
}

struct ConnectionGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct MemoryGuard {
    counter: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for MemoryGuard {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.counter.fetch_sub(self.bytes, Ordering::AcqRel);
        }
    }
}

fn try_reserve_budget(
    counter: &Arc<AtomicUsize>,
    amount: usize,
    max: usize,
) -> Option<MemoryGuard> {
    if amount == 0 {
        return Some(MemoryGuard {
            counter: Arc::clone(counter),
            bytes: 0,
        });
    }
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let next = cur.checked_add(amount)?;
        if next > max {
            return None;
        }
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                return Some(MemoryGuard {
                    counter: Arc::clone(counter),
                    bytes: amount,
                });
            }
            Err(actual) => cur = actual,
        }
    }
}

fn try_acquire_conn(counter: &Arc<AtomicUsize>, max: usize) -> Option<ConnectionGuard> {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= max {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                return Some(ConnectionGuard {
                    counter: Arc::clone(counter),
                });
            }
            Err(actual) => cur = actual,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SlotState {
    #[default]
    Unknown,
    Ok,
    Locked,
    Error,
}

impl SlotState {
    fn as_str(self) -> &'static str {
        match self {
            SlotState::Unknown => "unknown",
            SlotState::Ok => "ok",
            SlotState::Locked => "locked",
            SlotState::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    Aut = 0,
    Sig = 1,
}

impl Slot {
    fn other(self) -> Self {
        match self {
            Slot::Aut => Slot::Sig,
            Slot::Sig => Slot::Aut,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct SlotTelemetry {
    state: SlotState,
    last_ok_epoch: u64,
}

#[derive(Debug, Default)]
struct TelemetryState {
    slots: [SlotTelemetry; 2],
    last_seen_serial: Option<String>,
    last_seen_agent_pid: Option<String>,
}

impl TelemetryState {
    fn slot(&self, slot: Slot) -> SlotTelemetry {
        self.slots[slot as usize]
    }

    fn slot_mut(&mut self, slot: Slot) -> &mut SlotTelemetry {
        &mut self.slots[slot as usize]
    }

    /// Invalidate volatile slot unlock states whenever card disappears, card serial changes,
    /// OR gpg-agent restarts (different `agent_pid`), while preserving historical `*_last_ok_epoch`.
    fn note_card_info(&mut self, info: &CardInfo) {
        let serial_changed = info.serial != self.last_seen_serial;
        let agent_changed = info.agent_pid != self.last_seen_agent_pid;
        if !info.present || serial_changed || agent_changed {
            if !info.present
                || self.last_seen_serial.is_some()
                || self.last_seen_agent_pid.is_some()
            {
                self.slots[Slot::Aut as usize].state = SlotState::Unknown;
                self.slots[Slot::Sig as usize].state = SlotState::Unknown;
            }
            self.last_seen_serial = info.serial.clone();
            self.last_seen_agent_pid = info.agent_pid.clone();
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct ApkKeyEntry {
    pub key_id: [u8; 16],
    pub key_id_hex: String,
    pub allowed_schemas: Vec<u32>,
    pub allowed_uids: Option<Vec<u32>>,
    pub backend: Box<dyn ApkBackend>,
}

impl ApkKeyEntry {
    pub fn is_uid_allowed(&self, uid: u32) -> bool {
        self.allowed_uids
            .as_ref()
            .is_none_or(|uids| uids.contains(&uid))
    }
}

pub struct ServerState {
    pub config: DaemonConfig,
    pub apk_backends: HashMap<[u8; 16], ApkKeyEntry>,
    pub gpg_backend: Box<dyn GpgBackend>,
    pub card_inspector: Box<dyn CardInspector>,
    pub hw_gate: HardwareGate,
    pub active_conns: Arc<AtomicUsize>,
    pub inflight_bytes: Arc<AtomicUsize>,
    telemetry: Mutex<TelemetryState>,
}

impl ServerState {
    pub fn from_config(config: DaemonConfig) -> Self {
        let mut apk_backends = HashMap::new();
        for key in &config.apk_keys {
            let backend = build_apk_backend(&config, key);
            apk_backends.insert(
                key.key_id,
                ApkKeyEntry {
                    key_id: key.key_id,
                    key_id_hex: key.key_id_hex.clone(),
                    allowed_schemas: key.allowed_schemas.clone(),
                    allowed_uids: key.allowed_uids.clone(),
                    backend,
                },
            );
        }
        let gpg_backend = Box::new(GpgCliBackend {
            gpg_bin: config.gpg_bin.clone(),
            gnupghome: config.gnupghome.clone(),
            gpg_agent_socket: config.gpg_agent_socket.clone(),
            expected_serial: config.expected_card_serial.clone(),
        });
        let card_inspector = Box::new(GpgAgentCardInspector {
            socket_path: config.gpg_agent_socket.clone(),
            expected_serial: config.expected_card_serial.clone(),
        });
        Self::with_backends(config, apk_backends, gpg_backend, card_inspector)
    }

    pub fn with_backends(
        config: DaemonConfig,
        apk_backends: HashMap<[u8; 16], ApkKeyEntry>,
        gpg_backend: Box<dyn GpgBackend>,
        card_inspector: Box<dyn CardInspector>,
    ) -> Self {
        Self {
            config,
            apk_backends,
            gpg_backend,
            card_inspector,
            hw_gate: HardwareGate::new(),
            active_conns: Arc::new(AtomicUsize::new(0)),
            inflight_bytes: Arc::new(AtomicUsize::new(0)),
            telemetry: Mutex::new(TelemetryState::default()),
        }
    }

    fn record_slot(&self, slot: Slot, res: &Result<SignOutput, BackendError>) {
        let mut t = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
        let other = slot.other();
        match res {
            Ok(out) => {
                if out.agent_pid.is_some() {
                    if t.last_seen_agent_pid.is_some() && t.last_seen_agent_pid != out.agent_pid {
                        t.slot_mut(other).state = SlotState::Unknown;
                    }
                    t.last_seen_agent_pid = out.agent_pid.clone();
                }
                if out.card_serial.is_some() {
                    if t.last_seen_serial.is_some() && t.last_seen_serial != out.card_serial {
                        t.slot_mut(other).state = SlotState::Unknown;
                    }
                    t.last_seen_serial = out.card_serial.clone();
                }
                let entry = t.slot_mut(slot);
                entry.state = SlotState::Ok;
                entry.last_ok_epoch = unix_now();
            }
            Err(e) => {
                t.slot_mut(slot).state = match e.code {
                    ErrorCode::CardLocked => SlotState::Locked,
                    ErrorCode::BackendUnavailable => SlotState::Unknown,
                    _ => SlotState::Error,
                };
            }
        }
    }

    fn queue_deadline(&self, req_deadline: Instant) -> Instant {
        req_deadline.min(Instant::now() + Duration::from_secs(self.config.queue_timeout_secs))
    }

    fn backend_deadline(&self, req_deadline: Instant) -> Instant {
        req_deadline.min(Instant::now() + Duration::from_secs(self.config.backend_timeout_secs))
    }
}

/// Verify that an existing path is a Unix socket owned by our effective UID (without following symlinks).
fn ensure_owned_socket(path: &Path) -> io::Result<bool> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to remove non-socket path {} (file type is not a Unix socket)",
                path.display()
            ),
        ));
    }
    // SAFETY: `geteuid` has no preconditions and never fails.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing to remove socket {} owned by uid {}, expected uid {euid}",
                path.display(),
                meta.uid()
            ),
        ));
    }
    Ok(true)
}

fn remove_socket_if_same_inode(path: &Path, expected_id: Option<(u64, u64)>) {
    let Some((exp_dev, exp_ino)) = expected_id else {
        return;
    };
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    // SAFETY: `geteuid` has no preconditions and never fails.
    let euid = unsafe { libc::geteuid() };
    if meta.file_type().is_socket()
        && meta.uid() == euid
        && meta.dev() == exp_dev
        && meta.ino() == exp_ino
    {
        let _ = std::fs::remove_file(path);
    }
}

/// Bind Unix socket safely: check for live vs stale existing socket, bind, and enforce `0600`
/// permissions (callers running single-threaded daemons like `serve` also set `umask(0o177)`
/// prior to calling this so there is zero non-0600 creation window; production systemd units
/// then grant container UID access via `ExecStartPost=setfacl`, backed by `SO_PEERCRED`).
pub fn bind_socket_safely(path: &Path) -> io::Result<UnixListener> {
    if ensure_owned_socket(path)? {
        match UnixStream::connect(path) {
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "socket {} is already active; refusing to start duplicate daemon",
                        path.display()
                    ),
                ));
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                ) =>
            {
                std::fs::remove_file(path)?;
            }
            Err(e) => return Err(e),
        }
    }

    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Pure-std systemd `sd_notify("READY=1\n")` over `$NOTIFY_SOCKET` (supports both filesystem
/// and Linux abstract `@...` notification sockets, logging diagnostics on failure).
pub fn sd_notify_ready() {
    let Ok(sock_path) = std::env::var("NOTIFY_SOCKET") else {
        return;
    };
    if sock_path.is_empty() {
        return;
    }
    if let Err(e) = sd_notify_to(&sock_path, b"READY=1\n") {
        eprintln!("openwrt-signer: sd_notify to '{sock_path}' failed: {e}");
    }
}

pub fn sd_notify_to(sock_path: &str, payload: &[u8]) -> io::Result<()> {
    let sock = UnixDatagram::unbound()?;
    if let Some(abstract_name) = sock_path.strip_prefix('@') {
        let addr = SocketAddr::from_abstract_name(abstract_name.as_bytes())?;
        sock.send_to_addr(payload, &addr)?;
    } else {
        sock.send_to(payload, sock_path)?;
    }
    Ok(())
}

pub fn serve(state: Arc<ServerState>, shutdown: Arc<AtomicBool>) -> io::Result<()> {
    let listener = bind_socket_safely(&state.config.socket_path)?;
    serve_on_listener(listener, state, shutdown, true)
}

fn is_transient_accept_error(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(
            libc::ECONNABORTED
                | libc::ECONNRESET
                | libc::EMFILE
                | libc::ENFILE
                | libc::ENOMEM
                | libc::ENOBUFS
                | libc::EPROTO
        )
    )
}

pub fn serve_on_listener(
    listener: UnixListener,
    state: Arc<ServerState>,
    shutdown: Arc<AtomicBool>,
    notify_systemd: bool,
) -> io::Result<()> {
    let socket_id = std::fs::symlink_metadata(&state.config.socket_path)
        .ok()
        .filter(|m| m.file_type().is_socket())
        .map(|m| (m.dev(), m.ino()));
    listener.set_nonblocking(true)?;
    if notify_systemd {
        sd_notify_ready();
    }
    eprintln!(
        "openwrt-signer: listening on {} (apk_keys={} gpg_keys={} max_conns={} max_mem={})",
        state.config.socket_path.display(),
        state.apk_backends.len(),
        state.config.gpg_keys.len(),
        state.config.max_connections,
        state.config.max_total_payload_bytes
    );

    while !shutdown.load(Ordering::Relaxed) && !PROCESS_SHUTDOWN.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut stream, _addr)) => {
                let _ = stream.set_nonblocking(false);
                let Some(conn_guard) =
                    try_acquire_conn(&state.active_conns, state.config.max_connections)
                else {
                    let deadline = Instant::now() + Duration::from_secs(2);
                    let _ = send_error(
                        &mut stream,
                        ErrorCode::Overloaded,
                        "too many concurrent connections",
                        deadline,
                    );
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                };
                let st = Arc::clone(&state);
                if let Err(e) = thread::Builder::new().spawn(move || {
                    let _guard = conn_guard;
                    handle_connection(st, stream);
                }) {
                    eprintln!("openwrt-signer: failed to spawn connection worker: {e}");
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if is_transient_accept_error(&e) => {
                eprintln!("openwrt-signer: transient accept error (continuing): {e}");
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e),
        }
    }

    // Unlink our exact bound socket inode BEFORE dropping the listener (preventing any race
    // with a replacement daemon binding the same path), then close the listener and wait for
    // active workers to finish within their full request deadline (+ subprocess reap grace).
    remove_socket_if_same_inode(&state.config.socket_path, socket_id);
    drop(listener);
    let drain_deadline =
        Instant::now() + Duration::from_secs(state.config.request_timeout_secs.saturating_add(2));
    while state.active_conns.load(Ordering::Acquire) > 0 && Instant::now() < drain_deadline {
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

fn send_error(
    stream: &mut UnixStream,
    code: ErrorCode,
    msg: &str,
    deadline: Instant,
) -> Result<(), ProtoError> {
    let clean = sanitize_error_line(msg);
    let r = write_frame(
        stream,
        &[
            ("v", "1"),
            ("ok", "0"),
            ("code", code.as_str()),
            ("error", &clean),
        ],
        b"",
        deadline,
    );
    let _ = stream.shutdown(Shutdown::Write);
    r
}

struct AuditCtx {
    peer: PeerCred,
    op: &'static str,
    key_id: String,
    payload_sha256: String,
    started: Instant,
}

impl AuditCtx {
    fn new(peer: PeerCred, started: Instant) -> Self {
        Self {
            peer,
            op: "unknown",
            key_id: "-".into(),
            payload_sha256: "-".into(),
            started,
        }
    }

    fn log(&self, result: &str, code: &str) {
        let latency_ms = self.started.elapsed().as_millis();
        eprintln!(
            "audit peer_uid={} peer_gid={} peer_pid={} op={} key_id={} payload_sha256={} latency_ms={} result={} code={}",
            self.peer.uid,
            self.peer.gid,
            self.peer.pid,
            self.op,
            self.key_id,
            self.payload_sha256,
            latency_ms,
            result,
            code
        );
    }
}

struct ConnError {
    code: ErrorCode,
    client_msg: String,
    audit_result: &'static str,
    log_detail: Option<String>,
}

impl ConnError {
    fn err(code: ErrorCode, msg: impl Into<String>) -> Self {
        Self {
            code,
            client_msg: msg.into(),
            audit_result: "err",
            log_detail: None,
        }
    }

    fn denied(msg: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::InvalidRequest,
            client_msg: msg.into(),
            audit_result: "denied",
            log_detail: None,
        }
    }

    fn backend(e: BackendError) -> Self {
        Self {
            code: e.code,
            client_msg: e.code.client_message().into(),
            audit_result: "err",
            log_detail: Some(e.message),
        }
    }
}

struct ConnResponse {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn read_and_authorize_request(
    state: &ServerState,
    stream: &mut UnixStream,
    deadline: Instant,
    audit: &mut AuditCtx,
) -> Result<(ParsedRequest, Vec<u8>, MemoryGuard), ConnError> {
    // Fail closed immediately on completely unauthorized UIDs BEFORE reading any untrusted bytes.
    if !state.config.allowed_uids.contains(&audit.peer.uid)
        && !state.config.status_uids.contains(&audit.peer.uid)
    {
        audit.op = "unauthorized";
        return Err(ConnError::denied(format!(
            "peer uid {} is not authorized",
            audit.peer.uid
        )));
    }

    let (headers, body_len) = read_frame_header(stream, deadline).map_err(|e| {
        let code = match e {
            ProtoError::Timeout => ErrorCode::BackendTimeout,
            _ => ErrorCode::InvalidRequest,
        };
        ConnError::err(code, e.to_string())
    })?;

    let req = validate_request_headers(&headers).map_err(|e| {
        audit.op = "invalid";
        ConnError::err(ErrorCode::InvalidRequest, e.to_string())
    })?;

    let op = req.op();
    audit.op = op.as_str();

    let authorized = match op {
        Op::Status => state.config.status_uids.contains(&audit.peer.uid),
        Op::ApkSign | Op::GpgDetachSign => state.config.allowed_uids.contains(&audit.peer.uid),
    };
    if !authorized {
        return Err(ConnError::denied(format!(
            "peer uid {} is not authorized for op {}",
            audit.peer.uid,
            op.as_str()
        )));
    }

    // Operation-specific body size limit checked BEFORE reserving memory or reading body.
    let op_max = op.max_body_len(state.config.max_gpg_payload_bytes);
    if body_len > op_max || (op == Op::ApkSign && body_len != ADB_SIGN_V0_INPUT_LEN) {
        let code = if op == Op::ApkSign {
            ErrorCode::InvalidPayload
        } else {
            ErrorCode::InvalidRequest
        };
        return Err(ConnError::err(
            code,
            format!(
                "body_len {body_len} invalid for op {} (max {op_max})",
                op.as_str()
            ),
        ));
    }

    // Reserve aggregate in-flight payload memory budget BEFORE allocating body.
    let mem_guard = try_reserve_budget(
        &state.inflight_bytes,
        body_len,
        state.config.max_total_payload_bytes,
    )
    .ok_or_else(|| {
        ConnError::err(
            ErrorCode::Overloaded,
            "aggregate payload memory budget exceeded",
        )
    })?;

    // Read body + verify clean EOF BEFORE acquiring hardware lock.
    let body = read_frame_body_and_eof(stream, body_len, op_max, deadline).map_err(|e| {
        let code = match e {
            ProtoError::Timeout => ErrorCode::BackendTimeout,
            _ => ErrorCode::InvalidRequest,
        };
        ConnError::err(code, e.to_string())
    })?;

    audit.payload_sha256 = hex_encode(&Sha256::digest(&body));
    Ok((req, body, mem_guard))
}

fn handle_apk_sign(
    state: &ServerState,
    key_id: [u8; 16],
    key_id_hex: String,
    body: &[u8],
    deadline: Instant,
    audit: &mut AuditCtx,
) -> Result<ConnResponse, ConnError> {
    audit.key_id = key_id_hex;
    let entry = state
        .apk_backends
        .get(&key_id)
        .ok_or_else(|| ConnError::err(ErrorCode::UnknownKey, "unknown apk key_id"))?;
    if !entry.is_uid_allowed(audit.peer.uid) {
        return Err(ConnError::denied(format!(
            "peer uid {} is not authorized for requested key",
            audit.peer.uid
        )));
    }
    validate_apk_payload(body, &entry.key_id, &entry.allowed_schemas)
        .map_err(|e| ConnError::err(ErrorCode::InvalidPayload, e.to_string()))?;

    let res = if entry.backend.is_hardware() {
        match state.hw_gate.acquire_until(state.queue_deadline(deadline)) {
            Ok(_hw_guard) => {
                let r = entry
                    .backend
                    .sign_apk(body, state.backend_deadline(deadline));
                state.record_slot(Slot::Aut, &r);
                r
            }
            Err(e) => Err(e),
        }
    } else {
        entry
            .backend
            .sign_apk(body, state.backend_deadline(deadline))
    };

    let out = res.map_err(ConnError::backend)?;
    Ok(ConnResponse {
        headers: vec![("v".into(), "1".into()), ("ok".into(), "1".into())],
        body: out.signature,
    })
}

fn handle_gpg_sign(
    state: &ServerState,
    key_id_str: String,
    comment: Option<&str>,
    body: &[u8],
    deadline: Instant,
    audit: &mut AuditCtx,
) -> Result<ConnResponse, ConnError> {
    audit.key_id = key_id_str.clone();
    let gpg_key = state
        .config
        .resolve_gpg_key(&key_id_str)
        .ok_or_else(|| ConnError::err(ErrorCode::UnknownKey, "unknown gpg key_id"))?;
    audit.key_id = gpg_key.pinned_subkey_fpr.clone();
    if !gpg_key.is_uid_allowed(audit.peer.uid) {
        return Err(ConnError::denied(format!(
            "peer uid {} is not authorized for requested key",
            audit.peer.uid
        )));
    }

    let res = match state.hw_gate.acquire_until(state.queue_deadline(deadline)) {
        Ok(_hw_guard) => {
            let r = state.gpg_backend.detach_sign(
                &gpg_key.pinned_subkey_fpr,
                body,
                comment,
                state.backend_deadline(deadline),
            );
            state.record_slot(Slot::Sig, &r);
            r
        }
        Err(e) => Err(e),
    };

    let out = res.map_err(ConnError::backend)?;
    Ok(ConnResponse {
        headers: vec![("v".into(), "1".into()), ("ok".into(), "1".into())],
        body: out.signature,
    })
}

fn handle_status(state: &ServerState, deadline: Instant) -> Result<ConnResponse, ConnError> {
    let info = if state.config.uses_hardware() {
        let _hw_guard = state
            .hw_gate
            .acquire_until(state.queue_deadline(deadline))
            .map_err(ConnError::backend)?;
        state
            .card_inspector
            .inspect(state.backend_deadline(deadline))
    } else {
        CardInfo::default()
    };

    let (aut, sig) = {
        let mut t = state.telemetry.lock().unwrap_or_else(|e| e.into_inner());
        if state.config.uses_hardware() {
            t.note_card_info(&info);
        }
        (t.slot(Slot::Aut), t.slot(Slot::Sig))
    };

    let card_present = if info.present { "1" } else { "0" };
    let card_serial = info.serial.unwrap_or_else(|| "none".into());
    let card_serial_matches = match info.serial_matches {
        Some(true) => "1",
        Some(false) => "0",
        None => "na",
    };
    let pw1_retries = info
        .pw1_retries
        .map(|n| n.to_string())
        .unwrap_or_else(|| "unknown".into());
    let pw3_retries = info
        .pw3_retries
        .map(|n| n.to_string())
        .unwrap_or_else(|| "unknown".into());

    let mut apk_ids: Vec<&str> = state
        .apk_backends
        .values()
        .map(|k| k.key_id_hex.as_str())
        .collect();
    apk_ids.sort_unstable();
    let apk_keys_str = apk_ids.join(",");

    let mut gpg_ids: Vec<&str> = state
        .config
        .gpg_keys
        .iter()
        .map(|k| k.pinned_subkey_fpr.as_str())
        .collect();
    gpg_ids.sort_unstable();
    let gpg_keys_str = gpg_ids.join(",");

    Ok(ConnResponse {
        headers: vec![
            ("v".into(), "1".into()),
            ("ok".into(), "1".into()),
            ("card_present".into(), card_present.into()),
            ("card_serial".into(), card_serial),
            ("card_serial_matches".into(), card_serial_matches.into()),
            ("pw1_retries".into(), pw1_retries),
            ("pw3_retries".into(), pw3_retries),
            ("aut_state".into(), aut.state.as_str().into()),
            ("aut_last_ok_epoch".into(), aut.last_ok_epoch.to_string()),
            ("sig_state".into(), sig.state.as_str().into()),
            ("sig_last_ok_epoch".into(), sig.last_ok_epoch.to_string()),
            ("apk_keys".into(), apk_keys_str),
            ("gpg_keys".into(), gpg_keys_str),
        ],
        body: Vec::new(),
    })
}

fn handle_connection(state: Arc<ServerState>, mut stream: UnixStream) {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(state.config.request_timeout_secs);

    let peer = match get_peer_cred(&stream) {
        Ok(p) => p,
        Err(e) => {
            let _ = send_error(
                &mut stream,
                ErrorCode::InvalidRequest,
                &format!("failed to obtain SO_PEERCRED: {e}"),
                deadline,
            );
            return;
        }
    };

    let mut audit = AuditCtx::new(peer, started);
    let outcome = read_and_authorize_request(&state, &mut stream, deadline, &mut audit).and_then(
        |(req, body, _mem_guard)| match req {
            ParsedRequest::ApkSign { key_id, key_id_hex } => {
                handle_apk_sign(&state, key_id, key_id_hex, &body, deadline, &mut audit)
            }
            ParsedRequest::GpgDetachSign { key_id, comment } => handle_gpg_sign(
                &state,
                key_id,
                comment.as_deref(),
                &body,
                deadline,
                &mut audit,
            ),
            ParsedRequest::Status => handle_status(&state, deadline),
        },
    );

    match outcome {
        Ok(resp) => {
            let header_refs: Vec<(&str, &str)> = resp
                .headers
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let _ = write_frame(&mut stream, &header_refs, &resp.body, deadline);
            let _ = stream.shutdown(Shutdown::Write);
            audit.log("ok", "ok");
        }
        Err(e) => {
            if let Some(detail) = e.log_detail {
                eprintln!(
                    "openwrt-signer: backend error op={} key_id={} code={} detail={}",
                    audit.op,
                    audit.key_id,
                    e.code.as_str(),
                    detail
                );
            }
            let _ = send_error(&mut stream, e.code, &e.client_msg, deadline);
            audit.log(e.audit_result, e.code.as_str());
        }
    }
}
