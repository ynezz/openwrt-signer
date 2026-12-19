use crate::backend::{
    build_apk_backend, ApkBackend, BackendError, CardInfo, CardInspector, GpgAgentCardInspector,
    GpgBackend, GpgCliBackend, SignOutput,
};
use crate::config::DaemonConfig;
use crate::crypto::{decode_apk_key_id, hex_encode, validate_apk_payload, ADB_SIGN_V0_INPUT_LEN};
use crate::protocol::{
    read_frame_body_and_eof, read_frame_header, sanitize_error_line, validate_request_headers,
    write_frame, ErrorCode, ProtoError,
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
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = handle_shutdown_signal as *const () as libc::sighandler_t;
        sa.sa_flags = libc::SA_RESTART;
        unsafe {
            libc::sigemptyset(&mut sa.sa_mask);
        }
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
                })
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
                })
            }
            Err(actual) => cur = actual,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotState {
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

#[derive(Debug, Default)]
struct TelemetryState {
    aut_state: Option<SlotState>,
    aut_last_ok_epoch: u64,
    sig_state: Option<SlotState>,
    sig_last_ok_epoch: u64,
    last_seen_serial: Option<String>,
    last_seen_agent_pid: Option<String>,
}

impl TelemetryState {
    fn aut_state(&self) -> SlotState {
        self.aut_state.unwrap_or(SlotState::Unknown)
    }
    fn sig_state(&self) -> SlotState {
        self.sig_state.unwrap_or(SlotState::Unknown)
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
                self.aut_state = Some(SlotState::Unknown);
                self.sig_state = Some(SlotState::Unknown);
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

    fn record_aut(&self, res: &Result<SignOutput, BackendError>) {
        let mut t = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
        match res {
            Ok(out) => {
                if out.agent_pid.is_some() {
                    if t.last_seen_agent_pid.is_some() && t.last_seen_agent_pid != out.agent_pid {
                        t.sig_state = Some(SlotState::Unknown);
                    }
                    t.last_seen_agent_pid = out.agent_pid.clone();
                }
                if out.card_serial.is_some() {
                    if t.last_seen_serial.is_some() && t.last_seen_serial != out.card_serial {
                        t.sig_state = Some(SlotState::Unknown);
                    }
                    t.last_seen_serial = out.card_serial.clone();
                }
                t.aut_state = Some(SlotState::Ok);
                t.aut_last_ok_epoch = unix_now();
            }
            Err(e) => {
                t.aut_state = Some(match e.code {
                    ErrorCode::CardLocked => SlotState::Locked,
                    ErrorCode::BackendUnavailable => SlotState::Unknown,
                    _ => SlotState::Error,
                });
            }
        }
    }

    fn record_sig(&self, res: &Result<SignOutput, BackendError>) {
        let mut t = self.telemetry.lock().unwrap_or_else(|e| e.into_inner());
        match res {
            Ok(out) => {
                if out.agent_pid.is_some() {
                    if t.last_seen_agent_pid.is_some() && t.last_seen_agent_pid != out.agent_pid {
                        t.aut_state = Some(SlotState::Unknown);
                    }
                    t.last_seen_agent_pid = out.agent_pid.clone();
                }
                if out.card_serial.is_some() {
                    if t.last_seen_serial.is_some() && t.last_seen_serial != out.card_serial {
                        t.aut_state = Some(SlotState::Unknown);
                    }
                    t.last_seen_serial = out.card_serial.clone();
                }
                t.sig_state = Some(SlotState::Ok);
                t.sig_last_ok_epoch = unix_now();
            }
            Err(e) => {
                t.sig_state = Some(match e.code {
                    ErrorCode::CardLocked => SlotState::Locked,
                    ErrorCode::BackendUnavailable => SlotState::Unknown,
                    _ => SlotState::Error,
                });
            }
        }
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

    // Fail closed immediately on completely unauthorized UIDs BEFORE reading any untrusted bytes.
    if !state.config.allowed_uids.contains(&peer.uid)
        && !state.config.status_uids.contains(&peer.uid)
    {
        let _ = send_error(
            &mut stream,
            ErrorCode::InvalidRequest,
            &format!("peer uid {} is not authorized", peer.uid),
            deadline,
        );
        audit_log(
            peer,
            "unauthorized",
            "-",
            "-",
            started,
            "denied",
            ErrorCode::InvalidRequest.as_str(),
        );
        return;
    }

    let (headers, body_len) = match read_frame_header(&mut stream, deadline) {
        Ok(v) => v,
        Err(e) => {
            let code = match e {
                ProtoError::Timeout => ErrorCode::BackendTimeout,
                _ => ErrorCode::InvalidRequest,
            };
            let _ = send_error(&mut stream, code, &e.to_string(), deadline);
            audit_log(peer, "unknown", "-", "-", started, "err", code.as_str());
            return;
        }
    };

    let op = match validate_request_headers(&headers) {
        Ok(o) => o.to_string(),
        Err(e) => {
            let _ = send_error(
                &mut stream,
                ErrorCode::InvalidRequest,
                &e.to_string(),
                deadline,
            );
            audit_log(
                peer,
                "invalid",
                "-",
                "-",
                started,
                "err",
                ErrorCode::InvalidRequest.as_str(),
            );
            return;
        }
    };

    // Enforce UID authorization via SO_PEERCRED.
    let authorized = if op == "status" {
        state.config.status_uids.contains(&peer.uid)
    } else {
        state.config.allowed_uids.contains(&peer.uid)
    };
    if !authorized {
        let _ = send_error(
            &mut stream,
            ErrorCode::InvalidRequest,
            &format!("peer uid {} is not authorized for op {}", peer.uid, op),
            deadline,
        );
        audit_log(
            peer,
            &op,
            "-",
            "-",
            started,
            "denied",
            ErrorCode::InvalidRequest.as_str(),
        );
        return;
    }

    // Operation-specific body size limit checked BEFORE reserving memory or reading body.
    let op_max = match op.as_str() {
        "apk_sign" => ADB_SIGN_V0_INPUT_LEN,
        "gpg_detach_sign" => state.config.max_gpg_payload_bytes,
        "status" => 0,
        _ => 0,
    };
    if body_len > op_max || (op == "apk_sign" && body_len != ADB_SIGN_V0_INPUT_LEN) {
        let code = if op == "apk_sign" {
            ErrorCode::InvalidPayload
        } else {
            ErrorCode::InvalidRequest
        };
        let _ = send_error(
            &mut stream,
            code,
            &format!("body_len {body_len} invalid for op {op} (max {op_max})"),
            deadline,
        );
        audit_log(peer, &op, "-", "-", started, "err", code.as_str());
        return;
    }

    // Reserve aggregate in-flight payload memory budget BEFORE allocating body.
    let Some(_mem_guard) = try_reserve_budget(
        &state.inflight_bytes,
        body_len,
        state.config.max_total_payload_bytes,
    ) else {
        let _ = send_error(
            &mut stream,
            ErrorCode::Overloaded,
            "aggregate payload memory budget exceeded",
            deadline,
        );
        audit_log(
            peer,
            &op,
            "-",
            "-",
            started,
            "err",
            ErrorCode::Overloaded.as_str(),
        );
        return;
    };

    // Read body + verify clean EOF BEFORE acquiring hardware lock.
    let body = match read_frame_body_and_eof(&mut stream, body_len, op_max, deadline) {
        Ok(b) => b,
        Err(e) => {
            let code = match e {
                ProtoError::Timeout => ErrorCode::BackendTimeout,
                _ => ErrorCode::InvalidRequest,
            };
            let _ = send_error(&mut stream, code, &e.to_string(), deadline);
            audit_log(peer, &op, "-", "-", started, "err", code.as_str());
            return;
        }
    };

    let payload_sha256 = hex_encode(&Sha256::digest(&body));

    match op.as_str() {
        "apk_sign" => {
            let Some(key_id_str) = headers.get("key_id") else {
                let _ = send_error(
                    &mut stream,
                    ErrorCode::InvalidRequest,
                    "apk_sign missing key_id",
                    deadline,
                );
                audit_log(
                    peer,
                    &op,
                    "-",
                    &payload_sha256,
                    started,
                    "err",
                    ErrorCode::InvalidRequest.as_str(),
                );
                return;
            };
            let key_id = match decode_apk_key_id(key_id_str) {
                Ok(id) => id,
                Err(e) => {
                    let _ = send_error(
                        &mut stream,
                        ErrorCode::InvalidRequest,
                        &e.to_string(),
                        deadline,
                    );
                    audit_log(
                        peer,
                        &op,
                        key_id_str,
                        &payload_sha256,
                        started,
                        "err",
                        ErrorCode::InvalidRequest.as_str(),
                    );
                    return;
                }
            };
            let Some(entry) = state.apk_backends.get(&key_id) else {
                let _ = send_error(
                    &mut stream,
                    ErrorCode::UnknownKey,
                    "unknown apk key_id",
                    deadline,
                );
                audit_log(
                    peer,
                    &op,
                    key_id_str,
                    &payload_sha256,
                    started,
                    "err",
                    ErrorCode::UnknownKey.as_str(),
                );
                return;
            };
            if !entry.is_uid_allowed(peer.uid) {
                let _ = send_error(
                    &mut stream,
                    ErrorCode::InvalidRequest,
                    &format!("peer uid {} is not authorized for requested key", peer.uid),
                    deadline,
                );
                audit_log(
                    peer,
                    &op,
                    key_id_str,
                    &payload_sha256,
                    started,
                    "denied",
                    ErrorCode::InvalidRequest.as_str(),
                );
                return;
            }
            if let Err(e) = validate_apk_payload(&body, &entry.key_id, &entry.allowed_schemas) {
                let _ = send_error(
                    &mut stream,
                    ErrorCode::InvalidPayload,
                    &e.to_string(),
                    deadline,
                );
                audit_log(
                    peer,
                    &op,
                    key_id_str,
                    &payload_sha256,
                    started,
                    "err",
                    ErrorCode::InvalidPayload.as_str(),
                );
                return;
            }

            let queue_deadline =
                deadline.min(Instant::now() + Duration::from_secs(state.config.queue_timeout_secs));
            let res = if entry.backend.is_hardware() {
                match state.hw_gate.acquire_until(queue_deadline) {
                    Ok(_hw_guard) => {
                        let backend_deadline = deadline.min(
                            Instant::now() + Duration::from_secs(state.config.backend_timeout_secs),
                        );
                        let r = entry.backend.sign_apk(&body, backend_deadline);
                        state.record_aut(&r);
                        r
                    }
                    Err(e) => Err(e),
                }
            } else {
                let backend_deadline = deadline
                    .min(Instant::now() + Duration::from_secs(state.config.backend_timeout_secs));
                entry.backend.sign_apk(&body, backend_deadline)
            };

            match res {
                Ok(out) => {
                    let _ = write_frame(
                        &mut stream,
                        &[("v", "1"), ("ok", "1")],
                        &out.signature,
                        deadline,
                    );
                    let _ = stream.shutdown(Shutdown::Write);
                    audit_log(peer, &op, key_id_str, &payload_sha256, started, "ok", "ok");
                }
                Err(e) => {
                    eprintln!(
                        "openwrt-signer: backend error op={} key_id={} code={} detail={}",
                        op,
                        key_id_str,
                        e.code.as_str(),
                        e.message
                    );
                    let _ = send_error(&mut stream, e.code, e.code.client_message(), deadline);
                    audit_log(
                        peer,
                        &op,
                        key_id_str,
                        &payload_sha256,
                        started,
                        "err",
                        e.code.as_str(),
                    );
                }
            }
        }
        "gpg_detach_sign" => {
            let Some(key_id_str) = headers.get("key_id") else {
                let _ = send_error(
                    &mut stream,
                    ErrorCode::InvalidRequest,
                    "gpg_detach_sign missing key_id",
                    deadline,
                );
                audit_log(
                    peer,
                    &op,
                    "-",
                    &payload_sha256,
                    started,
                    "err",
                    ErrorCode::InvalidRequest.as_str(),
                );
                return;
            };
            let comment = headers.get("comment").map(String::as_str);
            let Some(gpg_key) = state.config.resolve_gpg_key(key_id_str) else {
                let _ = send_error(
                    &mut stream,
                    ErrorCode::UnknownKey,
                    "unknown gpg key_id",
                    deadline,
                );
                audit_log(
                    peer,
                    &op,
                    key_id_str,
                    &payload_sha256,
                    started,
                    "err",
                    ErrorCode::UnknownKey.as_str(),
                );
                return;
            };
            if !gpg_key.is_uid_allowed(peer.uid) {
                let _ = send_error(
                    &mut stream,
                    ErrorCode::InvalidRequest,
                    &format!("peer uid {} is not authorized for requested key", peer.uid),
                    deadline,
                );
                audit_log(
                    peer,
                    &op,
                    &gpg_key.pinned_subkey_fpr,
                    &payload_sha256,
                    started,
                    "denied",
                    ErrorCode::InvalidRequest.as_str(),
                );
                return;
            }

            let queue_deadline =
                deadline.min(Instant::now() + Duration::from_secs(state.config.queue_timeout_secs));
            let res = match state.hw_gate.acquire_until(queue_deadline) {
                Ok(_hw_guard) => {
                    let backend_deadline = deadline.min(
                        Instant::now() + Duration::from_secs(state.config.backend_timeout_secs),
                    );
                    let r = state.gpg_backend.detach_sign(
                        &gpg_key.pinned_subkey_fpr,
                        &body,
                        comment,
                        backend_deadline,
                    );
                    state.record_sig(&r);
                    r
                }
                Err(e) => Err(e),
            };

            match res {
                Ok(out) => {
                    let _ = write_frame(
                        &mut stream,
                        &[("v", "1"), ("ok", "1")],
                        &out.signature,
                        deadline,
                    );
                    let _ = stream.shutdown(Shutdown::Write);
                    audit_log(
                        peer,
                        &op,
                        &gpg_key.pinned_subkey_fpr,
                        &payload_sha256,
                        started,
                        "ok",
                        "ok",
                    );
                }
                Err(e) => {
                    eprintln!(
                        "openwrt-signer: backend error op={} key_id={} code={} detail={}",
                        op,
                        gpg_key.pinned_subkey_fpr,
                        e.code.as_str(),
                        e.message
                    );
                    let _ = send_error(&mut stream, e.code, e.code.client_message(), deadline);
                    audit_log(
                        peer,
                        &op,
                        &gpg_key.pinned_subkey_fpr,
                        &payload_sha256,
                        started,
                        "err",
                        e.code.as_str(),
                    );
                }
            }
        }
        "status" => {
            let queue_deadline =
                deadline.min(Instant::now() + Duration::from_secs(state.config.queue_timeout_secs));
            let info = if state.config.uses_hardware() {
                match state.hw_gate.acquire_until(queue_deadline) {
                    Ok(_hw_guard) => {
                        let inspect_deadline = deadline.min(
                            Instant::now() + Duration::from_secs(state.config.backend_timeout_secs),
                        );
                        state.card_inspector.inspect(inspect_deadline)
                    }
                    Err(e) => {
                        let _ = send_error(&mut stream, e.code, &e.message, deadline);
                        audit_log(
                            peer,
                            &op,
                            "-",
                            &payload_sha256,
                            started,
                            "err",
                            e.code.as_str(),
                        );
                        return;
                    }
                }
            } else {
                CardInfo::default()
            };

            let (aut_state, aut_epoch, sig_state, sig_epoch) = {
                let mut t = state.telemetry.lock().unwrap_or_else(|e| e.into_inner());
                if state.config.uses_hardware() {
                    t.note_card_info(&info);
                }
                (
                    t.aut_state().as_str().to_string(),
                    t.aut_last_ok_epoch.to_string(),
                    t.sig_state().as_str().to_string(),
                    t.sig_last_ok_epoch.to_string(),
                )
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

            let _ = write_frame(
                &mut stream,
                &[
                    ("v", "1"),
                    ("ok", "1"),
                    ("card_present", card_present),
                    ("card_serial", &card_serial),
                    ("card_serial_matches", card_serial_matches),
                    ("pw1_retries", &pw1_retries),
                    ("pw3_retries", &pw3_retries),
                    ("aut_state", &aut_state),
                    ("aut_last_ok_epoch", &aut_epoch),
                    ("sig_state", &sig_state),
                    ("sig_last_ok_epoch", &sig_epoch),
                    ("apk_keys", &apk_keys_str),
                    ("gpg_keys", &gpg_keys_str),
                ],
                b"",
                deadline,
            );
            let _ = stream.shutdown(Shutdown::Write);
            audit_log(peer, &op, "-", &payload_sha256, started, "ok", "ok");
        }
        _ => {}
    }
}

fn audit_log(
    peer: PeerCred,
    op: &str,
    key_id: &str,
    payload_sha256: &str,
    started: Instant,
    result: &str,
    code: &str,
) {
    let latency_ms = started.elapsed().as_millis();
    eprintln!(
        "audit peer_uid={} peer_gid={} peer_pid={} op={} key_id={} payload_sha256={} latency_ms={} result={} code={}",
        peer.uid, peer.gid, peer.pid, op, key_id, payload_sha256, latency_ms, result, code
    );
}
