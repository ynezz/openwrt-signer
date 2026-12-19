#![allow(dead_code)]

use openwrt_signer::backend::{BackendError, CardInfo, CardInspector, GpgBackend, SignOutput};
use openwrt_signer::config::DaemonConfig;
use openwrt_signer::crypto::APK_DIGEST_SHA512;
use openwrt_signer::server::{ServerState, bind_socket_safely, serve_on_listener};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static TEMP_DIR_COUNTER: AtomicUsize = AtomicUsize::new(0);

pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(prefix: &str) -> Self {
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let uniq = format!(
            "{}-{}-{}-{}",
            prefix,
            std::process::id(),
            seq,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let p = base.join(uniq);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn current_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and never fails.
    unsafe { libc::geteuid() }
}

pub fn make_adb_payload(schema: u32, key_id: &[u8; 16], fill: u8) -> Vec<u8> {
    let mut payload = vec![0u8; 86];
    payload[0..4].copy_from_slice(&schema.to_le_bytes());
    payload[4] = 0;
    payload[5] = APK_DIGEST_SHA512;
    payload[6..22].copy_from_slice(key_id);
    payload[22..86].fill(fill);
    payload
}

pub fn base_config(sock: PathBuf, agent_sock: PathBuf, gnupghome: PathBuf) -> DaemonConfig {
    let uid = current_uid();
    DaemonConfig {
        socket_path: sock,
        allowed_uids: vec![uid],
        status_uids: vec![uid, 0],
        gpg_agent_socket: agent_sock,
        gnupghome,
        gpg_bin: PathBuf::from("/usr/bin/gpg"),
        expected_card_serial: Some("D276000124010304000FA25E4D140000".into()),
        request_timeout_secs: 5,
        queue_timeout_secs: 2,
        backend_timeout_secs: 2,
        ..DaemonConfig::default()
    }
}

pub fn spawn_server(state: Arc<ServerState>) -> (Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = bind_socket_safely(&state.config.socket_path).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let sh = Arc::clone(&shutdown);
    let handle = thread::spawn(move || {
        let _ = serve_on_listener(listener, state, sh, false);
    });
    (shutdown, handle)
}

pub struct DummyCardInspector;

impl CardInspector for DummyCardInspector {
    fn inspect(&self, _deadline: Instant) -> CardInfo {
        CardInfo::default()
    }
}

pub struct CannedGpgBackend {
    pub delay: Duration,
    pub calls: Option<Arc<AtomicUsize>>,
}

impl CannedGpgBackend {
    pub fn delayed(delay: Duration) -> Self {
        Self { delay, calls: None }
    }

    pub fn counting(calls: Arc<AtomicUsize>) -> Self {
        Self {
            delay: Duration::ZERO,
            calls: Some(calls),
        }
    }
}

impl GpgBackend for CannedGpgBackend {
    fn detach_sign(
        &self,
        _pinned_subkey_fpr: &str,
        _payload: &[u8],
        _comment: Option<&str>,
        _deadline: Instant,
    ) -> Result<SignOutput, BackendError> {
        if let Some(calls) = &self.calls {
            calls.fetch_add(1, Ordering::SeqCst);
        }
        if !self.delay.is_zero() {
            thread::sleep(self.delay);
        }
        Ok(SignOutput {
            signature: b"-----BEGIN PGP SIGNATURE-----\n\nok\n-----END PGP SIGNATURE-----\n"
                .to_vec(),
            agent_pid: None,
            card_serial: None,
        })
    }
}

pub fn write_executable_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Retry a test subprocess call if a parallel test thread briefly held a freshly written
/// test script fd across `fork()` (Linux `ETXTBSY`).
pub fn retry_on_etxtbsy<T>(
    mut f: impl FnMut() -> Result<T, BackendError>,
) -> Result<T, BackendError> {
    for _ in 0..10 {
        match f() {
            Err(e) if e.message.contains("Text file busy") => {
                thread::sleep(Duration::from_millis(20));
            }
            other => return other,
        }
    }
    f()
}
