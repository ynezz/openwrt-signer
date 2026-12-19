use openwrt_signer::assuan::escape_assuan_data;
use openwrt_signer::backend::{
    ApkBackend, BackendError, CardInfo, CardInspector, GpgAgentP256Backend, GpgBackend,
    GpgCliBackend, SignOutput,
};
use openwrt_signer::client;
use openwrt_signer::config::{ApkKeyBackendConfig, ApkKeyConfig, DaemonConfig, GpgKeyConfig};
use openwrt_signer::crypto::{
    apk_key_id_from_verifying_key, hex_encode, sign_local_p256_sha512_der, verify_der_p256_sha512,
    ADB_SCHEMA_INDEX, ADB_SCHEMA_PACKAGE, APK_DIGEST_SHA512,
};
use openwrt_signer::protocol::ErrorCode;
use openwrt_signer::server::{bind_socket_safely, serve_on_listener, ApkKeyEntry, ServerState};
use p256::ecdsa::SigningKey;
use p256::pkcs8::EncodePrivateKey;
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let uniq = format!(
            "{}-{}-{}",
            prefix,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let p = base.join(uniq);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_adb_payload(schema: u32, key_id: &[u8; 16], fill: u8) -> Vec<u8> {
    let mut payload = vec![0u8; 86];
    payload[0..4].copy_from_slice(&schema.to_le_bytes());
    payload[4] = 0;
    payload[5] = APK_DIGEST_SHA512;
    payload[6..22].copy_from_slice(key_id);
    payload[22..86].fill(fill);
    payload
}

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

fn base_config(sock: PathBuf, agent_sock: PathBuf, gnupghome: PathBuf) -> DaemonConfig {
    let uid = current_uid();
    DaemonConfig {
        socket_path: sock,
        allowed_uids: vec![uid],
        status_uids: vec![uid, 0],
        gpg_agent_socket: agent_sock,
        gnupghome,
        gpg_bin: PathBuf::from("gpg"),
        expected_card_serial: Some("D276000124010304000FA25E4D140000".into()),
        max_connections: 16,
        max_total_payload_bytes: 64 * 1024 * 1024,
        max_gpg_payload_bytes: 16 * 1024 * 1024,
        request_timeout_secs: 5,
        queue_timeout_secs: 2,
        backend_timeout_secs: 2,
        apk_keys: vec![],
        gpg_keys: vec![],
    }
}

fn spawn_server(state: Arc<ServerState>) -> (Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = bind_socket_safely(&state.config.socket_path).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let sh = Arc::clone(&shutdown);
    let handle = thread::spawn(move || {
        let _ = serve_on_listener(listener, state, sh, false);
    });
    (shutdown, handle)
}

#[test]
fn local_pem_end_to_end_and_policy_rejection() {
    let dir = TempDir::new("signer-local-pem");
    let sk = SigningKey::from_slice(&[0x33u8; 32]).unwrap();
    let vk = *sk.verifying_key();
    let key_id = apk_key_id_from_verifying_key(&vk).unwrap();
    let key_id_hex = hex_encode(&key_id);
    let pem = sk.to_pkcs8_pem(p256::pkcs8::LineEnding::LF).unwrap();
    let pem_path = dir.path().join("test.key");
    fs::write(&pem_path, pem.as_str()).unwrap();
    fs::set_permissions(&pem_path, fs::Permissions::from_mode(0o600)).unwrap();

    let sock = dir.path().join("signer.sock");
    let cfg_str = format!(
        "[daemon]\nsocket_path = {}\nallowed_uids = {}\n[apk_key test]\nbackend = local-pem-p256\nprivate_key_path = {}\nkey_id = {}\n",
        sock.display(),
        current_uid(),
        pem_path.display(),
        key_id_hex
    );
    let cfg = DaemonConfig::parse(&cfg_str, None).unwrap();
    let state = Arc::new(ServerState::from_config(cfg));
    let (shutdown, handle) = spawn_server(state);

    // Valid indx payload succeeds and verifies
    let payload = make_adb_payload(ADB_SCHEMA_INDEX, &key_id, 0x42);
    let sig = client::sign_apk(
        &sock,
        "sha512",
        &key_id_hex,
        &payload,
        Duration::from_secs(5),
    )
    .unwrap();
    verify_der_p256_sha512(&vk, &payload, &sig).unwrap();

    // Disallowed schema (pckg) fails with invalid_payload
    let bad_schema = make_adb_payload(ADB_SCHEMA_PACKAGE, &key_id, 0x42);
    let err = client::sign_apk(
        &sock,
        "sha512",
        &key_id_hex,
        &bad_schema,
        Duration::from_secs(5),
    )
    .unwrap_err();
    assert_eq!(err.code, "invalid_payload");

    // Unknown key fails closed with unknown_key
    let other_id = "00000000000000000000000000000000";
    let other_payload = make_adb_payload(ADB_SCHEMA_INDEX, &[0u8; 16], 0x42);
    let err = client::sign_apk(
        &sock,
        "sha512",
        other_id,
        &other_payload,
        Duration::from_secs(5),
    )
    .unwrap_err();
    assert_eq!(err.code, "unknown_key");

    // Test multi-call symlink `openwrt-apk-signer`
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_openwrt-signer"));
    let symlink = dir.path().join("openwrt-apk-signer");
    std::os::unix::fs::symlink(&bin, &symlink).unwrap();
    let mut child = Command::new(&symlink)
        .arg("sha512")
        .arg(&key_id_hex)
        .env("OPENWRT_SIGNER_SOCK", &sock)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(&payload).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    verify_der_p256_sha512(&vk, &payload, &out.stdout).unwrap();

    // Multi-call fails closed (non-zero exit, empty stdout) on unknown key
    let mut child = Command::new(&symlink)
        .arg("sha512")
        .arg(other_id)
        .env("OPENWRT_SIGNER_SOCK", &sock)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&other_payload)
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());

    shutdown.store(true, Ordering::Relaxed);
    handle.join().unwrap();
}

/// Mock Assuan server supporting stall injection, locked-PIN simulation, serial mismatch,
/// and live recovery.
struct MockAssuanMode {
    serial: String,
    agent_pid: AtomicUsize,
    stall_ms: AtomicUsize,
    locked: AtomicBool,
    drop_after_pksign: AtomicBool,
    partial_line_on_pksign: AtomicBool,
    pksign_calls: AtomicUsize,
    sk: SigningKey,
}

fn spawn_mock_assuan(
    path: &Path,
    mode: Arc<MockAssuanMode>,
) -> (Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = UnixListener::bind(path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let h = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let m = Arc::clone(&mode);
                    thread::spawn(move || handle_mock_assuan(stream, m));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (stop, h)
}

fn handle_mock_assuan(stream: UnixStream, mode: Arc<MockAssuanMode>) {
    let _ = stream.set_nonblocking(false);
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    let _ = writeln!(writer, "OK mock gpg-agent");
    let mut last_hash = [0u8; 32];
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let cmd = line.trim();
        if cmd == "GETINFO pid" {
            let pid = mode.agent_pid.load(Ordering::SeqCst);
            let _ = writeln!(writer, "D {pid}");
            let _ = writeln!(writer, "OK");
        } else if cmd.starts_with("SCD SERIALNO") {
            let _ = writeln!(writer, "S SERIALNO {} 0", mode.serial);
            let _ = writeln!(writer, "OK");
        } else if cmd.starts_with("SCD GETATTR CHV-STATUS") {
            let _ = writeln!(writer, "S CHV-STATUS +1 +127 +127 +127 3 0 3");
            let _ = writeln!(writer, "OK");
        } else if cmd.starts_with("OPTION ") || cmd.starts_with("SIGKEY ") {
            let _ = writeln!(writer, "OK");
        } else if let Some(rest) = cmd.strip_prefix("SETHASH --hash=sha256 ") {
            let hex = rest.trim().to_ascii_lowercase();
            if hex.len() == 64 {
                for i in 0..32 {
                    last_hash[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap_or(0);
                }
            }
            let _ = writeln!(writer, "OK");
        } else if cmd == "PKSIGN" {
            mode.pksign_calls.fetch_add(1, Ordering::SeqCst);
            if mode.drop_after_pksign.load(Ordering::SeqCst) {
                // Simulate lost response after PKSIGN accepted -> close immediately!
                break;
            }
            if mode.partial_line_on_pksign.load(Ordering::SeqCst) {
                // Send partial Assuan line with no trailing '\n' and stall -> must hit deadline!
                let _ = writer.write_all(b"D partial-no-newline");
                let _ = writer.flush();
                thread::sleep(Duration::from_secs(5));
                break;
            }
            let stall = mode.stall_ms.load(Ordering::SeqCst);
            if stall > 0 {
                thread::sleep(Duration::from_millis(stall as u64));
            }
            if mode.locked.load(Ordering::SeqCst) {
                let _ = writeln!(writer, "ERR 67108963 Operation cancelled <Pinentry>");
                continue;
            }
            use p256::ecdsa::signature::hazmat::PrehashSigner;
            let sig: p256::ecdsa::Signature = mode.sk.sign_prehash(&last_hash).unwrap();
            let raw = sig.to_bytes();
            let mut sexp = Vec::new();
            sexp.extend_from_slice(b"(7:sig-val(5:ecdsa(1:r32:");
            sexp.extend_from_slice(&raw[..32]);
            sexp.extend_from_slice(b")(1:s32:");
            sexp.extend_from_slice(&raw[32..64]);
            sexp.extend_from_slice(b")))");
            let esc = escape_assuan_data(&sexp);
            let _ = writeln!(writer, "D {esc}");
            let _ = writeln!(writer, "OK");
        } else {
            let _ = writeln!(writer, "OK");
        }
    }
}

#[test]
fn stalled_assuan_times_out_and_recovers_and_never_retries_pin() {
    let dir = TempDir::new("signer-assuan-mock");
    let sk = SigningKey::from_slice(&[0x55u8; 32]).unwrap();
    let vk = *sk.verifying_key();
    let key_id = apk_key_id_from_verifying_key(&vk).unwrap();
    let key_id_hex = hex_encode(&key_id);

    let agent_sock = dir.path().join("S.gpg-agent");
    let mode = Arc::new(MockAssuanMode {
        serial: "D276000124010304000FA25E4D140000".into(),
        agent_pid: AtomicUsize::new(1001),
        stall_ms: AtomicUsize::new(0),
        locked: AtomicBool::new(true),
        drop_after_pksign: AtomicBool::new(false),
        partial_line_on_pksign: AtomicBool::new(false),
        pksign_calls: AtomicUsize::new(0),
        sk: sk.clone(),
    });
    let (stop_mock, mock_h) = spawn_mock_assuan(&agent_sock, Arc::clone(&mode));

    let sock = dir.path().join("signer.sock");
    let mut cfg = base_config(sock.clone(), agent_sock.clone(), dir.path().to_path_buf());
    cfg.request_timeout_secs = 6;
    cfg.queue_timeout_secs = 1;
    cfg.backend_timeout_secs = 2;
    cfg.apk_keys.push(ApkKeyConfig {
        name: "hw".into(),
        key_id,
        key_id_hex: key_id_hex.clone(),
        verifying_key: vk,
        allowed_schemas: vec![ADB_SCHEMA_INDEX],
        allowed_uids: None,
        backend: ApkKeyBackendConfig::GpgAgentP256 {
            keygrip: "6F92C3832F9D8A44C6CEF0451FA5B39F00E443F3".into(),
        },
    });
    let state = Arc::new(ServerState::from_config(cfg));
    let (shutdown, srv_h) = spawn_server(state);

    // 1. Status starts unknown and does NOT call PKSIGN
    let st = client::status(&sock, Duration::from_secs(3)).unwrap();
    assert_eq!(st.get("card_present").map(String::as_str), Some("1"));
    assert_eq!(st.get("card_serial_matches").map(String::as_str), Some("1"));
    assert_eq!(st.get("aut_state").map(String::as_str), Some("unknown"));
    assert_eq!(st.get("pw1_retries").map(String::as_str), Some("3"));
    assert_eq!(mode.pksign_calls.load(Ordering::SeqCst), 0);

    // 2. Locked card returns card_locked with ZERO automatic retries
    let payload = make_adb_payload(ADB_SCHEMA_INDEX, &key_id, 0x11);
    let err = client::sign_apk(
        &sock,
        "sha512",
        &key_id_hex,
        &payload,
        Duration::from_secs(3),
    )
    .unwrap_err();
    assert_eq!(err.code, "card_locked");
    assert_eq!(mode.pksign_calls.load(Ordering::SeqCst), 1);
    let st = client::status(&sock, Duration::from_secs(3)).unwrap();
    assert_eq!(st.get("aut_state").map(String::as_str), Some("locked"));

    // 3. Deliberate stall: first request hits backend_timeout (2s); concurrent waiter hits overloaded (1s)
    mode.locked.store(false, Ordering::SeqCst);
    mode.stall_ms.store(3000, Ordering::SeqCst);
    let sock2 = sock.clone();
    let kid2 = key_id_hex.clone();
    let p2 = payload.clone();
    let t1 = thread::spawn(move || {
        client::sign_apk(&sock2, "sha512", &kid2, &p2, Duration::from_secs(5))
    });
    thread::sleep(Duration::from_millis(150));
    let err2 = client::sign_apk(
        &sock,
        "sha512",
        &key_id_hex,
        &payload,
        Duration::from_secs(5),
    )
    .unwrap_err();
    assert_eq!(err2.code, "overloaded");
    let err1 = t1.join().unwrap().unwrap_err();
    assert_eq!(err1.code, "backend_timeout");

    // 4. Recovery: clear stall -> signing succeeds immediately without restarting daemon!
    mode.stall_ms.store(0, Ordering::SeqCst);
    let sig = client::sign_apk(
        &sock,
        "sha512",
        &key_id_hex,
        &payload,
        Duration::from_secs(5),
    )
    .unwrap();
    verify_der_p256_sha512(&vk, &payload, &sig).unwrap();
    let st = client::status(&sock, Duration::from_secs(3)).unwrap();
    assert_eq!(st.get("aut_state").map(String::as_str), Some("ok"));
    let ok_epoch: u64 = st.get("aut_last_ok_epoch").unwrap().parse().unwrap();
    assert!(ok_epoch > 0);

    // 5. Simulate gpg-agent restart (new agent_pid): status BEFORE any signing must reset
    // aut_state/sig_state to unknown while preserving historical aut_last_ok_epoch! (B5)
    mode.agent_pid.store(2002, Ordering::SeqCst);
    let st_restarted = client::status(&sock, Duration::from_secs(3)).unwrap();
    assert_eq!(
        st_restarted.get("aut_state").map(String::as_str),
        Some("unknown")
    );
    assert_eq!(
        st_restarted.get("sig_state").map(String::as_str),
        Some("unknown")
    );
    assert_eq!(
        st_restarted
            .get("aut_last_ok_epoch")
            .unwrap()
            .parse::<u64>()
            .unwrap(),
        ok_epoch
    );

    // 6. Drop connection right after PKSIGN -> MUST NOT retry PKSIGN (B2)
    let before = mode.pksign_calls.load(Ordering::SeqCst);
    mode.drop_after_pksign.store(true, Ordering::SeqCst);
    let err_drop = client::sign_apk(
        &sock,
        "sha512",
        &key_id_hex,
        &payload,
        Duration::from_secs(5),
    )
    .unwrap_err();
    assert_eq!(err_drop.code, "backend_unavailable");
    assert_eq!(
        mode.pksign_calls.load(Ordering::SeqCst),
        before + 1,
        "must not retry PKSIGN after agent closes post-PKSIGN"
    );
    mode.drop_after_pksign.store(false, Ordering::SeqCst);

    // 7. Partial Assuan line without newline -> must hit bounded backend_timeout (B3)
    mode.partial_line_on_pksign.store(true, Ordering::SeqCst);
    let err_partial = client::sign_apk(
        &sock,
        "sha512",
        &key_id_hex,
        &payload,
        Duration::from_secs(5),
    )
    .unwrap_err();
    assert_eq!(err_partial.code, "backend_timeout");
    mode.partial_line_on_pksign.store(false, Ordering::SeqCst);

    shutdown.store(true, Ordering::Relaxed);
    srv_h.join().unwrap();
    stop_mock.store(true, Ordering::Relaxed);
    mock_h.join().unwrap();
}

#[test]
fn serial_mismatch_aborts_before_pksign() {
    let dir = TempDir::new("signer-serial-mismatch");
    let sk = SigningKey::from_slice(&[0x77u8; 32]).unwrap();
    let vk = *sk.verifying_key();
    let key_id = apk_key_id_from_verifying_key(&vk).unwrap();
    let agent_sock = dir.path().join("S.gpg-agent");
    let mode = Arc::new(MockAssuanMode {
        serial: "D276000124010304000FDEADBEEF0000".into(),
        agent_pid: AtomicUsize::new(1001),
        stall_ms: AtomicUsize::new(0),
        locked: AtomicBool::new(false),
        drop_after_pksign: AtomicBool::new(false),
        partial_line_on_pksign: AtomicBool::new(false),
        pksign_calls: AtomicUsize::new(0),
        sk,
    });
    let (stop_mock, mock_h) = spawn_mock_assuan(&agent_sock, Arc::clone(&mode));

    let backend = GpgAgentP256Backend {
        socket_path: agent_sock,
        keygrip: "6F92C3832F9D8A44C6CEF0451FA5B39F00E443F3".into(),
        expected_serial: "D276000124010304000FA25E4D140000".into(),
        verifying_key: vk,
    };
    let payload = make_adb_payload(ADB_SCHEMA_INDEX, &key_id, 0xaa);
    let err = backend
        .sign_apk(&payload, Instant::now() + Duration::from_secs(3))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::BackendUnavailable);
    assert!(err.message.contains("serial mismatch"));
    assert_eq!(mode.pksign_calls.load(Ordering::SeqCst), 0);

    stop_mock.store(true, Ordering::Relaxed);
    mock_h.join().unwrap();
}

#[test]
fn stalled_gpg_subprocess_is_terminated_and_reaped_and_recovers() {
    let dir = TempDir::new("signer-gpg-stall");
    let flag_file = dir.path().join("stall.flag");
    fs::write(&flag_file, "1").unwrap();
    let fake_gpg = dir.path().join("fake-gpg.sh");
    fs::write(
        &fake_gpg,
        format!(
            "#!/bin/sh\nif [ -f '{}' ]; then\n  sleep 30\n  exit 0\nfi\ncat >/dev/null\nprintf '%s\\n\\n%s\\n%s\\n' '-----BEGIN PGP SIGNATURE-----' 'fake' '-----END PGP SIGNATURE-----'\n",
            flag_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_gpg, fs::Permissions::from_mode(0o755)).unwrap();

    let backend = GpgCliBackend {
        gpg_bin: fake_gpg,
        gnupghome: dir.path().to_path_buf(),
        gpg_agent_socket: dir.path().join("unused"),
        expected_serial: None,
    };

    let t0 = Instant::now();
    let err = backend
        .detach_sign(
            "0123456789ABCDEF0123456789ABCDEF01234567",
            b"hello",
            Some("test comment"),
            Instant::now() + Duration::from_millis(400),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::BackendTimeout);
    assert!(t0.elapsed() < Duration::from_secs(3));

    // Remove stall flag -> recovers immediately
    fs::remove_file(&flag_file).unwrap();
    let sig = backend
        .detach_sign(
            "0123456789ABCDEF0123456789ABCDEF01234567",
            b"hello",
            Some("test comment"),
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap();
    assert!(sig.signature.starts_with(b"-----BEGIN PGP SIGNATURE-----"));
}

#[test]
fn gpg_pinned_subkey_fingerprint_and_memory_budget_and_uid_auth() {
    let dir = TempDir::new("signer-gpg-real");
    let gnupghome = dir.path().join("gnupg");
    fs::create_dir_all(&gnupghome).unwrap();
    fs::set_permissions(&gnupghome, fs::Permissions::from_mode(0o700)).unwrap();

    // Generate software primary key + dedicated signing subkey to prove `!` subkey pinning
    let status = Command::new("gpg")
        .arg("--homedir")
        .arg(&gnupghome)
        .arg("--batch")
        .arg("--passphrase")
        .arg("")
        .arg("--quick-generate-key")
        .arg("OpenWrt Signer Test <test@openwrt.org>")
        .arg("ed25519")
        .arg("cert")
        .arg("never")
        .status()
        .unwrap();
    assert!(status.success());

    // Get primary fingerprint
    let list = Command::new("gpg")
        .arg("--homedir")
        .arg(&gnupghome)
        .arg("--with-colons")
        .arg("--list-secret-keys")
        .output()
        .unwrap();
    assert!(list.status.success());
    let list_str = String::from_utf8(list.stdout).unwrap();
    let primary_fpr = list_str
        .lines()
        .find(|l| l.starts_with("fpr:"))
        .unwrap()
        .split(':')
        .nth(9)
        .unwrap()
        .to_string();

    // Add an Ed25519 signing subkey
    let status = Command::new("gpg")
        .arg("--homedir")
        .arg(&gnupghome)
        .arg("--batch")
        .arg("--passphrase")
        .arg("")
        .arg("--quick-add-key")
        .arg(&primary_fpr)
        .arg("ed25519")
        .arg("sign")
        .arg("never")
        .status()
        .unwrap();
    assert!(status.success());

    let list2 = Command::new("gpg")
        .arg("--homedir")
        .arg(&gnupghome)
        .arg("--with-colons")
        .arg("--list-secret-keys")
        .output()
        .unwrap();
    let fprs: Vec<String> = String::from_utf8(list2.stdout)
        .unwrap()
        .lines()
        .filter(|l| l.starts_with("fpr:"))
        .map(|l| l.split(':').nth(9).unwrap().to_string())
        .collect();
    assert!(fprs.len() >= 2);
    let subkey_fpr = fprs[1].clone();
    let alias = format!("0x{}", &primary_fpr[primary_fpr.len() - 16..]);

    let sock = dir.path().join("signer.sock");
    let mut cfg = base_config(
        sock.clone(),
        gnupghome.join("S.gpg-agent"),
        gnupghome.clone(),
    );
    cfg.expected_card_serial = None;
    cfg.max_total_payload_bytes = 2048; // tiny aggregate budget for testing
    cfg.max_gpg_payload_bytes = 4096;
    cfg.gpg_keys.push(GpgKeyConfig {
        name: "test".into(),
        aliases: vec![alias.clone(), subkey_fpr.clone()],
        pinned_subkey_fpr: subkey_fpr.clone(),
        allowed_uids: None,
    });
    let state = Arc::new(ServerState::from_config(cfg));
    let (shutdown, srv_h) = spawn_server(state);

    // 1. Sign via primary compatibility alias -> must produce signature from exact pinned subkey!
    let msg = b"sha256sums test payload\n";
    let comment = format!("OpenWrt Build System (Nitrokey3) {alias} signature");
    let asc = client::sign_gpg(&sock, &alias, Some(&comment), msg, Duration::from_secs(5)).unwrap();

    let msg_path = dir.path().join("msg.txt");
    let asc_path = dir.path().join("msg.txt.asc");
    fs::write(&msg_path, msg).unwrap();
    fs::write(&asc_path, &asc).unwrap();
    let vfy = Command::new("gpg")
        .arg("--homedir")
        .arg(&gnupghome)
        .arg("--status-fd")
        .arg("1")
        .arg("--verify")
        .arg(&asc_path)
        .arg(&msg_path)
        .output()
        .unwrap();
    assert!(
        vfy.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&vfy.stderr)
    );
    let vfy_out = String::from_utf8_lossy(&vfy.stdout);
    assert!(
        vfy_out.contains(&format!("VALIDSIG {subkey_fpr}")),
        "expected VALIDSIG {subkey_fpr}, got:\n{vfy_out}"
    );

    // 2. Exceed aggregate memory budget -> code=overloaded
    let big = vec![b'A'; 3000];
    let err = client::sign_gpg(&sock, &alias, None, &big, Duration::from_secs(5)).unwrap_err();
    assert_eq!(err.code, "overloaded");

    shutdown.store(true, Ordering::Relaxed);
    srv_h.join().unwrap();

    // 3. Unauthorized UID rejected via SO_PEERCRED
    let sock_unauth = dir.path().join("unauth.sock");
    let mut cfg_unauth = base_config(
        sock_unauth.clone(),
        gnupghome.join("S.gpg-agent"),
        gnupghome.clone(),
    );
    cfg_unauth.expected_card_serial = None;
    cfg_unauth.allowed_uids = vec![999_999];
    let state_unauth = Arc::new(ServerState::from_config(cfg_unauth));
    let (sh2, h2) = spawn_server(state_unauth);
    let err =
        client::sign_gpg(&sock_unauth, &alias, None, msg, Duration::from_secs(5)).unwrap_err();
    assert_eq!(err.code, "invalid_request");
    assert!(err.message.contains("not authorized"));
    sh2.store(true, Ordering::Relaxed);
    h2.join().unwrap();

    // Stop temporary gpg-agent cleanly
    let _ = Command::new("gpgconf")
        .arg("--homedir")
        .arg(&gnupghome)
        .arg("--kill")
        .arg("gpg-agent")
        .status();
}

#[test]
fn stale_socket_cleaned_up_and_active_socket_refused() {
    let dir = TempDir::new("signer-sock-stale");
    let sock = dir.path().join("signer.sock");

    // Create live listener -> second bind must fail with AddrInUse
    let live = bind_socket_safely(&sock).unwrap();
    let err = bind_socket_safely(&sock).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);

    // Explicitly shut down the listening socket before dropping so any parallel test thread
    // mid-fork() cannot briefly keep the socket accepting connections (B6).
    use std::os::unix::io::AsRawFd;
    unsafe {
        libc::shutdown(live.as_raw_fd(), libc::SHUT_RDWR);
    }
    drop(live);
    assert!(sock.exists());
    let _rebound = bind_socket_safely(&sock).unwrap();
}

struct DummyCardInspector;
impl CardInspector for DummyCardInspector {
    fn inspect(&self, _deadline: Instant) -> CardInfo {
        CardInfo::default()
    }
}

struct DummyGpgBackend;
impl GpgBackend for DummyGpgBackend {
    fn detach_sign(
        &self,
        _pinned_subkey_fpr: &str,
        _payload: &[u8],
        _comment: Option<&str>,
        _deadline: Instant,
    ) -> Result<SignOutput, BackendError> {
        thread::sleep(Duration::from_millis(20));
        Ok(SignOutput {
            signature: b"-----BEGIN PGP SIGNATURE-----\n\nok\n-----END PGP SIGNATURE-----\n"
                .to_vec(),
            agent_pid: None,
            card_serial: None,
        })
    }
}

#[test]
fn mixed_concurrent_apk_and_gpg_traffic() {
    let dir = TempDir::new("signer-concurrent");
    let sk = SigningKey::from_slice(&[0x44u8; 32]).unwrap();
    let vk = *sk.verifying_key();
    let key_id = apk_key_id_from_verifying_key(&vk).unwrap();
    let key_id_hex = hex_encode(&key_id);
    let sock = dir.path().join("signer.sock");

    let mut cfg = base_config(
        sock.clone(),
        dir.path().join("unused"),
        dir.path().to_path_buf(),
    );
    cfg.expected_card_serial = None;
    cfg.gpg_keys.push(GpgKeyConfig {
        name: "sig".into(),
        aliases: vec!["0x1D53D1877742E911".into()],
        pinned_subkey_fpr: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
        allowed_uids: None,
    });

    struct FastHwApk(SigningKey);
    impl ApkBackend for FastHwApk {
        fn sign_apk(&self, payload: &[u8], _deadline: Instant) -> Result<SignOutput, BackendError> {
            thread::sleep(Duration::from_millis(15));
            let signature = sign_local_p256_sha512_der(&self.0, payload)
                .map_err(|e| BackendError::new(ErrorCode::BackendError, e.to_string()))?;
            Ok(SignOutput {
                signature,
                agent_pid: None,
                card_serial: None,
            })
        }
        fn is_hardware(&self) -> bool {
            true
        }
    }

    let mut apk_map = HashMap::new();
    apk_map.insert(
        key_id,
        ApkKeyEntry {
            key_id,
            key_id_hex: key_id_hex.clone(),
            allowed_schemas: vec![ADB_SCHEMA_INDEX],
            allowed_uids: None,
            backend: Box::new(FastHwApk(sk)),
        },
    );
    let state = Arc::new(ServerState::with_backends(
        cfg,
        apk_map,
        Box::new(DummyGpgBackend),
        Box::new(DummyCardInspector),
    ));
    let (shutdown, srv_h) = spawn_server(state);

    let mut handles = Vec::new();
    for i in 0..8u8 {
        let s = sock.clone();
        let kid = key_id_hex.clone();
        let vk_c = vk;
        let payload = make_adb_payload(ADB_SCHEMA_INDEX, &key_id, i);
        handles.push(thread::spawn(move || {
            if i % 2 == 0 {
                let sig =
                    client::sign_apk(&s, "sha512", &kid, &payload, Duration::from_secs(5)).unwrap();
                verify_der_p256_sha512(&vk_c, &payload, &sig).unwrap();
            } else {
                let asc = client::sign_gpg(
                    &s,
                    "0x1D53D1877742E911",
                    Some("concurrent test"),
                    b"hello",
                    Duration::from_secs(5),
                )
                .unwrap();
                assert!(asc.starts_with(b"-----BEGIN PGP SIGNATURE-----"));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    shutdown.store(true, Ordering::Relaxed);
    srv_h.join().unwrap();
}

#[test]
fn unlock_refuses_repeated_pin_inquiry_zero_automatic_retry() {
    let dir = TempDir::new("signer-pin-once");
    let agent_sock = dir.path().join("S.gpg-agent");
    let listener = UnixListener::bind(&agent_sock).unwrap();

    let pin_responses = Arc::new(AtomicUsize::new(0));
    let saw_cancel = Arc::new(AtomicBool::new(false));
    let pin_c = Arc::clone(&pin_responses);
    let can_c = Arc::clone(&saw_cancel);

    let srv = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        let _ = writeln!(writer, "OK mock");
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let cmd = line.trim();
            if cmd == "PKSIGN" {
                // First PIN inquiry
                let _ = writeln!(writer, "INQUIRE PASSPHRASE");
                loop {
                    line.clear();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
                    }
                    let l = line.trim();
                    if l.starts_with("D ") {
                        pin_c.fetch_add(1, Ordering::SeqCst);
                    } else if l == "END" {
                        break;
                    }
                }
                // Second consecutive PIN inquiry — client MUST cancel and NOT send PIN again!
                let _ = writeln!(writer, "INQUIRE PASSPHRASE");
                line.clear();
                if reader.read_line(&mut line).unwrap_or(0) > 0 {
                    let l = line.trim();
                    if l.starts_with("D ") {
                        pin_c.fetch_add(1, Ordering::SeqCst);
                    } else if l == "CAN" {
                        can_c.store(true, Ordering::SeqCst);
                    }
                }
                let _ = writeln!(writer, "ERR 67108963 Operation cancelled");
                break;
            } else {
                let _ = writeln!(writer, "OK");
            }
        }
    });

    let mut client = openwrt_signer::assuan::AssuanClient::connect(
        &agent_sock,
        Instant::now() + Duration::from_secs(3),
    )
    .unwrap();
    let err = client
        .unlock_aut_p256("6F92C3832F9D8A44C6CEF0451FA5B39F00E443F3", b"123456")
        .unwrap_err();
    assert!(matches!(
        err,
        openwrt_signer::assuan::AssuanError::CardLocked(_)
    ));
    srv.join().unwrap();

    assert_eq!(
        pin_responses.load(Ordering::SeqCst),
        1,
        "PIN must be supplied at most once per unlock operation"
    );
    assert!(
        saw_cancel.load(Ordering::SeqCst),
        "must send CAN on repeated PIN inquiry"
    );
}

#[test]
fn gpg_descendant_holding_stdout_pipe_after_parent_exit_is_cleaned_up() {
    let dir = TempDir::new("signer-gpg-grandchild");
    let fake_gpg = dir.path().join("fake-gpg-descendant.sh");
    // Direct child spawns a sleeping grandchild that inherits stdout, then exits immediately.
    fs::write(
        &fake_gpg,
        "#!/bin/sh\ncat >/dev/null\n(sleep 30) &\nprintf '%s\\n\\n%s\\n%s\\n' '-----BEGIN PGP SIGNATURE-----' 'ok' '-----END PGP SIGNATURE-----'\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&fake_gpg, fs::Permissions::from_mode(0o755)).unwrap();

    let backend = GpgCliBackend {
        gpg_bin: fake_gpg,
        gnupghome: dir.path().to_path_buf(),
        gpg_agent_socket: dir.path().join("unused"),
        expected_serial: None,
    };

    let t0 = Instant::now();
    let sig = backend
        .detach_sign(
            "0123456789ABCDEF0123456789ABCDEF01234567",
            b"hello",
            None,
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap();
    assert!(sig.signature.starts_with(b"-----BEGIN PGP SIGNATURE-----"));
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "grandchild holding stdout must be killed so reader finishes promptly (elapsed {:?})",
        t0.elapsed()
    );
}

#[test]
fn agent_restart_invalidates_slot_state_without_prior_status_query() {
    let dir = TempDir::new("signer-restart-no-status");
    let sk = SigningKey::from_slice(&[0x66u8; 32]).unwrap();
    let vk = *sk.verifying_key();
    let key_id = apk_key_id_from_verifying_key(&vk).unwrap();
    let key_id_hex = hex_encode(&key_id);

    let agent_sock = dir.path().join("S.gpg-agent");
    let mode = Arc::new(MockAssuanMode {
        serial: "D276000124010304000FA25E4D140000".into(),
        agent_pid: AtomicUsize::new(4001),
        stall_ms: AtomicUsize::new(0),
        locked: AtomicBool::new(false),
        drop_after_pksign: AtomicBool::new(false),
        partial_line_on_pksign: AtomicBool::new(false),
        pksign_calls: AtomicUsize::new(0),
        sk,
    });
    let (stop_mock, mock_h) = spawn_mock_assuan(&agent_sock, Arc::clone(&mode));

    let sock = dir.path().join("signer.sock");
    let mut cfg = base_config(sock.clone(), agent_sock, dir.path().to_path_buf());
    cfg.apk_keys.push(ApkKeyConfig {
        name: "hw".into(),
        key_id,
        key_id_hex: key_id_hex.clone(),
        verifying_key: vk,
        allowed_schemas: vec![ADB_SCHEMA_INDEX],
        allowed_uids: None,
        backend: ApkKeyBackendConfig::GpgAgentP256 {
            keygrip: "6F92C3832F9D8A44C6CEF0451FA5B39F00E443F3".into(),
        },
    });
    let state = Arc::new(ServerState::from_config(cfg));
    let (shutdown, srv_h) = spawn_server(state);

    // 1. Sign immediately WITHOUT any prior status query!
    let payload = make_adb_payload(ADB_SCHEMA_INDEX, &key_id, 0x77);
    let sig = client::sign_apk(
        &sock,
        "sha512",
        &key_id_hex,
        &payload,
        Duration::from_secs(5),
    )
    .unwrap();
    verify_der_p256_sha512(&vk, &payload, &sig).unwrap();

    // 2. Simulate gpg-agent restart (new PID) before status has EVER been queried.
    mode.agent_pid.store(5002, Ordering::SeqCst);

    // 3. First-ever status query MUST report unknown while preserving aut_last_ok_epoch!
    let st = client::status(&sock, Duration::from_secs(3)).unwrap();
    assert_eq!(st.get("aut_state").map(String::as_str), Some("unknown"));
    assert_eq!(st.get("sig_state").map(String::as_str), Some("unknown"));
    assert!(st.get("aut_last_ok_epoch").unwrap().parse::<u64>().unwrap() > 0);

    shutdown.store(true, Ordering::Relaxed);
    srv_h.join().unwrap();
    stop_mock.store(true, Ordering::Relaxed);
    mock_h.join().unwrap();
}

#[test]
fn rejects_duplicate_gpg_aliases_and_supports_sd_notify() {
    let dup_cfg = "\
[daemon]
allow_software_gpg = true

[gpg_key first]
pinned_subkey_fpr = 0123456789ABCDEF0123456789ABCDEF01234567
aliases = 0x1D53D1877742E911

[gpg_key second]
pinned_subkey_fpr = 76543210FEDCBA9876543210FEDCBA9876543210
aliases = 0x1D53D1877742E911
";
    assert!(DaemonConfig::parse(dup_cfg, None).is_err());

    // Verify sd_notify_to sends READY=1\n over a UnixDatagram socket
    let dir = TempDir::new("signer-notify");
    let notify_sock = dir.path().join("notify.sock");
    let rx = std::os::unix::net::UnixDatagram::bind(&notify_sock).unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    openwrt_signer::server::sd_notify_to(notify_sock.to_str().unwrap(), b"READY=1\n").unwrap();
    let mut buf = [0u8; 32];
    let n = rx.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"READY=1\n");
}

#[test]
fn cli_timeout_validation_rejects_zero_and_overflow_without_panic() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_openwrt-signer"));
    for bad in ["0", "301", "18446744073709551615", "abc"] {
        let out = Command::new(&bin)
            .args([
                "status",
                "--socket",
                "/nonexistent/signer.sock",
                "--timeout",
                bad,
            ])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "expected non-zero exit for --timeout {bad}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("invalid timeout"),
            "expected clean timeout error for {bad}, got: {stderr}"
        );
        assert!(
            !stderr.contains("panicked"),
            "must not panic for --timeout {bad}: {stderr}"
        );
    }
}

#[test]
fn bind_socket_refuses_regular_file_and_symlink_and_shutdown_unlinks_socket() {
    let dir = TempDir::new("signer-sock-safety");
    let reg = dir.path().join("regular.txt");
    fs::write(&reg, b"keep me").unwrap();
    assert!(bind_socket_safely(&reg).is_err());
    assert_eq!(fs::read(&reg).unwrap(), b"keep me");

    let link = dir.path().join("symlink.sock");
    std::os::unix::fs::symlink(&reg, &link).unwrap();
    assert!(bind_socket_safely(&link).is_err());
    assert!(link.symlink_metadata().unwrap().file_type().is_symlink());

    // Shutdown cleanly unlinks the owned listening socket.
    let sock = dir.path().join("clean.sock");
    let mut cfg = base_config(
        sock.clone(),
        dir.path().join("unused"),
        dir.path().to_path_buf(),
    );
    cfg.expected_card_serial = None;
    let state = Arc::new(ServerState::with_backends(
        cfg,
        HashMap::new(),
        Box::new(DummyGpgBackend),
        Box::new(DummyCardInspector),
    ));
    let (shutdown, handle) = spawn_server(state);
    assert!(sock.exists());
    shutdown.store(true, Ordering::Relaxed);
    handle.join().unwrap();
    assert!(
        !sock.exists(),
        "socket should be unlinked on clean shutdown"
    );
}

#[test]
fn per_key_allowed_uids_and_redacted_backend_errors() {
    let dir = TempDir::new("signer-per-key-and-redact");
    let sock = dir.path().join("signer.sock");
    let uid = current_uid();
    let other_uid = uid.wrapping_add(1);

    let sk_allowed = SigningKey::from_slice(&[0x21u8; 32]).unwrap();
    let vk_allowed = *sk_allowed.verifying_key();
    let kid_allowed = apk_key_id_from_verifying_key(&vk_allowed).unwrap();
    let kid_allowed_hex = hex_encode(&kid_allowed);

    let sk_denied = SigningKey::from_slice(&[0x22u8; 32]).unwrap();
    let vk_denied = *sk_denied.verifying_key();
    let kid_denied = apk_key_id_from_verifying_key(&vk_denied).unwrap();
    let kid_denied_hex = hex_encode(&kid_denied);

    struct SecretErrorApk;
    impl ApkBackend for SecretErrorApk {
        fn sign_apk(
            &self,
            _payload: &[u8],
            _deadline: Instant,
        ) -> Result<SignOutput, BackendError> {
            Err(BackendError::new(
                ErrorCode::BackendUnavailable,
                "secret-serial-DEADBEEF /home/locksmith/.gnupg internal error",
            ))
        }
        fn is_hardware(&self) -> bool {
            false
        }
    }

    let mut cfg = base_config(
        sock.clone(),
        dir.path().join("unused"),
        dir.path().to_path_buf(),
    );
    cfg.expected_card_serial = None;
    cfg.allowed_uids = vec![uid, other_uid];
    cfg.gpg_keys.push(GpgKeyConfig {
        name: "restricted-gpg".into(),
        aliases: vec!["0x1D53D1877742E911".into()],
        pinned_subkey_fpr: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
        allowed_uids: Some(vec![other_uid]),
    });

    let mut apk_map = HashMap::new();
    apk_map.insert(
        kid_allowed,
        ApkKeyEntry {
            key_id: kid_allowed,
            key_id_hex: kid_allowed_hex.clone(),
            allowed_schemas: vec![ADB_SCHEMA_INDEX],
            allowed_uids: Some(vec![uid]),
            backend: Box::new(SecretErrorApk),
        },
    );
    apk_map.insert(
        kid_denied,
        ApkKeyEntry {
            key_id: kid_denied,
            key_id_hex: kid_denied_hex.clone(),
            allowed_schemas: vec![ADB_SCHEMA_INDEX],
            allowed_uids: Some(vec![other_uid]),
            backend: Box::new(SecretErrorApk),
        },
    );

    let state = Arc::new(ServerState::with_backends(
        cfg,
        apk_map,
        Box::new(DummyGpgBackend),
        Box::new(DummyCardInspector),
    ));
    let (shutdown, handle) = spawn_server(state);

    // Denied per-key APK UID fails closed
    let p_denied = make_adb_payload(ADB_SCHEMA_INDEX, &kid_denied, 0x01);
    let err = client::sign_apk(
        &sock,
        "sha512",
        &kid_denied_hex,
        &p_denied,
        Duration::from_secs(3),
    )
    .unwrap_err();
    assert_eq!(err.code, "invalid_request");

    // Denied per-key GPG UID fails closed
    let err = client::sign_gpg(
        &sock,
        "0x1D53D1877742E911",
        None,
        b"msg",
        Duration::from_secs(3),
    )
    .unwrap_err();
    assert_eq!(err.code, "invalid_request");

    // Allowed per-key APK UID reaches backend, and backend error detail is NOT leaked to client
    let p_allowed = make_adb_payload(ADB_SCHEMA_INDEX, &kid_allowed, 0x02);
    let err = client::sign_apk(
        &sock,
        "sha512",
        &kid_allowed_hex,
        &p_allowed,
        Duration::from_secs(3),
    )
    .unwrap_err();
    assert_eq!(err.code, "backend_unavailable");
    assert!(!err.message.contains("DEADBEEF"));
    assert!(!err.message.contains("/home/locksmith"));

    shutdown.store(true, Ordering::Relaxed);
    handle.join().unwrap();
}
