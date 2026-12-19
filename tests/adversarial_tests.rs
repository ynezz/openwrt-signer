use openwrt_signer::backend::{
    ApkBackend, BackendError, CardInfo, CardInspector, GpgBackend, SignOutput,
};
use openwrt_signer::client;
use openwrt_signer::config::{DaemonConfig, GpgKeyConfig};
use openwrt_signer::crypto::{
    apk_key_id_from_verifying_key, hex_encode, sign_local_p256_sha512_der, verify_der_p256_sha512,
    ADB_SCHEMA_INDEX, ADB_SCHEMA_INSTALLED_DB, ADB_SCHEMA_PACKAGE, APK_DIGEST_SHA512,
};
use openwrt_signer::protocol::{read_frame_header, write_frame, ErrorCode, MAX_HEADER_LEN};
use openwrt_signer::server::{bind_socket_safely, serve_on_listener, ApkKeyEntry, ServerState};
use p256::ecdsa::SigningKey;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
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

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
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

struct CountingApkBackend {
    sk: SigningKey,
    calls: Arc<AtomicUsize>,
}

impl ApkBackend for CountingApkBackend {
    fn sign_apk(&self, payload: &[u8], _deadline: Instant) -> Result<SignOutput, BackendError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let signature = sign_local_p256_sha512_der(&self.sk, payload)
            .map_err(|e| BackendError::new(ErrorCode::BackendError, e.to_string()))?;
        Ok(SignOutput {
            signature,
            agent_pid: None,
            card_serial: None,
        })
    }

    fn is_hardware(&self) -> bool {
        false
    }
}

struct CountingGpgBackend {
    calls: Arc<AtomicUsize>,
}

impl GpgBackend for CountingGpgBackend {
    fn detach_sign(
        &self,
        _pinned_subkey_fpr: &str,
        _payload: &[u8],
        _comment: Option<&str>,
        _deadline: Instant,
    ) -> Result<SignOutput, BackendError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(SignOutput {
            signature: b"-----BEGIN PGP SIGNATURE-----\n\nok\n-----END PGP SIGNATURE-----\n"
                .to_vec(),
            agent_pid: None,
            card_serial: None,
        })
    }
}

struct DummyCardInspector;
impl CardInspector for DummyCardInspector {
    fn inspect(&self, _deadline: Instant) -> CardInfo {
        CardInfo::default()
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

fn raw_frame(headers: &[u8], body_len: u32, body: &[u8], trailing: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(headers.len() as u32).to_be_bytes());
    out.extend_from_slice(headers);
    out.extend_from_slice(&body_len.to_be_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(trailing);
    out
}

fn send_raw_and_read_error(sock: &Path, raw: &[u8]) -> Option<String> {
    let mut stream = UnixStream::connect(sock).unwrap();
    let _ = stream.write_all(raw);
    let _ = stream.shutdown(Shutdown::Write);
    let deadline = Instant::now() + Duration::from_secs(3);
    match read_frame_header(&mut stream, deadline) {
        Ok((hdrs, _blen)) => {
            assert_eq!(hdrs.get("v").map(String::as_str), Some("1"));
            assert_eq!(hdrs.get("ok").map(String::as_str), Some("0"));
            hdrs.get("code").cloned()
        }
        Err(_) => None,
    }
}

#[test]
fn unauthorized_uid_is_rejected_before_reading_any_frame_bytes() {
    let dir = TempDir::new("signer-adv-unauth");
    let sock = dir.path().join("signer.sock");
    let cfg = DaemonConfig {
        socket_path: sock.clone(),
        allowed_uids: vec![999_998],
        status_uids: vec![999_999],
        gpg_agent_socket: dir.path().join("unused"),
        gnupghome: dir.path().to_path_buf(),
        gpg_bin: PathBuf::from("gpg"),
        expected_card_serial: None,
        max_connections: 16,
        max_total_payload_bytes: 1024 * 1024,
        max_gpg_payload_bytes: 64 * 1024,
        request_timeout_secs: 10,
        queue_timeout_secs: 2,
        backend_timeout_secs: 2,
        apk_keys: vec![],
        gpg_keys: vec![],
    };
    let state = Arc::new(ServerState::with_backends(
        cfg,
        HashMap::new(),
        Box::new(CountingGpgBackend {
            calls: Arc::new(AtomicUsize::new(0)),
        }),
        Box::new(DummyCardInspector),
    ));
    let (shutdown, srv_h) = spawn_server(Arc::clone(&state));

    // Connect and send ZERO bytes (do not even close write half).
    // Server must reject via SO_PEERCRED immediately, well before request_timeout_secs (10s).
    let t0 = Instant::now();
    let mut stream = UnixStream::connect(&sock).unwrap();
    let (hdrs, blen) =
        read_frame_header(&mut stream, Instant::now() + Duration::from_secs(2)).unwrap();
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "unauthorized peer should be rejected immediately before waiting for frame bytes"
    );
    assert_eq!(hdrs.get("ok").map(String::as_str), Some("0"));
    assert_eq!(
        hdrs.get("code").map(String::as_str),
        Some("invalid_request")
    );
    assert_eq!(blen, 0);
    assert!(hdrs
        .get("error")
        .map(|s| s.contains("not authorized"))
        .unwrap_or(false));

    drop(stream);
    shutdown.store(true, Ordering::Relaxed);
    srv_h.join().unwrap();
}

#[test]
fn status_only_uid_cannot_invoke_signing_operations() {
    let dir = TempDir::new("signer-adv-status-uid");
    let sock = dir.path().join("signer.sock");
    let sk = SigningKey::from_slice(&[0x19u8; 32]).unwrap();
    let vk = *sk.verifying_key();
    let key_id = apk_key_id_from_verifying_key(&vk).unwrap();
    let key_id_hex = hex_encode(&key_id);
    let apk_calls = Arc::new(AtomicUsize::new(0));
    let gpg_calls = Arc::new(AtomicUsize::new(0));

    let mut apk_map = HashMap::new();
    apk_map.insert(
        key_id,
        ApkKeyEntry {
            key_id,
            key_id_hex: key_id_hex.clone(),
            allowed_schemas: vec![ADB_SCHEMA_INDEX],
            allowed_uids: None,
            backend: Box::new(CountingApkBackend {
                sk,
                calls: Arc::clone(&apk_calls),
            }),
        },
    );

    let cfg = DaemonConfig {
        socket_path: sock.clone(),
        allowed_uids: vec![999_998],
        status_uids: vec![current_uid()],
        gpg_agent_socket: dir.path().join("unused"),
        gnupghome: dir.path().to_path_buf(),
        gpg_bin: PathBuf::from("gpg"),
        expected_card_serial: None,
        max_connections: 16,
        max_total_payload_bytes: 1024 * 1024,
        max_gpg_payload_bytes: 64 * 1024,
        request_timeout_secs: 5,
        queue_timeout_secs: 2,
        backend_timeout_secs: 2,
        apk_keys: vec![],
        gpg_keys: vec![GpgKeyConfig {
            name: "sig".into(),
            aliases: vec!["0x1D53D1877742E911".into()],
            pinned_subkey_fpr: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
            allowed_uids: None,
        }],
    };
    let state = Arc::new(ServerState::with_backends(
        cfg,
        apk_map,
        Box::new(CountingGpgBackend {
            calls: Arc::clone(&gpg_calls),
        }),
        Box::new(DummyCardInspector),
    ));
    let (shutdown, srv_h) = spawn_server(state);

    // Status works for status-only UID
    let st = client::status(&sock, Duration::from_secs(3)).unwrap();
    assert_eq!(st.get("ok").map(String::as_str), Some("1"));

    // Both signing operations must fail closed with invalid_request and zero backend calls
    let payload = make_adb_payload(ADB_SCHEMA_INDEX, &key_id, 0x11);
    let err_apk = client::sign_apk(
        &sock,
        "sha512",
        &key_id_hex,
        &payload,
        Duration::from_secs(3),
    )
    .unwrap_err();
    assert_eq!(err_apk.code, "invalid_request");

    let err_gpg = client::sign_gpg(
        &sock,
        "0x1D53D1877742E911",
        None,
        b"payload",
        Duration::from_secs(3),
    )
    .unwrap_err();
    assert_eq!(err_gpg.code, "invalid_request");

    assert_eq!(apk_calls.load(Ordering::SeqCst), 0);
    assert_eq!(gpg_calls.load(Ordering::SeqCst), 0);

    shutdown.store(true, Ordering::Relaxed);
    srv_h.join().unwrap();
}

#[test]
fn raw_socket_malformed_frames_and_policy_bypasses_never_invoke_backends_or_leak_state() {
    let dir = TempDir::new("signer-adv-raw");
    let sock = dir.path().join("signer.sock");
    let sk = SigningKey::from_slice(&[0x27u8; 32]).unwrap();
    let vk = *sk.verifying_key();
    let key_id = apk_key_id_from_verifying_key(&vk).unwrap();
    let key_id_hex = hex_encode(&key_id);
    let apk_calls = Arc::new(AtomicUsize::new(0));
    let gpg_calls = Arc::new(AtomicUsize::new(0));

    let mut apk_map = HashMap::new();
    apk_map.insert(
        key_id,
        ApkKeyEntry {
            key_id,
            key_id_hex: key_id_hex.clone(),
            allowed_schemas: vec![ADB_SCHEMA_INDEX],
            allowed_uids: None,
            backend: Box::new(CountingApkBackend {
                sk,
                calls: Arc::clone(&apk_calls),
            }),
        },
    );

    let cfg = DaemonConfig {
        socket_path: sock.clone(),
        allowed_uids: vec![current_uid()],
        status_uids: vec![current_uid()],
        gpg_agent_socket: dir.path().join("unused"),
        gnupghome: dir.path().to_path_buf(),
        gpg_bin: PathBuf::from("gpg"),
        expected_card_serial: None,
        max_connections: 16,
        max_total_payload_bytes: 1024 * 1024,
        max_gpg_payload_bytes: 64 * 1024,
        request_timeout_secs: 5,
        queue_timeout_secs: 2,
        backend_timeout_secs: 2,
        apk_keys: vec![],
        gpg_keys: vec![GpgKeyConfig {
            name: "sig".into(),
            aliases: vec!["0x1D53D1877742E911".into()],
            pinned_subkey_fpr: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
            allowed_uids: None,
        }],
    };
    let state = Arc::new(ServerState::with_backends(
        cfg,
        apk_map,
        Box::new(CountingGpgBackend {
            calls: Arc::clone(&gpg_calls),
        }),
        Box::new(DummyCardInspector),
    ));
    let (shutdown, srv_h) = spawn_server(Arc::clone(&state));

    let valid_payload = make_adb_payload(ADB_SCHEMA_INDEX, &key_id, 0xab);
    let apk_hdr = format!("v=1\nop=apk_sign\ndigest=sha512\nkey_id={key_id_hex}\n");

    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty_eof", vec![]),
        ("truncated_hlen", vec![0x00, 0x01]),
        ("zero_hlen", 0u32.to_be_bytes().to_vec()),
        (
            "oversized_hlen",
            ((MAX_HEADER_LEN as u32) + 1).to_be_bytes().to_vec(),
        ),
        ("u32_max_hlen", u32::MAX.to_be_bytes().to_vec()),
        (
            "missing_trailing_nl",
            raw_frame(b"v=1\nop=status", 0, b"", b""),
        ),
        (
            "crlf_header",
            raw_frame(b"v=1\r\nop=status\r\n", 0, b"", b""),
        ),
        (
            "nul_in_header",
            raw_frame(b"v=1\nop=sta\0tus\n", 0, b"", b""),
        ),
        (
            "non_ascii_header",
            raw_frame(b"v=1\nop=status\xff\n", 0, b"", b""),
        ),
        (
            "duplicate_key",
            raw_frame(b"v=1\nv=1\nop=status\n", 0, b"", b""),
        ),
        ("empty_line", raw_frame(b"v=1\n\nop=status\n", 0, b"", b"")),
        ("wrong_version", raw_frame(b"v=2\nop=status\n", 0, b"", b"")),
        ("unknown_op", raw_frame(b"v=1\nop=exec\n", 0, b"", b"")),
        (
            "unexpected_header_on_status",
            raw_frame(b"v=1\nop=status\nkey_id=abc\n", 0, b"", b""),
        ),
        (
            "status_nonzero_body",
            raw_frame(b"v=1\nop=status\n", 1, b"x", b""),
        ),
        (
            "apk_truncated_body",
            raw_frame(apk_hdr.as_bytes(), 86, &valid_payload[..40], b""),
        ),
        (
            "apk_short_declared_body",
            raw_frame(apk_hdr.as_bytes(), 85, &valid_payload[..85], b""),
        ),
        (
            "apk_long_declared_body",
            raw_frame(apk_hdr.as_bytes(), 87, &[0u8; 87], b""),
        ),
        (
            "apk_trailing_byte",
            raw_frame(apk_hdr.as_bytes(), 86, &valid_payload, b"X"),
        ),
        (
            "apk_uppercase_key_id",
            raw_frame(
                format!(
                    "v=1\nop=apk_sign\ndigest=sha512\nkey_id={}\n",
                    key_id_hex.to_ascii_uppercase()
                )
                .as_bytes(),
                86,
                &valid_payload,
                b"",
            ),
        ),
        (
            "apk_wrong_digest",
            raw_frame(
                format!("v=1\nop=apk_sign\ndigest=sha256\nkey_id={key_id_hex}\n").as_bytes(),
                86,
                &valid_payload,
                b"",
            ),
        ),
        (
            "gpg_u32_max_body",
            raw_frame(
                b"v=1\nop=gpg_detach_sign\nkey_id=0x1D53D1877742E911\n",
                u32::MAX,
                b"",
                b"",
            ),
        ),
        (
            "gpg_key_id_with_equals",
            raw_frame(
                b"v=1\nop=gpg_detach_sign\nkey_id=0x1D53=result=ok\n",
                4,
                b"test",
                b"",
            ),
        ),
        (
            "gpg_key_id_with_semicolon",
            raw_frame(b"v=1\nop=gpg_detach_sign\nkey_id=foo;id\n", 4, b"test", b""),
        ),
        (
            "gpg_key_id_with_slash_flag",
            raw_frame(
                b"v=1\nop=gpg_detach_sign\nkey_id=--output=/tmp/pwn\n",
                4,
                b"test",
                b"",
            ),
        ),
        (
            "gpg_comment_over_256_bytes",
            raw_frame(
                format!(
                    "v=1\nop=gpg_detach_sign\nkey_id=0x1D53D1877742E911\ncomment={}\n",
                    "A".repeat(257)
                )
                .as_bytes(),
                4,
                b"test",
                b"",
            ),
        ),
        (
            "gpg_empty_comment",
            raw_frame(
                b"v=1\nop=gpg_detach_sign\nkey_id=0x1D53D1877742E911\ncomment=\n",
                4,
                b"test",
                b"",
            ),
        ),
    ];

    // APK policy-bypass payloads (schema, sign_ver, hash_alg, embedded key_id)
    for (name, bad_body) in [
        (
            "apk_schema_pckg",
            make_adb_payload(ADB_SCHEMA_PACKAGE, &key_id, 1),
        ),
        (
            "apk_schema_idb",
            make_adb_payload(ADB_SCHEMA_INSTALLED_DB, &key_id, 2),
        ),
        (
            "apk_schema_arbitrary",
            make_adb_payload(0xdead_beef, &key_id, 3),
        ),
        ("apk_bad_sign_ver", {
            let mut b = valid_payload.clone();
            b[4] = 1;
            b
        }),
        ("apk_bad_hash_alg", {
            let mut b = valid_payload.clone();
            b[5] = 0x03;
            b
        }),
        ("apk_mismatched_embedded_id", {
            let mut b = valid_payload.clone();
            b[6] ^= 0x01;
            b
        }),
    ] {
        cases.push((name, raw_frame(apk_hdr.as_bytes(), 86, &bad_body, b"")));
    }

    for (name, bytes) in &cases {
        let code = send_raw_and_read_error(&sock, bytes);
        assert!(
            code.is_some(),
            "expected structured error response for adversarial case '{name}'"
        );
    }

    // No malicious frame may ever reach the signing backends
    assert_eq!(apk_calls.load(Ordering::SeqCst), 0);
    assert_eq!(gpg_calls.load(Ordering::SeqCst), 0);

    // Wait briefly for worker threads to drop guards, then verify zero leaked accounting
    for _ in 0..50 {
        if state.active_conns.load(Ordering::Acquire) == 0
            && state.inflight_bytes.load(Ordering::Acquire) == 0
        {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(state.active_conns.load(Ordering::Acquire), 0);
    assert_eq!(state.inflight_bytes.load(Ordering::Acquire), 0);

    // Daemon must remain completely healthy for legitimate requests afterwards
    let sig = client::sign_apk(
        &sock,
        "sha512",
        &key_id_hex,
        &valid_payload,
        Duration::from_secs(3),
    )
    .unwrap();
    verify_der_p256_sha512(&vk, &valid_payload, &sig).unwrap();
    assert_eq!(apk_calls.load(Ordering::SeqCst), 1);

    shutdown.store(true, Ordering::Relaxed);
    srv_h.join().unwrap();
}

#[test]
fn gpg_hostile_comments_cannot_inject_cli_options_or_files() {
    let dir = TempDir::new("signer-adv-gpg-comment");
    let gnupghome = dir.path().join("gnupg");
    fs::create_dir_all(&gnupghome).unwrap();
    fs::set_permissions(&gnupghome, fs::Permissions::from_mode(0o700)).unwrap();

    // Generate software Ed25519 signing key
    let st = Command::new("gpg")
        .arg("--homedir")
        .arg(&gnupghome)
        .arg("--batch")
        .arg("--passphrase")
        .arg("")
        .arg("--quick-generate-key")
        .arg("OpenWrt Adversarial Test <adv@openwrt.org>")
        .arg("ed25519")
        .arg("sign")
        .arg("never")
        .status()
        .unwrap();
    assert!(st.success());

    let list = Command::new("gpg")
        .arg("--homedir")
        .arg(&gnupghome)
        .arg("--with-colons")
        .arg("--list-secret-keys")
        .output()
        .unwrap();
    assert!(list.status.success());
    let fpr = String::from_utf8(list.stdout)
        .unwrap()
        .lines()
        .find(|l| l.starts_with("fpr:"))
        .unwrap()
        .split(':')
        .nth(9)
        .unwrap()
        .to_string();

    let sock = dir.path().join("signer.sock");
    let cfg = DaemonConfig {
        socket_path: sock.clone(),
        allowed_uids: vec![current_uid()],
        status_uids: vec![current_uid()],
        gpg_agent_socket: gnupghome.join("S.gpg-agent"),
        gnupghome: gnupghome.clone(),
        gpg_bin: PathBuf::from("gpg"),
        expected_card_serial: None,
        max_connections: 16,
        max_total_payload_bytes: 1024 * 1024,
        max_gpg_payload_bytes: 64 * 1024,
        request_timeout_secs: 5,
        queue_timeout_secs: 2,
        backend_timeout_secs: 5,
        apk_keys: vec![],
        gpg_keys: vec![GpgKeyConfig {
            name: "adv".into(),
            aliases: vec![fpr.clone()],
            pinned_subkey_fpr: fpr.clone(),
            allowed_uids: None,
        }],
    };
    let state = Arc::new(ServerState::from_config(cfg));
    let (shutdown, srv_h) = spawn_server(state);

    let sentinel = dir.path().join("must-not-be-created");
    let hostile_comments = [
        format!("--output={}", sentinel.display()),
        format!("--homedir={}", sentinel.display()),
        "--export-secret-keys".to_string(),
        format!("foo; touch {}", sentinel.display()),
        format!("$(touch {})", sentinel.display()),
    ];

    let msg = b"adversarial comment verification payload\n";
    let msg_path = dir.path().join("msg.txt");
    fs::write(&msg_path, msg).unwrap();

    for (idx, comment) in hostile_comments.iter().enumerate() {
        let asc =
            client::sign_gpg(&sock, &fpr, Some(comment), msg, Duration::from_secs(5)).unwrap();
        assert!(
            !sentinel.exists(),
            "hostile comment '{comment}' caused unexpected side effect"
        );
        let asc_path = dir.path().join(format!("msg-{idx}.asc"));
        fs::write(&asc_path, &asc).unwrap();
        let vfy = Command::new("gpg")
            .arg("--homedir")
            .arg(&gnupghome)
            .arg("--verify")
            .arg(&asc_path)
            .arg(&msg_path)
            .output()
            .unwrap();
        assert!(
            vfy.status.success(),
            "gpg verify failed for comment '{comment}': {}",
            String::from_utf8_lossy(&vfy.stderr)
        );
    }

    // Control characters in comment must be rejected at wire layer
    let mut stream = UnixStream::connect(&sock).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    assert!(write_frame(
        &mut stream,
        &[
            ("v", "1"),
            ("op", "gpg_detach_sign"),
            ("key_id", &fpr),
            ("comment", "bad\ncomment"),
        ],
        msg,
        deadline,
    )
    .is_err());

    shutdown.store(true, Ordering::Relaxed);
    srv_h.join().unwrap();

    let _ = Command::new("gpgconf")
        .arg("--homedir")
        .arg(&gnupghome)
        .arg("--kill")
        .arg("gpg-agent")
        .status();
}
