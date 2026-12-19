//! Live hardware integration tests against the spare Nitrokey 3 (`000F A25E4D14`).
//!
//! Run explicitly with:
//!   NK3_GNUPGHOME=/var/home/ynezz/devel/tmp/nk3-poc-fSKltW \
//!   NK3_GPG_BIN=/path/to/host-gpg-wrapper \
//!   cargo test --test hardware_nk3 -- --ignored --nocapture --test-threads=1
//!
//! Safety: ALWAYS verifies `SCD SERIALNO == D276000124010304000FA25E4D140000` so the user's
//! personal YubiKey is never touched.

use openwrt_signer::client;
use openwrt_signer::config::DaemonConfig;
use openwrt_signer::crypto::{
    apk_key_id_from_pubkey_pem, hex_encode, verify_der_p256_sha512, ADB_SCHEMA_INDEX,
    APK_DIGEST_SHA512,
};
use openwrt_signer::server::{bind_socket_safely, serve_on_listener, ServerState};
use openwrt_signer::unlock::run_unlock;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use zeroize::Zeroizing;

const SPARE_NK3_SERIAL: &str = "D276000124010304000FA25E4D140000";
const SPARE_NK3_AUT_KEYGRIP: &str = "6F92C3832F9D8A44C6CEF0451FA5B39F00E443F3";
const SPARE_NK3_APK_KEY_ID: &str = "04fc989a44449ce3c32edd61bfc5ddd0";
const SPARE_NK3_PIN: &str = "123456";

fn env_gnupghome() -> PathBuf {
    let val = std::env::var("NK3_GNUPGHOME")
        .expect("NK3_GNUPGHOME must be explicitly set to the spare Nitrokey 3 scratch GNUPGHOME");
    assert!(!val.trim().is_empty(), "NK3_GNUPGHOME must not be empty");
    PathBuf::from(val)
}

fn has_active_nk3_reader_pin(scd_conf: &str) -> bool {
    let active: Vec<&str> = scd_conf
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty() && !line.starts_with('#') && line.starts_with("reader-port ")
        })
        .collect();
    active.len() == 1 && active[0].contains("Nitrokey Nitrokey 3")
}

struct ScratchDir(PathBuf);
impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn env_gpg_bin() -> PathBuf {
    PathBuf::from(std::env::var("NK3_GPG_BIN").unwrap_or_else(|_| "/usr/bin/gpg".into()))
}

fn env_gpgconf_bin() -> PathBuf {
    PathBuf::from(std::env::var("NK3_GPGCONF_BIN").unwrap_or_else(|_| "gpgconf".into()))
}

fn detect_sig_subkey_fpr(gpg_bin: &Path, gnupghome: &Path) -> (String, String) {
    let out = Command::new(gpg_bin)
        .arg("--homedir")
        .arg(gnupghome)
        .arg("--with-colons")
        .arg("--list-secret-keys")
        .output()
        .expect("gpg --list-secret-keys");
    assert!(
        out.status.success(),
        "gpg list-secret-keys failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    let fprs: Vec<String> = stdout
        .lines()
        .filter(|l| l.starts_with("fpr:"))
        .map(|l| l.split(':').nth(9).unwrap().to_string())
        .collect();
    assert!(
        !fprs.is_empty(),
        "no secret keys found in {}",
        gnupghome.display()
    );
    let primary = fprs[0].clone();
    let subkey = fprs.get(1).cloned().unwrap_or_else(|| primary.clone());
    (primary, subkey)
}

fn make_adb_payload(key_id: &[u8; 16], fill: u8) -> Vec<u8> {
    let mut payload = vec![0u8; 86];
    payload[0..4].copy_from_slice(&ADB_SCHEMA_INDEX.to_le_bytes());
    payload[4] = 0;
    payload[5] = APK_DIGEST_SHA512;
    payload[6..22].copy_from_slice(key_id);
    payload[22..86].fill(fill);
    payload
}

#[test]
#[ignore = "requires physical spare Nitrokey 3 (000F A25E4D14)"]
fn live_nk3_full_lifecycle_unlock_apk_gpg_concurrent_and_restart() {
    let gnupghome = env_gnupghome();
    let gpg_bin = env_gpg_bin();
    let gpgconf_bin = env_gpgconf_bin();
    let pub_pem_path = gnupghome.join("aut-p256.pem");
    let pub_pem = fs::read_to_string(&pub_pem_path).expect("aut-p256.pem");
    let (apk_key_id, vk) = apk_key_id_from_pubkey_pem(&pub_pem).unwrap();
    assert_eq!(hex_encode(&apk_key_id), SPARE_NK3_APK_KEY_ID);

    // Ensure scdaemon.conf has an ACTIVE, uncommented reader-port pinned to Nitrokey 3!
    let scd_conf = fs::read_to_string(gnupghome.join("scdaemon.conf")).unwrap();
    assert!(
        has_active_nk3_reader_pin(&scd_conf),
        "scdaemon.conf must contain an active uncommented `reader-port ... Nitrokey Nitrokey 3` line!"
    );

    // Restart gpg-agent cleanly so BOTH 0x81 (SIG) and 0x82 (AUT) start locked!
    let _ = Command::new(&gpgconf_bin)
        .arg("--homedir")
        .arg(&gnupghome)
        .arg("--kill")
        .arg("all")
        .status();
    thread::sleep(Duration::from_millis(300));
    let launch = Command::new(&gpgconf_bin)
        .arg("--homedir")
        .arg(&gnupghome)
        .arg("--launch")
        .arg("gpg-agent")
        .status()
        .expect("launch gpg-agent");
    assert!(launch.success());

    let (primary_fpr, sig_subkey_fpr) = detect_sig_subkey_fpr(&gpg_bin, &gnupghome);
    let alias = format!("0x{}", &primary_fpr[primary_fpr.len() - 16..]);

    let sock_dir_guard = ScratchDir(
        std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!("nk3-live-test-{}", std::process::id())),
    );
    let sock_dir = &sock_dir_guard.0;
    fs::create_dir_all(sock_dir).unwrap();
    let sock = sock_dir.join("signer.sock");
    let sock_out = Command::new(&gpgconf_bin)
        .arg("--homedir")
        .arg(&gnupghome)
        .arg("--list-dirs")
        .arg("agent-socket")
        .output()
        .expect("gpgconf --list-dirs agent-socket");
    assert!(sock_out.status.success());
    let agent_sock = PathBuf::from(String::from_utf8(sock_out.stdout).unwrap().trim());
    let uid = unsafe { libc::geteuid() };

    let cfg_str = format!(
        "[daemon]\n\
socket_path = {}\n\
allowed_uids = {}\n\
gnupghome = {}\n\
gpg_agent_socket = {}\n\
gpg_bin = {}\n\
expected_card_serial = {}\n\
request_timeout_secs = 20\n\
queue_timeout_secs = 15\n\
backend_timeout_secs = 15\n\
\n\
[apk_key nk3]\n\
backend = gpg-agent-p256\n\
keygrip = {}\n\
key_id = {}\n\
pubkey_path = {}\n\
\n\
[gpg_key nk3sig]\n\
pinned_subkey_fpr = {}\n\
aliases = {}\n",
        sock.display(),
        uid,
        gnupghome.display(),
        agent_sock.display(),
        gpg_bin.display(),
        SPARE_NK3_SERIAL,
        SPARE_NK3_AUT_KEYGRIP,
        SPARE_NK3_APK_KEY_ID,
        pub_pem_path.display(),
        sig_subkey_fpr,
        alias,
    );
    let cfg = DaemonConfig::parse(&cfg_str, None).unwrap();

    // 0. Serial mismatch must abort unlock before sending any PIN!
    let mut wrong_cfg = cfg.clone();
    wrong_cfg.expected_card_serial = Some("D276000124010304000F000000000000".into());
    let wrong_res = run_unlock(&wrong_cfg, &Zeroizing::new(SPARE_NK3_PIN.into()));
    assert!(wrong_res.is_err());
    assert!(wrong_res.unwrap_err().contains("serial mismatch"));

    let state = Arc::new(ServerState::from_config(cfg.clone()));
    let listener = bind_socket_safely(&sock).unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let sh = Arc::clone(&shutdown);
    let srv_h = thread::spawn(move || {
        let _ = serve_on_listener(listener, state, sh, false);
    });

    // 1. Status before unlock: card present, serial matches, aut/sig unknown
    let st = client::status(&sock, Duration::from_secs(10)).unwrap();
    assert_eq!(st.get("card_present").map(String::as_str), Some("1"));
    assert_eq!(
        st.get("card_serial").map(String::as_str),
        Some(SPARE_NK3_SERIAL)
    );
    assert_eq!(st.get("card_serial_matches").map(String::as_str), Some("1"));
    assert_eq!(st.get("aut_state").map(String::as_str), Some("unknown"));
    assert_eq!(st.get("sig_state").map(String::as_str), Some("unknown"));

    // 2. Both AUT and SIG fail with card_locked before unlock
    let payload = make_adb_payload(&apk_key_id, 0x2a);
    let err_aut = client::sign_apk(
        &sock,
        "sha512",
        SPARE_NK3_APK_KEY_ID,
        &payload,
        Duration::from_secs(10),
    )
    .unwrap_err();
    assert_eq!(
        err_aut.code, "card_locked",
        "expected card_locked, got {err_aut}"
    );

    let err_sig = client::sign_gpg(
        &sock,
        &alias,
        Some("locked test"),
        b"hello",
        Duration::from_secs(10),
    )
    .unwrap_err();
    assert_eq!(
        err_sig.code, "card_locked",
        "expected card_locked, got {err_sig}"
    );

    // 2b. Independently unlock ONLY SIG (0x81) via pipe-based run_unlock (never --passphrase CLI)
    //     -> SIG succeeds while AUT (0x82) remains card_locked!
    let mut sig_only_cfg = cfg.clone();
    sig_only_cfg.apk_keys.clear();
    run_unlock(&sig_only_cfg, &Zeroizing::new(SPARE_NK3_PIN.into()))
        .expect("pipe-based SIG-only unlock");
    let asc_sig_only = client::sign_gpg(
        &sock,
        &alias,
        Some("sig-only test"),
        b"hello",
        Duration::from_secs(10),
    )
    .expect("SIG should now be unlocked");
    assert!(asc_sig_only.starts_with(b"-----BEGIN PGP SIGNATURE-----"));
    let err_aut_still_locked = client::sign_apk(
        &sock,
        "sha512",
        SPARE_NK3_APK_KEY_ID,
        &payload,
        Duration::from_secs(10),
    )
    .unwrap_err();
    assert_eq!(
        err_aut_still_locked.code, "card_locked",
        "AUT (0x82) must remain locked even after SIG (0x81) is unlocked"
    );

    // 3. Unlock both 0x81 (SIG) and 0x82 (AUT) via openwrt-signer unlock
    run_unlock(&cfg, &Zeroizing::new(SPARE_NK3_PIN.into())).expect("run_unlock");

    // 4. Sign APK payload on hardware + verify locally and with openssl dgst -sha512 -verify
    let der = client::sign_apk(
        &sock,
        "sha512",
        SPARE_NK3_APK_KEY_ID,
        &payload,
        Duration::from_secs(10),
    )
    .expect("hardware apk_sign");
    verify_der_p256_sha512(&vk, &payload, &der).expect("rust self-verify");

    let msg_bin = sock_dir.join("apk-input.bin");
    let sig_bin = sock_dir.join("apk-sig.der");
    fs::write(&msg_bin, &payload).unwrap();
    fs::write(&sig_bin, &der).unwrap();
    let ossl = Command::new("openssl")
        .args(["dgst", "-sha512", "-verify"])
        .arg(&pub_pem_path)
        .arg("-signature")
        .arg(&sig_bin)
        .arg(&msg_bin)
        .output()
        .expect("openssl verify");
    assert!(
        ossl.status.success(),
        "openssl verify failed: {} {}",
        String::from_utf8_lossy(&ossl.stdout),
        String::from_utf8_lossy(&ossl.stderr)
    );

    // 5. Sign GPG payload via alias -> verify pinned signing subkey with gpg --verify
    let gpg_msg = b"openwrt-signer live nk3 gpg test\n";
    let asc = client::sign_gpg(
        &sock,
        &alias,
        Some("OpenWrt Build System (Nitrokey3) live test"),
        gpg_msg,
        Duration::from_secs(10),
    )
    .expect("hardware gpg_detach_sign");
    let gpg_in = sock_dir.join("gpg-msg.txt");
    let gpg_asc = sock_dir.join("gpg-msg.txt.asc");
    fs::write(&gpg_in, gpg_msg).unwrap();
    fs::write(&gpg_asc, &asc).unwrap();
    let vfy = Command::new(&gpg_bin)
        .arg("--homedir")
        .arg(&gnupghome)
        .arg("--status-fd")
        .arg("1")
        .arg("--verify")
        .arg(&gpg_asc)
        .arg(&gpg_in)
        .output()
        .expect("gpg verify");
    assert!(
        vfy.status.success(),
        "gpg verify failed: {}",
        String::from_utf8_lossy(&vfy.stderr)
    );
    let vfy_out = String::from_utf8_lossy(&vfy.stdout);
    assert!(
        vfy_out.contains(&format!("VALIDSIG {sig_subkey_fpr}")),
        "expected VALIDSIG {sig_subkey_fpr}, got:\n{vfy_out}"
    );

    // 6. Status now reports both aut_state=ok and sig_state=ok
    let st = client::status(&sock, Duration::from_secs(10)).unwrap();
    assert_eq!(st.get("aut_state").map(String::as_str), Some("ok"));
    assert_eq!(st.get("sig_state").map(String::as_str), Some("ok"));

    // 7. Mixed concurrent hardware APK + GPG traffic
    let mut handles = Vec::new();
    for i in 0..6u8 {
        let s = sock.clone();
        let a = alias.clone();
        let vk_c = vk;
        let p = make_adb_payload(&apk_key_id, i + 1);
        handles.push(thread::spawn(move || {
            if i % 2 == 0 {
                let sig = client::sign_apk(
                    &s,
                    "sha512",
                    SPARE_NK3_APK_KEY_ID,
                    &p,
                    Duration::from_secs(15),
                )
                .expect("concurrent hw apk_sign");
                verify_der_p256_sha512(&vk_c, &p, &sig).unwrap();
            } else {
                let asc = client::sign_gpg(
                    &s,
                    &a,
                    Some("concurrent nk3"),
                    b"payload",
                    Duration::from_secs(15),
                )
                .expect("concurrent hw gpg_detach_sign");
                assert!(asc.starts_with(b"-----BEGIN PGP SIGNATURE-----"));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // 8. Restart gpg-agent under running daemon -> status BEFORE any signing must immediately
    //    invalidate aut_state & sig_state to unknown while preserving last_ok_epoch (B5),
    //    signing returns card_locked, and re-unlock recovers without restarting openwrt-signer!
    let _ = Command::new(&gpgconf_bin)
        .arg("--homedir")
        .arg(&gnupghome)
        .arg("--kill")
        .arg("all")
        .status();
    thread::sleep(Duration::from_millis(300));
    let launch2 = Command::new(&gpgconf_bin)
        .arg("--homedir")
        .arg(&gnupghome)
        .arg("--launch")
        .arg("gpg-agent")
        .status()
        .expect("relaunch gpg-agent");
    assert!(launch2.success());

    let st_after_restart = client::status(&sock, Duration::from_secs(10)).unwrap();
    assert_eq!(
        st_after_restart.get("aut_state").map(String::as_str),
        Some("unknown"),
        "aut_state must reset to unknown after gpg-agent restart"
    );
    assert_eq!(
        st_after_restart.get("sig_state").map(String::as_str),
        Some("unknown"),
        "sig_state must reset to unknown after gpg-agent restart"
    );
    assert!(
        st_after_restart
            .get("aut_last_ok_epoch")
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );
    assert!(
        st_after_restart
            .get("sig_last_ok_epoch")
            .unwrap()
            .parse::<u64>()
            .unwrap()
            > 0
    );

    let err_after_restart = client::sign_apk(
        &sock,
        "sha512",
        SPARE_NK3_APK_KEY_ID,
        &payload,
        Duration::from_secs(10),
    )
    .unwrap_err();
    assert_eq!(err_after_restart.code, "card_locked");

    run_unlock(&cfg, &Zeroizing::new(SPARE_NK3_PIN.into())).expect("re-unlock after agent restart");
    let der2 = client::sign_apk(
        &sock,
        "sha512",
        SPARE_NK3_APK_KEY_ID,
        &payload,
        Duration::from_secs(10),
    )
    .expect("apk_sign recovered after agent restart");
    verify_der_p256_sha512(&vk, &payload, &der2).unwrap();

    shutdown.store(true, Ordering::Relaxed);
    srv_h.join().unwrap();
}
