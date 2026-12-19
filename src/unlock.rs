use crate::assuan::AssuanClient;
use crate::backend::wait_child_bounded;
use crate::config::{ApkKeyBackendConfig, DaemonConfig};
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const MAX_PIN_LEN: usize = 128;

/// Prompt for the Nitrokey PW1 PIN on `/dev/tty` with echo disabled.
pub fn prompt_pin_tty() -> Result<Zeroizing<String>, String> {
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| format!("failed to open /dev/tty for PIN prompt: {e}"))?;
    let fd = tty.as_raw_fd();

    // SAFETY: `libc::termios` is a C POD struct valid when zero-initialized.
    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is an open `/dev/tty` descriptor and `orig` is a valid mutable `termios`.
    if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
        return Err(format!(
            "tcgetattr(/dev/tty) failed: {}",
            io::Error::last_os_error()
        ));
    }

    let mut noecho = orig;
    noecho.c_lflag &= !libc::ECHO;
    // SAFETY: `fd` is an open `/dev/tty` descriptor and `noecho` is an initialized `termios`.
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &noecho) } != 0 {
        return Err(format!(
            "tcsetattr(/dev/tty) failed: {}",
            io::Error::last_os_error()
        ));
    }

    struct TermiosGuard {
        fd: RawFd,
        orig: libc::termios,
    }
    impl Drop for TermiosGuard {
        fn drop(&mut self) {
            // SAFETY: `self.fd` outlives `TermiosGuard` (declared after `tty`) and `self.orig` is valid.
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
            }
        }
    }
    let _guard = TermiosGuard { fd, orig };

    let mut writer = &tty;
    let _ = write!(writer, "Enter Nitrokey PW1 PIN: ");
    let _ = writer.flush();

    // Read directly byte-by-byte into a fixed-capacity Zeroizing buffer so the PIN
    // never triggers heap reallocation (avoiding stale copies in freed memory).
    let mut raw = Zeroizing::new(Vec::with_capacity(MAX_PIN_LEN));
    let mut reader = &tty;
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                if byte[0] != b'\r' {
                    if raw.len() >= MAX_PIN_LEN {
                        return Err(format!("PIN exceeds maximum length ({MAX_PIN_LEN} bytes)"));
                    }
                    raw.push(byte[0]);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("failed reading PIN from /dev/tty: {e}")),
        }
    }
    let _ = writeln!(writer);

    if raw.is_empty() {
        return Err("empty PIN refused".into());
    }
    let line = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *raw))
            .map_err(|_| "PIN must be valid UTF-8".to_string())?,
    );
    Ok(line)
}

/// Read PIN from an open file descriptor (for automated non-TTY tests; never argv/env/disk).
pub fn read_pin_from_fd(fd: RawFd) -> Result<Zeroizing<String>, String> {
    // SAFETY: `dup` validates `fd` in the kernel and returns a new owned descriptor or `-1`.
    let dup_fd = unsafe { libc::dup(fd) };
    if dup_fd < 0 {
        return Err(format!("dup({fd}) failed: {}", io::Error::last_os_error()));
    }
    // SAFETY: `dup_fd` is a freshly duplicated, exclusively owned file descriptor.
    let mut file = unsafe { std::fs::File::from_raw_fd(dup_fd) };
    // Read into a fixed-size stack buffer wrapped in Zeroizing to avoid heap reallocations.
    let mut raw = Zeroizing::new([0u8; MAX_PIN_LEN + 3]);
    let mut len = 0usize;
    loop {
        if len >= raw.len() {
            return Err(format!("PIN exceeds maximum length ({MAX_PIN_LEN} bytes)"));
        }
        match file.read(&mut raw[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("failed reading PIN from fd {fd}: {e}")),
        }
    }
    while len > 0 && matches!(raw[len - 1], b'\n' | b'\r') {
        len -= 1;
    }
    if len == 0 {
        return Err("empty PIN refused".into());
    }
    if len > MAX_PIN_LEN {
        return Err(format!("PIN exceeds maximum length ({MAX_PIN_LEN} bytes)"));
    }
    let s = std::str::from_utf8(&raw[..len]).map_err(|_| "PIN must be valid UTF-8".to_string())?;
    let mut buf = Zeroizing::new(String::with_capacity(len));
    buf.push_str(s);
    Ok(buf)
}

/// Unlock PW1 `0x81` (`SIG`) and PW1 `0x82` (`AUT`) on the expected Nitrokey card.
pub fn run_unlock(cfg: &DaemonConfig, pin: &Zeroizing<String>) -> Result<(), String> {
    let expected_serial = cfg.expected_card_serial.as_deref().ok_or_else(|| {
        "expected_card_serial is mandatory in [daemon] before unlocking hardware".to_string()
    })?;

    let deadline = Instant::now() + Duration::from_secs(cfg.request_timeout_secs.max(15));
    let (_client, _pid, actual_serial) =
        AssuanClient::connect_expecting_serial(&cfg.gpg_agent_socket, expected_serial, deadline)
            .map_err(|e| format!("ABORT: {e}"))?;
    eprintln!("Verified Nitrokey serial: {actual_serial}");

    // 1. Unlock PW1 0x81 (SIG) via gpg --batch --pinentry-mode loopback --passphrase-fd <pipe_r>
    if let Some(gpg_key) = cfg.gpg_keys.first() {
        unlock_sig_via_gpg(cfg, &gpg_key.pinned_subkey_fpr, pin, deadline)?;
        eprintln!(
            "Unlocked PW1 0x81 (SIG) for pinned subkey {}!",
            gpg_key.pinned_subkey_fpr
        );
    }

    // 2. Unlock PW1 0x82 (AUT) via Assuan loopback PKSIGN on first gpg-agent-p256 keygrip.
    // Re-verify expected card serial on this exact connection before sending any PIN!
    let aut_keygrip = cfg.apk_keys.iter().find_map(|k| match &k.backend {
        ApkKeyBackendConfig::GpgAgentP256 { keygrip } => Some(keygrip.as_str()),
        _ => None,
    });
    if let Some(keygrip) = aut_keygrip {
        let (mut aut_client, _pid, _serial) = AssuanClient::connect_expecting_serial(
            &cfg.gpg_agent_socket,
            expected_serial,
            deadline,
        )
        .map_err(|e| format!("ABORT before AUT unlock: {e}"))?;
        let prompted = aut_client
            .unlock_aut_p256(keygrip, pin.as_bytes())
            .map_err(|e| format!("PW1 0x82 (AUT) unlock failed: {e}"))?;
        if prompted {
            eprintln!("Unlocked PW1 0x82 (AUT) for keygrip {keygrip}");
        } else {
            eprintln!("PW1 0x82 (AUT) already unlocked for keygrip {keygrip}");
        }
    }

    Ok(())
}

fn unlock_sig_via_gpg(
    cfg: &DaemonConfig,
    pinned_subkey_fpr: &str,
    pin: &Zeroizing<String>,
    deadline: Instant,
) -> Result<(), String> {
    let (pipe_reader, mut pipe_writer) = io::pipe().map_err(|e| format!("pipe() failed: {e}"))?;

    // Write PIN + newline into kernel pipe buffer (<= 129 bytes, fits atomically in PIPE_BUF)
    // and immediately close the write end so gpg sees EOF after reading the passphrase line.
    let mut pin_line = Zeroizing::new(Vec::with_capacity(pin.len() + 1));
    pin_line.extend_from_slice(pin.as_bytes());
    pin_line.push(b'\n');
    pipe_writer
        .write_all(&pin_line)
        .map_err(|e| format!("failed to write PIN to pipe: {e}"))?;
    drop(pipe_writer);

    let read_fd = pipe_reader.as_raw_fd();
    let pinned_arg = format!("{pinned_subkey_fpr}!");
    let mut cmd = Command::new(&cfg.gpg_bin);
    cmd.arg("--batch")
        .arg("--yes")
        .arg("--no-tty")
        .arg("--pinentry-mode")
        .arg("loopback")
        .arg("--passphrase-fd")
        .arg(read_fd.to_string())
        .arg("--local-user")
        .arg(&pinned_arg)
        .arg("--homedir")
        .arg(&cfg.gnupghome)
        .arg("--detach-sign")
        .arg("--output")
        .arg("/dev/null")
        .arg("-");
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    // Isolate gpg in its own process group and keep read_fd open across exec in the child.
    cmd.process_group(0);
    // SAFETY: `pre_exec` runs between `fork` and `exec` and only invokes async-signal-safe
    // `fcntl` on `read_fd`, which remains open in the parent until `pipe_reader` is dropped after `spawn`.
    unsafe {
        cmd.pre_exec(move || {
            let flags = libc::fcntl(read_fd, libc::F_GETFD);
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(read_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let spawn_res = cmd.spawn();
    drop(pipe_reader);
    let mut child = spawn_res.map_err(|e| format!("failed to spawn gpg for SIG unlock: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"openwrt-signer-unlock\n");
    }

    let mut stderr_pipe = child.stderr.take();
    let status = wait_child_bounded(&mut child, deadline)
        .map_err(|e| format!("PW1 0x81 (SIG) unlock failed: {e}"))?;

    let mut err_buf = Vec::new();
    if let Some(ref mut se) = stderr_pipe {
        let _ = se.read_to_end(&mut err_buf);
    }
    if !status.success() {
        return Err(format!(
            "PW1 0x81 (SIG) gpg unlock failed ({status}): {}",
            String::from_utf8_lossy(&err_buf).trim()
        ));
    }
    Ok(())
}
