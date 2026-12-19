use crate::assuan::{AssuanClient, AssuanError, SerialCheckError, classify_gpg_error_text};
use crate::config::{ApkKeyBackendConfig, ApkKeyConfig, DaemonConfig};
use crate::crypto::{
    encode_minimal_der_ecdsa, parse_gcrypt_ecdsa_sexp, sha512_truncated_32,
    sign_local_p256_sha512_der, verify_der_p256_sha512,
};
use crate::protocol::{ErrorCode, MAX_GPG_RESPONSE_LEN};
use p256::ecdsa::{SigningKey, VerifyingKey};
use std::fmt;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct BackendError {
    pub code: ErrorCode,
    pub message: String,
}

impl BackendError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for BackendError {}

fn map_assuan_err(e: AssuanError) -> BackendError {
    match e {
        AssuanError::CardLocked(m) => BackendError::new(ErrorCode::CardLocked, m),
        AssuanError::Unavailable(m) => BackendError::new(ErrorCode::BackendUnavailable, m),
        AssuanError::Timeout => BackendError::new(ErrorCode::BackendTimeout, "Assuan I/O timeout"),
        AssuanError::Protocol(m) => BackendError::new(ErrorCode::BackendError, m),
        AssuanError::Remote { code, message } => {
            BackendError::new(ErrorCode::BackendError, format!("ERR {code} {message}"))
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CardInfo {
    pub present: bool,
    pub serial: Option<String>,
    pub serial_matches: Option<bool>,
    pub agent_pid: Option<String>,
    pub pw1_retries: Option<u32>,
    pub pw3_retries: Option<u32>,
}

pub trait CardInspector: Send + Sync {
    fn inspect(&self, deadline: Instant) -> CardInfo;
}

pub struct GpgAgentCardInspector {
    pub socket_path: PathBuf,
    pub expected_serial: Option<String>,
}

impl CardInspector for GpgAgentCardInspector {
    fn inspect(&self, deadline: Instant) -> CardInfo {
        let mut client = match AssuanClient::connect(&self.socket_path, deadline) {
            Ok(c) => c,
            Err(_) => {
                return CardInfo {
                    present: false,
                    serial: None,
                    serial_matches: self.expected_serial.as_ref().map(|_| false),
                    agent_pid: None,
                    pw1_retries: None,
                    pw3_retries: None,
                };
            }
        };
        let agent_pid = client.agent_pid().ok();
        let serial = match client.serialno() {
            Ok(s) => s,
            Err(_) => {
                return CardInfo {
                    present: false,
                    serial: None,
                    serial_matches: self.expected_serial.as_ref().map(|_| false),
                    agent_pid,
                    pw1_retries: None,
                    pw3_retries: None,
                };
            }
        };
        let serial_matches = self
            .expected_serial
            .as_ref()
            .map(|exp| exp.eq_ignore_ascii_case(&serial));
        let (pw1, pw3) = match client.chv_status() {
            Ok((p1, _reset, p3)) => (Some(p1), Some(p3)),
            Err(_) => (None, None),
        };
        CardInfo {
            present: true,
            serial: Some(serial),
            serial_matches,
            agent_pid,
            pw1_retries: pw1,
            pw3_retries: pw3,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SignOutput {
    pub signature: Vec<u8>,
    pub agent_pid: Option<String>,
    pub card_serial: Option<String>,
}

pub trait ApkBackend: Send + Sync {
    fn sign_apk(&self, payload: &[u8], deadline: Instant) -> Result<SignOutput, BackendError>;
    fn is_hardware(&self) -> bool;
}

pub struct GpgAgentP256Backend {
    pub socket_path: PathBuf,
    pub keygrip: String,
    pub expected_serial: String,
    pub verifying_key: VerifyingKey,
}

enum ConnectStageError {
    TransientUnavailable(String),
    Fatal(BackendError),
}

impl GpgAgentP256Backend {
    /// Retryable pre-signing phase: establish Assuan connection, capture agent PID, and verify exact card serial.
    fn connect_and_verify_serial(
        &self,
        deadline: Instant,
    ) -> Result<(AssuanClient, Option<String>, String), ConnectStageError> {
        if self.expected_serial.is_empty() {
            return Err(ConnectStageError::Fatal(BackendError::new(
                ErrorCode::BackendUnavailable,
                "expected_card_serial is not configured",
            )));
        }
        AssuanClient::connect_expecting_serial(&self.socket_path, &self.expected_serial, deadline)
            .map_err(|e| match e {
                SerialCheckError::Assuan(AssuanError::Unavailable(m)) => {
                    ConnectStageError::TransientUnavailable(m)
                }
                SerialCheckError::Assuan(other) => ConnectStageError::Fatal(map_assuan_err(other)),
                SerialCheckError::Mismatch { .. } => ConnectStageError::Fatal(BackendError::new(
                    ErrorCode::BackendUnavailable,
                    e.to_string(),
                )),
            })
    }
}

impl ApkBackend for GpgAgentP256Backend {
    fn sign_apk(&self, payload: &[u8], deadline: Instant) -> Result<SignOutput, BackendError> {
        let hash32 = sha512_truncated_32(payload);

        // Phase 1 (retryable at most ONCE on transient connect/card-reset before PKSIGN):
        // Never retry serial mismatch, CardLocked, or Timeout.
        let (mut client, agent_pid, serial) = match self.connect_and_verify_serial(deadline) {
            Ok(v) => v,
            Err(ConnectStageError::Fatal(e)) => return Err(e),
            Err(ConnectStageError::TransientUnavailable(first_err)) => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining > Duration::from_millis(250) {
                    thread::sleep(Duration::from_millis(100));
                    match self.connect_and_verify_serial(deadline) {
                        Ok(v) => v,
                        Err(ConnectStageError::Fatal(e)) => return Err(e),
                        Err(ConnectStageError::TransientUnavailable(m)) => {
                            return Err(BackendError::new(ErrorCode::BackendUnavailable, m));
                        }
                    }
                } else {
                    return Err(BackendError::new(ErrorCode::BackendUnavailable, first_err));
                }
            }
        };

        // Phase 2 (strictly NON-RETRYABLE): once PKSIGN is issued, never retry any error
        // (including lost connection or CardLocked).
        let sexp = client
            .pksign_p256_cancel(&self.keygrip, &hash32)
            .map_err(map_assuan_err)?;

        let (r, s) = parse_gcrypt_ecdsa_sexp(&sexp)
            .map_err(|e| BackendError::new(ErrorCode::BackendError, e.to_string()))?;
        let der = encode_minimal_der_ecdsa(&r, &s)
            .map_err(|e| BackendError::new(ErrorCode::BackendError, e.to_string()))?;

        // Mandatory host-side P-256 self-verification before returning signature.
        verify_der_p256_sha512(&self.verifying_key, payload, &der)
            .map_err(|e| BackendError::new(ErrorCode::BackendError, e.to_string()))?;

        Ok(SignOutput {
            signature: der,
            agent_pid,
            card_serial: Some(serial),
        })
    }

    fn is_hardware(&self) -> bool {
        true
    }
}

pub struct LocalPemP256Backend {
    pub signing_key: SigningKey,
    pub verifying_key: VerifyingKey,
}

impl ApkBackend for LocalPemP256Backend {
    fn sign_apk(&self, payload: &[u8], deadline: Instant) -> Result<SignOutput, BackendError> {
        if Instant::now() >= deadline {
            return Err(BackendError::new(
                ErrorCode::BackendTimeout,
                "request deadline exceeded",
            ));
        }
        let der = sign_local_p256_sha512_der(&self.signing_key, payload)
            .map_err(|e| BackendError::new(ErrorCode::BackendError, e.to_string()))?;
        // Mandatory host-side self-verification.
        verify_der_p256_sha512(&self.verifying_key, payload, &der)
            .map_err(|e| BackendError::new(ErrorCode::BackendError, e.to_string()))?;
        Ok(SignOutput {
            signature: der,
            agent_pid: None,
            card_serial: None,
        })
    }

    fn is_hardware(&self) -> bool {
        false
    }
}

pub trait GpgBackend: Send + Sync {
    fn detach_sign(
        &self,
        pinned_subkey_fpr: &str,
        payload: &[u8],
        comment: Option<&str>,
        deadline: Instant,
    ) -> Result<SignOutput, BackendError>;
}

pub struct GpgCliBackend {
    pub gpg_bin: PathBuf,
    pub gnupghome: PathBuf,
    pub gpg_agent_socket: PathBuf,
    pub expected_serial: Option<String>,
}

struct GpgRunOutput {
    status: std::process::ExitStatus,
    write_res: std::io::Result<()>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl GpgCliBackend {
    fn check_card_serial(
        &self,
        deadline: Instant,
    ) -> Result<(Option<String>, Option<String>), BackendError> {
        let Some(expected) = &self.expected_serial else {
            return Ok((None, None));
        };
        let (_client, agent_pid, serial) =
            AssuanClient::connect_expecting_serial(&self.gpg_agent_socket, expected, deadline)
                .map_err(|e| match e {
                    SerialCheckError::Assuan(a) => map_assuan_err(a),
                    SerialCheckError::Mismatch { .. } => {
                        BackendError::new(ErrorCode::BackendUnavailable, e.to_string())
                    }
                })?;
        Ok((agent_pid, Some(serial)))
    }

    fn build_gpg_command(&self, pinned_subkey_fpr: &str, comment: Option<&str>) -> Command {
        let pinned_arg = format!("{pinned_subkey_fpr}!");
        let mut cmd = Command::new(&self.gpg_bin);
        cmd.arg("--no-version")
            .arg("--batch")
            .arg("--yes")
            .arg("--no-tty")
            .arg("--pinentry-mode")
            .arg("cancel")
            .arg("--detach-sign")
            .arg("--armor")
            .arg("--local-user")
            .arg(&pinned_arg)
            .arg("--homedir")
            .arg(&self.gnupghome);
        if let Some(c) = comment {
            cmd.arg(format!("--comment={c}"));
        }
        cmd.arg("--output").arg("-").arg("-");
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Put gpg in its own process group so timeout kills gpg and any child holding pipes.
        cmd.process_group(0);
        cmd
    }

    fn run_gpg_subprocess(
        mut cmd: Command,
        payload: &[u8],
        deadline: Instant,
    ) -> Result<GpgRunOutput, BackendError> {
        let mut child = cmd.spawn().map_err(|e| {
            BackendError::new(
                ErrorCode::BackendUnavailable,
                format!("failed to spawn gpg: {e}"),
            )
        })?;

        let (Some(mut stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            let pid = child.id() as libc::pid_t;
            // SAFETY: `child` was spawned in its own process group (`process_group(0)`) and has
            // not been reaped yet, so `pid` and process group `-pid` belong exclusively to it.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
                libc::kill(pid, libc::SIGKILL);
            }
            let _ = child.wait();
            return Err(BackendError::new(
                ErrorCode::BackendError,
                "failed to capture gpg stdio pipes",
            ));
        };

        // Use scoped threads to borrow `payload` with zero extra copy and guarantee all pipe I/O
        // completes before leaving scope. `wait_child_bounded` kills any process-group descendants
        // before reaping `child`, so pipe readers/writers always terminate cleanly with no PID race.
        let (wait_res, write_res, stdout_res, stderr_res) = thread::scope(|s| {
            let writer_h = s.spawn(move || -> std::io::Result<()> {
                let r = stdin.write_all(payload).and_then(|()| stdin.flush());
                drop(stdin);
                r
            });
            let stdout_h = s.spawn(move || read_bounded(stdout, MAX_GPG_RESPONSE_LEN + 1));
            let stderr_h = s.spawn(move || read_bounded(stderr, 16 * 1024));

            let wr = wait_child_bounded(&mut child, deadline);

            let w_io = writer_h
                .join()
                .unwrap_or_else(|_| Err(std::io::Error::other("gpg stdin writer thread panicked")));
            let out_io = stdout_h.join().unwrap_or_else(|_| {
                Err(std::io::Error::other("gpg stdout reader thread panicked"))
            });
            let err_io = stderr_h.join().unwrap_or_else(|_| {
                Err(std::io::Error::other("gpg stderr reader thread panicked"))
            });
            (wr, w_io, out_io, err_io)
        });

        let status = wait_res?;
        let stderr_bytes = stderr_res.map_err(|e| {
            BackendError::new(
                ErrorCode::BackendError,
                format!("failed reading gpg stderr: {e}"),
            )
        })?;
        let stdout_bytes = stdout_res.map_err(|e| {
            BackendError::new(
                ErrorCode::BackendError,
                format!("failed reading gpg stdout: {e}"),
            )
        })?;
        Ok(GpgRunOutput {
            status,
            write_res,
            stdout: stdout_bytes,
            stderr: stderr_bytes,
        })
    }

    fn classify_gpg_failure(status: std::process::ExitStatus, stderr_bytes: &[u8]) -> BackendError {
        let err_text = String::from_utf8_lossy(stderr_bytes);
        let code = classify_gpg_error_text(&err_text).unwrap_or(ErrorCode::BackendError);
        let msg = err_text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join("; ");
        BackendError::new(
            code,
            if msg.is_empty() {
                format!("gpg exited with status {status}")
            } else {
                msg
            },
        )
    }
}

impl GpgBackend for GpgCliBackend {
    fn detach_sign(
        &self,
        pinned_subkey_fpr: &str,
        payload: &[u8],
        comment: Option<&str>,
        deadline: Instant,
    ) -> Result<SignOutput, BackendError> {
        if Instant::now() >= deadline {
            return Err(BackendError::new(
                ErrorCode::BackendTimeout,
                "request deadline exceeded",
            ));
        }
        let (agent_pid, card_serial) = self.check_card_serial(deadline)?;
        let cmd = self.build_gpg_command(pinned_subkey_fpr, comment);
        let run = Self::run_gpg_subprocess(cmd, payload, deadline)?;

        if !run.status.success() {
            return Err(Self::classify_gpg_failure(run.status, &run.stderr));
        }
        if let Err(e) = run.write_res {
            return Err(BackendError::new(
                ErrorCode::BackendError,
                format!("failed writing payload to gpg stdin: {e}"),
            ));
        }
        if run.stdout.len() > MAX_GPG_RESPONSE_LEN {
            return Err(BackendError::new(
                ErrorCode::BackendError,
                "gpg signature output exceeded 64 KiB cap",
            ));
        }
        if !run.stdout.starts_with(b"-----BEGIN PGP SIGNATURE-----") {
            return Err(BackendError::new(
                ErrorCode::BackendError,
                "gpg did not output an ASCII-armored PGP signature",
            ));
        }
        Ok(SignOutput {
            signature: run.stdout,
            agent_pid,
            card_serial,
        })
    }
}

fn read_bounded<R: Read>(mut r: R, cap: usize) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match r.read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => {
                if out.len() < cap {
                    let take = n.min(cap - out.len());
                    out.extend_from_slice(&buf[..take]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Poll whether `pid` has exited WITHOUT reaping the zombie (`WNOWAIT`), so the kernel
/// guarantees `pid` and its process group cannot be reused until `child.wait()` is called.
fn child_exited_nowait(pid: libc::pid_t) -> Result<bool, std::io::Error> {
    // SAFETY: `libc::siginfo_t` is a C POD struct valid when zero-initialized.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    loop {
        // SAFETY: `info` is a valid mutable `libc::siginfo_t` pointer for the duration of `waitid`.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            return Ok(info.si_signo != 0);
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Wait for `child` until `deadline`; on normal exit kill any process-group descendants BEFORE
/// reaping `child` (preventing PID-reuse races); on timeout send SIGTERM, wait up to 500ms, then
/// SIGKILL the process group and child before reaping via `wait()`.
///
/// Caller contract: `child` must have been spawned in its own process group (`process_group(0)`)
/// and this function must exclusively own reaping `child` (never pass an already-reaped child).
/// If `waitid` ever returns `ECHILD`, the PID is no longer guaranteed to belong to our child so
/// this function returns immediately without sending any signal.
pub fn wait_child_bounded(
    child: &mut std::process::Child,
    deadline: Instant,
) -> Result<std::process::ExitStatus, BackendError> {
    let pid = child.id() as libc::pid_t;
    loop {
        match child_exited_nowait(pid) {
            Ok(true) => {
                // Child is a zombie (un-reaped): pid cannot be recycled yet, so killing `-pid`
                // safely cleans up any descendants holding inherited pipes open.
                // SAFETY: `child` is still un-reaped (per `WNOWAIT`), so process group `-pid` is ours.
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
                return child.wait().map_err(|e| {
                    BackendError::new(ErrorCode::BackendError, format!("wait failed: {e}"))
                });
            }
            Ok(false) => {
                if Instant::now() >= deadline {
                    // SAFETY: `child` is still alive and un-reaped in its own process group `-pid`.
                    unsafe {
                        // Kill entire process group first, plus direct pid as fallback.
                        libc::kill(-pid, libc::SIGTERM);
                        libc::kill(pid, libc::SIGTERM);
                    }
                    let grace_end = Instant::now() + Duration::from_millis(500);
                    let mut killed = false;
                    loop {
                        match child_exited_nowait(pid) {
                            Ok(true) => break,
                            Ok(false) => {
                                if Instant::now() >= grace_end {
                                    killed = true;
                                    break;
                                }
                                thread::sleep(Duration::from_millis(10));
                            }
                            Err(e) if e.raw_os_error() == Some(libc::ECHILD) => {
                                // Child is no longer waitable; do NOT signal a potentially recycled PID.
                                return Err(BackendError::new(
                                    ErrorCode::BackendTimeout,
                                    "gpg subprocess timed out (no longer waitable)",
                                ));
                            }
                            Err(_) => {
                                killed = true;
                                break;
                            }
                        }
                    }
                    // SAFETY: `child` has not been reaped yet (still waitable or zombie), so
                    // signaling `-pid` and `pid` targets only our spawned process group.
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                        libc::kill(pid, libc::SIGKILL);
                    }
                    let _ = child.wait();
                    return Err(BackendError::new(
                        ErrorCode::BackendTimeout,
                        if killed {
                            "gpg subprocess timed out and was killed"
                        } else {
                            "gpg subprocess timed out and was terminated"
                        },
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) if e.raw_os_error() == Some(libc::ECHILD) => {
                // Child is no longer waitable; do NOT signal a potentially recycled PID.
                return Err(BackendError::new(
                    ErrorCode::BackendError,
                    format!("waitid failed (child not waitable): {e}"),
                ));
            }
            Err(e) => {
                // SAFETY: `waitid` failed with a non-`ECHILD` error while `child` is un-reaped.
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                    libc::kill(pid, libc::SIGKILL);
                }
                let _ = child.wait();
                return Err(BackendError::new(
                    ErrorCode::BackendError,
                    format!("waitid failed: {e}"),
                ));
            }
        }
    }
}

pub fn build_apk_backend(cfg: &DaemonConfig, key: &ApkKeyConfig) -> Box<dyn ApkBackend> {
    match &key.backend {
        ApkKeyBackendConfig::GpgAgentP256 { keygrip } => Box::new(GpgAgentP256Backend {
            socket_path: cfg.gpg_agent_socket.clone(),
            keygrip: keygrip.clone(),
            expected_serial: cfg.expected_card_serial.clone().unwrap_or_default(),
            verifying_key: key.verifying_key,
        }),
        ApkKeyBackendConfig::LocalPemP256 { signing_key } => Box::new(LocalPemP256Backend {
            signing_key: signing_key.clone(),
            verifying_key: key.verifying_key,
        }),
    }
}
