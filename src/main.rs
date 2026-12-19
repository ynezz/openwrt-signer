#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use openwrt_signer::client;
use openwrt_signer::config::DaemonConfig;
use openwrt_signer::crypto::{ADB_SIGN_V0_INPUT_LEN, apk_key_id_from_pubkey_pem, hex_encode};
use openwrt_signer::server::{ServerState, install_shutdown_signal_handlers, serve};
use openwrt_signer::unlock::{prompt_pin_tty, read_pin_from_fd, run_unlock};
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

// Container clients see the host daemon's `/run/locksmith/signer/signer.sock` bind-mounted
// read-only at `/run/signer/signer.sock`, so client and daemon defaults intentionally differ.
const DEFAULT_CLIENT_SOCKET: &str = "/run/signer/signer.sock";
const DEFAULT_TIMEOUT_SECS: u64 = 30;
const MIN_TIMEOUT_SECS: u64 = 1;
const MAX_TIMEOUT_SECS: u64 = 300;
const MAX_CLI_GPG_STDIN_BYTES: usize = 32 * 1024 * 1024;

fn parse_timeout(raw: &str) -> Result<Duration, String> {
    raw.parse::<u64>()
        .ok()
        .filter(|n| (MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(n))
        .map(Duration::from_secs)
        .ok_or_else(|| {
            format!(
                "invalid timeout '{raw}', expected {MIN_TIMEOUT_SECS}..={MAX_TIMEOUT_SECS} seconds"
            )
        })
}

fn default_socket_path() -> PathBuf {
    env::var_os("OPENWRT_SIGNER_SOCK")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CLIENT_SOCKET))
}

fn default_timeout() -> Duration {
    env::var("OPENWRT_SIGNER_TIMEOUT_SECS")
        .ok()
        .and_then(|s| parse_timeout(&s).ok())
        .unwrap_or_else(|| Duration::from_secs(DEFAULT_TIMEOUT_SECS))
}

struct ArgCursor<'a> {
    args: &'a [String],
    pos: usize,
}

impl<'a> ArgCursor<'a> {
    fn new(args: &'a [String]) -> Self {
        Self { args, pos: 0 }
    }

    fn next_flag(&mut self) -> Option<&'a str> {
        let s = self.args.get(self.pos)?.as_str();
        self.pos += 1;
        Some(s)
    }

    fn next_value(&mut self, flag: &str) -> Result<&'a str, String> {
        let s = self
            .args
            .get(self.pos)
            .ok_or_else(|| format!("{flag} requires a value"))?;
        self.pos += 1;
        Ok(s.as_str())
    }
}

struct ClientOpts {
    socket: PathBuf,
    timeout: Duration,
}

impl ClientOpts {
    fn from_env() -> Self {
        Self {
            socket: default_socket_path(),
            timeout: default_timeout(),
        }
    }

    fn try_parse(&mut self, flag: &str, cur: &mut ArgCursor<'_>) -> Result<bool, String> {
        match flag {
            "--socket" | "-s" => {
                self.socket = PathBuf::from(cur.next_value("--socket")?);
                Ok(true)
            }
            "--timeout" | "-t" => {
                let raw = cur.next_value("--timeout")?;
                self.timeout = parse_timeout(raw)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

/// Disable core dumps and ptrace attachment by same-UID processes before handling PINs or keys.
fn harden_process_memory() -> Result<(), String> {
    // SAFETY: `PR_SET_DUMPABLE` with value `0` takes no pointers and is always safe on Linux.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc != 0 {
        return Err(format!(
            "prctl(PR_SET_DUMPABLE, 0) failed: {}",
            io::Error::last_os_error()
        ));
    }
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `no_core` is an initialized `libc::rlimit` valid for the duration of `setrlimit`.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) } != 0 {
        return Err(format!(
            "setrlimit(RLIMIT_CORE, 0) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

fn print_usage() {
    eprintln!(
        "openwrt-signer {}
Usage:
  openwrt-apk-signer <digest> <key_id>          (multi-call apk --sign-cmd helper)
  openwrt-signer serve --config <path>
  openwrt-signer unlock --config <path> [--pin-fd <fd>]
  openwrt-signer status [--socket <path>] [--timeout <secs>]
  openwrt-signer sign-apk --digest <alg> --key-id <hex> [--socket <path>] [--timeout <secs>]
  openwrt-signer sign-gpg --key-id <id> [--comment <str>] [--socket <path>] [--timeout <secs>]
  openwrt-signer key-id <pubkey.pem>
  openwrt-signer --version",
        env!("CARGO_PKG_VERSION")
    );
}

fn sign_apk_stdio(
    socket: &Path,
    digest: &str,
    key_id: &str,
    timeout: Duration,
    label: &str,
) -> Result<(), String> {
    let mut payload = Vec::with_capacity(ADB_SIGN_V0_INPUT_LEN + 1);
    io::stdin()
        .take((ADB_SIGN_V0_INPUT_LEN + 1) as u64)
        .read_to_end(&mut payload)
        .map_err(|e| format!("failed reading stdin: {e}"))?;

    let sig = client::sign_apk(socket, digest, key_id, &payload, timeout)
        .map_err(|e| format!("{label} failed: {e}"))?;
    io::stdout()
        .write_all(&sig)
        .map_err(|e| format!("failed writing stdout: {e}"))?;
    io::stdout()
        .flush()
        .map_err(|e| format!("failed flushing stdout: {e}"))?;
    Ok(())
}

fn run_apk_signer_fastpath(args: &[String]) -> Result<(), String> {
    if args.len() != 2 {
        return Err("usage: openwrt-apk-signer <digest> <32-hex-key-id>".into());
    }
    let opts = ClientOpts::from_env();
    sign_apk_stdio(&opts.socket, &args[0], &args[1], opts.timeout, "apk_sign")
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let mut config_path: Option<PathBuf> = None;
    let mut cur = ArgCursor::new(args);
    while let Some(flag) = cur.next_flag() {
        match flag {
            "--config" | "-c" => {
                config_path = Some(PathBuf::from(cur.next_value("--config")?));
            }
            other => return Err(format!("unknown argument for serve: {other}")),
        }
    }
    let config_path = config_path.ok_or("serve requires --config <path>")?;
    harden_process_memory()?;
    let cfg = DaemonConfig::from_file(&config_path).map_err(|e| e.to_string())?;
    // Ensure the listening Unix socket is created atomically with mode 0600.
    // SAFETY: `umask` is thread-safe/process-wide and takes a plain mode bitmask.
    unsafe {
        libc::umask(0o177);
    }
    install_shutdown_signal_handlers()
        .map_err(|e| format!("failed installing signal handlers: {e}"))?;
    let state = Arc::new(ServerState::from_config(cfg));
    let shutdown = Arc::new(AtomicBool::new(false));
    serve(state, shutdown).map_err(|e| format!("serve failed: {e}"))
}

fn cmd_unlock(args: &[String]) -> Result<(), String> {
    let mut config_path: Option<PathBuf> = None;
    let mut pin_fd: Option<i32> = None;
    let mut cur = ArgCursor::new(args);
    while let Some(flag) = cur.next_flag() {
        match flag {
            "--config" | "-c" => {
                config_path = Some(PathBuf::from(cur.next_value("--config")?));
            }
            "--pin-fd" => {
                let s = cur.next_value("--pin-fd")?;
                pin_fd = Some(s.parse::<i32>().map_err(|_| "invalid --pin-fd")?);
            }
            other => return Err(format!("unknown argument for unlock: {other}")),
        }
    }
    let config_path = config_path.ok_or("unlock requires --config <path>")?;
    harden_process_memory()?;
    let cfg = DaemonConfig::from_file(&config_path).map_err(|e| e.to_string())?;
    let pin = match pin_fd {
        Some(fd) => read_pin_from_fd(fd)?,
        None => prompt_pin_tty()?,
    };
    run_unlock(&cfg, &pin)
}

fn cmd_status(args: &[String]) -> Result<(), String> {
    let mut opts = ClientOpts::from_env();
    let mut cur = ArgCursor::new(args);
    while let Some(flag) = cur.next_flag() {
        if !opts.try_parse(flag, &mut cur)? {
            return Err(format!("unknown argument for status: {flag}"));
        }
    }
    let hdrs =
        client::status(&opts.socket, opts.timeout).map_err(|e| format!("status failed: {e}"))?;
    for (k, v) in hdrs {
        if k == "v" || k == "ok" {
            continue;
        }
        println!("{k}={v}");
    }
    Ok(())
}

fn cmd_sign_apk(args: &[String]) -> Result<(), String> {
    let mut opts = ClientOpts::from_env();
    let mut digest: Option<String> = None;
    let mut key_id: Option<String> = None;
    let mut cur = ArgCursor::new(args);
    while let Some(flag) = cur.next_flag() {
        if opts.try_parse(flag, &mut cur)? {
            continue;
        }
        match flag {
            "--digest" => digest = Some(cur.next_value("--digest")?.to_string()),
            "--key-id" => key_id = Some(cur.next_value("--key-id")?.to_string()),
            other => return Err(format!("unknown argument for sign-apk: {other}")),
        }
    }
    let digest = digest.ok_or("sign-apk requires --digest <alg>")?;
    let key_id = key_id.ok_or("sign-apk requires --key-id <hex>")?;
    sign_apk_stdio(&opts.socket, &digest, &key_id, opts.timeout, "sign-apk")
}

fn cmd_sign_gpg(args: &[String]) -> Result<(), String> {
    let mut opts = ClientOpts::from_env();
    let mut key_id: Option<String> = None;
    let mut comment: Option<String> = None;
    let mut cur = ArgCursor::new(args);
    while let Some(flag) = cur.next_flag() {
        if opts.try_parse(flag, &mut cur)? {
            continue;
        }
        match flag {
            "--key-id" => key_id = Some(cur.next_value("--key-id")?.to_string()),
            "--comment" => comment = Some(cur.next_value("--comment")?.to_string()),
            other => return Err(format!("unknown argument for sign-gpg: {other}")),
        }
    }
    let key_id = key_id.ok_or("sign-gpg requires --key-id <id>")?;

    let mut payload = Vec::new();
    io::stdin()
        .take((MAX_CLI_GPG_STDIN_BYTES + 1) as u64)
        .read_to_end(&mut payload)
        .map_err(|e| format!("failed reading stdin: {e}"))?;
    if payload.len() > MAX_CLI_GPG_STDIN_BYTES {
        return Err(format!(
            "stdin payload exceeds maximum supported GPG size ({MAX_CLI_GPG_STDIN_BYTES} bytes)"
        ));
    }

    let armored = client::sign_gpg(
        &opts.socket,
        &key_id,
        comment.as_deref(),
        &payload,
        opts.timeout,
    )
    .map_err(|e| format!("sign-gpg failed: {e}"))?;
    io::stdout()
        .write_all(&armored)
        .map_err(|e| format!("failed writing stdout: {e}"))?;
    io::stdout()
        .flush()
        .map_err(|e| format!("failed flushing stdout: {e}"))?;
    Ok(())
}

fn cmd_key_id(args: &[String]) -> Result<(), String> {
    if args.len() != 1 {
        return Err("usage: openwrt-signer key-id <pubkey.pem>".into());
    }
    let pem =
        fs::read_to_string(&args[0]).map_err(|e| format!("failed to read {}: {e}", args[0]))?;
    let (id, _vk) = apk_key_id_from_pubkey_pem(&pem).map_err(|e| e.to_string())?;
    println!("{}", hex_encode(&id));
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let argv0_base = args
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("openwrt-signer");

    let res = if argv0_base == "openwrt-apk-signer" {
        run_apk_signer_fastpath(&args[1..])
    } else if args.len() < 2 {
        print_usage();
        return ExitCode::from(2);
    } else {
        match args[1].as_str() {
            "serve" => cmd_serve(&args[2..]),
            "unlock" => cmd_unlock(&args[2..]),
            "status" => cmd_status(&args[2..]),
            "sign-apk" => cmd_sign_apk(&args[2..]),
            "sign-gpg" => cmd_sign_gpg(&args[2..]),
            "key-id" => cmd_key_id(&args[2..]),
            "--version" | "-V" => {
                println!(
                    "openwrt-signer {} (target={}, git={})",
                    env!("CARGO_PKG_VERSION"),
                    env!("OPENWRT_SIGNER_TARGET"),
                    env!("OPENWRT_SIGNER_GIT_SHA")
                );
                Ok(())
            }
            "--help" | "-h" => {
                print_usage();
                Ok(())
            }
            other => Err(format!("unknown subcommand '{other}'")),
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("openwrt-signer: {msg}");
            ExitCode::FAILURE
        }
    }
}
