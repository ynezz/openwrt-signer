#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use openwrt_signer::client;
use openwrt_signer::config::DaemonConfig;
use openwrt_signer::crypto::{apk_key_id_from_pubkey_pem, hex_encode, ADB_SIGN_V0_INPUT_LEN};
use openwrt_signer::server::{serve, ServerState};
use openwrt_signer::unlock::{prompt_pin_tty, read_pin_from_fd, run_unlock};
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_SOCKET: &str = "/run/signer/signer.sock";
const DEFAULT_TIMEOUT_SECS: u64 = 30;
const MAX_CLI_GPG_STDIN_BYTES: usize = 32 * 1024 * 1024;

fn default_socket_path() -> PathBuf {
    env::var_os("OPENWRT_SIGNER_SOCK")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET))
}

fn default_timeout() -> Duration {
    env::var("OPENWRT_SIGNER_TIMEOUT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| (1..=300).contains(&n))
        .map(Duration::from_secs)
        .unwrap_or_else(|| Duration::from_secs(DEFAULT_TIMEOUT_SECS))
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

fn run_apk_signer_fastpath(args: &[String]) -> Result<(), String> {
    if args.len() != 2 {
        return Err("usage: openwrt-apk-signer <digest> <32-hex-key-id>".into());
    }
    let digest = &args[0];
    let key_id = &args[1];
    let socket = default_socket_path();
    let timeout = default_timeout();

    let mut payload = Vec::with_capacity(ADB_SIGN_V0_INPUT_LEN + 1);
    io::stdin()
        .take((ADB_SIGN_V0_INPUT_LEN + 1) as u64)
        .read_to_end(&mut payload)
        .map_err(|e| format!("failed reading stdin: {e}"))?;

    let sig = client::sign_apk(&socket, digest, key_id, &payload, timeout)
        .map_err(|e| format!("apk_sign failed: {e}"))?;
    io::stdout()
        .write_all(&sig)
        .map_err(|e| format!("failed writing signature to stdout: {e}"))?;
    io::stdout()
        .flush()
        .map_err(|e| format!("failed flushing stdout: {e}"))?;
    Ok(())
}

fn cmd_serve(args: &[String]) -> Result<(), String> {
    let mut config_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" => {
                i += 1;
                config_path = Some(PathBuf::from(
                    args.get(i).ok_or("--config requires a path")?,
                ));
            }
            other => return Err(format!("unknown argument for serve: {other}")),
        }
        i += 1;
    }
    let config_path = config_path.ok_or("serve requires --config <path>")?;
    let cfg = DaemonConfig::from_file(&config_path).map_err(|e| e.to_string())?;
    // Ensure the listening Unix socket is created atomically with mode 0600.
    unsafe {
        libc::umask(0o177);
    }
    let state = Arc::new(ServerState::from_config(cfg));
    let shutdown = Arc::new(AtomicBool::new(false));
    serve(state, shutdown).map_err(|e| format!("serve failed: {e}"))
}

fn cmd_unlock(args: &[String]) -> Result<(), String> {
    let mut config_path: Option<PathBuf> = None;
    let mut pin_fd: Option<i32> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" => {
                i += 1;
                config_path = Some(PathBuf::from(
                    args.get(i).ok_or("--config requires a path")?,
                ));
            }
            "--pin-fd" => {
                i += 1;
                let s = args.get(i).ok_or("--pin-fd requires a file descriptor")?;
                pin_fd = Some(s.parse::<i32>().map_err(|_| "invalid --pin-fd")?);
            }
            other => return Err(format!("unknown argument for unlock: {other}")),
        }
        i += 1;
    }
    let config_path = config_path.ok_or("unlock requires --config <path>")?;
    let cfg = DaemonConfig::from_file(&config_path).map_err(|e| e.to_string())?;
    let pin = match pin_fd {
        Some(fd) => read_pin_from_fd(fd)?,
        None => prompt_pin_tty()?,
    };
    run_unlock(&cfg, &pin)
}

fn cmd_status(args: &[String]) -> Result<(), String> {
    let mut socket = default_socket_path();
    let mut timeout = default_timeout();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" | "-s" => {
                i += 1;
                socket = PathBuf::from(args.get(i).ok_or("--socket requires a path")?);
            }
            "--timeout" | "-t" => {
                i += 1;
                let s = args.get(i).ok_or("--timeout requires seconds")?;
                timeout = Duration::from_secs(s.parse::<u64>().map_err(|_| "invalid --timeout")?);
            }
            other => return Err(format!("unknown argument for status: {other}")),
        }
        i += 1;
    }
    let hdrs = client::status(&socket, timeout).map_err(|e| format!("status failed: {e}"))?;
    for (k, v) in hdrs {
        if k == "v" || k == "ok" {
            continue;
        }
        println!("{k}={v}");
    }
    Ok(())
}

fn cmd_sign_apk(args: &[String]) -> Result<(), String> {
    let mut socket = default_socket_path();
    let mut timeout = default_timeout();
    let mut digest: Option<String> = None;
    let mut key_id: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" | "-s" => {
                i += 1;
                socket = PathBuf::from(args.get(i).ok_or("--socket requires a path")?);
            }
            "--timeout" | "-t" => {
                i += 1;
                let s = args.get(i).ok_or("--timeout requires seconds")?;
                timeout = Duration::from_secs(s.parse::<u64>().map_err(|_| "invalid --timeout")?);
            }
            "--digest" => {
                i += 1;
                digest = Some(args.get(i).ok_or("--digest requires a value")?.clone());
            }
            "--key-id" => {
                i += 1;
                key_id = Some(args.get(i).ok_or("--key-id requires a value")?.clone());
            }
            other => return Err(format!("unknown argument for sign-apk: {other}")),
        }
        i += 1;
    }
    let digest = digest.ok_or("sign-apk requires --digest <alg>")?;
    let key_id = key_id.ok_or("sign-apk requires --key-id <hex>")?;

    let mut payload = Vec::with_capacity(ADB_SIGN_V0_INPUT_LEN + 1);
    io::stdin()
        .take((ADB_SIGN_V0_INPUT_LEN + 1) as u64)
        .read_to_end(&mut payload)
        .map_err(|e| format!("failed reading stdin: {e}"))?;

    let sig = client::sign_apk(&socket, &digest, &key_id, &payload, timeout)
        .map_err(|e| format!("sign-apk failed: {e}"))?;
    io::stdout()
        .write_all(&sig)
        .map_err(|e| format!("failed writing stdout: {e}"))?;
    io::stdout()
        .flush()
        .map_err(|e| format!("failed flushing stdout: {e}"))?;
    Ok(())
}

fn cmd_sign_gpg(args: &[String]) -> Result<(), String> {
    let mut socket = default_socket_path();
    let mut timeout = default_timeout();
    let mut key_id: Option<String> = None;
    let mut comment: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" | "-s" => {
                i += 1;
                socket = PathBuf::from(args.get(i).ok_or("--socket requires a path")?);
            }
            "--timeout" | "-t" => {
                i += 1;
                let s = args.get(i).ok_or("--timeout requires seconds")?;
                timeout = Duration::from_secs(s.parse::<u64>().map_err(|_| "invalid --timeout")?);
            }
            "--key-id" => {
                i += 1;
                key_id = Some(args.get(i).ok_or("--key-id requires a value")?.clone());
            }
            "--comment" => {
                i += 1;
                comment = Some(args.get(i).ok_or("--comment requires a value")?.clone());
            }
            other => return Err(format!("unknown argument for sign-gpg: {other}")),
        }
        i += 1;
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

    let armored = client::sign_gpg(&socket, &key_id, comment.as_deref(), &payload, timeout)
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
