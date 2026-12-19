use crate::crypto::hex_encode;
use crate::protocol::ErrorCode;
use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::FromRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const MAX_ASSUAN_LINE_LEN: usize = 16384;
const MAX_ASSUAN_STATUS_LINES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssuanError {
    CardLocked(String),
    Unavailable(String),
    Timeout,
    Protocol(String),
    Remote { code: u32, message: String },
}

impl fmt::Display for AssuanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AssuanError::CardLocked(m) => write!(f, "card locked: {m}"),
            AssuanError::Unavailable(m) => write!(f, "gpg-agent/card unavailable: {m}"),
            AssuanError::Timeout => write!(f, "Assuan I/O timed out"),
            AssuanError::Protocol(m) => write!(f, "Assuan protocol error: {m}"),
            AssuanError::Remote { code, message } => {
                write!(f, "Assuan ERR {code} {message}")
            }
        }
    }
}

impl std::error::Error for AssuanError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SerialCheckError {
    Assuan(AssuanError),
    Mismatch { expected: String, actual: String },
}

impl fmt::Display for SerialCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SerialCheckError::Assuan(e) => write!(f, "{e}"),
            SerialCheckError::Mismatch { expected, actual } => {
                write!(f, "card serial mismatch: expected {expected}, got {actual}")
            }
        }
    }
}

impl std::error::Error for SerialCheckError {}

fn map_io_err(e: io::Error) -> AssuanError {
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => AssuanError::Timeout,
        // Connection failures, EOFs, and other socket I/O errors map to transient unavailability.
        _ => AssuanError::Unavailable(e.to_string()),
    }
}

/// Shared text-based classifier used by both Assuan `ERR` messages and `gpg` stderr.
pub fn classify_gpg_error_text(msg: &str) -> Option<ErrorCode> {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("operation cancelled")
        || lower.contains("operation canceled")
        || lower.contains("bad pin")
        || lower.contains("pinentry")
        || lower.contains("pin blocked")
        || lower.contains("passphrase")
    {
        return Some(ErrorCode::CardLocked);
    }
    if lower.contains("no such device")
        || lower.contains("card not present")
        || lower.contains("card removed")
        || lower.contains("no scdaemon")
        || lower.contains("no agent running")
        || lower.contains("can't connect to the agent")
    {
        return Some(ErrorCode::BackendUnavailable);
    }
    None
}

/// Classify GnuPG / Assuan error codes using libgpg-error `err-codes.h.in` definitions.
pub fn classify_err(code: u32, msg: &str) -> AssuanError {
    let err_no = code & 0xFFFF;
    // libgpg-error codes:
    //   85  = GPG_ERR_NO_PIN_ENTRY
    //   87  = GPG_ERR_BAD_PIN
    //   99  = GPG_ERR_CANCELED
    //   130 = GPG_ERR_PIN_BLOCKED
    if matches!(err_no, 85 | 87 | 99 | 130) {
        return AssuanError::CardLocked(format!("ERR {code} {msg}"));
    }
    // libgpg-error codes:
    //   108 = GPG_ERR_CARD
    //   109 = GPG_ERR_CARD_RESET
    //   110 = GPG_ERR_CARD_REMOVED
    //   111 = GPG_ERR_INV_CARD
    //   112 = GPG_ERR_CARD_NOT_PRESENT
    //   119 = GPG_ERR_NO_SCDAEMON
    if matches!(err_no, 108 | 109 | 110 | 111 | 112 | 119) {
        return AssuanError::Unavailable(format!("ERR {code} {msg}"));
    }
    match classify_gpg_error_text(msg) {
        Some(ErrorCode::CardLocked) => AssuanError::CardLocked(format!("ERR {code} {msg}")),
        Some(ErrorCode::BackendUnavailable) => {
            AssuanError::Unavailable(format!("ERR {code} {msg}"))
        }
        _ => AssuanError::Remote {
            code,
            message: msg.to_string(),
        },
    }
}

/// Non-blocking `AF_UNIX` connect bounded by `deadline` via `poll(POLLOUT)`.
fn connect_unix_deadline(socket_path: &Path, deadline: Instant) -> Result<UnixStream, AssuanError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(AssuanError::Timeout);
    }
    let path_bytes = socket_path.as_os_str().as_bytes();
    // SAFETY: `libc::sockaddr_un` is a C POD struct valid when zero-initialized.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let max_path = addr.sun_path.len() - 1;
    if path_bytes.is_empty() || path_bytes.len() > max_path || path_bytes.contains(&0) {
        return Err(AssuanError::Unavailable(format!(
            "invalid Unix socket path {}",
            socket_path.display()
        )));
    }
    for (i, &b) in path_bytes.iter().enumerate() {
        addr.sun_path[i] = b as libc::c_char;
    }

    // SAFETY: `socket` creates a new non-blocking CLOEXEC Unix stream fd with no pointer args.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(map_io_err(io::Error::last_os_error()));
    }
    // Wrap immediately in UnixStream so fd is closed on every error path.
    // SAFETY: `fd` was just returned as a valid owned socket fd by `libc::socket`.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };

    let addr_len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path_bytes.len() + 1)
        as libc::socklen_t;
    // SAFETY: `addr` is an initialized `sockaddr_un` of length `addr_len` and `fd` is owned by `stream`.
    let rc = unsafe {
        libc::connect(
            fd,
            &addr as *const libc::sockaddr_un as *const libc::sockaddr,
            addr_len,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        let raw = err.raw_os_error().unwrap_or(0);
        if raw != libc::EINPROGRESS && raw != libc::EAGAIN {
            return Err(map_io_err(err));
        }
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(AssuanError::Timeout);
            }
            let rem_ms = deadline
                .duration_since(now)
                .as_millis()
                .min(i32::MAX as u128) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: `pfd` is a valid mutable `pollfd` array of length 1 for the duration of `poll`.
            let pr = unsafe { libc::poll(&mut pfd, 1, rem_ms.max(1)) };
            if pr < 0 {
                let pe = io::Error::last_os_error();
                if pe.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(map_io_err(pe));
            }
            if pr == 0 {
                return Err(AssuanError::Timeout);
            }
            let mut so_err: libc::c_int = 0;
            let mut so_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            // SAFETY: `so_err` and `so_len` are valid initialized pointers matching `SO_ERROR`'s `c_int` layout.
            if unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    &mut so_err as *mut libc::c_int as *mut libc::c_void,
                    &mut so_len,
                )
            } != 0
            {
                return Err(map_io_err(io::Error::last_os_error()));
            }
            if so_err != 0 {
                return Err(map_io_err(io::Error::from_raw_os_error(so_err)));
            }
            break;
        }
    }

    stream.set_nonblocking(false).map_err(map_io_err)?;
    Ok(stream)
}

pub struct AssuanResponse {
    pub data: Vec<u8>,
    pub statuses: Vec<String>,
}

pub struct AssuanClient {
    stream: UnixStream,
    buf: Vec<u8>,
    deadline: Instant,
}

pub type InquireHandler<'a> = &'a mut dyn FnMut(&str) -> Result<Zeroizing<Vec<u8>>, AssuanError>;

impl AssuanClient {
    pub fn connect(socket_path: &Path, deadline: Instant) -> Result<Self, AssuanError> {
        let stream = connect_unix_deadline(socket_path, deadline)?;
        let mut client = AssuanClient {
            stream,
            buf: Vec::with_capacity(512),
            deadline,
        };
        // Read initial Assuan greeting (`OK ...`)
        let line = client.read_line_bytes()?;
        if !line.starts_with(b"OK") {
            return Err(AssuanError::Protocol(format!(
                "unexpected Assuan greeting: {}",
                String::from_utf8_lossy(&line)
            )));
        }
        Ok(client)
    }

    fn apply_deadlines(&self) -> Result<(), AssuanError> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(AssuanError::Timeout);
        }
        let rem: Duration = self.deadline.duration_since(now);
        self.stream
            .set_read_timeout(Some(rem))
            .map_err(map_io_err)?;
        self.stream
            .set_write_timeout(Some(rem))
            .map_err(map_io_err)?;
        Ok(())
    }

    fn write_all_bytes(&mut self, bytes: &[u8]) -> Result<(), AssuanError> {
        let mut offset = 0;
        while offset < bytes.len() {
            self.apply_deadlines()?;
            match self.stream.write(&bytes[offset..]) {
                Ok(0) => {
                    return Err(AssuanError::Unavailable(
                        "gpg-agent closed connection during write".into(),
                    ));
                }
                Ok(n) => offset += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(map_io_err(e)),
            }
        }
        self.apply_deadlines()?;
        self.stream.flush().map_err(map_io_err)?;
        Ok(())
    }

    fn write_line(&mut self, line: &str) -> Result<(), AssuanError> {
        self.write_all_bytes(line.as_bytes())?;
        self.write_all_bytes(b"\n")
    }

    /// Incrementally read one Assuan line with strict `MAX_ASSUAN_LINE_LEN` enforcement and
    /// absolute `deadline` applied before every `read()`.
    fn read_line_bytes(&mut self) -> Result<Vec<u8>, AssuanError> {
        let mut chunk = [0u8; 1024];
        loop {
            if let Some(nl) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=nl).collect();
                while matches!(line.last(), Some(b'\n' | b'\r')) {
                    line.pop();
                }
                return Ok(line);
            }
            if self.buf.len() > MAX_ASSUAN_LINE_LEN {
                return Err(AssuanError::Protocol("Assuan line exceeds 16 KiB".into()));
            }
            self.apply_deadlines()?;
            let max_read = (MAX_ASSUAN_LINE_LEN + 1 - self.buf.len()).min(chunk.len());
            match self.stream.read(&mut chunk[..max_read]) {
                Ok(0) => {
                    return Err(AssuanError::Unavailable(
                        "gpg-agent closed connection".into(),
                    ));
                }
                Ok(n) => {
                    self.buf.extend_from_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(map_io_err(e)),
            }
        }
    }

    pub fn command(
        &mut self,
        cmd: &str,
        mut inquire_cb: Option<InquireHandler<'_>>,
    ) -> Result<AssuanResponse, AssuanError> {
        self.write_line(cmd)?;
        let mut data = Vec::new();
        let mut statuses = Vec::new();
        loop {
            let raw = self.read_line_bytes()?;
            if raw == b"OK" || raw.starts_with(b"OK ") {
                return Ok(AssuanResponse { data, statuses });
            } else if let Some(rest) = raw.strip_prefix(b"ERR ") {
                let rest_str = String::from_utf8_lossy(rest);
                let (code_s, msg) = rest_str.split_once(' ').unwrap_or((&rest_str, ""));
                let code = code_s.parse::<u32>().unwrap_or(0);
                return Err(classify_err(code, msg));
            } else if let Some(rest) = raw.strip_prefix(b"D ") {
                // D lines may contain raw binary bytes (0x80..=0xFF) unescaped by libassuan.
                unescape_assuan_data(rest, &mut data)?;
                if data.len() > 65536 {
                    return Err(AssuanError::Protocol(
                        "Assuan data response exceeded 64 KiB".into(),
                    ));
                }
            } else if let Some(rest) = raw.strip_prefix(b"S ") {
                if statuses.len() >= MAX_ASSUAN_STATUS_LINES {
                    return Err(AssuanError::Protocol(
                        "Assuan status line count exceeded limit".into(),
                    ));
                }
                statuses.push(String::from_utf8_lossy(rest).into_owned());
            } else if raw.starts_with(b"#") {
                continue;
            } else if let Some(keyword_bytes) = raw.strip_prefix(b"INQUIRE ") {
                let keyword = String::from_utf8_lossy(keyword_bytes);
                if let Some(cb) = inquire_cb.as_deref_mut() {
                    match cb(keyword.trim()) {
                        Ok(payload) => {
                            let line = format_assuan_data_line_zeroizing(&payload);
                            self.write_all_bytes(&line)?;
                            self.write_all_bytes(b"END\n")?;
                        }
                        Err(err) => {
                            let _ = self.write_line("CAN");
                            return Err(err);
                        }
                    }
                } else {
                    let _ = self.write_line("CAN");
                    return Err(AssuanError::CardLocked(format!(
                        "unexpected INQUIRE {keyword}"
                    )));
                }
            } else {
                return Err(AssuanError::Protocol(format!(
                    "unrecognized Assuan line: {}",
                    String::from_utf8_lossy(&raw)
                )));
            }
        }
    }

    /// Connect to `gpg-agent`, capture `agent_pid` (best-effort), and verify exact card serial.
    pub fn connect_expecting_serial(
        socket_path: &Path,
        expected_serial: &str,
        deadline: Instant,
    ) -> Result<(Self, Option<String>, String), SerialCheckError> {
        let mut client = Self::connect(socket_path, deadline).map_err(SerialCheckError::Assuan)?;
        let agent_pid = client.agent_pid().ok();
        let actual = client.serialno().map_err(SerialCheckError::Assuan)?;
        if !actual.eq_ignore_ascii_case(expected_serial) {
            return Err(SerialCheckError::Mismatch {
                expected: expected_serial.to_string(),
                actual,
            });
        }
        Ok((client, agent_pid, actual))
    }

    pub fn agent_pid(&mut self) -> Result<String, AssuanError> {
        let resp = self.command("GETINFO pid", None)?;
        let pid = String::from_utf8_lossy(&resp.data).trim().to_string();
        if pid.is_empty() {
            return Err(AssuanError::Protocol("GETINFO pid returned empty".into()));
        }
        Ok(pid)
    }

    pub fn serialno(&mut self) -> Result<String, AssuanError> {
        let resp = self.command("SCD SERIALNO openpgp", None)?;
        for s in &resp.statuses {
            if let Some(serial) = s.strip_prefix("SERIALNO ") {
                return Ok(serial
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_uppercase());
            }
        }
        Err(AssuanError::Unavailable(
            "SCD SERIALNO returned no serial".into(),
        ))
    }

    /// Query `SCD GETATTR CHV-STATUS` -> returns `(pw1_retries, reset_retries, pw3_retries)`.
    pub fn chv_status(&mut self) -> Result<(u32, u32, u32), AssuanError> {
        let resp = self.command("SCD GETATTR CHV-STATUS", None)?;
        for s in &resp.statuses {
            if let Some(rest) = s.strip_prefix("CHV-STATUS ")
                && let Some(parsed) = parse_chv_status(rest)
            {
                return Ok(parsed);
            }
        }
        Err(AssuanError::Protocol(
            "unable to parse CHV-STATUS from scdaemon".into(),
        ))
    }

    /// Execute `PKSIGN` on a NIST P-256 keygrip with 32-byte truncated SHA-512 hash sent as
    /// `--hash=sha256` (required by Nitrokey 3 v1.4.x `opcard-rs`).
    pub fn pksign_p256_cancel(
        &mut self,
        keygrip: &str,
        hash32: &[u8; 32],
    ) -> Result<Vec<u8>, AssuanError> {
        self.command("OPTION pinentry-mode=cancel", None)?;
        self.command(&format!("SIGKEY {keygrip}"), None)?;
        let hex_hash = hex_encode(hash32).to_ascii_uppercase();
        self.command(&format!("SETHASH --hash=sha256 {hex_hash}"), None)?;
        let resp = self.command("PKSIGN", None)?;
        Ok(resp.data)
    }

    /// Unlock PW1 `0x82` (`AUT`) via `OPTION pinentry-mode=loopback` + `PKSIGN` on a dummy zero hash.
    /// Supplies the PIN at most ONCE (refuses any repeated PIN inquiry to prevent retry lockout)
    /// and keeps all intermediate PIN buffers wrapped in `Zeroizing`.
    pub fn unlock_aut_p256(&mut self, keygrip: &str, pin: &[u8]) -> Result<bool, AssuanError> {
        self.command("OPTION pinentry-mode=loopback", None)?;
        self.command(&format!("SIGKEY {keygrip}"), None)?;
        let zeros = "00".repeat(32);
        self.command(&format!("SETHASH --hash=sha256 {zeros}"), None)?;
        let mut prompted = false;
        let mut cb = |keyword: &str| -> Result<Zeroizing<Vec<u8>>, AssuanError> {
            if keyword == "PASSPHRASE" {
                if prompted {
                    return Err(AssuanError::CardLocked(
                        "repeated PIN inquiry refused (zero automatic PIN retry)".into(),
                    ));
                }
                prompted = true;
                Ok(Zeroizing::new(pin.to_vec()))
            } else {
                Err(AssuanError::Protocol(format!(
                    "unexpected INQUIRE during unlock: {keyword}"
                )))
            }
        };
        let _ = self.command("PKSIGN", Some(&mut cb))?;
        Ok(prompted)
    }
}

pub fn unescape_assuan_data(src: &[u8], out: &mut Vec<u8>) -> Result<(), AssuanError> {
    let mut i = 0;
    while i < src.len() {
        if src[i] == b'%' {
            if i + 2 >= src.len() {
                return Err(AssuanError::Protocol("truncated % escape in D line".into()));
            }
            let hi = hex_nibble(src[i + 1])?;
            let lo = hex_nibble(src[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(src[i]);
            i += 1;
        }
    }
    Ok(())
}

fn append_escaped_assuan_data(src: &[u8], out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in src {
        if b == b'%' || !(0x20..=0x7e).contains(&b) {
            out.push(b'%');
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0f) as usize]);
        } else {
            out.push(b);
        }
    }
}

pub fn escape_assuan_data(src: &[u8]) -> String {
    let mut buf = Vec::with_capacity(src.len() + 8);
    append_escaped_assuan_data(src, &mut buf);
    // `append_escaped_assuan_data` emits only printable ASCII (0x20..=0x7e).
    String::from_utf8(buf).unwrap_or_default()
}

pub fn format_assuan_data_line_zeroizing(src: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(src.len() * 3 + 4));
    out.extend_from_slice(b"D ");
    append_escaped_assuan_data(src, &mut out);
    out.push(b'\n');
    out
}

pub fn parse_chv_status(rest: &str) -> Option<(u32, u32, u32)> {
    // Real scdaemon emits `+1+127+127+127+3+0+3` (no spaces); also tolerate whitespace-separated.
    // Strictly reject any non-numeric positional token so fields can never shift.
    let nums: Vec<u32> = rest
        .split(|c: char| c == '+' || c.is_ascii_whitespace())
        .filter(|tok| !tok.is_empty())
        .map(|tok| tok.parse::<u32>())
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    if nums.len() >= 7 {
        Some((nums[4], nums[5], nums[6]))
    } else {
        None
    }
}

fn hex_nibble(b: u8) -> Result<u8, AssuanError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(AssuanError::Protocol("invalid hex in % escape".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_real_scdaemon_chv_status_formats() {
        assert_eq!(parse_chv_status("+1+127+127+127+3+0+3"), Some((3, 0, 3)));
        assert_eq!(parse_chv_status("+1 +127 +127 +127 2 0 3"), Some((2, 0, 3)));
        assert_eq!(parse_chv_status("+1+127+bad+127+3+0+3"), None);
        assert_eq!(parse_chv_status("bad"), None);
    }

    #[test]
    fn assuan_escape_unescape_roundtrip_including_high_bytes() {
        let raw = b"pin%12\r\n\x00\x80\xffend";
        let esc = escape_assuan_data(raw);
        assert_eq!(esc, "pin%2512%0D%0A%00%80%FFend");
        let mut out = Vec::new();
        unescape_assuan_data(esc.as_bytes(), &mut out).unwrap();
        assert_eq!(out, raw);

        let line = format_assuan_data_line_zeroizing(raw);
        assert_eq!(&line[..], b"D pin%2512%0D%0A%00%80%FFend\n");
    }

    #[test]
    fn classify_gpg_error_text_matches_assuan_and_gpg_cli() {
        for msg in ["PIN blocked", "missing passphrase", "Operation cancelled"] {
            assert_eq!(classify_gpg_error_text(msg), Some(ErrorCode::CardLocked));
        }
        for msg in [
            "no scdaemon",
            "no agent running",
            "can't connect to the agent",
            "card removed",
        ] {
            assert_eq!(
                classify_gpg_error_text(msg),
                Some(ErrorCode::BackendUnavailable)
            );
        }
        assert_eq!(classify_gpg_error_text("some other failure"), None);
    }

    #[test]
    fn classify_numeric_libgpg_error_codes_independently_of_english_text() {
        // Test numeric codes with neutral non-English message "err"
        // Locked/PIN codes: 85 (NO_PIN_ENTRY), 87 (BAD_PIN), 99 (CANCELED), 130 (PIN_BLOCKED)
        for code in [85u32, 87, 99, 130, 67108963, (6u32 << 24) | 130] {
            assert!(
                matches!(classify_err(code, "err"), AssuanError::CardLocked(_)),
                "expected CardLocked for code {code}"
            );
        }
        // Unavailable codes: 108 (CARD), 109 (CARD_RESET), 110 (CARD_REMOVED),
        // 111 (INV_CARD), 112 (CARD_NOT_PRESENT), 119 (NO_SCDAEMON)
        for code in [108u32, 109, 110, 111, 112, 119, (6u32 << 24) | 112] {
            assert!(
                matches!(classify_err(code, "err"), AssuanError::Unavailable(_)),
                "expected Unavailable for code {code}"
            );
        }
        // 118 (INV_ID) is NOT CardLocked or Unavailable
        assert!(matches!(
            classify_err((6u32 << 24) | 118, "err"),
            AssuanError::Remote { .. }
        ));
    }
}
