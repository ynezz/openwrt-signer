use crate::crypto::{ADB_SIGN_V0_INPUT_LEN, decode_apk_key_id};
use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

pub const MAX_HEADER_LEN: usize = 4096;
pub const MAX_APK_RESPONSE_LEN: usize = 72;
pub const MAX_GPG_RESPONSE_LEN: usize = 65536;
pub const MAX_GPG_COMMENT_LEN: usize = 256;
pub const APK_DIGEST_NAME: &str = "sha512";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    ApkSign,
    GpgDetachSign,
    Status,
}

impl Op {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "apk_sign" => Some(Op::ApkSign),
            "gpg_detach_sign" => Some(Op::GpgDetachSign),
            "status" => Some(Op::Status),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Op::ApkSign => "apk_sign",
            Op::GpgDetachSign => "gpg_detach_sign",
            Op::Status => "status",
        }
    }

    pub fn allowed_headers(self) -> &'static [&'static str] {
        match self {
            Op::ApkSign => &["v", "op", "digest", "key_id"],
            Op::GpgDetachSign => &["v", "op", "key_id", "comment"],
            Op::Status => &["v", "op"],
        }
    }

    pub fn max_body_len(self, max_gpg_payload_bytes: usize) -> usize {
        match self {
            Op::ApkSign => ADB_SIGN_V0_INPUT_LEN,
            Op::GpgDetachSign => max_gpg_payload_bytes,
            Op::Status => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedRequest {
    ApkSign {
        key_id: [u8; 16],
        key_id_hex: String,
    },
    GpgDetachSign {
        key_id: String,
        comment: Option<String>,
    },
    Status,
}

impl ParsedRequest {
    pub fn op(&self) -> Op {
        match self {
            ParsedRequest::ApkSign { .. } => Op::ApkSign,
            ParsedRequest::GpgDetachSign { .. } => Op::GpgDetachSign,
            ParsedRequest::Status => Op::Status,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    CardLocked,
    BackendUnavailable,
    BackendTimeout,
    Overloaded,
    UnknownKey,
    InvalidPayload,
    InvalidRequest,
    BackendError,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::CardLocked => "card_locked",
            ErrorCode::BackendUnavailable => "backend_unavailable",
            ErrorCode::BackendTimeout => "backend_timeout",
            ErrorCode::Overloaded => "overloaded",
            ErrorCode::UnknownKey => "unknown_key",
            ErrorCode::InvalidPayload => "invalid_payload",
            ErrorCode::InvalidRequest => "invalid_request",
            ErrorCode::BackendError => "backend_error",
        }
    }

    /// Fixed client-safe error message that never leaks host paths, card serials, or gpg stderr.
    pub fn client_message(self) -> &'static str {
        match self {
            ErrorCode::CardLocked => "signing hardware is locked",
            ErrorCode::BackendUnavailable => "signing backend is unavailable",
            ErrorCode::BackendTimeout => "signing backend timed out",
            ErrorCode::Overloaded => "signing daemon is overloaded",
            ErrorCode::UnknownKey => "unknown signing key",
            ErrorCode::InvalidPayload => "invalid signing payload",
            ErrorCode::InvalidRequest => "invalid signing request",
            ErrorCode::BackendError => "signing backend error",
        }
    }
}

#[derive(Debug)]
pub enum ProtoError {
    Io(io::Error),
    Timeout,
    InvalidFrame(String),
    BodyTooLarge { len: usize, max: usize },
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtoError::Io(e) => write!(f, "I/O error: {e}"),
            ProtoError::Timeout => write!(f, "request deadline exceeded"),
            ProtoError::InvalidFrame(m) => write!(f, "invalid frame: {m}"),
            ProtoError::BodyTooLarge { len, max } => {
                write!(f, "body length {len} exceeds maximum {max}")
            }
        }
    }
}

impl std::error::Error for ProtoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ProtoError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for ProtoError {
    fn from(e: io::Error) -> Self {
        if matches!(
            e.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ) {
            ProtoError::Timeout
        } else {
            ProtoError::Io(e)
        }
    }
}

pub fn remaining_or_timeout(deadline: Instant) -> Result<Duration, ProtoError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(ProtoError::Timeout);
    }
    Ok(deadline.duration_since(now))
}

pub fn set_stream_read_deadline(stream: &UnixStream, deadline: Instant) -> Result<(), ProtoError> {
    let rem = remaining_or_timeout(deadline)?;
    stream.set_read_timeout(Some(rem))?;
    Ok(())
}

pub fn set_stream_write_deadline(stream: &UnixStream, deadline: Instant) -> Result<(), ProtoError> {
    let rem = remaining_or_timeout(deadline)?;
    stream.set_write_timeout(Some(rem))?;
    Ok(())
}

pub fn is_valid_key(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

pub fn is_printable_ascii(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

pub fn is_valid_gpg_key_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'!'))
}

pub fn sanitize_error_line(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(256));
    for b in s.bytes() {
        if out.len() >= 256 {
            break;
        }
        if (0x20..=0x7e).contains(&b) {
            out.push(b as char);
        } else {
            out.push(' ');
        }
    }
    if out.is_empty() {
        "error".to_string()
    } else {
        out
    }
}

/// Strictly parse ASCII `key=value\n` header block.
/// - Must end with `\n`
/// - Rejects non-ASCII, NUL, CR, control chars, empty lines, missing `=`, duplicate keys
pub fn parse_headers(raw: &[u8]) -> Result<BTreeMap<String, String>, ProtoError> {
    if raw.is_empty() || raw.len() > MAX_HEADER_LEN {
        return Err(ProtoError::InvalidFrame(
            "header length out of range".into(),
        ));
    }
    if raw.last() != Some(&b'\n') {
        return Err(ProtoError::InvalidFrame(
            "header block missing mandatory trailing newline".into(),
        ));
    }

    let mut map = BTreeMap::new();
    // Split on '\n' excluding the final newline
    for line_bytes in raw[..raw.len() - 1].split(|&b| b == b'\n') {
        if line_bytes.is_empty() {
            return Err(ProtoError::InvalidFrame("empty header line".into()));
        }
        if !line_bytes.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
            return Err(ProtoError::InvalidFrame(
                "non-printable or non-ASCII byte in header".into(),
            ));
        }
        let line = std::str::from_utf8(line_bytes)
            .map_err(|_| ProtoError::InvalidFrame("invalid UTF-8 in header".into()))?;
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| ProtoError::InvalidFrame("header line missing '='".into()))?;
        if !is_valid_key(k) {
            return Err(ProtoError::InvalidFrame(format!(
                "invalid header key '{k}'"
            )));
        }
        if map.insert(k.to_string(), v.to_string()).is_some() {
            return Err(ProtoError::InvalidFrame(format!(
                "duplicate header key '{k}'"
            )));
        }
    }
    Ok(map)
}

pub fn encode_headers(pairs: &[(&str, &str)]) -> Result<Vec<u8>, ProtoError> {
    let mut out = Vec::new();
    for &(k, v) in pairs {
        if !is_valid_key(k) {
            return Err(ProtoError::InvalidFrame(format!("invalid key '{k}'")));
        }
        if !is_printable_ascii(v) {
            return Err(ProtoError::InvalidFrame(format!(
                "non-printable value for key '{k}'"
            )));
        }
        out.extend_from_slice(k.as_bytes());
        out.push(b'=');
        out.extend_from_slice(v.as_bytes());
        out.push(b'\n');
    }
    if out.is_empty() || out.len() > MAX_HEADER_LEN {
        return Err(ProtoError::InvalidFrame(
            "encoded header size out of range".into(),
        ));
    }
    Ok(out)
}

fn read_exact_deadline(
    stream: &mut UnixStream,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<(), ProtoError> {
    let mut offset = 0;
    while offset < buf.len() {
        set_stream_read_deadline(stream, deadline)?;
        match stream.read(&mut buf[offset..]) {
            Ok(0) => {
                return Err(ProtoError::InvalidFrame(
                    "truncated frame (unexpected EOF)".into(),
                ));
            }
            Ok(n) => offset += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ProtoError::from(e)),
        }
    }
    Ok(())
}

fn write_all_deadline(
    stream: &mut UnixStream,
    buf: &[u8],
    deadline: Instant,
) -> Result<(), ProtoError> {
    let mut offset = 0;
    while offset < buf.len() {
        set_stream_write_deadline(stream, deadline)?;
        match stream.write(&buf[offset..]) {
            Ok(0) => {
                return Err(ProtoError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "write returned 0 bytes",
                )));
            }
            Ok(n) => offset += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ProtoError::from(e)),
        }
    }
    Ok(())
}

/// Read header block and declared body length (WITHOUT reading body yet so the caller can validate
/// headers and reserve memory budget before allocating the body).
pub fn read_frame_header(
    stream: &mut UnixStream,
    deadline: Instant,
) -> Result<(BTreeMap<String, String>, usize), ProtoError> {
    let mut hlen_buf = [0u8; 4];
    read_exact_deadline(stream, &mut hlen_buf, deadline)?;
    let hlen = u32::from_be_bytes(hlen_buf) as usize;
    if hlen == 0 || hlen > MAX_HEADER_LEN {
        return Err(ProtoError::InvalidFrame(format!(
            "header_len {hlen} out of range 1..={MAX_HEADER_LEN}"
        )));
    }
    let mut hbuf = vec![0u8; hlen];
    read_exact_deadline(stream, &mut hbuf, deadline)?;
    let headers = parse_headers(&hbuf)?;

    let mut blen_buf = [0u8; 4];
    read_exact_deadline(stream, &mut blen_buf, deadline)?;
    let blen = u32::from_be_bytes(blen_buf) as usize;
    Ok((headers, blen))
}

/// Read exact `body_len` bytes AND verify EOF (zero trailing bytes) on the stream.
pub fn read_frame_body_and_eof(
    stream: &mut UnixStream,
    body_len: usize,
    max_body_len: usize,
    deadline: Instant,
) -> Result<Vec<u8>, ProtoError> {
    if body_len > max_body_len {
        return Err(ProtoError::BodyTooLarge {
            len: body_len,
            max: max_body_len,
        });
    }
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        read_exact_deadline(stream, &mut body, deadline)?;
    }
    // Verify client closed its write half cleanly with zero trailing data.
    let mut extra = [0u8; 1];
    loop {
        set_stream_read_deadline(stream, deadline)?;
        match stream.read(&mut extra) {
            Ok(0) => break,
            Ok(_) => {
                return Err(ProtoError::InvalidFrame(
                    "unexpected trailing bytes after frame body".into(),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ProtoError::from(e)),
        }
    }
    Ok(body)
}

pub fn write_frame(
    stream: &mut UnixStream,
    headers: &[(&str, &str)],
    body: &[u8],
    deadline: Instant,
) -> Result<(), ProtoError> {
    let hbytes = encode_headers(headers)?;
    let hlen = u32::try_from(hbytes.len())
        .map_err(|_| ProtoError::InvalidFrame("header too large".into()))?;
    let blen =
        u32::try_from(body.len()).map_err(|_| ProtoError::InvalidFrame("body too large".into()))?;

    write_all_deadline(stream, &hlen.to_be_bytes(), deadline)?;
    write_all_deadline(stream, &hbytes, deadline)?;
    write_all_deadline(stream, &blen.to_be_bytes(), deadline)?;
    if !body.is_empty() {
        write_all_deadline(stream, body, deadline)?;
    }
    Ok(())
}

/// Validate operation-specific header allowlist and required keys into a typed request.
pub fn validate_request_headers(
    headers: &BTreeMap<String, String>,
) -> Result<ParsedRequest, ProtoError> {
    match headers.get("v").map(String::as_str) {
        Some("1") => {}
        _ => {
            return Err(ProtoError::InvalidFrame(
                "missing or unsupported v=1".into(),
            ));
        }
    }
    let op_str = headers
        .get("op")
        .map(String::as_str)
        .ok_or_else(|| ProtoError::InvalidFrame("missing op".into()))?;
    let op = Op::parse(op_str)
        .ok_or_else(|| ProtoError::InvalidFrame(format!("unknown op '{op_str}'")))?;

    let allowed = op.allowed_headers();
    for key in headers.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ProtoError::InvalidFrame(format!(
                "unexpected header '{key}' for op '{}'",
                op.as_str()
            )));
        }
    }

    match op {
        Op::ApkSign => {
            if headers.get("digest").map(String::as_str) != Some(APK_DIGEST_NAME) {
                return Err(ProtoError::InvalidFrame(format!(
                    "apk_sign requires digest={APK_DIGEST_NAME}"
                )));
            }
            let kid_str = headers
                .get("key_id")
                .ok_or_else(|| ProtoError::InvalidFrame("apk_sign requires key_id".into()))?;
            let key_id = decode_apk_key_id(kid_str)
                .map_err(|e| ProtoError::InvalidFrame(format!("apk_sign {e}")))?;
            Ok(ParsedRequest::ApkSign {
                key_id,
                key_id_hex: kid_str.clone(),
            })
        }
        Op::GpgDetachSign => {
            let kid = headers.get("key_id").ok_or_else(|| {
                ProtoError::InvalidFrame("gpg_detach_sign requires key_id".into())
            })?;
            if !is_valid_gpg_key_id(kid) {
                return Err(ProtoError::InvalidFrame(
                    "invalid gpg_detach_sign key_id".into(),
                ));
            }
            let comment = if let Some(c) = headers.get("comment") {
                if c.is_empty() || c.len() > MAX_GPG_COMMENT_LEN || !is_printable_ascii(c) {
                    return Err(ProtoError::InvalidFrame(
                        "invalid gpg_detach_sign comment".into(),
                    ));
                }
                Some(c.clone())
            } else {
                None
            };
            Ok(ParsedRequest::GpgDetachSign {
                key_id: kid.clone(),
                comment,
            })
        }
        Op::Status => Ok(ParsedRequest::Status),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Shutdown;

    #[test]
    fn header_parser_enforces_strict_rules() {
        let ok = parse_headers(b"v=1\nop=status\n").unwrap();
        assert_eq!(ok.get("v").map(String::as_str), Some("1"));
        assert_eq!(ok.get("op").map(String::as_str), Some("status"));

        // Missing trailing newline
        assert!(parse_headers(b"v=1\nop=status").is_err());
        // CR rejected
        assert!(parse_headers(b"v=1\r\nop=status\n").is_err());
        // NUL rejected
        assert!(parse_headers(b"v=1\nop=sta\0tus\n").is_err());
        // Duplicate key rejected
        assert!(parse_headers(b"v=1\nv=1\nop=status\n").is_err());
        // Empty line rejected
        assert!(parse_headers(b"v=1\n\nop=status\n").is_err());
        // Unknown key rejected by op allowlist
        let bad_op = parse_headers(b"v=1\nop=status\nkey_id=abc\n").unwrap();
        assert!(validate_request_headers(&bad_op).is_err());
        // Uppercase hex rejected for apk_sign
        let bad_apk = parse_headers(
            b"v=1\nop=apk_sign\ndigest=sha512\nkey_id=04FC989A44449CE3C32EDD61BFC5DDD0\n",
        )
        .unwrap();
        assert!(validate_request_headers(&bad_apk).is_err());
        // GPG alias with 0x and uppercase hex accepted for gpg_detach_sign
        let ok_gpg = parse_headers(
            b"v=1\nop=gpg_detach_sign\nkey_id=0x1D53D1877742E911\ncomment=OpenWrt Build System (Nitrokey3) 0x1D53D1877742E911 signature\n",
        )
        .unwrap();
        assert_eq!(
            validate_request_headers(&ok_gpg).unwrap().op(),
            Op::GpgDetachSign
        );
    }

    #[test]
    fn frame_roundtrip_and_trailing_byte_rejection() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        write_frame(&mut a, &[("v", "1"), ("op", "status")], b"", deadline).unwrap();
        a.shutdown(Shutdown::Write).unwrap();

        let (hdrs, blen) = read_frame_header(&mut b, deadline).unwrap();
        assert_eq!(blen, 0);
        assert_eq!(
            validate_request_headers(&hdrs).unwrap(),
            ParsedRequest::Status
        );
        let body = read_frame_body_and_eof(&mut b, blen, 0, deadline).unwrap();
        assert!(body.is_empty());

        // Trailing byte after body must be rejected
        let (mut c, mut d) = UnixStream::pair().unwrap();
        write_frame(&mut c, &[("v", "1"), ("op", "status")], b"", deadline).unwrap();
        c.write_all(b"X").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let (_hdrs, blen) = read_frame_header(&mut d, deadline).unwrap();
        assert!(read_frame_body_and_eof(&mut d, blen, 0, deadline).is_err());

        // ProtoError::Io preserves underlying io::Error as Error::source()
        let io_err = ProtoError::Io(io::Error::new(io::ErrorKind::BrokenPipe, "pipe"));
        assert!(std::error::Error::source(&io_err).is_some());
        assert!(std::error::Error::source(&ProtoError::Timeout).is_none());
    }
}
