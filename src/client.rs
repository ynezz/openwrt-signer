use crate::crypto::{parse_strict_der_ecdsa, ADB_SIGN_V0_INPUT_LEN};
use crate::protocol::{
    read_frame_body_and_eof, read_frame_header, write_frame, MAX_APK_RESPONSE_LEN,
    MAX_GPG_RESPONSE_LEN,
};
use std::collections::BTreeMap;
use std::fmt;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub struct ClientError {
    pub code: String,
    pub message: String,
}

impl ClientError {
    fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl std::error::Error for ClientError {}

fn exchange(
    socket_path: &Path,
    headers: &[(&str, &str)],
    body: &[u8],
    max_resp_body: usize,
    timeout: Duration,
) -> Result<(BTreeMap<String, String>, Vec<u8>), ClientError> {
    let deadline = Instant::now() + timeout;
    let mut stream = UnixStream::connect(socket_path).map_err(|e| {
        ClientError::new(
            "connect_error",
            format!("failed to connect to {}: {e}", socket_path.display()),
        )
    })?;
    let write_res = write_frame(&mut stream, headers, body, deadline);
    // Signal end of request so server can verify zero trailing bytes immediately.
    let _ = stream.shutdown(Shutdown::Write);

    // Even if the server closed early after rejecting our header (e.g., overloaded/budget
    // exceeded before reading the body), still attempt to read its structured error response.
    let (resp_hdrs, resp_len) = match read_frame_header(&mut stream, deadline) {
        Ok(v) => v,
        Err(read_err) => {
            if let Err(w_err) = write_res {
                return Err(ClientError::new("io_error", w_err.to_string()));
            }
            return Err(ClientError::new("protocol_error", read_err.to_string()));
        }
    };
    if resp_hdrs.get("v").map(String::as_str) != Some("1") {
        return Err(ClientError::new("protocol_error", "response missing v=1"));
    }
    let ok = resp_hdrs.get("ok").map(String::as_str);
    if ok == Some("0") {
        if resp_len != 0 {
            return Err(ClientError::new(
                "protocol_error",
                format!("error response had non-zero body length {resp_len}"),
            ));
        }
        let code = resp_hdrs
            .get("code")
            .cloned()
            .unwrap_or_else(|| "backend_error".into());
        let msg = resp_hdrs
            .get("error")
            .cloned()
            .unwrap_or_else(|| "unknown error".into());
        return Err(ClientError::new(code, msg));
    }
    if ok != Some("1") {
        return Err(ClientError::new(
            "protocol_error",
            "response missing valid ok=0|1",
        ));
    }
    let resp_body = read_frame_body_and_eof(&mut stream, resp_len, max_resp_body, deadline)
        .map_err(|e| ClientError::new("protocol_error", e.to_string()))?;

    if let Err(w_err) = write_res {
        return Err(ClientError::new("io_error", w_err.to_string()));
    }

    Ok((resp_hdrs, resp_body))
}

pub fn sign_apk(
    socket_path: &Path,
    digest: &str,
    key_id: &str,
    payload: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, ClientError> {
    if digest != "sha512" {
        return Err(ClientError::new(
            "invalid_request",
            format!("unsupported digest '{digest}' (expected sha512)"),
        ));
    }
    if key_id.len() != 32
        || !key_id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ClientError::new(
            "invalid_request",
            format!("invalid apk key_id '{key_id}' (expected 32 lowercase hex chars)"),
        ));
    }
    if payload.len() != ADB_SIGN_V0_INPUT_LEN {
        return Err(ClientError::new(
            "invalid_payload",
            format!(
                "expected {ADB_SIGN_V0_INPUT_LEN} bytes on stdin, got {}",
                payload.len()
            ),
        ));
    }
    let (_hdrs, sig) = exchange(
        socket_path,
        &[
            ("v", "1"),
            ("op", "apk_sign"),
            ("digest", digest),
            ("key_id", key_id),
        ],
        payload,
        MAX_APK_RESPONSE_LEN,
        timeout,
    )?;
    if sig.is_empty() {
        return Err(ClientError::new(
            "protocol_error",
            "daemon returned empty signature",
        ));
    }
    parse_strict_der_ecdsa(&sig).map_err(|e| {
        ClientError::new(
            "protocol_error",
            format!("daemon returned invalid DER signature: {e}"),
        )
    })?;
    Ok(sig)
}

pub fn sign_gpg(
    socket_path: &Path,
    key_id: &str,
    comment: Option<&str>,
    payload: &[u8],
    timeout: Duration,
) -> Result<Vec<u8>, ClientError> {
    let mut hdrs: Vec<(&str, &str)> =
        vec![("v", "1"), ("op", "gpg_detach_sign"), ("key_id", key_id)];
    if let Some(c) = comment {
        if !c.is_empty() {
            hdrs.push(("comment", c));
        }
    }
    let (_resp_hdrs, armored) =
        exchange(socket_path, &hdrs, payload, MAX_GPG_RESPONSE_LEN, timeout)?;
    if !armored.starts_with(b"-----BEGIN PGP SIGNATURE-----") {
        return Err(ClientError::new(
            "protocol_error",
            "daemon returned non-armored GPG response",
        ));
    }
    Ok(armored)
}

pub fn status(
    socket_path: &Path,
    timeout: Duration,
) -> Result<BTreeMap<String, String>, ClientError> {
    let (hdrs, _body) = exchange(
        socket_path,
        &[("v", "1"), ("op", "status")],
        b"",
        0,
        timeout,
    )?;
    Ok(hdrs)
}
