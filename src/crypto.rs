use p256::SecretKey;
use p256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey};
use sha2::{Digest, Sha512};
use std::fmt;

/// ADB schema magic for `packages.adb` index (`"indx"`).
pub const ADB_SCHEMA_INDEX: u32 = 0x7864_6e69;
/// ADB schema magic for `.apk` package (`"pckg"`).
pub const ADB_SCHEMA_PACKAGE: u32 = 0x676b_6370;
/// ADB schema magic for installed database (`"idb\0"`).
pub const ADB_SCHEMA_INSTALLED_DB: u32 = 0x0062_6469;

/// `APK_DIGEST_SHA512` from `apk-tools` `src/apk_crypto.h`.
pub const APK_DIGEST_SHA512: u8 = 0x04;

/// Exact byte length of `adb_sign_v0` signing input from `apk --sign-cmd`.
pub const ADB_SIGN_V0_INPUT_LEN: usize = 86;

/// Maximum valid minimal RFC 3279 §2.2.3 ASN.1 DER length for NIST P-256 ECDSA.
pub const MAX_P256_DER_SIG_LEN: usize = 72;

/// NIST P-256 curve order `n` (big-endian, 32 bytes).
const P256_ORDER_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    InvalidPem(String),
    InvalidPayload(String),
    InvalidSexp(String),
    InvalidSignature(String),
    VerificationFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::InvalidPem(m) => write!(f, "invalid PEM: {m}"),
            CryptoError::InvalidPayload(m) => write!(f, "invalid payload: {m}"),
            CryptoError::InvalidSexp(m) => write!(f, "invalid S-expression: {m}"),
            CryptoError::InvalidSignature(m) => write!(f, "invalid signature: {m}"),
            CryptoError::VerificationFailed => write!(f, "signature self-verification failed"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Compute `apk-tools 3.0.5` 16-byte `adb_sign_v0.id` from a NIST P-256 SPKI PEM public key.
///
/// Both OpenSSL (`i2d_PublicKey`) and mbedTLS (`mbedtls_pk_write_pubkey`) serialize a P-256
/// public key as the raw 65-byte uncompressed EC point (`04 || X || Y`) and hash it with
/// SHA-512, taking the leading 16 bytes.
pub fn apk_key_id_from_pubkey_pem(pem: &str) -> Result<([u8; 16], VerifyingKey), CryptoError> {
    let vk = VerifyingKey::from_public_key_pem(pem)
        .map_err(|e| CryptoError::InvalidPem(e.to_string()))?;
    let id = apk_key_id_from_verifying_key(&vk)?;
    Ok((id, vk))
}

pub fn apk_key_id_from_verifying_key(vk: &VerifyingKey) -> Result<[u8; 16], CryptoError> {
    let pt = vk.to_sec1_point(false);
    let raw = pt.as_bytes();
    if raw.len() != 65 || raw[0] != 0x04 {
        return Err(CryptoError::InvalidPem(
            "expected 65-byte uncompressed P-256 point".into(),
        ));
    }
    let digest = Sha512::digest(raw);
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    Ok(id)
}

/// Parse either PKCS#8 (`BEGIN PRIVATE KEY`) or SEC1 (`BEGIN EC PRIVATE KEY`) NIST P-256 PEM.
pub fn parse_p256_private_key_pem(
    pem: &str,
) -> Result<(SigningKey, VerifyingKey, [u8; 16]), CryptoError> {
    let sk = if let Ok(sk) = SigningKey::from_pkcs8_pem(pem) {
        sk
    } else {
        let secret = SecretKey::from_sec1_pem(pem)
            .map_err(|e| CryptoError::InvalidPem(format!("neither PKCS#8 nor SEC1 P-256: {e}")))?;
        SigningKey::from(secret)
    };
    let vk = *sk.verifying_key();
    let id = apk_key_id_from_verifying_key(&vk)?;
    Ok((sk, vk, id))
}

/// Parse schema name or 0x-prefixed hex value into u32 magic.
pub fn parse_schema(spec: &str) -> Result<u32, CryptoError> {
    match spec {
        "indx" => Ok(ADB_SCHEMA_INDEX),
        "pckg" => Ok(ADB_SCHEMA_PACKAGE),
        "idb" => Ok(ADB_SCHEMA_INSTALLED_DB),
        s if s.starts_with("0x") || s.starts_with("0X") => u32::from_str_radix(&s[2..], 16)
            .map_err(|_| CryptoError::InvalidPayload(format!("invalid schema hex: {spec}"))),
        _ => Err(CryptoError::InvalidPayload(format!(
            "unknown ADB schema: {spec}"
        ))),
    }
}

/// Validate the exact 86-byte `adb_sign_v0` signing input against policy.
///
/// Layout:
/// - `[0..4]`: `u32` little-endian `schema`
/// - `[4]`: `sign_ver` (`0`)
/// - `[5]`: `hash_alg` (`0x04` = `APK_DIGEST_SHA512`)
/// - `[6..22]`: 16-byte `id` (must match requested `expected_key_id`)
/// - `[22..86]`: 64-byte SHA-512 digest of `db->adb`
pub fn validate_apk_payload(
    body: &[u8],
    expected_key_id: &[u8; 16],
    allowed_schemas: &[u32],
) -> Result<u32, CryptoError> {
    if body.len() != ADB_SIGN_V0_INPUT_LEN {
        return Err(CryptoError::InvalidPayload(format!(
            "expected {} bytes, got {}",
            ADB_SIGN_V0_INPUT_LEN,
            body.len()
        )));
    }
    let schema = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    if !allowed_schemas.contains(&schema) {
        return Err(CryptoError::InvalidPayload(format!(
            "ADB schema 0x{schema:08x} is not allowlisted for this key"
        )));
    }
    let sign_ver = body[4];
    if sign_ver != 0 {
        return Err(CryptoError::InvalidPayload(format!(
            "unsupported adb sign_ver {sign_ver}"
        )));
    }
    let hash_alg = body[5];
    if hash_alg != APK_DIGEST_SHA512 {
        return Err(CryptoError::InvalidPayload(format!(
            "unsupported adb hash_alg 0x{hash_alg:02x} (expected SHA-512 0x04)"
        )));
    }
    if &body[6..22] != expected_key_id {
        return Err(CryptoError::InvalidPayload(
            "embedded adb_sign_v0.id does not match requested key_id".into(),
        ));
    }
    Ok(schema)
}

/// Compute SHA-512 over `payload` and return the leftmost 32 bytes (FIPS 186-4 truncation for P-256).
pub fn sha512_truncated_32(payload: &[u8]) -> [u8; 32] {
    let digest = Sha512::digest(payload);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

/// Sign an APK signing payload locally with a software NIST P-256 private key (RFC 6979) and
/// return a minimal RFC 3279 §2.2.3 ASN.1 DER signature.
pub fn sign_local_p256_sha512_der(sk: &SigningKey, payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let prehash = sha512_truncated_32(payload);
    let sig: Signature = sk
        .sign_prehash(&prehash)
        .map_err(|e| CryptoError::InvalidSignature(e.to_string()))?;
    let bytes = sig.to_bytes();
    encode_minimal_der_ecdsa(&bytes[..32], &bytes[32..64])
}

/// Parse libgcrypt canonical S-expression `(sig-val(ecdsa(r<len>:<bytes>)(s<len>:<bytes>)))`.
pub fn parse_gcrypt_ecdsa_sexp(input: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    struct Cursor<'a> {
        buf: &'a [u8],
        pos: usize,
    }
    impl<'a> Cursor<'a> {
        fn skip_ws(&mut self) {
            while self.pos < self.buf.len() && self.buf[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
        }
        fn expect_byte(&mut self, b: u8) -> Result<(), CryptoError> {
            self.skip_ws();
            if self.pos < self.buf.len() && self.buf[self.pos] == b {
                self.pos += 1;
                Ok(())
            } else {
                Err(CryptoError::InvalidSexp(format!(
                    "expected '{}' at offset {}",
                    b as char, self.pos
                )))
            }
        }
        fn read_atom(&mut self) -> Result<&'a [u8], CryptoError> {
            self.skip_ws();
            let start = self.pos;
            while self.pos < self.buf.len() && self.buf[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == start || self.pos >= self.buf.len() || self.buf[self.pos] != b':' {
                return Err(CryptoError::InvalidSexp(format!(
                    "expected canonical length-prefixed atom at offset {start}"
                )));
            }
            let len_str = std::str::from_utf8(&self.buf[start..self.pos])
                .map_err(|_| CryptoError::InvalidSexp("non-UTF8 length".into()))?;
            let len: usize = len_str
                .parse()
                .map_err(|_| CryptoError::InvalidSexp("invalid atom length".into()))?;
            self.pos += 1; // skip ':'
            if len > 256 || self.buf.len().saturating_sub(self.pos) < len {
                return Err(CryptoError::InvalidSexp(
                    "atom length exceeds input bounds".into(),
                ));
            }
            let atom = &self.buf[self.pos..self.pos + len];
            self.pos += len;
            Ok(atom)
        }
    }

    let mut cur = Cursor { buf: input, pos: 0 };
    cur.expect_byte(b'(')?;
    if cur.read_atom()? != b"sig-val" {
        return Err(CryptoError::InvalidSexp("missing sig-val".into()));
    }
    cur.expect_byte(b'(')?;
    if cur.read_atom()? != b"ecdsa" {
        return Err(CryptoError::InvalidSexp("missing ecdsa".into()));
    }
    let mut r_val: Option<Vec<u8>> = None;
    let mut s_val: Option<Vec<u8>> = None;
    for _ in 0..2 {
        cur.expect_byte(b'(')?;
        let label = cur.read_atom()?;
        let val = cur.read_atom()?.to_vec();
        cur.expect_byte(b')')?;
        match label {
            b"r" if r_val.is_none() => r_val = Some(val),
            b"s" if s_val.is_none() => s_val = Some(val),
            _ => {
                return Err(CryptoError::InvalidSexp(
                    "unexpected or duplicate scalar label".into(),
                ));
            }
        }
    }
    cur.expect_byte(b')')?;
    cur.expect_byte(b')')?;
    cur.skip_ws();
    if cur.pos != cur.buf.len() {
        return Err(CryptoError::InvalidSexp(
            "trailing bytes after S-expression".into(),
        ));
    }
    match (r_val, s_val) {
        (Some(r), Some(s)) => Ok((r, s)),
        _ => Err(CryptoError::InvalidSexp("missing r or s".into())),
    }
}

/// Normalize an unsigned big-endian P-256 scalar, checking `1 <= scalar < n`, and return its
/// stripped minimal big-endian bytes (1..=32 bytes).
fn normalize_p256_scalar(raw: &[u8]) -> Result<&[u8], CryptoError> {
    let first_nz = raw.iter().position(|&b| b != 0);
    let trimmed = match first_nz {
        Some(idx) => &raw[idx..],
        None => return Err(CryptoError::InvalidSignature("ECDSA scalar is zero".into())),
    };
    if trimmed.len() > 32 {
        return Err(CryptoError::InvalidSignature(format!(
            "ECDSA scalar exceeds 32 bytes ({})",
            trimmed.len()
        )));
    }
    let mut padded = [0u8; 32];
    padded[32 - trimmed.len()..].copy_from_slice(trimmed);
    if padded >= P256_ORDER_N {
        return Err(CryptoError::InvalidSignature(
            "ECDSA scalar >= P-256 curve order n".into(),
        ));
    }
    Ok(trimmed)
}

fn push_der_integer(out: &mut Vec<u8>, trimmed: &[u8]) {
    out.push(0x02); // INTEGER
    let needs_pad = (trimmed[0] & 0x80) != 0;
    let len = trimmed.len() + usize::from(needs_pad);
    out.push(len as u8);
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
}

/// Encode `(r, s)` into a minimal RFC 3279 §2.2.3 ASN.1 DER `Ecdsa-Sig-Value` (`<= 72` bytes).
pub fn encode_minimal_der_ecdsa(r: &[u8], s: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let r_min = normalize_p256_scalar(r)?;
    let s_min = normalize_p256_scalar(s)?;

    let mut body = Vec::with_capacity(70);
    push_der_integer(&mut body, r_min);
    push_der_integer(&mut body, s_min);

    let mut der = Vec::with_capacity(2 + body.len());
    der.push(0x30); // SEQUENCE
    der.push(body.len() as u8);
    der.extend_from_slice(&body);

    debug_assert!(der.len() <= MAX_P256_DER_SIG_LEN);
    Ok(der)
}

/// Strictly parse minimal RFC 3279 §2.2.3 ASN.1 DER P-256 signature into fixed 64-byte `(r || s)`.
pub fn parse_strict_der_ecdsa(der: &[u8]) -> Result<[u8; 64], CryptoError> {
    if der.len() < 8 || der.len() > MAX_P256_DER_SIG_LEN {
        return Err(CryptoError::InvalidSignature(format!(
            "DER length {} out of valid P-256 bounds",
            der.len()
        )));
    }
    if der[0] != 0x30 {
        return Err(CryptoError::InvalidSignature(
            "DER missing SEQUENCE tag".into(),
        ));
    }
    let seq_len = der[1] as usize;
    if seq_len >= 0x80 || 2 + seq_len != der.len() {
        return Err(CryptoError::InvalidSignature(
            "invalid DER SEQUENCE length".into(),
        ));
    }

    fn read_der_int<'a>(slice: &'a [u8], pos: &mut usize) -> Result<&'a [u8], CryptoError> {
        if *pos + 2 > slice.len() || slice[*pos] != 0x02 {
            return Err(CryptoError::InvalidSignature(
                "DER missing INTEGER tag".into(),
            ));
        }
        let len = slice[*pos + 1] as usize;
        *pos += 2;
        if len == 0 || len >= 0x80 || *pos + len > slice.len() {
            return Err(CryptoError::InvalidSignature(
                "invalid DER INTEGER length".into(),
            ));
        }
        let bytes = &slice[*pos..*pos + len];
        *pos += len;

        // Enforce minimal signed ASN.1 DER encoding:
        // - MSB must be 0 (positive integer)
        // - Leading 0x00 is permitted ONLY if followed by a byte with MSB set (>= 0x80)
        if (bytes[0] & 0x80) != 0 {
            return Err(CryptoError::InvalidSignature("negative DER INTEGER".into()));
        }
        if bytes[0] == 0x00 {
            if bytes.len() == 1 || (bytes[1] & 0x80) == 0 {
                return Err(CryptoError::InvalidSignature(
                    "non-minimal DER INTEGER leading zero".into(),
                ));
            }
            Ok(&bytes[1..])
        } else {
            Ok(bytes)
        }
    }

    let mut pos = 2;
    let r_raw = read_der_int(der, &mut pos)?;
    let s_raw = read_der_int(der, &mut pos)?;
    if pos != der.len() {
        return Err(CryptoError::InvalidSignature(
            "trailing bytes inside DER SEQUENCE".into(),
        ));
    }

    let r_min = normalize_p256_scalar(r_raw)?;
    let s_min = normalize_p256_scalar(s_raw)?;

    let mut rs = [0u8; 64];
    rs[32 - r_min.len()..32].copy_from_slice(r_min);
    rs[64 - s_min.len()..64].copy_from_slice(s_min);
    Ok(rs)
}

/// Mandatory host-side verification: validate minimal DER encoding + scalar ranges AND verify
/// P-256 ECDSA signature over `SHA-512(payload)[..32]`.
pub fn verify_der_p256_sha512(
    vk: &VerifyingKey,
    payload: &[u8],
    der_sig: &[u8],
) -> Result<(), CryptoError> {
    let rs = parse_strict_der_ecdsa(der_sig)?;
    let sig = Signature::from_slice(&rs).map_err(|_| CryptoError::VerificationFailed)?;
    let prehash = sha512_truncated_32(payload);
    vk.verify_prehash(&prehash, &sig)
        .map_err(|_| CryptoError::VerificationFailed)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode_lower(s: &str) -> Result<Vec<u8>, CryptoError> {
    if (s.len() & 1) != 0 {
        return Err(CryptoError::InvalidPayload("odd hex length".into()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            _ => {
                return Err(CryptoError::InvalidPayload(
                    "non-lowercase-hex character".into(),
                ));
            }
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            _ => {
                return Err(CryptoError::InvalidPayload(
                    "non-lowercase-hex character".into(),
                ));
            }
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub fn decode_apk_key_id(s: &str) -> Result<[u8; 16], CryptoError> {
    if s.len() != 32 {
        return Err(CryptoError::InvalidPayload(
            "apk key_id must be 32 lowercase hex chars".into(),
        ));
    }
    let bytes = hex_decode_lower(s)?;
    let mut id = [0u8; 16];
    id.copy_from_slice(&bytes);
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPARE_NK3_AUT_PEM: &str = "\
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEuccJ3YnTh3LmXTyVckGclTSospvw
vyzx2BaeqlUrXIuINbEYIIFoTYoZA8QlDAHrenaMuLP5xljdT09wEseYvQ==
-----END PUBLIC KEY-----
";

    #[test]
    fn spare_nk3_apk_key_id_matches_verified_vector() {
        let (id, _vk) = apk_key_id_from_pubkey_pem(SPARE_NK3_AUT_PEM).unwrap();
        assert_eq!(hex_encode(&id), "04fc989a44449ce3c32edd61bfc5ddd0");
    }

    #[test]
    fn der_encoding_handles_short_integers_and_sign_bit_padding() {
        // Deliberately short r (leading zero bytes stripped -> 29 bytes, MSB 0x05 -> no pad)
        // and s with MSB >= 0x80 (32 bytes -> needs 0x00 pad, 33 bytes)
        let mut r = vec![0x00, 0x00, 0x00, 0x05];
        r.extend_from_slice(&[0x11; 28]);
        let mut s = vec![0x80];
        s.extend_from_slice(&[0x22; 31]);

        let der = encode_minimal_der_ecdsa(&r, &s).unwrap();
        assert_eq!(der.len(), 2 + (2 + 29) + (2 + 33)); // 68 bytes (< 70!)
        assert!(der.len() <= MAX_P256_DER_SIG_LEN);

        let rs = parse_strict_der_ecdsa(&der).unwrap();
        assert_eq!(&rs[..32], &r[..]);
        assert_eq!(&rs[32..64], &s[..]);
    }

    #[test]
    fn der_rejects_zero_out_of_range_and_non_minimal() {
        // Zero r
        assert!(encode_minimal_der_ecdsa(&[0u8; 32], &[1u8; 32]).is_err());
        // r == n
        assert!(encode_minimal_der_ecdsa(&P256_ORDER_N, &[1u8; 32]).is_err());
        // Non-minimal leading zero when MSB < 0x80
        let bad = vec![0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01];
        assert!(parse_strict_der_ecdsa(&bad).is_err());
        // Negative integer (MSB set without 0x00 prefix)
        let neg = vec![0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01];
        assert!(parse_strict_der_ecdsa(&neg).is_err());
        // Trailing garbage
        let mut valid = encode_minimal_der_ecdsa(&[0x01], &[0x02]).unwrap();
        valid.push(0x00);
        assert!(parse_strict_der_ecdsa(&valid).is_err());
    }

    #[test]
    fn parse_gcrypt_sexp_and_verify_high_s_support() {
        let mut r = vec![0x00u8; 32];
        r[31] = 0x42;
        let mut s = vec![0x00u8; 32];
        s[0] = 0x99;
        s[31] = 0x07;
        let mut sexp = Vec::new();
        sexp.extend_from_slice(b"(7:sig-val(5:ecdsa(1:r32:");
        sexp.extend_from_slice(&r);
        sexp.extend_from_slice(b")(1:s32:");
        sexp.extend_from_slice(&s);
        sexp.extend_from_slice(b")))");

        let (pr, ps) = parse_gcrypt_ecdsa_sexp(&sexp).unwrap();
        assert_eq!(pr, r);
        assert_eq!(ps, s);
        let der = encode_minimal_der_ecdsa(&pr, &ps).unwrap();
        assert_eq!(der.len(), 2 + (2 + 1) + (2 + 33)); // 40 bytes valid short DER!
        let rs = parse_strict_der_ecdsa(&der).unwrap();
        assert_eq!(rs[31], 0x42);
        assert_eq!(rs[32], 0x99);
    }

    #[test]
    fn apk_payload_validation_enforces_all_fields() {
        let key_id = decode_apk_key_id("04fc989a44449ce3c32edd61bfc5ddd0").unwrap();
        let mut payload = vec![0u8; 86];
        payload[0..4].copy_from_slice(&ADB_SCHEMA_INDEX.to_le_bytes());
        payload[4] = 0;
        payload[5] = APK_DIGEST_SHA512;
        payload[6..22].copy_from_slice(&key_id);
        payload[22..86].fill(0xab);

        assert_eq!(
            validate_apk_payload(&payload, &key_id, &[ADB_SCHEMA_INDEX]).unwrap(),
            ADB_SCHEMA_INDEX
        );

        // Wrong length
        assert!(validate_apk_payload(&payload[..85], &key_id, &[ADB_SCHEMA_INDEX]).is_err());

        // Wrong schema (`pckg` rejected when only `indx` allowed)
        let mut bad = payload.clone();
        bad[0..4].copy_from_slice(&ADB_SCHEMA_PACKAGE.to_le_bytes());
        assert!(validate_apk_payload(&bad, &key_id, &[ADB_SCHEMA_INDEX]).is_err());

        // Wrong sign_ver
        let mut bad = payload.clone();
        bad[4] = 1;
        assert!(validate_apk_payload(&bad, &key_id, &[ADB_SCHEMA_INDEX]).is_err());

        // Wrong hash_alg
        let mut bad = payload.clone();
        bad[5] = 0x03; // SHA256
        assert!(validate_apk_payload(&bad, &key_id, &[ADB_SCHEMA_INDEX]).is_err());

        // Mismatched embedded key_id
        let mut bad = payload.clone();
        bad[6] ^= 0xff;
        assert!(validate_apk_payload(&bad, &key_id, &[ADB_SCHEMA_INDEX]).is_err());
    }

    #[test]
    fn local_p256_sign_and_self_verify_including_high_s_flip() {
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let vk = *sk.verifying_key();
        let key_id = apk_key_id_from_verifying_key(&vk).unwrap();
        let mut payload = vec![0u8; 86];
        payload[0..4].copy_from_slice(&ADB_SCHEMA_INDEX.to_le_bytes());
        payload[4] = 0;
        payload[5] = APK_DIGEST_SHA512;
        payload[6..22].copy_from_slice(&key_id);
        payload[22..86].fill(0x55);

        let der = sign_local_p256_sha512_der(&sk, &payload).unwrap();
        verify_der_p256_sha512(&vk, &payload, &der).unwrap();

        // Also test high-S (n - s) signature as hardware tokens like NK3 produce random s in [1, n-1]
        let rs = parse_strict_der_ecdsa(&der).unwrap();
        let mut high_s = [0u8; 32];
        let mut borrow: u16 = 0;
        for i in (0..32).rev() {
            let diff = (P256_ORDER_N[i] as i32) - (rs[32 + i] as i32) - (borrow as i32);
            if diff < 0 {
                high_s[i] = (diff + 256) as u8;
                borrow = 1;
            } else {
                high_s[i] = diff as u8;
                borrow = 0;
            }
        }
        let der_high_s = encode_minimal_der_ecdsa(&rs[..32], &high_s).unwrap();
        verify_der_p256_sha512(&vk, &payload, &der_high_s).unwrap();

        // Tampered payload must fail
        let mut tampered = payload.clone();
        tampered[85] ^= 0x01;
        assert!(verify_der_p256_sha512(&vk, &tampered, &der).is_err());
    }
}
