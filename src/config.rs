use crate::crypto::{
    apk_key_id_from_pubkey_pem, decode_apk_key_id, hex_encode, parse_p256_private_key_pem,
    parse_schema, ADB_SCHEMA_INDEX,
};
use crate::protocol::is_valid_gpg_key_id;
use p256::ecdsa::{SigningKey, VerifyingKey};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Debug)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "config error: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone)]
pub enum ApkKeyBackendConfig {
    GpgAgentP256 { keygrip: String },
    LocalPemP256 { signing_key: SigningKey },
}

#[derive(Debug, Clone)]
pub struct ApkKeyConfig {
    pub name: String,
    pub key_id: [u8; 16],
    pub key_id_hex: String,
    pub verifying_key: VerifyingKey,
    pub allowed_schemas: Vec<u32>,
    pub backend: ApkKeyBackendConfig,
}

#[derive(Debug, Clone)]
pub struct GpgKeyConfig {
    pub name: String,
    pub aliases: Vec<String>,
    pub pinned_subkey_fpr: String,
}

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub allowed_uids: Vec<u32>,
    pub status_uids: Vec<u32>,
    pub gpg_agent_socket: PathBuf,
    pub gnupghome: PathBuf,
    pub gpg_bin: PathBuf,
    pub expected_card_serial: Option<String>,
    pub max_connections: usize,
    pub max_total_payload_bytes: usize,
    pub max_gpg_payload_bytes: usize,
    pub request_timeout_secs: u64,
    pub queue_timeout_secs: u64,
    pub backend_timeout_secs: u64,
    pub apk_keys: Vec<ApkKeyConfig>,
    pub gpg_keys: Vec<GpgKeyConfig>,
}

impl DaemonConfig {
    pub fn uses_hardware(&self) -> bool {
        let hw_apk = self
            .apk_keys
            .iter()
            .any(|k| matches!(k.backend, ApkKeyBackendConfig::GpgAgentP256 { .. }));
        let hw_gpg = !self.gpg_keys.is_empty();
        hw_apk || hw_gpg
    }

    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path)
            .map_err(|e| ConfigError(format!("failed to read {}: {e}", path.display())))?;
        Self::parse(&content, path.parent())
    }

    pub fn parse(content: &str, base_dir: Option<&Path>) -> Result<Self, ConfigError> {
        let sections = parse_ini(content)?;
        let daemon = sections
            .get("daemon")
            .ok_or_else(|| ConfigError("missing [daemon] section".into()))?;

        let socket_path = PathBuf::from(
            daemon
                .get("socket_path")
                .map(String::as_str)
                .unwrap_or("/run/locksmith/signer/signer.sock"),
        );
        let current_uid = unsafe { libc::geteuid() };
        let allowed_uids = match daemon.get("allowed_uids") {
            Some(v) => parse_uid_list(v)?,
            None => vec![current_uid],
        };
        let status_uids = match daemon.get("status_uids") {
            Some(v) => parse_uid_list(v)?,
            None => {
                let mut u = allowed_uids.clone();
                if !u.contains(&current_uid) {
                    u.push(current_uid);
                }
                if !u.contains(&0) {
                    u.push(0);
                }
                u
            }
        };

        let gnupghome = PathBuf::from(
            daemon
                .get("gnupghome")
                .map(String::as_str)
                .unwrap_or("/home/locksmith/.gnupg"),
        );
        let gpg_agent_socket = match daemon.get("gpg_agent_socket") {
            Some(v) => PathBuf::from(v),
            None => gnupghome.join("S.gpg-agent"),
        };
        let gpg_bin = PathBuf::from(
            daemon
                .get("gpg_bin")
                .map(String::as_str)
                .unwrap_or("/usr/bin/gpg"),
        );

        let expected_card_serial = match daemon.get("expected_card_serial") {
            Some(s) if !s.is_empty() => {
                let norm = s.trim().to_ascii_uppercase();
                if !norm.bytes().all(|b| b.is_ascii_hexdigit()) || norm.len() < 16 {
                    return Err(ConfigError(format!("invalid expected_card_serial '{s}'")));
                }
                Some(norm)
            }
            _ => None,
        };

        let max_connections = parse_usize(daemon, "max_connections", 16, 1, 256)?;
        let max_total_payload_bytes = parse_usize(
            daemon,
            "max_total_payload_bytes",
            64 * 1024 * 1024,
            1024,
            512 * 1024 * 1024,
        )?;
        let max_gpg_payload_bytes = parse_usize(
            daemon,
            "max_gpg_payload_bytes",
            16 * 1024 * 1024,
            1024,
            32 * 1024 * 1024,
        )?;
        let request_timeout_secs = parse_u64(daemon, "request_timeout_secs", 30, 1, 300)?;
        let queue_timeout_secs = parse_u64(daemon, "queue_timeout_secs", 15, 1, 300)?;
        let backend_timeout_secs = parse_u64(daemon, "backend_timeout_secs", 10, 1, 300)?;

        let mut apk_keys: Vec<ApkKeyConfig> = Vec::new();
        let mut gpg_keys: Vec<GpgKeyConfig> = Vec::new();

        for (sec_name, opts) in &sections {
            if let Some(name) = sec_name.strip_prefix("apk_key ") {
                let name = name.trim();
                if name.is_empty() {
                    return Err(ConfigError("empty [apk_key] name".into()));
                }
                let backend_str = opts
                    .get("backend")
                    .ok_or_else(|| ConfigError(format!("[{sec_name}] missing backend")))?;
                let allowed_schemas = match opts.get("allowed_schemas") {
                    Some(v) => v
                        .split(|c: char| c == ',' || c.is_ascii_whitespace())
                        .filter(|s| !s.is_empty())
                        .map(|s| parse_schema(s).map_err(|e| ConfigError(e.to_string())))
                        .collect::<Result<Vec<_>, _>>()?,
                    None => vec![ADB_SCHEMA_INDEX],
                };
                if allowed_schemas.is_empty() {
                    return Err(ConfigError(format!(
                        "[{sec_name}] allowed_schemas cannot be empty"
                    )));
                }

                let (key_id, verifying_key, backend) = match backend_str.as_str() {
                    "gpg-agent-p256" => {
                        let keygrip = opts
                            .get("keygrip")
                            .ok_or_else(|| ConfigError(format!("[{sec_name}] missing keygrip")))?
                            .trim()
                            .to_ascii_uppercase();
                        if keygrip.len() != 40 || !keygrip.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Err(ConfigError(format!(
                                "[{sec_name}] keygrip must be 40 hex chars"
                            )));
                        }
                        let pub_pem =
                            load_pem_option(opts, "pubkey_pem", "pubkey_path", base_dir, sec_name)?;
                        let (id, vk) = apk_key_id_from_pubkey_pem(&pub_pem)
                            .map_err(|e| ConfigError(format!("[{sec_name}] {e}")))?;
                        (id, vk, ApkKeyBackendConfig::GpgAgentP256 { keygrip })
                    }
                    "local-pem-p256" => {
                        let priv_pem = load_pem_option(
                            opts,
                            "private_key_pem",
                            "private_key_path",
                            base_dir,
                            sec_name,
                        )?;
                        let (sk, vk, id) = parse_p256_private_key_pem(&priv_pem)
                            .map_err(|e| ConfigError(format!("[{sec_name}] {e}")))?;
                        if opts.contains_key("pubkey_pem") || opts.contains_key("pubkey_path") {
                            let pub_pem = load_pem_option(
                                opts,
                                "pubkey_pem",
                                "pubkey_path",
                                base_dir,
                                sec_name,
                            )?;
                            let (pub_id, _) = apk_key_id_from_pubkey_pem(&pub_pem)
                                .map_err(|e| ConfigError(format!("[{sec_name}] {e}")))?;
                            if pub_id != id {
                                return Err(ConfigError(format!(
                                    "[{sec_name}] pubkey does not match private key"
                                )));
                            }
                        }
                        (
                            id,
                            vk,
                            ApkKeyBackendConfig::LocalPemP256 { signing_key: sk },
                        )
                    }
                    other => {
                        return Err(ConfigError(format!(
                            "[{sec_name}] unknown backend '{other}'"
                        )))
                    }
                };

                let key_id_hex = hex_encode(&key_id);
                if let Some(explicit_id) = opts.get("key_id") {
                    let parsed = decode_apk_key_id(explicit_id.trim())
                        .map_err(|e| ConfigError(format!("[{sec_name}] {e}")))?;
                    if parsed != key_id {
                        return Err(ConfigError(format!(
                            "[{sec_name}] configured key_id '{}' does not match derived '{}'",
                            explicit_id.trim(),
                            key_id_hex
                        )));
                    }
                }
                if apk_keys.iter().any(|k: &ApkKeyConfig| k.key_id == key_id) {
                    return Err(ConfigError(format!("duplicate apk_key id '{key_id_hex}'")));
                }
                apk_keys.push(ApkKeyConfig {
                    name: name.to_string(),
                    key_id,
                    key_id_hex,
                    verifying_key,
                    allowed_schemas,
                    backend,
                });
            } else if let Some(name) = sec_name.strip_prefix("gpg_key ") {
                let name = name.trim();
                if name.is_empty() {
                    return Err(ConfigError("empty [gpg_key] name".into()));
                }
                let raw_fpr = opts
                    .get("pinned_subkey_fpr")
                    .ok_or_else(|| ConfigError(format!("[{sec_name}] missing pinned_subkey_fpr")))?
                    .trim();
                let fpr = raw_fpr
                    .strip_suffix('!')
                    .unwrap_or(raw_fpr)
                    .to_ascii_uppercase();
                if fpr.len() != 40 || !fpr.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ConfigError(format!(
                        "[{sec_name}] pinned_subkey_fpr must be a 40-hex-char fingerprint"
                    )));
                }
                let mut aliases: Vec<String> = opts
                    .get("aliases")
                    .map(|v| {
                        v.split(|c: char| c == ',' || c.is_ascii_whitespace())
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                if !aliases.iter().any(|a| a.eq_ignore_ascii_case(&fpr)) {
                    aliases.push(fpr.clone());
                }
                // Reject duplicate/ambiguous aliases or fingerprints across [gpg_key ...] sections.
                let mut seen_local = std::collections::HashSet::new();
                for alias in &aliases {
                    if !is_valid_gpg_key_id(alias) {
                        return Err(ConfigError(format!(
                            "[{sec_name}] invalid GPG alias '{alias}'"
                        )));
                    }
                    let norm = alias
                        .strip_suffix('!')
                        .unwrap_or(alias)
                        .to_ascii_uppercase();
                    if !seen_local.insert(norm.clone()) {
                        return Err(ConfigError(format!(
                            "[{sec_name}] duplicate alias '{alias}'"
                        )));
                    }
                    for existing in &gpg_keys {
                        if existing.pinned_subkey_fpr.eq_ignore_ascii_case(&norm)
                            || existing.aliases.iter().any(|a| {
                                a.strip_suffix('!').unwrap_or(a).eq_ignore_ascii_case(&norm)
                            })
                        {
                            return Err(ConfigError(format!(
                                "[{sec_name}] ambiguous GPG alias/fingerprint '{alias}' already defined in [gpg_key {}]",
                                existing.name
                            )));
                        }
                    }
                }
                gpg_keys.push(GpgKeyConfig {
                    name: name.to_string(),
                    aliases,
                    pinned_subkey_fpr: fpr,
                });
            } else if sec_name != "daemon" {
                return Err(ConfigError(format!(
                    "unknown config section '[{sec_name}]'"
                )));
            }
        }

        let cfg = DaemonConfig {
            socket_path,
            allowed_uids,
            status_uids,
            gpg_agent_socket,
            gnupghome,
            gpg_bin,
            expected_card_serial,
            max_connections,
            max_total_payload_bytes,
            max_gpg_payload_bytes,
            request_timeout_secs,
            queue_timeout_secs,
            backend_timeout_secs,
            apk_keys,
            gpg_keys,
        };

        // Mandatory expected_card_serial whenever any hardware backend is configured.
        // Exception: allow local-only software GPG testing only if explicitly opted out via
        // `allow_software_gpg = true` in [daemon].
        let allow_sw_gpg = daemon
            .get("allow_software_gpg")
            .map(|v| v == "true" || v == "1")
            .unwrap_or(false);
        let needs_hw_serial = cfg
            .apk_keys
            .iter()
            .any(|k| matches!(k.backend, ApkKeyBackendConfig::GpgAgentP256 { .. }))
            || (!cfg.gpg_keys.is_empty() && !allow_sw_gpg);

        if needs_hw_serial && cfg.expected_card_serial.is_none() {
            return Err(ConfigError(
                "expected_card_serial is mandatory when hardware signing backends are configured"
                    .into(),
            ));
        }

        Ok(cfg)
    }

    pub fn resolve_gpg_key(&self, requested_id: &str) -> Option<&GpgKeyConfig> {
        let req = requested_id.strip_suffix('!').unwrap_or(requested_id);
        self.gpg_keys.iter().find(|k| {
            k.pinned_subkey_fpr.eq_ignore_ascii_case(req) || k.aliases.iter().any(|a| a == req)
        })
    }
}

fn load_pem_option(
    opts: &BTreeMap<String, String>,
    inline_key: &str,
    path_key: &str,
    base_dir: Option<&Path>,
    sec_name: &str,
) -> Result<Zeroizing<String>, ConfigError> {
    match (opts.get(inline_key), opts.get(path_key)) {
        (Some(_), Some(_)) => Err(ConfigError(format!(
            "[{sec_name}] specify only one of {inline_key} or {path_key}"
        ))),
        (Some(pem), None) => Ok(Zeroizing::new(pem.clone())),
        (None, Some(p)) => {
            let path = Path::new(p);
            let full = if path.is_absolute() {
                path.to_path_buf()
            } else if let Some(base) = base_dir {
                base.join(path)
            } else {
                path.to_path_buf()
            };
            fs::read_to_string(&full).map(Zeroizing::new).map_err(|e| {
                ConfigError(format!(
                    "[{sec_name}] failed to read {}: {e}",
                    full.display()
                ))
            })
        }
        (None, None) => Err(ConfigError(format!(
            "[{sec_name}] missing {inline_key} or {path_key}"
        ))),
    }
}

fn parse_uid_list(v: &str) -> Result<Vec<u32>, ConfigError> {
    let mut out = Vec::new();
    for tok in v.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        if tok.is_empty() {
            continue;
        }
        let uid: u32 = tok
            .parse()
            .map_err(|_| ConfigError(format!("invalid UID '{tok}'")))?;
        if !out.contains(&uid) {
            out.push(uid);
        }
    }
    if out.is_empty() {
        return Err(ConfigError("UID list cannot be empty".into()));
    }
    Ok(out)
}

fn parse_usize(
    map: &BTreeMap<String, String>,
    key: &str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize, ConfigError> {
    match map.get(key) {
        None => Ok(default),
        Some(v) => {
            let n: usize = v
                .trim()
                .parse()
                .map_err(|_| ConfigError(format!("invalid integer for {key}: '{v}'")))?;
            if n < min || n > max {
                return Err(ConfigError(format!(
                    "{key}={n} out of allowed range {min}..={max}"
                )));
            }
            Ok(n)
        }
    }
}

fn parse_u64(
    map: &BTreeMap<String, String>,
    key: &str,
    default: u64,
    min: u64,
    max: u64,
) -> Result<u64, ConfigError> {
    match map.get(key) {
        None => Ok(default),
        Some(v) => {
            let n: u64 = v
                .trim()
                .parse()
                .map_err(|_| ConfigError(format!("invalid integer for {key}: '{v}'")))?;
            if n < min || n > max {
                return Err(ConfigError(format!(
                    "{key}={n} out of allowed range {min}..={max}"
                )));
            }
            Ok(n)
        }
    }
}

/// Minimal INI parser supporting `[section]`, `key = value`, comments (`#`/`;`),
/// and indented continuation lines (for inline PEMs). Rejects duplicate sections/keys.
fn parse_ini(content: &str) -> Result<BTreeMap<String, BTreeMap<String, String>>, ConfigError> {
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut cur_sec: Option<String> = None;
    let mut cur_key: Option<String> = None;

    for (idx, raw_line) in content.lines().enumerate() {
        let lineno = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            let sec = cur_sec.as_ref().ok_or_else(|| {
                ConfigError(format!("line {lineno}: continuation outside section"))
            })?;
            let key = cur_key
                .as_ref()
                .ok_or_else(|| ConfigError(format!("line {lineno}: continuation without key")))?;
            let val = sections
                .get_mut(sec)
                .and_then(|m| m.get_mut(key))
                .ok_or_else(|| {
                    ConfigError(format!("line {lineno}: internal parser state error"))
                })?;
            val.push('\n');
            val.push_str(trimmed);
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let name = trimmed[1..trimmed.len() - 1].trim().to_string();
            if name.is_empty() {
                return Err(ConfigError(format!("line {lineno}: empty section name")));
            }
            if sections.contains_key(&name) {
                return Err(ConfigError(format!(
                    "line {lineno}: duplicate section '[{name}]'"
                )));
            }
            sections.insert(name.clone(), BTreeMap::new());
            cur_sec = Some(name);
            cur_key = None;
            continue;
        }
        let sec = cur_sec
            .as_ref()
            .ok_or_else(|| ConfigError(format!("line {lineno}: option outside section")))?;
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| ConfigError(format!("line {lineno}: expected key = value")))?;
        let k = k.trim().to_string();
        let v = v.trim().to_string();
        if k.is_empty() {
            return Err(ConfigError(format!("line {lineno}: empty key")));
        }
        let map = sections
            .get_mut(sec)
            .ok_or_else(|| ConfigError(format!("line {lineno}: internal parser state error")))?;
        if map.insert(k.clone(), v).is_some() {
            return Err(ConfigError(format!(
                "line {lineno}: duplicate key '{k}' in '[{sec}]'"
            )));
        }
        cur_key = Some(k);
    }

    Ok(sections)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PUB_PEM: &str = "\
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEuccJ3YnTh3LmXTyVckGclTSospvw
vyzx2BaeqlUrXIuINbEYIIFoTYoZA8QlDAHrenaMuLP5xljdT09wEseYvQ==
-----END PUBLIC KEY-----";

    #[test]
    fn hardware_config_requires_expected_card_serial() {
        let missing_serial = format!(
            "[daemon]\nsocket_path = /tmp/test.sock\n[apk_key main]\nbackend = gpg-agent-p256\nkeygrip = 6F92C3832F9D8A44C6CEF0451FA5B39F00E443F3\npubkey_pem = {}\n",
            TEST_PUB_PEM.replace('\n', "\n    ")
        );
        assert!(DaemonConfig::parse(&missing_serial, None).is_err());

        let with_serial = format!(
            "[daemon]\nsocket_path = /tmp/test.sock\nexpected_card_serial = D276000124010304000FA25E4D140000\n[apk_key main]\nbackend = gpg-agent-p256\nkeygrip = 6F92C3832F9D8A44C6CEF0451FA5B39F00E443F3\nkey_id = 04fc989a44449ce3c32edd61bfc5ddd0\npubkey_pem = {}\n",
            TEST_PUB_PEM.replace('\n', "\n    ")
        );
        let cfg = DaemonConfig::parse(&with_serial, None).unwrap();
        assert_eq!(cfg.apk_keys.len(), 1);
        assert_eq!(
            cfg.apk_keys[0].key_id_hex,
            "04fc989a44449ce3c32edd61bfc5ddd0"
        );
        assert_eq!(cfg.apk_keys[0].allowed_schemas, vec![ADB_SCHEMA_INDEX]);
    }

    #[test]
    fn rejects_mismatched_explicit_apk_key_id() {
        let bad = format!(
            "[daemon]\nexpected_card_serial = D276000124010304000FA25E4D140000\n[apk_key main]\nbackend = gpg-agent-p256\nkeygrip = 6F92C3832F9D8A44C6CEF0451FA5B39F00E443F3\nkey_id = 00000000000000000000000000000000\npubkey_pem = {}\n",
            TEST_PUB_PEM.replace('\n', "\n    ")
        );
        assert!(DaemonConfig::parse(&bad, None).is_err());
    }
}
