use crate::crypto::{
    apk_key_id_from_pubkey_pem, decode_apk_key_id, hex_encode, parse_p256_private_key_pem,
    parse_schema, ADB_SCHEMA_INDEX,
};
use crate::protocol::is_valid_gpg_key_id;
use p256::ecdsa::{SigningKey, VerifyingKey};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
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
    pub allowed_uids: Option<Vec<u32>>,
    pub backend: ApkKeyBackendConfig,
}

#[derive(Debug, Clone)]
pub struct GpgKeyConfig {
    pub name: String,
    pub aliases: Vec<String>,
    pub pinned_subkey_fpr: String,
    pub allowed_uids: Option<Vec<u32>>,
}

impl GpgKeyConfig {
    pub fn is_uid_allowed(&self, uid: u32) -> bool {
        self.allowed_uids
            .as_ref()
            .is_none_or(|uids| uids.contains(&uid))
    }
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
        let content = read_checked_file(path, 0o022, "config file")?;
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
        if !gpg_agent_socket.is_absolute() {
            return Err(ConfigError(format!(
                "gpg_agent_socket '{}' must be an absolute path",
                gpg_agent_socket.display()
            )));
        }
        let gpg_bin = PathBuf::from(
            daemon
                .get("gpg_bin")
                .map(String::as_str)
                .unwrap_or("/usr/bin/gpg"),
        );
        if !gpg_bin.is_absolute() {
            return Err(ConfigError(format!(
                "gpg_bin '{}' must be an absolute path",
                gpg_bin.display()
            )));
        }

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

                let key_allowed_uids = parse_key_allowed_uids(opts, &allowed_uids, sec_name)?;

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
                        let pub_pem = load_pubkey_pem_option(opts, base_dir, sec_name)?;
                        let (id, vk) = apk_key_id_from_pubkey_pem(&pub_pem)
                            .map_err(|e| ConfigError(format!("[{sec_name}] {e}")))?;
                        (id, vk, ApkKeyBackendConfig::GpgAgentP256 { keygrip })
                    }
                    "local-pem-p256" => {
                        if opts.contains_key("private_key_pem") {
                            return Err(ConfigError(format!(
                                "[{sec_name}] inline private_key_pem is not supported; use private_key_path with mode 0600"
                            )));
                        }
                        let priv_path_raw = opts.get("private_key_path").ok_or_else(|| {
                            ConfigError(format!("[{sec_name}] missing private_key_path"))
                        })?;
                        let priv_path = resolve_path(priv_path_raw, base_dir);
                        let priv_pem = read_checked_file(
                            &priv_path,
                            0o077,
                            &format!("[{sec_name}] private_key_path"),
                        )?;
                        let (sk, vk, id) = parse_p256_private_key_pem(&priv_pem)
                            .map_err(|e| ConfigError(format!("[{sec_name}] {e}")))?;
                        if opts.contains_key("pubkey_pem") || opts.contains_key("pubkey_path") {
                            let pub_pem = load_pubkey_pem_option(opts, base_dir, sec_name)?;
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
                    allowed_uids: key_allowed_uids,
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
                let key_allowed_uids = parse_key_allowed_uids(opts, &allowed_uids, sec_name)?;
                gpg_keys.push(GpgKeyConfig {
                    name: name.to_string(),
                    aliases,
                    pinned_subkey_fpr: fpr,
                    allowed_uids: key_allowed_uids,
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

        if !cfg.gpg_keys.is_empty() {
            check_file_security(&cfg.gpg_bin, 0o022, "gpg_bin")?;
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

fn resolve_path(raw: &str, base_dir: Option<&Path>) -> PathBuf {
    let path = Path::new(raw);
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(base) = base_dir {
        base.join(path)
    } else {
        path.to_path_buf()
    }
}

fn validate_file_security(
    meta: &fs::Metadata,
    path: &Path,
    forbidden_mode_bits: u32,
    label: &str,
) -> Result<(), ConfigError> {
    if !meta.file_type().is_file() {
        return Err(ConfigError(format!(
            "{label} {} must be a regular file",
            path.display()
        )));
    }
    let euid = unsafe { libc::geteuid() };
    let owner = meta.uid();
    if owner != 0 && owner != euid {
        return Err(ConfigError(format!(
            "{label} {} owned by uid {owner}, expected root or uid {euid}",
            path.display()
        )));
    }
    let mode = meta.mode() & 0o777;
    if (mode & forbidden_mode_bits) != 0 {
        return Err(ConfigError(format!(
            "{label} {} has overly permissive mode {mode:04o}",
            path.display()
        )));
    }
    Ok(())
}

fn check_file_security(
    path: &Path,
    forbidden_mode_bits: u32,
    label: &str,
) -> Result<(), ConfigError> {
    let file = fs::File::open(path)
        .map_err(|e| ConfigError(format!("failed to open {label} {}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| ConfigError(format!("failed to fstat {label} {}: {e}", path.display())))?;
    validate_file_security(&meta, path, forbidden_mode_bits, label)
}

fn read_checked_file(
    path: &Path,
    forbidden_mode_bits: u32,
    label: &str,
) -> Result<Zeroizing<String>, ConfigError> {
    let mut file = fs::File::open(path)
        .map_err(|e| ConfigError(format!("failed to open {label} {}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| ConfigError(format!("failed to fstat {label} {}: {e}", path.display())))?;
    validate_file_security(&meta, path, forbidden_mode_bits, label)?;
    let mut content = Zeroizing::new(String::new());
    file.read_to_string(&mut content)
        .map_err(|e| ConfigError(format!("failed to read {label} {}: {e}", path.display())))?;
    Ok(content)
}

fn parse_key_allowed_uids(
    opts: &BTreeMap<String, String>,
    daemon_allowed: &[u32],
    sec_name: &str,
) -> Result<Option<Vec<u32>>, ConfigError> {
    let Some(raw) = opts.get("allowed_uids") else {
        return Ok(None);
    };
    let uids = parse_uid_list(raw)?;
    for &uid in &uids {
        if !daemon_allowed.contains(&uid) {
            return Err(ConfigError(format!(
                "[{sec_name}] allowed_uids contains uid {uid} not listed in [daemon] allowed_uids"
            )));
        }
    }
    Ok(Some(uids))
}

fn load_pubkey_pem_option(
    opts: &BTreeMap<String, String>,
    base_dir: Option<&Path>,
    sec_name: &str,
) -> Result<Zeroizing<String>, ConfigError> {
    match (opts.get("pubkey_pem"), opts.get("pubkey_path")) {
        (Some(_), Some(_)) => Err(ConfigError(format!(
            "[{sec_name}] specify only one of pubkey_pem or pubkey_path"
        ))),
        (Some(pem), None) => Ok(Zeroizing::new(pem.clone())),
        (None, Some(p)) => {
            let full = resolve_path(p, base_dir);
            read_checked_file(&full, 0o022, &format!("[{sec_name}] pubkey_path"))
        }
        (None, None) => Err(ConfigError(format!(
            "[{sec_name}] missing pubkey_pem or pubkey_path"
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

    #[test]
    fn enforces_file_permissions_absolute_paths_and_per_key_uids() {
        use p256::pkcs8::EncodePrivateKey;
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!("signer-cfg-perm-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        let sk = SigningKey::from_slice(&[0x11u8; 32]).unwrap();
        let pem = sk.to_pkcs8_pem(p256::pkcs8::LineEnding::LF).unwrap();
        let key_path = dir.join("priv.pem");
        fs::write(&key_path, pem.as_str()).unwrap();

        // World-readable private key must be rejected
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        let cfg_world = format!(
            "[daemon]\nallowed_uids = 1000,1001\n[apk_key k1]\nbackend = local-pem-p256\nprivate_key_path = {}\n",
            key_path.display()
        );
        assert!(DaemonConfig::parse(&cfg_world, None).is_err());

        // Inline private_key_pem must be rejected
        let cfg_inline = format!(
            "[daemon]\n[apk_key k1]\nbackend = local-pem-p256\nprivate_key_pem = {}\n",
            pem.as_str().replace('\n', "\n    ")
        );
        assert!(DaemonConfig::parse(&cfg_inline, None).is_err());

        // Mode 0600 private key succeeds and enforces per-key allowed_uids subset rule
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let cfg_bad_uid = format!(
            "[daemon]\nallowed_uids = 1000\n[apk_key k1]\nbackend = local-pem-p256\nprivate_key_path = {}\nallowed_uids = 1001\n",
            key_path.display()
        );
        assert!(DaemonConfig::parse(&cfg_bad_uid, None).is_err());

        let cfg_ok = format!(
            "[daemon]\nallowed_uids = 1000,1001\n[apk_key k1]\nbackend = local-pem-p256\nprivate_key_path = {}\nallowed_uids = 1000\n",
            key_path.display()
        );
        let parsed = DaemonConfig::parse(&cfg_ok, None).unwrap();
        assert_eq!(
            parsed.apk_keys[0].allowed_uids.as_deref(),
            Some(&[1000][..])
        );

        // Relative gpg_bin or gpg_agent_socket rejected
        let cfg_rel_bin = "[daemon]\ngpg_bin = gpg\n";
        assert!(DaemonConfig::parse(cfg_rel_bin, None).is_err());
        let cfg_rel_sock = "[daemon]\ngpg_agent_socket = S.gpg-agent\n";
        assert!(DaemonConfig::parse(cfg_rel_sock, None).is_err());

        // Group-writable config file rejected by from_file
        let cfg_path = dir.join("config.ini");
        fs::write(&cfg_path, &cfg_ok).unwrap();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o660)).unwrap();
        assert!(DaemonConfig::from_file(&cfg_path).is_err());
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(DaemonConfig::from_file(&cfg_path).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }
}
