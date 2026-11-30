use std::fs;
use std::path::{Path, PathBuf};

use eazyconnect_hw::{seal_local_secret, unseal_local_secret};
use serde::{Deserialize, Serialize};
use crate::{ClientTlsConfig, ParsedEndpoint};

/// Bilingual (`en` / `fa`) user profile metadata compatible with EazyConnect client settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserProfile {
    pub name: String,
    pub photo: String,
    pub language: String,
}

/// Client persistent configuration stored safely outside git in `%APPDATA%\eazyconnect\config.json`.
///
/// Bearer tokens are encrypted at rest via host DPAPI (`sealed_token_hex`) instead of plaintext.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClientConfig {
    pub master: Option<String>,
    pub client_id: Option<String>,
    pub username: Option<String>,
    pub role: Option<String>,
    #[serde(default = "default_verify")]
    pub verify: bool,
    pub tls_pin_hex: Option<String>,
    pub tls_ca_pem_path: Option<String>,
    pub sealed_token_hex: Option<String>,
    #[serde(default)]
    pub theme: Option<String>,
    #[serde(default)]
    pub profile: UserProfile,
}

fn default_verify() -> bool {
    true
}

/// Derived from the effective HTTP destination, independently of mutable saved settings.
pub struct TokenScope(String);

impl TokenScope {
    pub fn new(client_id: &str, endpoint: &ParsedEndpoint, tls: &ClientTlsConfig) -> Self {
        let trust = match (endpoint.is_tls, tls) {
            (false, _) => "http".to_owned(),
            (true, ClientTlsConfig::WebPkiRoots) => "webpki".to_owned(),
            (true, ClientTlsConfig::PinnedCertSha256(pin)) => format!("pin:{}", hex::encode(pin)),
            (true, ClientTlsConfig::CaPem(pem)) => format!("ca:{}", blake3::hash(pem).to_hex()),
        };
        let mut hash = blake3::Hasher::new_derive_key("eazyconnect bearer scope v1");
        let authority = endpoint.tcp_addr.to_ascii_lowercase();
        for part in [client_id, &authority, &endpoint.base_path, &trust] {
            hash.update(&(part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        Self(format!("bearer-v1.{}", hash.finalize().to_hex()))
    }

    pub fn seal(&self, token: &str) -> Result<String, String> {
        let blob = seal_local_secret(&self.0, token.as_bytes())?;
        Ok(format!("{}.{blob}", self.0))
    }

    pub fn load(&self, cfg: &ClientConfig) -> Result<Option<String>, String> {
        let Some((label, hex_blob)) = cfg
            .sealed_token_hex
            .as_deref()
            .and_then(|saved| saved.rsplit_once('.'))
        else {
            // Legacy blobs carry no authenticated issuer. Require fresh credentials.
            return Ok(None);
        };
        if label != self.0 {
            return Ok(None);
        }
        let bytes = unseal_local_secret(&self.0, hex_blob)?;
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| "unsealed session token is not valid UTF-8".to_string())
    }
}

#[cfg(test)]
mod token_tests {
    use super::*;
    use crate::parse_endpoint_url;

    #[test]
    fn issuer_scope_matches_only_the_effective_connection() {
        let scope = |url: &str, id: &str, trust: &ClientTlsConfig| {
            TokenScope::new(id, &parse_endpoint_url(url).unwrap(), trust).0
        };
        let ca = ClientTlsConfig::CaPem(b"first CA".to_vec());
        let url = "https://example.test/api";
        let expected = scope(url, "device", &ca);
        assert_eq!(scope("wss://EXAMPLE.TEST:443/api/", "device", &ca), expected);
        for changed in [
            scope("https://other.test/api", "device", &ca),
            scope("https://example.test:444/api", "device", &ca),
            scope("https://example.test/other", "device", &ca),
            scope("http://example.test:443/api", "device", &ca),
            scope(url, "other", &ca),
            scope(url, "device", &ClientTlsConfig::CaPem(b"replacement CA".to_vec())),
            scope(url, "device", &ClientTlsConfig::WebPkiRoots),
            scope(url, "device", &ClientTlsConfig::PinnedCertSha256([1; 32])),
        ] {
            assert_ne!(changed, expected);
        }
        assert_eq!(
            scope("https://[::1]/api", "device", &ca),
            scope("https://[0:0:0:0:0:0:0:1]:443/api", "device", &ca)
        );
        for malformed in ["https://[::1]untrusted", "https://::1:443", "https://[host]"] {
            assert!(parse_endpoint_url(malformed).is_err());
        }
    }
}

pub fn default_config_path() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            return Ok(PathBuf::from(appdata)
                .join("eazyconnect")
                .join("config.json"));
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        return Ok(PathBuf::from(xdg).join("eazyconnect").join("config.json"));
    }
    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        return Ok(PathBuf::from(home).join(".eazyconnect").join("config.json"));
    }
    Err("unable to locate OS user config directory".to_string())
}

pub fn load_client_config(path: Option<&Path>) -> Result<ClientConfig, String> {
    let target = match path {
        Some(p) => p.to_path_buf(),
        None => default_config_path()?,
    };
    if !target.exists() {
        return Ok(ClientConfig {
            verify: true,
            profile: UserProfile {
                name: String::new(),
                photo: String::new(),
                language: "en".to_string(),
            },
            ..Default::default()
        });
    }
    let text = fs::read_to_string(&target)
        .map_err(|e| format!("failed to read config {}: {e}", target.display()))?;
    parse_client_config(text.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("invalid client config {}: {e}", target.display()))
}

// Older desktop and installer versions saved pins learned directly from discovery.
// Those files do not record whether an administrator verified the endpoint.
#[derive(Serialize, Deserialize)]
struct StoredConfig<T> {
    #[serde(default)]
    trust_version: u8,
    #[serde(flatten)]
    config: T,
}

fn parse_client_config(text: &str) -> Result<ClientConfig, String> {
    let stored: StoredConfig<ClientConfig> =
        serde_json::from_str(text).map_err(|e| e.to_string())?;
    let mut cfg = stored.config;
    match stored.trust_version {
        0 => {
            cfg.master = None;
            cfg.tls_pin_hex = None;
            cfg.sealed_token_hex = None;
            cfg.role = None;
            cfg.verify = true;
        }
        1 => {}
        _ => return Err("unsupported master trust configuration version".into()),
    }
    Ok(cfg)
}

pub fn save_client_config(cfg: &ClientConfig, path: Option<&Path>) -> Result<PathBuf, String> {
    let target = match path {
        Some(p) => p.to_path_buf(),
        None => default_config_path()?,
    };
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create config dir {}: {e}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(&StoredConfig { trust_version: 1, config: cfg })
        .map_err(|e| e.to_string())?;
    fs::write(&target, json)
        .map_err(|e| format!("failed to save config {}: {e}", target.display()))?;
    Ok(target)
}

#[cfg(test)]
mod saved_trust_tests {
    use super::*;

    #[test]
    fn legacy_discovery_trust_requires_new_setup() {
        let json = r#"{"master":"https://old","tls_pin_hex":"old","verify":false,
            "role":"admin","sealed_token_hex":"old","client_id":"pc","theme":"light"}"#;
        let cfg = parse_client_config(json).unwrap();
        assert!(cfg.master.is_none() && cfg.tls_pin_hex.is_none());
        assert!(cfg.role.is_none() && cfg.sealed_token_hex.is_none());
        assert!(cfg.verify);
        assert_eq!(cfg.client_id.as_deref(), Some("pc"));
        assert_eq!(cfg.theme.as_deref(), Some("light"));
    }

    #[test]
    fn explicitly_configured_master_survives_reload() {
        let cfg = ClientConfig {
            master: Some("https://verified".into()),
            tls_pin_hex: Some("ab".repeat(32)),
            verify: true,
            ..Default::default()
        };
        let json = serde_json::to_string(&StoredConfig { trust_version: 1, config: &cfg }).unwrap();
        let loaded = parse_client_config(&json).unwrap();
        assert_eq!(loaded.master, cfg.master);
        assert_eq!(loaded.tls_pin_hex, cfg.tls_pin_hex);
        assert!(parse_client_config(r#"{"trust_version":2}"#).is_err());
    }
}

pub fn profile_heading(lang: &str) -> &'static str {
    if lang.eq_ignore_ascii_case("fa") {
        "پروفایل کاربری EazyConnect"
    } else {
        "EazyConnect User Profile"
    }
}
