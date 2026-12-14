use crate::error::{QrError, QrResult};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenCfg {
    #[serde(default = "defaults::http1")]
    pub http1: String,
    #[serde(default = "defaults::control")]
    pub control: String,
    #[serde(default = "defaults::http3")]
    pub http3: String,
    #[serde(default = "defaults::true_")]
    pub alt_svc: bool,
    #[serde(default)]
    pub allow_public_http3: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RoutingCfg {
    #[serde(default)]
    pub catch_all_host: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TlsCfg {
    #[serde(default)]
    pub cert_file: String,
    #[serde(default)]
    pub key_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Http3Cfg {
    #[serde(default = "defaults::bidi")]
    pub max_concurrent_bidi_streams: u32,
    #[serde(default = "defaults::idle")]
    pub max_idle_timeout_secs: u64,
    #[serde(default = "defaults::field_size")]
    pub max_field_section_size: u64,
    #[serde(default = "defaults::true_")]
    pub send_grease: bool,
    #[serde(default)]
    pub enable_extended_connect: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyCfg {
    #[serde(default = "defaults::five")]
    pub connect_timeout_secs: u64,
    #[serde(default = "defaults::thirty")]
    pub first_byte_timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitsCfg {
    #[serde(default = "defaults::ten")]
    pub header_timeout_secs: u64,
    #[serde(default = "defaults::idle300")]
    pub proxy_idle_timeout_secs: u64,
    #[serde(default = "defaults::body64k")]
    pub control_body_limit_bytes: u64,
    #[serde(default = "defaults::pub_total")]
    pub publish_max_total_bytes: u64,
    #[serde(default = "defaults::pub_files")]
    pub publish_max_files: u64,
    #[serde(default = "defaults::conns512")]
    pub http1_max_connections: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseCfg {
    #[serde(default = "defaults::five_usize")]
    pub retain: usize,
    #[serde(default)]
    pub verify_on_startup: bool,
}

mod defaults {
    pub fn http1() -> String {
        "127.0.0.1:12900".to_string()
    }
    pub fn control() -> String {
        "127.0.0.1:12901".to_string()
    }
    pub fn http3() -> String {
        "127.0.0.1:12903".to_string()
    }
    pub fn true_() -> bool {
        true
    }
    pub fn bidi() -> u32 {
        128
    }
    pub fn idle() -> u64 {
        30
    }
    pub fn field_size() -> u64 {
        32768
    }
    pub fn five() -> u64 {
        5
    }
    pub fn five_usize() -> usize {
        5
    }
    pub fn thirty() -> u64 {
        30
    }
    pub fn ten() -> u64 {
        10
    }
    pub fn idle300() -> u64 {
        300
    }
    pub fn body64k() -> u64 {
        65536
    }
    pub fn pub_total() -> u64 {
        1073741824
    }
    pub fn pub_files() -> u64 {
        100000
    }
    pub fn conns512() -> u64 {
        512
    }
}

impl Default for ListenCfg {
    fn default() -> Self {
        Self {
            http1: defaults::http1(),
            control: defaults::control(),
            http3: defaults::http3(),
            alt_svc: true,
            allow_public_http3: false,
        }
    }
}
impl Default for Http3Cfg {
    fn default() -> Self {
        Self {
            max_concurrent_bidi_streams: defaults::bidi(),
            max_idle_timeout_secs: defaults::idle(),
            max_field_section_size: defaults::field_size(),
            send_grease: true,
            enable_extended_connect: false,
        }
    }
}
impl Default for ProxyCfg {
    fn default() -> Self {
        Self {
            connect_timeout_secs: 5,
            first_byte_timeout_secs: 30,
        }
    }
}
impl Default for LimitsCfg {
    fn default() -> Self {
        Self {
            header_timeout_secs: 10,
            proxy_idle_timeout_secs: 300,
            control_body_limit_bytes: 65536,
            publish_max_total_bytes: 1073741824,
            publish_max_files: 100000,
            http1_max_connections: 512,
        }
    }
}
impl Default for ReleaseCfg {
    fn default() -> Self {
        Self {
            retain: 5,
            verify_on_startup: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    pub data_dir: PathBuf,
    pub control_token_file: PathBuf,
    #[serde(default)]
    pub listen: ListenCfg,
    #[serde(default)]
    pub routing: RoutingCfg,
    #[serde(default)]
    pub tls: TlsCfg,
    #[serde(default)]
    pub http3: Http3Cfg,
    #[serde(default)]
    pub proxy: ProxyCfg,
    #[serde(default)]
    pub limits: LimitsCfg,
    #[serde(default)]
    pub release: ReleaseCfg,
}

impl DaemonConfig {
    pub fn default_for_base(base: &std::path::Path) -> Self {
        Self {
            data_dir: base.join("data"),
            control_token_file: base.join("control.token"),
            listen: ListenCfg::default(),
            routing: RoutingCfg::default(),
            tls: TlsCfg::default(),
            http3: Http3Cfg::default(),
            proxy: ProxyCfg::default(),
            limits: LimitsCfg::default(),
            release: ReleaseCfg::default(),
        }
    }

    pub fn parse_addr(s: &str, what: &str) -> anyhow::Result<SocketAddr> {
        let addr: SocketAddr = s
            .parse()
            .map_err(|e| anyhow::anyhow!("{what} invalid address {s:?}: {e}"))?;
        anyhow::ensure!(
            addr.port() != 0,
            "{what} port 0 is not allowed in config file"
        );
        Ok(addr)
    }

    pub fn http1_addr(&self) -> anyhow::Result<SocketAddr> {
        Self::parse_addr(&self.listen.http1, "listen.http1")
    }
    pub fn control_addr(&self) -> anyhow::Result<SocketAddr> {
        Self::parse_addr(&self.listen.control, "listen.control")
    }
    pub fn http3_addr(&self) -> anyhow::Result<Option<SocketAddr>> {
        let s = self.listen.http3.trim();
        if s.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self::parse_addr(s, "listen.http3")?))
    }

    pub fn own_ports(&self) -> Vec<u16> {
        let mut v = Vec::new();
        if let Ok(a) = self.http1_addr() {
            v.push(a.port());
        }
        if let Ok(a) = self.control_addr() {
            v.push(a.port());
        }
        if let Ok(Some(a)) = self.http3_addr() {
            v.push(a.port());
        }
        v
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let _ = self.http1_addr()?;
        let _ = self.control_addr()?;
        if let Some(h3) = self.http3_addr()? {
            let loopback: IpAddr = h3.ip();
            if !loopback.is_loopback() {
                anyhow::ensure!(
                    self.listen.allow_public_http3,
                    "http3 bind is non-loopback but allow_public_http3 is false"
                );
                anyhow::ensure!(
                    !self.tls.cert_file.is_empty() && !self.tls.key_file.is_empty(),
                    "http3 public bind requires tls.cert_file and tls.key_file"
                );
                tracing::warn!("http3 public bind enabled on {h3} (explicit opt-in)");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SiteKindTag {
    Static,
    Proxy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteManifest {
    pub host: String,
    pub kind: SiteKindTag,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReleaseSnapshot {
    #[serde(default)]
    pub spa_fallback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_control: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(default)]
    pub preserve_host: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub site: String,
    pub version: String,
    pub created_at: String,
    pub files: Vec<FileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurrentState {
    pub site: String,
    pub current: String,
    pub previous: Option<String>,
    pub updated_at: String,
}

const RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

pub fn validate_name(s: &str) -> QrResult<()> {
    let bad = || QrError::InvalidName(s.to_string());
    if s.is_empty() || s.len() > 64 {
        return Err(bad());
    }
    let bytes = s.as_bytes();
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(bad());
    }
    let last = bytes[bytes.len() - 1];
    if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return Err(bad());
    }
    if !s.bytes().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_' || b == b'-'
    }) {
        return Err(bad());
    }
    if s.contains("..") {
        return Err(bad());
    }
    let stem = s.split('.').next().unwrap_or(s).to_ascii_uppercase();
    if RESERVED.contains(&stem.as_str()) {
        return Err(bad());
    }
    Ok(())
}

/// Validate a proxy upstream. Returns normalized base (no trailing slash).
/// Rule (FR-3.2.1): scheme http only, authority exactly `127.0.0.1:<port>`,
/// no userinfo/query, port not one of the daemon's own listen ports.
pub fn validate_upstream(raw: &str, own_ports: &[u16]) -> QrResult<String> {
    let bad = || QrError::UpstreamNotLoopback(raw.to_string());
    let uri: http::Uri = raw.parse().map_err(|_| bad())?;
    if uri.scheme_str() != Some("http") {
        return Err(bad());
    }
    if uri.query().is_some() {
        return Err(bad());
    }
    let authority = uri.authority().ok_or_else(bad)?;
    let auth = authority.as_str();
    let (host, port_s) = auth.split_once(':').ok_or_else(bad)?;
    if host != "127.0.0.1" {
        return Err(bad());
    }
    let port: u16 = port_s.parse().map_err(|_| bad())?;
    if port == 0 || own_ports.contains(&port) {
        return Err(bad());
    }
    let path = uri.path().trim_end_matches('/');
    Ok(format!("http://127.0.0.1:{port}{path}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(validate_name("qrtest").is_ok());
        assert!(validate_name("2026-01").is_ok());
        assert!(validate_name("../evil").is_err());
        assert!(validate_name("CON").is_err());
        assert!(validate_name("con.txt").is_err());
        assert!(validate_name("-lead").is_err());
        assert!(validate_name("trail.").is_err());
        assert!(validate_name("a..b").is_err());
        assert!(validate_name("UPPER").is_err());
    }

    #[test]
    fn upstream_rules() {
        let own = [12900u16, 12901, 12903];
        assert!(validate_upstream("http://127.0.0.1:18080", &own).is_ok());
        assert!(validate_upstream("http://127.0.0.1:18080/api", &own).is_ok());
        assert!(validate_upstream("http://localhost:18080", &own).is_err());
        assert!(validate_upstream("http://127.0.0.1@evil.example:18080", &own).is_err());
        assert!(validate_upstream("http://127.0.0.1:12900", &own).is_err());
        assert!(validate_upstream("https://127.0.0.1:18080", &own).is_err());
        assert!(validate_upstream("http://10.0.0.1:18080", &own).is_err());
    }
}
