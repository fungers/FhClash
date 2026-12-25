use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const SELF_MARK: u32 = 0x1000_000;
pub const TPROXY_MARK: u32 = 0x2026;
pub const TPROXY_ROUTE_TABLE: u32 = 100;
pub const TUN_ROUTE_TABLE: u32 = 2022;
pub const TPROXY_PORT: u16 = 7894;
pub const TPROXY_V6_PORT: u16 = 7895;
pub const DNS_PORT: u16 = 1053;
pub const TUN_DEVICE: &str = "fhclash0";
pub const TUN_IPV4_CIDR: &str = "172.19.0.1/30";
pub const TUN_IPV6_CIDR: &str = "fdfe:dcba:9876::1/126";
pub const TUN_MTU: u32 = 9000;
pub const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
pub const DEFAULT_IPC_PORT: u16 = 17890;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    #[default]
    Auto,
    Tproxy,
    Tun,
}

impl ProxyMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "tproxy" => Some(Self::Tproxy),
            "tun" => Some(Self::Tun),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Tproxy => "tproxy",
            Self::Tun => "tun",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AccessControlMode {
    #[default]
    All,
    Whitelist,
    Blacklist,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AccessControl {
    #[serde(default)]
    pub mode: AccessControlMode,
    #[serde(default)]
    pub uids: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonConfig {
    pub work_dir: PathBuf,
    pub app_uid: u32,
    #[serde(default)]
    pub mode: ProxyMode,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default)]
    pub share_hotspot: bool,
    #[serde(default = "default_true")]
    pub bypass_private: bool,
    #[serde(default)]
    pub access_control: AccessControl,
    #[serde(default = "default_tproxy_port")]
    pub tproxy_port: u16,
    #[serde(default = "default_dns_port")]
    pub dns_port: u16,
    #[serde(default = "default_ipc_port")]
    pub ipc_port: u16,
    #[serde(default)]
    pub app_home: Option<PathBuf>,
}

fn default_true() -> bool {
    true
}

fn default_tproxy_port() -> u16 {
    TPROXY_PORT
}

fn default_dns_port() -> u16 {
    DNS_PORT
}

fn default_ipc_port() -> u16 {
    DEFAULT_IPC_PORT
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeInfo {
    pub pid: u32,
    pub port: u16,
    pub token: String,
    pub active_mode: ProxyMode,
    pub started_at: u64,
    pub app_uid: u32,
    pub version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeResult {
    pub is_root: bool,
    pub tproxy_supported: bool,
    pub tun_supported: bool,
    pub iptables_available: bool,
    pub ip6tables_available: bool,
    pub recommended_mode: ProxyMode,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusReport {
    pub running: bool,
    pub pid: Option<u32>,
    pub port: Option<u16>,
    pub active_mode: Option<ProxyMode>,
    pub started_at: Option<u64>,
    pub tproxy_supported: bool,
    pub tun_supported: bool,
}

pub fn pid_path(work_dir: &Path) -> PathBuf {
    work_dir.join("run").join("daemon.pid")
}

pub fn runtime_path(work_dir: &Path) -> PathBuf {
    work_dir.join("run").join("runtime.json")
}

pub fn access_control_path(work_dir: &Path) -> PathBuf {
    work_dir.join("run").join("access_control.json")
}

pub fn log_path(work_dir: &Path) -> PathBuf {
    work_dir.join("logs").join("daemon.log")
}

pub fn home_path(work_dir: &Path) -> PathBuf {
    work_dir.join("home")
}

pub fn write_atomic_with_owner(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    owner_uid: Option<u32>,
) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
        if let Some(uid) = owner_uid
            && let Ok(cpath) = CString::new(tmp.as_os_str().as_bytes())
        {
            unsafe {
                libc::chown(cpath.as_ptr(), 0, uid);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (mode, owner_uid);
    }
    fs::rename(&tmp, path)
}

pub fn load_access_control(work_dir: &Path) -> AccessControl {
    let path = access_control_path(work_dir);
    fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

pub fn rotate_log_if_needed(path: &Path) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if meta.len() > MAX_LOG_BYTES {
        let backup = path.with_extension("log.old");
        let _ = fs::rename(path, backup);
        let _ = fs::write(path, b"");
    }
}

pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_mode_round_trips() {
        for (raw, expected) in [
            ("auto", ProxyMode::Auto),
            ("TPROXY", ProxyMode::Tproxy),
            ("tun", ProxyMode::Tun),
        ] {
            assert_eq!(ProxyMode::parse(raw), Some(expected));
            assert_eq!(ProxyMode::parse(expected.as_str()), Some(expected));
        }
        assert_eq!(ProxyMode::parse("vpn"), None);
    }

    #[test]
    fn daemon_config_defaults_are_sane() {
        let raw = r#"{"work_dir":"/data/adb/fhclash","app_uid":10234}"#;
        let cfg: DaemonConfig = serde_json::from_str(raw).unwrap();
        assert_eq!(cfg.mode, ProxyMode::Auto);
        assert!(cfg.bypass_private);
        assert!(!cfg.share_hotspot);
        assert!(!cfg.ipv6);
        assert_eq!(cfg.tproxy_port, TPROXY_PORT);
        assert_eq!(cfg.dns_port, DNS_PORT);
        assert_eq!(cfg.access_control.mode, AccessControlMode::All);
    }
}
