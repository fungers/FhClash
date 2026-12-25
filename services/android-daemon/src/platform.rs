use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use concord_common::{FlowKey, Network, ProcessInfo, RawSocket};
use concord_platform::{InterfaceInfo, NativePlatform, Platform, Protection};

const PACKAGE_CACHE_TTL: Duration = Duration::from_secs(30);

struct PackageCache {
    loaded_at: Option<Instant>,
    by_app_id: HashMap<u32, String>,
}

pub struct RootPlatform {
    inner: NativePlatform,
    packages: RwLock<PackageCache>,
    cached_dns: RwLock<Vec<SocketAddr>>,
}

impl RootPlatform {
    pub fn new() -> Self {
        Self {
            inner: NativePlatform::new(),
            packages: RwLock::new(PackageCache {
                loaded_at: None,
                by_app_id: HashMap::new(),
            }),
            cached_dns: RwLock::new(Vec::new()),
        }
    }

    pub fn set_system_dns(&self, servers: Vec<SocketAddr>) {
        if let Ok(mut guard) = self.cached_dns.write() {
            *guard = servers;
        }
    }

    fn resolve_package(&self, uid: u32) -> String {
        let app_id = uid % 100_000;
        if let Ok(guard) = self.packages.read()
            && guard
                .loaded_at
                .is_some_and(|t| t.elapsed() < PACKAGE_CACHE_TTL)
            && let Some(pkg) = guard.by_app_id.get(&app_id)
        {
            return pkg.clone();
        }
        let parsed = read_packages_list("/data/system/packages.list");
        let found = parsed.get(&app_id).cloned().unwrap_or_default();
        if let Ok(mut guard) = self.packages.write() {
            guard.loaded_at = Some(Instant::now());
            guard.by_app_id = parsed;
        }
        found
    }

    fn lookup_uid_blocking(network: Network, src: SocketAddr) -> Option<u32> {
        let files: &[(&str, bool)] = match (network, src.is_ipv6()) {
            (Network::Tcp, false) => &[("/proc/net/tcp", false), ("/proc/net/tcp6", true)],
            (Network::Tcp, true) => &[("/proc/net/tcp6", true), ("/proc/net/tcp", false)],
            (Network::Udp, false) => &[("/proc/net/udp", false), ("/proc/net/udp6", true)],
            (Network::Udp, true) => &[("/proc/net/udp6", true), ("/proc/net/udp", false)],
        };
        for (path, is_v6) in files {
            if let Ok(content) = fs::read_to_string(path)
                && let Some(uid) = find_uid_in_proc_net(&content, src.port(), *is_v6)
            {
                return Some(uid);
            }
        }
        None
    }
}

pub fn find_uid_in_proc_net(content: &str, local_port: u16, _is_v6: bool) -> Option<u32> {
    let port_hex = format!("{local_port:04X}");
    for line in content.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let _sl = fields.next()?;
        let local_addr = fields.next()?;
        let _rem_addr = fields.next()?;
        let _state = fields.next()?;
        let _queue = fields.next()?;
        let _timer = fields.next()?;
        let _retrans = fields.next()?;
        let uid_str = fields.next()?;
        if let Some((_, port)) = local_addr.rsplit_once(':')
            && port.eq_ignore_ascii_case(&port_hex)
            && let Ok(uid) = uid_str.parse::<u32>()
        {
            return Some(uid);
        }
    }
    None
}

pub fn parse_packages_list(content: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(package) = parts.next() else {
            continue;
        };
        let Some(uid_raw) = parts.next() else {
            continue;
        };
        if let Ok(uid) = uid_raw.parse::<u32>() {
            map.entry(uid % 100_000)
                .or_insert_with(|| package.to_string());
        }
    }
    map
}

fn read_packages_list(path: &str) -> HashMap<u32, String> {
    fs::read_to_string(path)
        .map(|text| parse_packages_list(&text))
        .unwrap_or_default()
}

pub fn read_android_dns_props() -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for key in ["net.dns1", "net.dns2", "net.dns3", "net.dns4"] {
        let Ok(output) = std::process::Command::new("getprop").arg(key).output() else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let val = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if let Ok(ip) = val.parse::<IpAddr>()
            && !ip.is_unspecified()
            && !ip.is_loopback()
        {
            let addr = SocketAddr::new(ip, 53);
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

#[async_trait]
impl Platform for RootPlatform {
    fn protect(&self, _socket: RawSocket) -> Protection {
        Protection::Protected
    }

    async fn find_owner(&self, flow: &FlowKey) -> Option<ProcessInfo> {
        let (network, src) = (flow.network, flow.src);
        let uid = tokio::task::spawn_blocking(move || Self::lookup_uid_blocking(network, src))
            .await
            .ok()
            .flatten()?;
        let pkg = self.resolve_package(uid);
        let name = if pkg.is_empty() {
            format!("uid:{uid}")
        } else {
            pkg.clone()
        };
        Some(ProcessInfo {
            uid: Some(uid),
            name,
            path: pkg,
        })
    }

    fn default_interface(&self) -> Option<InterfaceInfo> {
        self.inner.default_interface()
    }

    fn interface_for(&self, dest: IpAddr) -> Option<InterfaceInfo> {
        self.inner.interface_for(dest)
    }

    fn interface_by_name(&self, name: &str) -> Option<InterfaceInfo> {
        self.inner.interface_by_name(name)
    }

    fn system_dns(&self) -> Option<Vec<SocketAddr>> {
        if let Ok(guard) = self.cached_dns.read()
            && !guard.is_empty()
        {
            return Some(guard.clone());
        }
        let props = read_android_dns_props();
        if !props.is_empty() {
            self.set_system_dns(props.clone());
            return Some(props);
        }
        self.inner.system_dns()
    }

    fn is_local_ip(&self, ip: IpAddr) -> bool {
        self.inner.is_local_ip(ip)
    }

    fn local_prefixes(&self) -> Vec<(IpAddr, u8)> {
        self.inner.local_prefixes()
    }

    fn set_excluded_interfaces(&self, names: Vec<String>) {
        self.inner.set_excluded_interfaces(names);
    }

    fn set_tun_dns_servers(&self, servers: Vec<IpAddr>) {
        self.inner.set_tun_dns_servers(servers);
    }

    fn network_changed(&self) {
        self.inner.network_changed();
    }
}

pub fn new_root_platform() -> Arc<RootPlatform> {
    Arc::new(RootPlatform::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_and_packages_list() {
        let proc_tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:C350 01010101:01BB 01 00000000:00000000 00:00000000 00000000 10234 0 12345
";
        assert_eq!(find_uid_in_proc_net(proc_tcp, 0xC350, false), Some(10234));
        assert_eq!(find_uid_in_proc_net(proc_tcp, 1234, false), None);

        let pkgs = "\
com.android.chrome 10123 0 /data/user/0/com.android.chrome default:targetSdkVersion=35 none 0 1
com.tencent.mm 99910234 0 /data/user/999/com.tencent.mm default:targetSdkVersion=34 none 0 1
";
        let map = parse_packages_list(pkgs);
        assert_eq!(map.get(&10123).map(String::as_str), Some("com.android.chrome"));
        assert_eq!(map.get(&10234).map(String::as_str), Some("com.tencent.mm"));
    }
}
