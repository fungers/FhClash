use std::sync::Arc;
use std::time::Duration;

use concord_api::Control;
use tokio_util::sync::CancellationToken;

use crate::platform::{RootPlatform, read_android_dns_props};
use crate::root_tun::{flush_android_dns, list_tether_interfaces, read_standby_probe_marks};

const DEBOUNCE_WINDOW: Duration = Duration::from_millis(300);

pub async fn run_netwatch(
    control: Arc<Control>,
    platform: Arc<RootPlatform>,
    cancel: CancellationToken,
    on_network_change: impl Fn(Vec<String>, Vec<String>) + Send + 'static,
) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        netlink_loop(control, platform, cancel, on_network_change).await;
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (control, platform, on_network_change);
        cancel.cancelled().await;
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn netlink_loop(
    control: Arc<Control>,
    platform: Arc<RootPlatform>,
    cancel: CancellationToken,
    on_network_change: impl Fn(Vec<String>, Vec<String>) + Send + 'static,
) {
    use std::os::fd::AsRawFd;
    use tokio::io::unix::AsyncFd;

    let Ok(fd) = open_netlink_socket() else {
        tracing::warn!("netlink unavailable; waiting without polling");
        cancel.cancelled().await;
        return;
    };
    let Ok(async_fd) = AsyncFd::new(fd) else {
        cancel.cancelled().await;
        return;
    };

    let mut buf = [0u8; 8192];
    let mut last_uplink: Option<(String, String)> = None;
    let mut last_sync: Option<std::time::Instant> = None;
    let mut last_conn_reset: Option<std::time::Instant> = None;
    loop {
        let readable = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            res = async_fd.readable() => res,
        };
        let Ok(mut guard) = readable else {
            break;
        };
        drain_netlink(async_fd.get_ref().as_raw_fd(), &mut buf);
        guard.clear_ready();

        let sleep = tokio::time::sleep(DEBOUNCE_WINDOW);
        tokio::pin!(sleep);
        let mut last_uplink: Option<(String, String)> = None;
    let mut last_sync: Option<std::time::Instant> = None;
    let mut last_conn_reset: Option<std::time::Instant> = None;
    loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                () = &mut sleep => break,
                res = async_fd.readable() => {
                    if let Ok(mut extra) = res {
                        drain_netlink(async_fd.get_ref().as_raw_fd(), &mut buf);
                        extra.clear_ready();
                    } else {
                        break;
                    }
                }
            }
        }

        let dns = read_android_dns_props();
        if !dns.is_empty() {
            let joined = dns.iter().map(|s| s.ip().to_string()).collect::<Vec<_>>().join(",");
            platform.set_system_dns(dns);
            control.engine().update_system_dns(joined);
        }
        let current_uplink = current_uplink_signature(&platform);
        let uplink_changed = last_uplink.as_ref() != Some(&current_uplink);
        let overdue = last_sync.is_none_or(|t| t.elapsed() > Duration::from_secs(30));
        if uplink_changed || overdue {
            last_uplink = Some(current_uplink);
            last_sync = Some(std::time::Instant::now());
            let marks = read_standby_probe_marks();
            let ifaces = list_tether_interfaces();
            on_network_change(marks, ifaces);
            let should_reset_conn = uplink_changed
                || last_conn_reset.is_none_or(|t| t.elapsed() >= Duration::from_secs(120));
            if should_reset_conn {
                last_conn_reset = Some(std::time::Instant::now());
                control.engine().reset_network();
            }
            flush_android_dns();
            tracing::info!("network change handled via netlink");
        } else {
            tracing::debug!("netlink event ignored (uplink unchanged, rules self-change)");
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn current_uplink_signature(platform: &RootPlatform) -> (String, String) {
    use concord_platform::Platform;
    let name = platform
        .default_interface()
        .map(|i| i.name.to_string())
        .unwrap_or_default();
    let token = read_uplink_ip_token(&name);
    (name, token)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_uplink_ip_token(iface: &str) -> String {
    if iface.is_empty() {
        return String::new();
    }
    if let Ok(out) = std::process::Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", iface])
        .output()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if let Some(pos) = parts.iter().position(|p| *p == "inet") {
                if let Some(cidr) = parts.get(pos + 1) {
                    return (*cidr).to_string();
                }
            }
        }
    }
    String::new()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_netlink_socket() -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{FromRawFd, OwnedFd};

    const RTMGRP_LINK: u32 = 1;
    const RTMGRP_IPV4_IFADDR: u32 = 0x10;
    const RTMGRP_IPV4_ROUTE: u32 = 0x40;
    const RTMGRP_IPV4_RULE: u32 = 0x80;
    const RTMGRP_IPV6_IFADDR: u32 = 0x100;
    const RTMGRP_IPV6_ROUTE: u32 = 0x400;

    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_groups = RTMGRP_LINK
        | RTMGRP_IPV4_IFADDR
        | RTMGRP_IPV4_ROUTE
        | RTMGRP_IPV4_RULE
        | RTMGRP_IPV6_IFADDR
        | RTMGRP_IPV6_ROUTE;
    let rc = unsafe {
        libc::bind(
            raw,
            (&raw const addr).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fd)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn drain_netlink(fd: libc::c_int, buf: &mut [u8]) {
    let mut last_uplink: Option<(String, String)> = None;
    let mut last_sync: Option<std::time::Instant> = None;
    let mut last_conn_reset: Option<std::time::Instant> = None;
    loop {
        let read = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if read <= 0 {
            break;
        }
    }
}
