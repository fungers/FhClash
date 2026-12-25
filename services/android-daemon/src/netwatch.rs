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
        let marks = read_standby_probe_marks();
        let ifaces = list_tether_interfaces();
        on_network_change(marks, ifaces);
        control.engine().reset_network();
        flush_android_dns();
        tracing::info!("network change handled via netlink");
    }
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
    loop {
        let read = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if read <= 0 {
            break;
        }
    }
}
