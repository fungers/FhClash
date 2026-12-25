use std::hash::{Hash, Hasher};
use std::process::Command;
use std::sync::Mutex;

use crate::config::{AccessControl, AccessControlMode, SELF_MARK, TUN_DEVICE, TUN_IPV4_CIDR, TUN_IPV6_CIDR, TUN_MTU, TUN_ROUTE_TABLE};
use crate::tproxy::{NetCommand, run_best_effort, run_command};

pub fn probe_tun_support() -> bool {
    std::path::Path::new("/dev/net/tun").exists()
}

const TUN_RULE_PREFS: &[&str] = &[
    "8920", "8930", "8990", "8995", "9000", "9001", "9002", "9003", "9010",
];

fn run_rule_del_loop(fam: &str, pref: &str) {
    for _ in 0..256 {
        if !run_command(&NetCommand {
            program: "ip".into(),
            args: vec![fam.into(), "rule".into(), "del".into(), "pref".into(), pref.into()],
        }) {
            break;
        }
    }
}

pub fn build_tun_rule_cleanup_commands() -> Vec<NetCommand> {
    let mut cmds = Vec::new();
    let table = TUN_ROUTE_TABLE.to_string();
    for fam in ["-4", "-6"] {
        for pref in TUN_RULE_PREFS {
            cmds.push(NetCommand {
                program: "ip".into(),
                args: vec![fam.into(), "rule".into(), "del".into(), "pref".into(), (*pref).into()],
            });
        }
        cmds.push(NetCommand {
            program: "ip".into(),
            args: vec![fam.into(), "route".into(), "flush".into(), "table".into(), table.clone()],
        });
    }
    cmds
}

pub fn build_tun_cleanup_commands() -> Vec<NetCommand> {
    let mut cmds = build_tun_rule_cleanup_commands();
    cmds.push(NetCommand {
        program: "ip".into(),
        args: vec!["link".into(), "set".into(), TUN_DEVICE.into(), "down".into()],
    });
    cmds.push(NetCommand {
        program: "ip".into(),
        args: vec!["link".into(), "del".into(), TUN_DEVICE.into()],
    });
    cmds
}

pub fn setup_tun_interface(ipv6: bool) {
    let _ = run_command(&NetCommand::new_ref(
        "ip",
        ["addr", "replace", TUN_IPV4_CIDR, "dev", TUN_DEVICE],
    ));
    if ipv6 {
        let _ = run_command(&NetCommand::new_ref(
            "ip",
            ["addr", "replace", TUN_IPV6_CIDR, "dev", TUN_DEVICE],
        ));
    }
    let mtu = TUN_MTU.to_string();
    let _ = run_command(&NetCommand::new_ref(
        "ip",
        ["link", "set", TUN_DEVICE, "mtu", mtu.as_str(), "up"],
    ));
}

pub fn build_tun_refresh_commands(
    ipv6: bool,
    share_hotspot: bool,
    access_control: &AccessControl,
    standby_marks: &[String],
    tether_ifaces: &[String],
) -> Vec<NetCommand> {
    let mut cmds = build_tun_rule_cleanup_commands();
    let table = TUN_ROUTE_TABLE.to_string();
    let self_mark = format!("0x{SELF_MARK:x}/0x{SELF_MARK:x}");

    for (fam, default_cidr, has_family) in [
        ("-4", "0.0.0.0/0", true),
        ("-6", "::/0", ipv6),
    ] {
        if !has_family {
            continue;
        }
        cmds.push(NetCommand {
            program: "ip".into(),
            args: vec![fam.into(), "route".into(), "add".into(), default_cidr.into(), "dev".into(), TUN_DEVICE.into(), "table".into(), table.clone()],
        });
        cmds.push(NetCommand {
            program: "ip".into(),
            args: vec![fam.into(), "rule".into(), "add".into(), "pref".into(), "8920".into(), "fwmark".into(), self_mark.clone(), "goto".into(), "9010".into()],
        });
        for mark in standby_marks {
            for uid in ["1073-1073", "1051-1051"] {
                cmds.push(NetCommand {
                    program: "ip".into(),
                    args: vec![fam.into(), "rule".into(), "add".into(), "pref".into(), "8930".into(), "fwmark".into(), format!("{mark}/0x1ffff"), "uidrange".into(), uid.into(), "goto".into(), "9010".into()],
                });
            }
        }
        if !share_hotspot {
            cmds.push(NetCommand {
                program: "ip".into(),
                args: vec![fam.into(), "rule".into(), "add".into(), "pref".into(), "8990".into(), "uidrange".into(), "1052-1052".into(), "goto".into(), "9010".into()],
            });
            cmds.push(NetCommand {
                program: "ip".into(),
                args: vec![fam.into(), "rule".into(), "add".into(), "pref".into(), "8990".into(), "lookup".into(), "local_network".into(), "suppress_prefixlength".into(), "0".into()],
            });
            for iface in tether_ifaces {
                cmds.push(NetCommand {
                    program: "ip".into(),
                    args: vec![fam.into(), "rule".into(), "add".into(), "pref".into(), "8990".into(), "iif".into(), iface.clone(), "goto".into(), "9010".into()],
                });
            }
        }
        if fam == "-4" {
            cmds.push(NetCommand {
                program: "ip".into(),
                args: vec![fam.into(), "rule".into(), "add".into(), "pref".into(), "8995".into(), "to".into(), "198.18.0.0/16".into(), "lookup".into(), table.clone()],
            });
        }
        push_uid_rules(&mut cmds, fam, &table, access_control);
        cmds.push(NetCommand {
            program: "ip".into(),
            args: vec![fam.into(), "rule".into(), "add".into(), "pref".into(), "9010".into(), "nop".into()],
        });
    }
    cmds
}

fn apply_tun_ipv6_guard(ipv6: bool) {
    let _ = run_command(&NetCommand {
        program: "ip6tables".into(),
        args: vec!["-w".into(), "5".into(), "-D".into(), "OUTPUT".into(), "-o".into(), TUN_DEVICE.into(), "-j".into(), "REJECT".into()],
    });
    let _ = run_command(&NetCommand {
        program: "ip6tables".into(),
        args: vec!["-w".into(), "5".into(), "-D".into(), "OUTPUT".into(), "-o".into(), TUN_DEVICE.into(), "-j".into(), "REJECT".into(), "--reject-with".into(), "icmp6-port-unreachable".into()],
    });
    if !ipv6 {
        let _ = run_command(&NetCommand {
            program: "ip6tables".into(),
            args: vec!["-w".into(), "5".into(), "-I".into(), "OUTPUT".into(), "1".into(), "-o".into(), TUN_DEVICE.into(), "-j".into(), "REJECT".into(), "--reject-with".into(), "icmp6-port-unreachable".into()],
        });
    }
}

fn push_uid_rules(cmds: &mut Vec<NetCommand>, fam: &str, table: &str, ac: &AccessControl) {
    match ac.mode {
        AccessControlMode::All => {
            cmds.push(NetCommand {
                program: "ip".into(),
                args: vec![fam.into(), "rule".into(), "add".into(), "pref".into(), "9001".into(), "lookup".into(), table.into()],
            });
        }
        AccessControlMode::Whitelist => {
            for uid in &ac.uids {
                cmds.push(NetCommand {
                    program: "ip".into(),
                    args: vec![fam.into(), "rule".into(), "add".into(), "pref".into(), "9001".into(), "uidrange".into(), format!("{uid}-{uid}"), "lookup".into(), table.into()],
                });
            }
        }
        AccessControlMode::Blacklist => {
            for uid in &ac.uids {
                cmds.push(NetCommand {
                    program: "ip".into(),
                    args: vec![fam.into(), "rule".into(), "add".into(), "pref".into(), "9000".into(), "uidrange".into(), format!("{uid}-{uid}"), "goto".into(), "9010".into()],
                });
            }
            cmds.push(NetCommand {
                program: "ip".into(),
                args: vec![fam.into(), "rule".into(), "add".into(), "pref".into(), "9001".into(), "lookup".into(), table.into()],
            });
        }
    }
}

pub fn apply_root_tun_rules(
    ipv6: bool,
    share_hotspot: bool,
    access_control: &AccessControl,
    standby_marks: &[String],
    tether_ifaces: &[String],
) {
    let cmds = build_tun_refresh_commands(
        ipv6,
        share_hotspot,
        access_control,
        standby_marks,
        tether_ifaces,
    );
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for cmd in &cmds {
        cmd.program.hash(&mut hasher);
        cmd.args.hash(&mut hasher);
    }
    let hash = hasher.finish();
    static LAST_TUN_HASH: Mutex<Option<u64>> = Mutex::new(None);
    if let Ok(guard) = LAST_TUN_HASH.lock() {
        if *guard == Some(hash) {
            apply_tun_ipv6_guard(ipv6);
            return;
        }
    }
    for fam in ["-4", "-6"] {
        for pref in TUN_RULE_PREFS {
            run_rule_del_loop(fam, pref);
        }
    }
    run_best_effort(&cmds);
    apply_tun_ipv6_guard(ipv6);
    if let Ok(mut guard) = LAST_TUN_HASH.lock() {
        *guard = Some(hash);
    }
}

pub fn cleanup_root_tun() {
    for fam in ["-4", "-6"] {
        for pref in TUN_RULE_PREFS {
            run_rule_del_loop(fam, pref);
        }
    }
    run_best_effort(&build_tun_cleanup_commands());
    apply_tun_ipv6_guard(true);
}

#[cfg(unix)]
pub fn open_tun_device(name: &str) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::{FromRawFd, OwnedFd};

    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

    #[repr(C)]
    struct IfReq {
        name: [u8; libc::IFNAMSIZ],
        flags: libc::c_short,
        _pad: [u8; 22],
    }

    let dev = CString::new("/dev/net/tun").map_err(std::io::Error::other)?;
    let raw = unsafe { libc::open(dev.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut req = IfReq {
        name: [0; libc::IFNAMSIZ],
        flags: IFF_TUN | IFF_NO_PI,
        _pad: [0; 22],
    };
    let bytes = name.as_bytes();
    let len = bytes.len().min(libc::IFNAMSIZ - 1);
    req.name[..len].copy_from_slice(&bytes[..len]);
    let rc = unsafe { libc::ioctl(raw, TUNSETIFF as _, &mut req) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fd)
}

#[cfg(not(unix))]
pub fn open_tun_device(_name: &str) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

pub fn parse_standby_probe_marks(ip_rule_output: &str) -> Vec<String> {
    let mut marks = Vec::new();
    for line in ip_rule_output.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("13000:") && !trimmed.starts_with("16000:") {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        for pair in tokens.windows(2) {
            if pair[0] == "fwmark"
                && let Some((mark, mask)) = pair[1].split_once('/')
                && mask.eq_ignore_ascii_case("0x1ffff")
                && mark.starts_with("0x1")
                && !marks.contains(&mark.to_string())
            {
                marks.push(mark.to_string());
            }
        }
    }
    marks
}

pub fn list_tether_interfaces() -> Vec<String> {
    let Ok(output) = Command::new("ip").args(["-o", "link", "show", "up"]).output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    parse_tether_interfaces(&text)
}

pub fn parse_tether_interfaces(ip_link_output: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in ip_link_output.lines() {
        let Some(rest) = line.split_once(": ").map(|(_, r)| r) else {
            continue;
        };
        let name = rest.split([':', '@', ' ']).next().unwrap_or("");
        let matched = name.starts_with("ap")
            || name.starts_with("swlan")
            || name.starts_with("softap")
            || name.starts_with("rndis")
            || name.starts_with("ncm")
            || name == "bt-pan"
            || (name.starts_with("wlan")
                && name
                    .strip_prefix("wlan")
                    .and_then(|n| n.parse::<u32>().ok())
                    .is_some_and(|n| n >= 1));
        if matched && !out.contains(&name.to_string()) {
            out.push(name.to_string());
        }
    }
    out
}

pub fn read_standby_probe_marks() -> Vec<String> {
    let mut all = Vec::new();
    for fam in ["-4", "-6"] {
        if let Ok(output) = Command::new("ip").args([fam, "rule", "show"]).output() {
            for mark in parse_standby_probe_marks(&String::from_utf8_lossy(&output.stdout)) {
                if !all.contains(&mark) {
                    all.push(mark);
                }
            }
        }
    }
    all
}

pub fn flush_android_dns() {
    let _ = Command::new("ndc").args(["resolver", "flushdefaultif"]).status();
    if let Ok(output) = Command::new("ip").args(["-4", "rule", "show"]).output() {
        let text = String::from_utf8_lossy(&output.stdout);
        for mark in parse_standby_probe_marks(&text) {
            if let Some(hex) = mark.strip_prefix("0x1")
                && let Ok(net_id) = u32::from_str_radix(hex, 16)
                && net_id > 0
            {
                let _ = Command::new("ndc")
                    .args(["resolver", "flushnet", &net_id.to_string()])
                    .status();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_standby_marks_and_tether_ifaces() {
        let rules = "\
13000: from all fwmark 0x10064/0x1ffff lookup 1024
16000: from all fwmark 0x10065/0x1ffff lookup 1032
31000: from all fwmark 0x0/0xffff lookup 1024
";
        assert_eq!(parse_standby_probe_marks(rules), vec!["0x10064", "0x10065"]);

        let links = "\
1: lo: <LOOPBACK,UP> mtu 65536
12: wlan0: <BROADCAST,UP> mtu 1500
15: ap0: <BROADCAST,UP> mtu 1500
18: swlan1: <BROADCAST,UP> mtu 1500
19: rndis0: <BROADCAST,UP> mtu 1500
20: wlan1: <BROADCAST,UP> mtu 1500
";
        assert_eq!(
            parse_tether_interfaces(links),
            vec!["ap0", "swlan1", "rndis0", "wlan1"]
        );
    }

    #[test]
    fn tun_routes_include_self_bypass_and_fake_ip() {
        let cmds = build_tun_refresh_commands(
            false,
            false,
            &AccessControl::default(),
            &["0x10064".into()],
            &["ap0".into()],
        );
        assert!(cmds.iter().any(|c| c.args.contains(&"8920".to_string())));
        assert!(cmds.iter().any(|c| c.args.contains(&"8930".to_string())));
        assert!(cmds.iter().any(|c| c.args.contains(&"8990".to_string())));
        assert!(cmds.iter().any(|c| c.args.contains(&"198.18.0.0/16".to_string())));
        assert!(cmds.iter().all(|c| !(c.program == "ip6tables" && c.args.contains(&"-I".to_string()))));
        assert!(!cmds.iter().any(|c| c.args.contains(&"del".to_string()) && c.args.contains(&"link".to_string())));
    }
}
