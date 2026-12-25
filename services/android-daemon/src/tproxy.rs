use std::hash::{Hash, Hasher};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use crate::config::{
    AccessControl, AccessControlMode, DNS_PORT, SELF_MARK, TPROXY_MARK, TPROXY_PORT,
    TPROXY_ROUTE_TABLE, TPROXY_V6_PORT, TUN_DEVICE,
};

pub const CHAIN_LOCAL: &str = "FHCLASH_LOCAL";
pub const CHAIN_EXTERNAL: &str = "FHCLASH_EXTERNAL";
pub const CHAIN_DIVERT: &str = "FHCLASH_DIVERT";
pub const CHAIN_DNS: &str = "FHCLASH_DNS";

pub const RESERVED_V4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
];

pub const RESERVED_V6: &[&str] = &[
    "::/128",
    "::1/128",
    "64:ff9b::/96",
    "100::/64",
    "2001:db8::/32",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

pub const TETHER_IFACE_PATTERNS: &[&str] = &[
    "ap+",
    "swlan+",
    "softap+",
    "rndis+",
    "ncm+",
    "bt-pan",
    "wlan1+",
];

pub const SYSTEM_BYPASS_UIDS: &[u32] = &[1051, 1052, 1073];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetCommand {
    pub program: String,
    pub args: Vec<String>,
}

impl NetCommand {
    pub fn new_ref(program: &str, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self::new(program, args)
    }

    fn new(program: &str, args: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            program: program.to_string(),
            args: args.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct TproxySpec {
    pub tproxy_port: u16,
    pub tproxy_v6_port: u16,
    pub dns_port: u16,
    pub self_mark: u32,
    pub tproxy_mark: u32,
    pub route_table: u32,
    pub ipv6: bool,
    pub share_hotspot: bool,
    pub bypass_private: bool,
    pub access_control: AccessControl,
    pub tether_ifaces: Vec<String>,
}

impl Default for TproxySpec {
    fn default() -> Self {
        Self {
            tproxy_port: TPROXY_PORT,
            tproxy_v6_port: TPROXY_V6_PORT,
            dns_port: DNS_PORT,
            self_mark: SELF_MARK,
            tproxy_mark: TPROXY_MARK,
            route_table: TPROXY_ROUTE_TABLE,
            ipv6: false,
            share_hotspot: false,
            bypass_private: true,
            access_control: AccessControl::default(),
            tether_ifaces: Vec::new(),
        }
    }
}

pub fn run_command(cmd: &NetCommand) -> bool {
    let mut args = Vec::with_capacity(cmd.args.len());
    let mut i = 0;
    while i < cmd.args.len() {
        if cmd.args[i] == "-w" {
            args.push("-w".into());
            args.push("5".into());
            if i + 1 < cmd.args.len() && cmd.args[i + 1].chars().all(|c| c.is_ascii_digit()) {
                i += 1;
            }
        } else {
            args.push(cmd.args[i].clone());
        }
        i += 1;
    }
    Command::new(&cmd.program)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

static LAST_RULES_HASH: Mutex<Option<u64>> = Mutex::new(None);

pub fn reset_rules_cache() {
    if let Ok(mut guard) = LAST_RULES_HASH.lock() {
        *guard = None;
    }
}

pub fn run_best_effort(cmds: &[NetCommand]) {
    for cmd in cmds {
        let _ = run_command(cmd);
    }
}

pub fn command_exists(name: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {name} >/dev/null 2>&1")])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn probe_tproxy_support() -> bool {
    if !command_exists("iptables") {
        return false;
    }
    if let Ok(targets) = std::fs::read_to_string("/proc/net/ip_tables_targets")
        && targets.lines().any(|line| line.trim() == "TPROXY")
    {
        return true;
    }
    let test_chain = "FHCLASH_TPROXY_TEST";
    let _ = run_command(&NetCommand::new("iptables", ["-w", "-t", "mangle", "-F", test_chain]));
    let _ = run_command(&NetCommand::new("iptables", ["-w", "-t", "mangle", "-X", test_chain]));
    if !run_command(&NetCommand::new("iptables", ["-w", "-t", "mangle", "-N", test_chain])) {
        return false;
    }
    let ok = run_command(&NetCommand::new(
        "iptables",
        [
            "-w", "-t", "mangle", "-A", test_chain, "-p", "tcp", "-j", "TPROXY",
            "--on-port", "7894", "--tproxy-mark", "0x2026/0x2026",
        ],
    ));
    let _ = run_command(&NetCommand::new("iptables", ["-w", "-t", "mangle", "-F", test_chain]));
    let _ = run_command(&NetCommand::new("iptables", ["-w", "-t", "mangle", "-X", test_chain]));
    ok
}

pub fn build_cleanup_commands() -> Vec<NetCommand> {
    let mut cmds = Vec::new();
    for tool in ["iptables", "ip6tables"] {
        cmds.push(NetCommand::new(
            tool,
            [
                "-w", "5", "-t", "mangle", "-D", "PREROUTING", "-p", "tcp", "-m", "socket",
                "--transparent", "-j", CHAIN_DIVERT,
            ],
        ));
        for (table, parent, chain) in [
            ("mangle", "OUTPUT", CHAIN_LOCAL),
            ("mangle", "PREROUTING", CHAIN_EXTERNAL),
            ("mangle", "PREROUTING", CHAIN_DIVERT),
            ("mangle", "OUTPUT", CHAIN_DNS),
            ("nat", "OUTPUT", CHAIN_DNS),
        ] {
            cmds.push(NetCommand::new(
                tool,
                ["-w", "5", "-t", table, "-D", parent, "-j", chain],
            ));
        }
        cmds.push(NetCommand::new(
            tool,
            ["-w", "5", "-t", "nat", "-D", "PREROUTING", "-j", CHAIN_DNS],
        ));
        for proto in ["udp", "tcp"] {
            cmds.push(NetCommand::new(
                tool,
                [
                    "-w", "5", "-t", "nat", "-D", "PREROUTING", "-p", proto, "--dport", "53",
                    "-j", "REDIRECT", "--to-ports", "1053",
                ],
            ));
        }
        cmds.push(NetCommand::new(
            tool,
            [
                "-w", "5", "-t", "mangle", "-D", "PREROUTING", "-i", "lo", "-j", CHAIN_EXTERNAL,
            ],
        ));
        for pattern in TETHER_IFACE_PATTERNS {
            cmds.push(NetCommand::new(
                tool,
                ["-w", "5", "-t", "mangle", "-D", "PREROUTING", "-i", pattern, "-j", CHAIN_EXTERNAL],
            ));
        }
        for (table, chain) in [
            ("mangle", CHAIN_LOCAL),
            ("mangle", CHAIN_EXTERNAL),
            ("mangle", CHAIN_DIVERT),
            ("mangle", CHAIN_DNS),
            ("nat", CHAIN_DNS),
        ] {
            cmds.push(NetCommand::new(tool, ["-w", "5", "-t", table, "-F", chain]));
            cmds.push(NetCommand::new(tool, ["-w", "5", "-t", table, "-X", chain]));
        }
        cmds.push(NetCommand::new(
            tool,
            ["-w", "5", "-D", "OUTPUT", "-o", TUN_DEVICE, "-j", "RETURN"],
        ));
    }
    cmds.push(NetCommand::new(
        "ip6tables",
        [
            "-w", "5", "-D", "OUTPUT", "-o", TUN_DEVICE, "-j", "REJECT", "--reject-with",
            "icmp6-port-unreachable",
        ],
    ));
    cmds.push(NetCommand::new(
        "ip6tables",
        ["-w", "5", "-D", "OUTPUT", "-o", TUN_DEVICE, "-j", "REJECT"],
    ));
    let mark_hex = format!("0x{TPROXY_MARK:x}");
    let table_str = TPROXY_ROUTE_TABLE.to_string();
    for fam in ["-4", "-6"] {
        for _ in 0..8 {
            cmds.push(NetCommand::new("ip", [fam, "rule", "del", "pref", "100"]));
            cmds.push(NetCommand::new(
                "ip",
                [fam, "rule", "del", "fwmark", &mark_hex, "lookup", &table_str],
            ));
        }
        cmds.push(NetCommand::new("ip", [fam, "route", "flush", "table", &table_str]));
    }
    cmds
}

pub fn build_setup_commands(spec: &TproxySpec) -> Vec<NetCommand> {
    let mut cmds = build_cleanup_commands();
    let self_mark = format!("0x{:x}/0x{:x}", spec.self_mark, spec.self_mark);
    let tproxy_mark = format!("0x{:x}", spec.tproxy_mark);
    let tproxy_mark_mask = format!("0x{:x}/0x{:x}", spec.tproxy_mark, spec.tproxy_mark);
    let table = spec.route_table.to_string();
    let tproxy_port = spec.tproxy_port.to_string();
    let dns_port = spec.dns_port.to_string();

    cmds.push(NetCommand::new(
        "ip",
        ["-4", "rule", "add", "pref", "100", "fwmark", &tproxy_mark_mask, "lookup", &table],
    ));
    cmds.push(NetCommand::new(
        "ip",
        ["-4", "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", &table],
    ));
    if spec.ipv6 {
        cmds.push(NetCommand::new(
            "ip",
            ["-6", "rule", "add", "pref", "100", "fwmark", &tproxy_mark_mask, "lookup", &table],
        ));
        cmds.push(NetCommand::new(
            "ip",
            ["-6", "route", "add", "local", "::/0", "dev", "lo", "table", &table],
        ));
    }

    build_family_rules(
        &mut cmds,
        "iptables",
        RESERVED_V4,
        &self_mark,
        &tproxy_mark,
        &tproxy_mark_mask,
        &tproxy_port,
        &dns_port,
        spec,
        false,
    );
    if spec.ipv6 {
        let tproxy_v6_port = spec.tproxy_v6_port.to_string();
        build_family_rules(
            &mut cmds,
            "ip6tables",
            RESERVED_V6,
            &self_mark,
            &tproxy_mark,
            &tproxy_mark_mask,
            &tproxy_v6_port,
            &dns_port,
            spec,
            true,
        );
    }
    cmds
}

#[allow(clippy::too_many_arguments)]
fn build_family_rules(
    cmds: &mut Vec<NetCommand>,
    tool: &str,
    reserved: &[&str],
    self_mark: &str,
    tproxy_mark: &str,
    tproxy_mark_mask: &str,
    tproxy_port: &str,
    dns_port: &str,
    spec: &TproxySpec,
    is_v6: bool,
) {
    cmds.push(NetCommand::new(tool, ["-w", "-t", "mangle", "-N", CHAIN_DIVERT]));
    cmds.push(NetCommand::new(
        tool,
        ["-w", "-t", "mangle", "-A", CHAIN_DIVERT, "-j", "MARK", "--set-mark", tproxy_mark],
    ));
    cmds.push(NetCommand::new(
        tool,
        ["-w", "-t", "mangle", "-A", CHAIN_DIVERT, "-j", "ACCEPT"],
    ));

    cmds.push(NetCommand::new(tool, ["-w", "-t", "mangle", "-N", CHAIN_LOCAL]));
    cmds.push(NetCommand::new(
        tool,
        ["-w", "-t", "mangle", "-A", CHAIN_LOCAL, "-m", "mark", "--mark", self_mark, "-j", "RETURN"],
    ));
    for uid in SYSTEM_BYPASS_UIDS {
        let uid_s = uid.to_string();
        cmds.push(NetCommand::new(
            tool,
            ["-w", "-t", "mangle", "-A", CHAIN_LOCAL, "-m", "owner", "--uid-owner", &uid_s, "-j", "RETURN"],
        ));
    }
    cmds.push(NetCommand::new(
        tool,
        ["-w", "-t", "mangle", "-A", CHAIN_LOCAL, "-o", "lo", "-j", "RETURN"],
    ));
    if spec.bypass_private {
        for cidr in reserved {
            cmds.push(NetCommand::new(
                tool,
                ["-w", "-t", "mangle", "-A", CHAIN_LOCAL, "-d", cidr, "-j", "RETURN"],
            ));
        }
    }
    for proto in ["tcp", "udp"] {
        cmds.push(NetCommand::new(
            tool,
            ["-w", "-t", "mangle", "-A", CHAIN_LOCAL, "-p", proto, "--dport", "53", "-j", "RETURN"],
        ));
    }
    push_access_control_rules(cmds, tool, CHAIN_LOCAL, &spec.access_control, tproxy_mark);

    cmds.push(NetCommand::new(tool, ["-w", "-t", "mangle", "-N", CHAIN_EXTERNAL]));
    cmds.push(NetCommand::new(
        tool,
        ["-w", "-t", "mangle", "-A", CHAIN_EXTERNAL, "-m", "mark", "--mark", self_mark, "-j", "RETURN"],
    ));
    cmds.push(NetCommand::new(
        tool,
        ["-w", "-t", "mangle", "-A", CHAIN_EXTERNAL, "-o", "lo", "-m", "mark", "!", "--mark", tproxy_mark_mask, "-j", "RETURN"],
    ));
    if spec.bypass_private {
        for cidr in reserved {
            cmds.push(NetCommand::new(
                tool,
                ["-w", "-t", "mangle", "-A", CHAIN_EXTERNAL, "-d", cidr, "-j", "RETURN"],
            ));
        }
    }
    if !spec.share_hotspot {
        for pattern in TETHER_IFACE_PATTERNS {
            cmds.push(NetCommand::new(
                tool,
                ["-w", "-t", "mangle", "-A", CHAIN_EXTERNAL, "-i", pattern, "-j", "RETURN"],
            ));
        }
        for iface in &spec.tether_ifaces {
            cmds.push(NetCommand::new(
                tool,
                ["-w", "-t", "mangle", "-A", CHAIN_EXTERNAL, "-i", iface, "-j", "RETURN"],
            ));
        }
    }
    for proto in ["tcp", "udp"] {
        cmds.push(NetCommand::new(
            tool,
            ["-w", "-t", "mangle", "-A", CHAIN_EXTERNAL, "-p", proto, "--dport", "53", "-j", "RETURN"],
        ));
    }
    for proto in ["tcp", "udp"] {
        cmds.push(NetCommand::new(
            tool,
            [
                "-w", "-t", "mangle", "-A", CHAIN_EXTERNAL, "-p", proto, "-m", "mark",
                "--mark", tproxy_mark_mask, "-j", "TPROXY",
                "--on-port", tproxy_port, "--tproxy-mark", tproxy_mark_mask,
            ],
        ));
    }
    if spec.share_hotspot {
        for proto in ["tcp", "udp"] {
            cmds.push(NetCommand::new(
                tool,
                [
                    "-w", "-t", "mangle", "-A", CHAIN_EXTERNAL, "-p", proto, "-j", "TPROXY",
                    "--on-port", tproxy_port, "--tproxy-mark", tproxy_mark_mask,
                ],
            ));
        }
    }

    cmds.push(NetCommand::new(
        tool,
        [
            "-w", "-t", "mangle", "-I", "PREROUTING", "-p", "tcp", "-m", "socket",
            "--transparent", "-j", CHAIN_DIVERT,
        ],
    ));
    cmds.push(NetCommand::new(
        tool,
        ["-w", "-t", "mangle", "-A", "PREROUTING", "-i", "lo", "-j", CHAIN_EXTERNAL],
    ));
    if spec.share_hotspot {
        for pattern in TETHER_IFACE_PATTERNS {
            cmds.push(NetCommand::new(
                tool,
                ["-w", "-t", "mangle", "-A", "PREROUTING", "-i", pattern, "-j", CHAIN_EXTERNAL],
            ));
        }
        for iface in &spec.tether_ifaces {
            cmds.push(NetCommand::new(
                tool,
                ["-w", "-t", "mangle", "-A", "PREROUTING", "-i", iface, "-j", CHAIN_EXTERNAL],
            ));
        }
    }
    cmds.push(NetCommand::new(
        tool,
        ["-w", "-t", "mangle", "-A", "OUTPUT", "-j", CHAIN_LOCAL],
    ));

    if is_v6 {
        return;
    }
    cmds.push(NetCommand::new(tool, ["-w", "-t", "nat", "-N", CHAIN_DNS]));
    push_dns_rules(
        cmds,
        tool,
        "nat",
        &spec.access_control,
        self_mark,
        false,
        dns_port,
        &tproxy_mark_mask,
    );
    cmds.push(NetCommand::new(
        tool,
        ["-w", "-t", "nat", "-A", "OUTPUT", "-j", CHAIN_DNS],
    ));
    if spec.share_hotspot {
        for proto in ["udp", "tcp"] {
            cmds.push(NetCommand::new(
                tool,
                [
                    "-w", "-t", "nat", "-A", "PREROUTING", "-p", proto, "--dport", "53",
                    "-j", "REDIRECT", "--to-ports", dns_port,
                ],
            ));
        }
    }
}

fn push_dns_rules(
    cmds: &mut Vec<NetCommand>,
    tool: &str,
    table: &str,
    ac: &AccessControl,
    self_mark: &str,
    is_v6: bool,
    dns_port: &str,
    tproxy_mark_mask: &str,
) {
    let push = |cmds: &mut Vec<NetCommand>, extra: Vec<&str>| {
        let mut args = vec![
            "-w".to_string(), "-t".to_string(), table.to_string(), "-A".to_string(), CHAIN_DNS.to_string(),
        ];
        args.extend(extra.into_iter().map(String::from));
        cmds.push(NetCommand::new(tool, args));
    };
    push(cmds, vec!["-m", "mark", "--mark", self_mark, "-j", "RETURN"]);
    push(cmds, vec!["-o", "lo", "-j", "RETURN"]);
    for uid in SYSTEM_BYPASS_UIDS {
        push(cmds, vec!["-m", "owner", "--uid-owner", &uid.to_string(), "-j", "RETURN"]);
    }
    let redirect_for = |uid: Option<u32>, proto: &str| -> Vec<String> {
        let mut a: Vec<String> = Vec::new();
        if let Some(u) = uid {
            a.extend(["-m", "owner", "--uid-owner", &u.to_string()].into_iter().map(String::from));
        }
        a.extend(["-p", proto, "--dport", "53"].into_iter().map(String::from));
        if is_v6 {
            a.extend(["-j", "TPROXY", "--on-port", dns_port, "--tproxy-mark", tproxy_mark_mask].into_iter().map(String::from));
        } else {
            a.extend(["-j", "REDIRECT", "--to-ports", dns_port].into_iter().map(String::from));
        }
        a
    };
    match ac.mode {
        AccessControlMode::All => {
            for proto in ["udp", "tcp"] {
                let args = redirect_for(None, proto);
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                push(cmds, refs);
            }
        }
        AccessControlMode::Whitelist => {
            for uid in &ac.uids {
                for proto in ["udp", "tcp"] {
                    let args = redirect_for(Some(*uid), proto);
                    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                    push(cmds, refs);
                }
            }
            push(cmds, vec!["-j", "RETURN"]);
        }
        AccessControlMode::Blacklist => {
            for uid in &ac.uids {
                push(cmds, vec!["-m", "owner", "--uid-owner", &uid.to_string(), "-j", "RETURN"]);
            }
            for proto in ["udp", "tcp"] {
                let args = redirect_for(None, proto);
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                push(cmds, refs);
            }
        }
    }
}

fn push_access_control_rules(
    cmds: &mut Vec<NetCommand>,
    tool: &str,
    chain: &str,
    ac: &AccessControl,
    tproxy_mark: &str,
) {
    match ac.mode {
        AccessControlMode::All => {
            for proto in ["tcp", "udp"] {
                cmds.push(NetCommand::new(
                    tool,
                    ["-w", "-t", "mangle", "-A", chain, "-p", proto, "-j", "MARK", "--set-mark", tproxy_mark],
                ));
            }
        }
        AccessControlMode::Whitelist => {
            for uid in &ac.uids {
                let uid_s = uid.to_string();
                for proto in ["tcp", "udp"] {
                    cmds.push(NetCommand::new(
                        tool,
                        [
                            "-w", "-t", "mangle", "-A", chain, "-m", "owner", "--uid-owner", &uid_s,
                            "-p", proto, "-j", "MARK", "--set-mark", tproxy_mark,
                        ],
                    ));
                }
            }
        }
        AccessControlMode::Blacklist => {
            for uid in &ac.uids {
                let uid_s = uid.to_string();
                cmds.push(NetCommand::new(
                    tool,
                    ["-w", "-t", "mangle", "-A", chain, "-m", "owner", "--uid-owner", &uid_s, "-j", "RETURN"],
                ));
            }
            for proto in ["tcp", "udp"] {
                cmds.push(NetCommand::new(
                    tool,
                    ["-w", "-t", "mangle", "-A", chain, "-p", proto, "-j", "MARK", "--set-mark", tproxy_mark],
                ));
            }
        }
    }
}

pub fn apply_tproxy(spec: &TproxySpec) {
    let cmds = build_setup_commands(spec);
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for cmd in &cmds {
        cmd.program.hash(&mut hasher);
        cmd.args.hash(&mut hasher);
    }
    let hash = hasher.finish();
    if let Ok(guard) = LAST_RULES_HASH.lock() {
        if *guard == Some(hash) {
            return;
        }
    }
    run_best_effort(&cmds);
    if let Ok(mut guard) = LAST_RULES_HASH.lock() {
        *guard = Some(hash);
    }
}

pub fn cleanup_tproxy() {
    reset_rules_cache();
    run_best_effort(&build_cleanup_commands());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitelist_only_marks_selected_uids() {
        let spec = TproxySpec {
            access_control: AccessControl {
                mode: AccessControlMode::Whitelist,
                uids: vec![10234, 99910234],
            },
            ..Default::default()
        };
        let cmds = build_setup_commands(&spec);
        let marked: Vec<_> = cmds
            .iter()
            .filter(|c| c.args.contains(&"MARK".to_string()) && c.args.contains(&CHAIN_LOCAL.to_string()))
            .collect();
        assert_eq!(marked.len(), 4);
        assert!(marked.iter().all(|c| c.args.contains(&"--uid-owner".to_string())));
    }

    #[test]
    fn external_tproxy_never_intercepts_unmarked_non_tether_packets() {
        let cmds = build_setup_commands(&TproxySpec::default());
        let broad_prerouting = cmds.iter().any(|c| {
            c.args.windows(3).any(|w| w == ["-A", "PREROUTING", "-j"])
                && c.args.contains(&CHAIN_EXTERNAL.to_string())
        });
        assert!(!broad_prerouting, "PREROUTING must not jump to EXTERNAL for all interfaces");
        let tproxy_rules: Vec<_> = cmds
            .iter()
            .filter(|c| c.args.contains(&"TPROXY".to_string()) && c.args.contains(&CHAIN_EXTERNAL.to_string()))
            .collect();
        assert_eq!(tproxy_rules.len(), 2);
        assert!(tproxy_rules.iter().all(|c| c.args.contains(&"--mark".to_string())));
    }

    #[test]
    fn hotspot_bypass_present_only_when_sharing_disabled() {
        let bypass = build_setup_commands(&TproxySpec {
            share_hotspot: false,
            ..Default::default()
        });
        assert!(bypass.iter().any(|c| c.args.contains(&"ap+".to_string())));
        assert!(!bypass.iter().any(|c| {
            c.args.contains(&"nat".to_string())
                && c.args.contains(&"PREROUTING".to_string())
                && c.args.contains(&"-A".to_string())
        }));

        let shared = build_setup_commands(&TproxySpec {
            share_hotspot: true,
            ..Default::default()
        });
        assert!(shared.iter().any(|c| {
            c.args.contains(&"nat".to_string())
                && c.args.contains(&"PREROUTING".to_string())
                && c.args.contains(&"-A".to_string())
        }));
    }

    #[test]
    fn cleanup_removes_both_families_and_rules() {
        let cmds = build_cleanup_commands();
        assert!(cmds.iter().any(|c| c.program == "iptables"));
        assert!(cmds.iter().any(|c| c.program == "ip6tables"));
        assert!(cmds.iter().any(|c| c.program == "ip" && c.args.contains(&"-4".to_string())));
        assert!(cmds.iter().any(|c| c.program == "ip" && c.args.contains(&"-6".to_string())));
    }
}
