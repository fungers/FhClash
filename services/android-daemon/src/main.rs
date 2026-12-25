mod config;
mod ipc;
mod netwatch;
mod platform;
mod root_tun;
mod tproxy;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use concord_api::{Control, ControlOptions, ControlService, EventBus, LogBridge};
use concord_engine::{Engine, EngineConfig, HostProfile};
use concord_ipc::Token;
use concord_proto::types::{CoreInitParams, Empty};
use tokio::runtime::Builder;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::layer::SubscriberExt;

use crate::config::{
    DEFAULT_IPC_PORT, DNS_PORT, DaemonConfig, ProbeResult, ProxyMode, RuntimeInfo, StatusReport,
    TPROXY_PORT, TUN_DEVICE, TUN_IPV4_CIDR, TUN_IPV6_CIDR, TUN_MTU, home_path,
    load_access_control, log_path, now_millis, pid_path, rotate_log_if_needed,
    runtime_path, write_atomic_with_owner,
};
use crate::tproxy::{TproxySpec, apply_tproxy, cleanup_tproxy, command_exists, probe_tproxy_support};

const EXIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        eprintln!("usage: fhclash-daemon <serve|status|stop|cleanup|probe> [options]");
        return ExitCode::FAILURE;
    };
    match cmd.as_str() {
        "probe" => {
            let result = probe();
            println!("{}", serde_json::to_string(&result).unwrap_or_default());
            ExitCode::SUCCESS
        }
        "cleanup" => {
            cleanup_all();
            ExitCode::SUCCESS
        }
        "status" => {
            let work_dir = parse_flag(&mut args, "--work-dir")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/data/adb/fhclash"));
            let report = status(&work_dir);
            println!("{}", serde_json::to_string(&report).unwrap_or_default());
            ExitCode::SUCCESS
        }
        "stop" => {
            let work_dir = parse_flag(&mut args, "--work-dir")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/data/adb/fhclash"));
            stop_daemon(&work_dir);
            cleanup_all();
            ExitCode::SUCCESS
        }
        "serve" => {
            let Ok(cfg) = parse_serve_args(args) else {
                eprintln!("invalid serve arguments");
                return ExitCode::FAILURE;
            };
            run_serve(cfg)
        }
        "--version" => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("unknown command: {cmd}");
            ExitCode::FAILURE
        }
    }
}

fn parse_flag(args: &mut impl Iterator<Item = String>, name: &str) -> Option<String> {
    while let Some(arg) = args.next() {
        if arg == name {
            return args.next();
        }
    }
    None
}

fn parse_serve_args(args: impl Iterator<Item = String>) -> Result<DaemonConfig, &'static str> {
    let mut work_dir = PathBuf::from("/data/adb/fhclash");
    let mut app_uid = 0u32;
    let mut mode = ProxyMode::Auto;
    let mut ipv6 = false;
    let mut share_hotspot = false;
    let mut bypass_private = true;
    let mut tproxy_port = TPROXY_PORT;
    let mut dns_port = DNS_PORT;
    let mut ipc_port = DEFAULT_IPC_PORT;
    let mut app_home: Option<PathBuf> = None;

    let mut it = args;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--work-dir" => work_dir = PathBuf::from(it.next().ok_or("missing work-dir")?),
            "--app-uid" => {
                app_uid = it.next().ok_or("missing app-uid")?.parse().map_err(|_| "bad app-uid")?;
            }
            "--mode" => {
                let raw = it.next().ok_or("missing mode")?;
                mode = ProxyMode::parse(&raw).ok_or("bad mode")?;
            }
            "--ipv6" => ipv6 = true,
            "--share-hotspot" => share_hotspot = true,
            "--no-bypass-private" => bypass_private = false,
            "--tproxy-port" => {
                tproxy_port = it.next().ok_or("missing port")?.parse().map_err(|_| "bad port")?;
            }
            "--dns-port" => {
                dns_port = it.next().ok_or("missing port")?.parse().map_err(|_| "bad port")?;
            }
            "--ipc-port" => {
                ipc_port = it.next().ok_or("missing port")?.parse().map_err(|_| "bad port")?;
            }
            "--app-home" => {
                app_home = Some(PathBuf::from(it.next().ok_or("missing app-home")?));
            }
            _ => {}
        }
    }
    let access_control = load_access_control(&work_dir);
    Ok(DaemonConfig {
        work_dir,
        app_uid,
        mode,
        ipv6,
        share_hotspot,
        bypass_private,
        access_control,
        tproxy_port,
        dns_port,
        ipc_port,
        app_home,
    })
}

fn is_root() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn probe() -> ProbeResult {
    let tproxy_supported = probe_tproxy_support();
    let tun_supported = root_tun::probe_tun_support();
    let recommended_mode = if tproxy_supported {
        ProxyMode::Tproxy
    } else {
        ProxyMode::Tun
    };
    ProbeResult {
        is_root: is_root(),
        tproxy_supported,
        tun_supported,
        iptables_available: command_exists("iptables"),
        ip6tables_available: command_exists("ip6tables"),
        recommended_mode,
    }
}

fn resolve_active_mode(requested: ProxyMode) -> ProxyMode {
    match requested {
        ProxyMode::Auto => {
            if probe_tproxy_support() {
                ProxyMode::Tproxy
            } else {
                ProxyMode::Tun
            }
        }
        ProxyMode::Tproxy => ProxyMode::Tproxy,
        ProxyMode::Tun => ProxyMode::Tun,
    }
}

use std::sync::atomic::{AtomicBool, Ordering};

fn cleanup_all() {
    cleanup_tproxy();
    root_tun::cleanup_root_tun();
    root_tun::flush_android_dns();
}

static RULES_ACTIVE: AtomicBool = AtomicBool::new(false);

fn read_pid(work_dir: &Path) -> Option<u32> {
    let text = fs::read_to_string(pid_path(work_dir)).ok()?;
    let pid: u32 = text.trim().parse().ok()?;
    #[cfg(unix)]
    {
        let alive = unsafe { libc::kill(pid as libc::pid_t, 0) == 0 };
        if !alive {
            return None;
        }
        let cmdline = fs::read_to_string(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        if !cmdline.contains("fhclash") && !cmdline.contains("daemon") {
            return None;
        }
    }
    Some(pid)
}

fn status(work_dir: &Path) -> StatusReport {
    let pid = read_pid(work_dir);
    let runtime: Option<RuntimeInfo> = fs::read_to_string(runtime_path(work_dir))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    StatusReport {
        running: pid.is_some(),
        pid,
        port: runtime.as_ref().filter(|_| pid.is_some()).map(|r| r.port),
        active_mode: runtime
            .as_ref()
            .filter(|_| pid.is_some())
            .map(|r| r.active_mode),
        started_at: runtime
            .as_ref()
            .filter(|_| pid.is_some())
            .map(|r| r.started_at),
        tproxy_supported: probe_tproxy_support(),
        tun_supported: root_tun::probe_tun_support(),
    }
}

fn stop_daemon(work_dir: &Path) {
    cleanup_all();
    let Some(pid) = read_pid(work_dir) else {
        let _ = fs::remove_file(pid_path(work_dir));
        let _ = fs::remove_file(runtime_path(work_dir));
        return;
    };
    #[cfg(unix)]
    {
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        for _ in 0..50 {
            let alive = unsafe { libc::kill(pid as libc::pid_t, 0) == 0 };
            if !alive {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        if unsafe { libc::kill(pid as libc::pid_t, 0) == 0 } {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
        for _ in 0..5 {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }
    }
    cleanup_all();
    let _ = fs::write(work_dir.join("run").join("intentional_stop"), b"1");
    let _ = fs::remove_file(pid_path(work_dir));
    let _ = fs::remove_file(runtime_path(work_dir));
}

fn harden_process(work_dir: &Path) {
    #[cfg(unix)]
    {
        unsafe {
            libc::setsid();
        }
        let _ = fs::write("/proc/self/oom_score_adj", b"-1000");
        concord_platform::disable_thp();
        concord_platform::raise_fd_limit();
    }
    let _ = fs::create_dir_all(work_dir.join("run"));
    let _ = fs::create_dir_all(work_dir.join("logs"));
    let _ = fs::create_dir_all(home_path(work_dir));
    rotate_log_if_needed(&log_path(work_dir));
}

fn run_serve(cfg: DaemonConfig) -> ExitCode {
    let _ = fs::create_dir_all(cfg.work_dir.join("run"));
    let _ = fs::remove_file(cfg.work_dir.join("run").join("intentional_stop"));
    harden_process(&cfg.work_dir);
    cleanup_all();

    let runtime = match Builder::new_multi_thread()
        .worker_threads(concord_platform::available_cpus().map_or(2, |n| n.get().min(4)))
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("runtime init failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let code = runtime.block_on(async_serve(cfg));
    runtime.shutdown_timeout(EXIT_TIMEOUT);
    code
}

async fn async_serve(cfg: DaemonConfig) -> ExitCode {
    let active_mode = resolve_active_mode(cfg.mode);
    let bus = EventBus::new();
    let bridge = LogBridge::new(bus.gate().clone(), bus.clone(), true);
    let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry().with(bridge));

    let root_platform = platform::new_root_platform();
    let engine = Engine::new(EngineConfig {
        sink: bus.clone(),
        host: HostProfile::android(),
        platform: Arc::clone(&root_platform) as Arc<dyn concord_platform::Platform>,
    });
    let control = Control::new(
        engine,
        bus,
        ControlOptions {
            privileged: is_root(),
            capabilities: vec!["tun.inherited".into(), "root.daemon".into()],
            build: env!("CARGO_PKG_VERSION").to_string(),
            profile_controller: false,
        },
    );

    let home = cfg.app_home.clone().unwrap_or_else(|| home_path(&cfg.work_dir));
    let _ = fs::create_dir_all(&home);
    let _ = control
        .core_init(CoreInitParams {
            home: home.to_string_lossy().into_owned(),
            sdk_int: None,
        })
        .await;

    let started_at = now_millis();
    let token_hex = ipc::generate_token_hex();
    let Ok(token) = Token::parse(&token_hex) else {
        return ExitCode::FAILURE;
    };
    let Ok((listener, port)) = ipc::bind_loopback(cfg.ipc_port).await else {
        eprintln!("failed to bind loopback IPC");
        return ExitCode::FAILURE;
    };

    let pid = std::process::id();
    let owner = (cfg.app_uid > 0).then_some(cfg.app_uid);
    let _ = write_atomic_with_owner(&pid_path(&cfg.work_dir), format!("{pid}\n").as_bytes(), 0o644, None);
    let info = RuntimeInfo {
        pid,
        port,
        token: token_hex,
        active_mode,
        started_at,
        app_uid: cfg.app_uid,
        version: env!("CARGO_PKG_VERSION").to_string(),
    };
    if let Ok(json) = serde_json::to_vec(&info) {
        let _ = write_atomic_with_owner(&runtime_path(&cfg.work_dir), &json, 0o640, owner);
    }

    let active_tether = Arc::new(Mutex::new(root_tun::list_tether_interfaces()));
    let replayed = maybe_replay_and_start(&control, &cfg, active_mode).await;
    if !replayed {
        tracing::warn!("no saved profile replayed at startup; interception rules stay off until engine starts");
    }
    sync_rules_with_engine(&control, &cfg, active_mode, &active_tether);

    let cancel = CancellationToken::new();
    let controller_task = tokio::spawn(concord_controller::serve(
        Arc::clone(&control),
        cancel.child_token(),
    ));
    let ipc_task = tokio::spawn(ipc::serve_forever(
        listener,
        Arc::clone(&control),
        token,
        cancel.child_token(),
    ));
    let cfg_watch = cfg.clone();
    let tether_watch = Arc::clone(&active_tether);
    let control_watch = Arc::clone(&control);
    let netwatch_task = tokio::spawn(netwatch::run_netwatch(
        Arc::clone(&control),
        Arc::clone(&root_platform),
        cancel.child_token(),
        move |marks, ifaces| {
            if let Ok(mut guard) = tether_watch.lock() {
                *guard = ifaces.clone();
            }
            if control_watch.engine().is_running() {
                apply_network_rules(&cfg_watch, active_mode, &marks, &ifaces);
            }
        },
    ));

    let hup_cfg = cfg.clone();
    let hup_tether = Arc::clone(&active_tether);
    let hup_control = Arc::clone(&control);
    let hup_cancel = cancel.child_token();
    let hup_task = tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let Ok(mut hup) = signal(SignalKind::hangup()) else {
                return;
            };
            loop {
                tokio::select! {
                    biased;
                    () = hup_cancel.cancelled() => break,
                    v = hup.recv() => {
                        if v.is_some() {
                            sync_rules_with_engine(&hup_control, &hup_cfg, active_mode, &hup_tether);
                            tracing::info!("rules reloaded on SIGHUP");
                        } else {
                            break;
                        }
                    }
                }
            }
        }
        #[cfg(not(unix))]
        hup_cancel.cancelled().await;
    });

    let guard_control = Arc::clone(&control);
    let guard_cfg = cfg.clone();
    let guard_tether = Arc::clone(&active_tether);
    let guard_cancel = cancel.child_token();
    let guard_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = guard_cancel.cancelled() => break,
                _ = interval.tick() => {
                    sync_rules_with_engine(&guard_control, &guard_cfg, active_mode, &guard_tether);
                }
            }
        }
    });

    wait_termination().await;
    cancel.cancel();
    cleanup_all();
    let _ = tokio::time::timeout(EXIT_TIMEOUT, async {
        let _ = controller_task.await;
        let _ = ipc_task.await;
        let _ = netwatch_task.await;
        let _ = hup_task.await;
        let _ = guard_task.await;
        control.shutdown().await;
    })
    .await;
    cleanup_all();
    let _ = fs::write(cfg.work_dir.join("run").join("intentional_stop"), b"1");
    RULES_ACTIVE.store(false, Ordering::SeqCst);
    let _ = fs::remove_file(pid_path(&cfg.work_dir));
    let _ = fs::remove_file(runtime_path(&cfg.work_dir));
    ExitCode::SUCCESS
}

async fn maybe_replay_and_start(
    control: &Arc<Control>,
    cfg: &DaemonConfig,
    active_mode: ProxyMode,
) -> bool {
    let source = concord_proto::types::ApplySource::Replay(concord_proto::types::ReplaySource::default());
    if control
        .config_apply(concord_proto::types::ConfigApplyParams { source })
        .await
        .is_err()
    {
        return false;
    }
    if active_mode == ProxyMode::Tun {
        #[cfg(unix)]
        if let Ok(fd) = root_tun::open_tun_device(TUN_DEVICE) {
            root_tun::setup_tun_interface(cfg.ipv6);
            let mut addrs = vec![TUN_IPV4_CIDR.to_string()];
            let mut dns = vec!["172.19.0.2".to_string()];
            if cfg.ipv6 {
                addrs.push(TUN_IPV6_CIDR.to_string());
                dns.push("fdfe:dcba:9876::2".to_string());
            }
            let _ = control
                .engine()
                .start_inherited_tun(
                    fd,
                    concord_engine::InheritedTun {
                        mtu: Some(TUN_MTU),
                        address: addrs,
                        dns,
                        congestion_controller: None,
                    },
                )
                .await;
        }
    }
    if !control.engine().is_running() {
        control.engine_start(Empty {}).await.is_ok()
    } else {
        true
    }
}

fn sync_rules_with_engine(
    control: &Arc<Control>,
    cfg: &DaemonConfig,
    active_mode: ProxyMode,
    tether_ifaces: &Arc<Mutex<Vec<String>>>,
) {
    let running = control.engine().is_running();
    let was_active = RULES_ACTIVE.load(Ordering::SeqCst);
    if !running {
        if was_active {
            tracing::warn!("core engine stopped; removing interception rules to keep direct network alive");
            cleanup_tproxy();
            root_tun::cleanup_root_tun();
            root_tun::flush_android_dns();
            RULES_ACTIVE.store(false, Ordering::SeqCst);
        }
        return;
    }
    let ifaces = tether_ifaces
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let marks = root_tun::read_standby_probe_marks();
    if active_mode == ProxyMode::Tun && !was_active {
        root_tun::setup_tun_interface(cfg.ipv6);
    }
    apply_network_rules(cfg, active_mode, &marks, &ifaces);
    if !was_active {
        root_tun::flush_android_dns();
        tracing::info!("core engine running; interception rules installed");
    }
    RULES_ACTIVE.store(true, Ordering::SeqCst);
}

fn apply_network_rules(
    cfg: &DaemonConfig,
    active_mode: ProxyMode,
    standby_marks: &[String],
    ifaces: &[String],
) {
    let ac = load_access_control(&cfg.work_dir);
    match active_mode {
        ProxyMode::Tproxy | ProxyMode::Auto => {
            apply_tproxy(&TproxySpec {
                tproxy_port: cfg.tproxy_port,
                dns_port: cfg.dns_port,
                ipv6: cfg.ipv6,
                share_hotspot: cfg.share_hotspot,
                bypass_private: cfg.bypass_private,
                access_control: ac,
                tether_ifaces: ifaces.to_vec(),
                ..Default::default()
            });
        }
        ProxyMode::Tun => {
            root_tun::apply_root_tun_rules(
                cfg.ipv6,
                cfg.share_hotspot,
                &ac,
                standby_marks,
                ifaces,
            );
        }
    }
}

async fn wait_termination() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        let mut sigint = signal(SignalKind::interrupt()).ok();
        tokio::select! {
            _ = async {
                if let Some(s) = &mut sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
            _ = async {
                if let Some(s) = &mut sigint {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
