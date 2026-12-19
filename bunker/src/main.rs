//! Command-line interface and Zero-Trust execution gateway (`bunker`).
//!
//! Enables unprivileged users to:
//! - Query the status of all isolated VPN bunkers (`bunker status`, `bunker ping`).
//! - Inspect and convert WireGuard configs between standard `.conf` (AirVPN) and `.env` (`bunker import`).
//! - Bring up desktop or headless bunkers via `bunkerd` (`bunker up [--headless] [--netns <name>] --config <file>`).
//! - Tear down a bunker via `bunkerd` (`bunker down [netns_name]`).
//! - Launch desktop or CLI applications inside a target bunker namespace with automatic
//!   privilege drop (`bunker exec [--netns <name>] <command> [args...]`).
//! - Perform one-time host gateway configuration (`sudo bunker setup`).

mod adapters;
mod cli_help;
mod doctor;

use adapters::ipc_client::{query_daemon, send_ui_control_command};
use adapters::netns_exec::{
    detect_host_daemon_client, enter_netns_and_drop_privs_with_env_file, exec_in_bunker,
    exec_runner, is_in_host_netns, is_in_target_netns, parse_env_pair_or_import,
    parse_user_env_file, resolve_authenticated_sudo_user, setup_host_gateway, validate_netns_name,
    ExecIsolationOptions,
};
use anyhow::{Context, Result};
use bunker_ipc::wg_config::{
    parse_wg_config_file, print_educational_comparison, to_bunker_env_string,
    to_standard_conf_string, ConfigFormat,
};
use bunker_ipc::{
    default_ui_socket_path, BunkerMode, BunkerStatus, BunkerUpRequest, IpcRequest, IpcResponse,
    ProcessState, UiControlCommand, DEFAULT_NETNS_NAME, DEFAULT_SOCKET_PATH,
};
use bunker_store::{
    audit_secret_permissions, AppPreset, BunkerSession, SessionStore, StorageSecurityMode,
};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Parsed options for `bunker exec`.
#[derive(Debug, PartialEq, Eq)]
pub struct ExecArgs {
    pub netns: String,
    pub env_vars: Vec<(String, String)>,
    pub compat_snap: bool,
    pub share_dbus: bool,
    pub no_dbus: bool,
    pub host_profile: bool,
    pub minimal_env: bool,
    pub warn_offline: bool,
    pub command: String,
    pub cmd_args: Vec<String>,
}

/// Parses arguments for `bunker exec [--netns <name>] [--compat-snap] [--share-dbus] [--no-dbus] [--host-profile] [--minimal-env] [--warn-offline] [-e|--env <KEY[=VAL]>]... [--env-file <path>]... [--] <command> [args...]`.
fn parse_exec_args(args: &[String]) -> Result<ExecArgs> {
    let mut netns = DEFAULT_NETNS_NAME.to_string();
    let mut env_vars = Vec::new();
    let mut compat_snap = false;
    let mut share_dbus = false;
    let mut no_dbus = false;
    let mut host_profile = false;
    let mut minimal_env = false;
    let mut warn_offline = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = &args[idx];
        if arg == "-n" || arg == "--netns" {
            idx += 1;
            if idx >= args.len() {
                anyhow::bail!("Missing namespace name after '{}'", arg);
            }
            netns = args[idx].clone();
            idx += 1;
        } else if let Some(val) = arg.strip_prefix("--netns=") {
            netns = val.to_string();
            idx += 1;
        } else if arg == "--compat-snap" || arg == "--snap" {
            compat_snap = true;
            idx += 1;
        } else if arg == "--share-dbus" {
            share_dbus = true;
            idx += 1;
        } else if arg == "--no-dbus" {
            no_dbus = true;
            idx += 1;
        } else if arg == "--host-profile" {
            host_profile = true;
            idx += 1;
        } else if arg == "--minimal-env" {
            minimal_env = true;
            idx += 1;
        } else if arg == "--warn-offline" {
            warn_offline = true;
            idx += 1;
        } else if arg == "-e" || arg == "--env" {
            idx += 1;
            if idx >= args.len() {
                anyhow::bail!("Missing variable name or KEY=VALUE after '{}'", arg);
            }
            let pair = parse_env_pair_or_import(&args[idx])?;
            env_vars.push(pair);
            idx += 1;
        } else if let Some(val) = arg.strip_prefix("--env=") {
            let pair = parse_env_pair_or_import(val)?;
            env_vars.push(pair);
            idx += 1;
        } else if let Some(val) = arg.strip_prefix("-e=") {
            let pair = parse_env_pair_or_import(val)?;
            env_vars.push(pair);
            idx += 1;
        } else if arg == "--env-file" {
            idx += 1;
            if idx >= args.len() {
                anyhow::bail!("Missing path after '--env-file'");
            }
            let pairs = parse_user_env_file(Path::new(&args[idx]))?;
            env_vars.extend(pairs);
            idx += 1;
        } else if let Some(val) = arg.strip_prefix("--env-file=") {
            let pairs = parse_user_env_file(Path::new(val))?;
            env_vars.extend(pairs);
            idx += 1;
        } else if arg == "--" {
            idx += 1;
            break;
        } else if arg.starts_with('-') {
            anyhow::bail!(
                "Unknown flag '{}' for 'bunker exec'. Usage: bunker exec [--netns <name>] [--compat-snap] [--share-dbus] [--host-profile] [--warn-offline] [-e|--env <KEY[=VAL]>] [--env-file <path>] <command> [args...]",
                arg
            );
        } else {
            break;
        }
    }

    if idx >= args.len() {
        anyhow::bail!("Usage: bunker exec [--netns <name>] [--compat-snap] [--share-dbus] [--host-profile] [--warn-offline] [-e|--env <KEY[=VAL]>] [--env-file <path>] <command> [args...]");
    }

    let command = args[idx].clone();
    let cmd_args = args[idx + 1..].to_vec();

    // Auto-detect Canonical Snap binaries if not explicitly set
    if !compat_snap && bunker_ipc::is_snap_binary(&command) {
        compat_snap = true;
    }

    Ok(ExecArgs {
        netns,
        env_vars,
        compat_snap,
        share_dbus,
        no_dbus,
        host_profile,
        minimal_env,
        warn_offline,
        command,
        cmd_args,
    })
}

/// Handles `bunker import <file> [--out <output_file>]`.
fn handle_import_cmd(args: &[String]) -> Result<()> {
    let mut input_path: Option<String> = None;
    let mut output_path: Option<String> = None;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "-o" | "--out" => {
                idx += 1;
                if idx >= args.len() {
                    anyhow::bail!("Missing file path after '--out'");
                }
                output_path = Some(args[idx].clone());
                idx += 1;
            }
            arg if !arg.starts_with('-') && input_path.is_none() => {
                input_path = Some(arg.to_string());
                idx += 1;
            }
            other => {
                anyhow::bail!(
                    "Unknown argument '{}' for 'bunker import'. Usage: bunker import <file.conf|file.env> [--out <path>]",
                    other
                );
            }
        }
    }

    let Some(in_file) = input_path else {
        anyhow::bail!("Usage: bunker import <file.conf|file.env> [--out <path>]");
    };

    let (fmt, cfg) = parse_wg_config_file(Path::new(&in_file))?;
    print_educational_comparison(fmt, &cfg);

    if let Some(out_file) = output_path {
        let rendered = if out_file.ends_with(".conf") {
            to_standard_conf_string(&cfg)
        } else {
            to_bunker_env_string(&cfg)
        };
        fs::write(&out_file, rendered)
            .with_context(|| format!("Failed to write converted config to '{}'", out_file))?;
        println!("🟢 Saved converted configuration to: {}", out_file);
    } else {
        match fmt {
            ConfigFormat::StandardWgConf => {
                println!(
                    "
💡 Equivalent BunkerDesk .env format (use `--out <file.env>` to save):"
                );
                println!("{}", to_bunker_env_string(&cfg).trim_end());
            }
            ConfigFormat::BunkerEnv => {
                println!(
                    "
💡 Equivalent Standard WireGuard .conf format (use `--out <file.conf>` to save):"
                );
                println!("{}", to_standard_conf_string(&cfg).trim_end());
            }
        }
    }

    Ok(())
}

/// Prints a concise yellow warning to `stderr` if any secret storage paths have overly permissive modes.
fn warn_if_secret_permissions_insecure() {
    let issues = audit_secret_permissions();
    if !issues.is_empty() {
        eprintln!(
            "\x1b[33m⚠️  [BUNKERDESK WARNING] Detected {} insecure secret permission(s). Run 'bunker doctor --fix' to remediate.\x1b[0m",
            issues.len()
        );
    }
}

/// Parsed options for `bunker up`.
#[derive(Debug, PartialEq, Eq)]
struct UpOptions {
    netns: Option<String>,
    iface: Option<String>,
    headless: bool,
    air_gap: bool,
    config_file: Option<String>,
    alias: Option<String>,
}

/// Parses CLI flags and positional arguments for `bunker up`.
fn parse_up_options(args: &[String]) -> Result<UpOptions> {
    let mut netns: Option<String> = None;
    let mut iface: Option<String> = None;
    let mut headless = false;
    let mut air_gap = false;
    let mut config_file: Option<String> = None;
    let mut alias: Option<String> = None;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "-n" | "--netns" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| anyhow::anyhow!("Missing namespace name after '--netns'"))?;
                netns = Some(val.clone());
                idx += 1;
            }
            "-i" | "--iface" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| anyhow::anyhow!("Missing interface name after '--iface'"))?;
                iface = Some(val.clone());
                idx += 1;
            }
            "--headless" => {
                headless = true;
                idx += 1;
            }
            "--air-gap" => {
                air_gap = true;
                idx += 1;
            }
            "-c" | "--config" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| anyhow::anyhow!("Missing file path after '--config'"))?;
                config_file = Some(val.clone());
                idx += 1;
            }
            arg if !arg.starts_with('-') && alias.is_none() => {
                alias = Some(arg.to_string());
                idx += 1;
            }
            other => {
                anyhow::bail!(
                    "Unknown argument '{}' for 'bunker up'. Usage: bunker up [<alias>] [--headless] [--netns <name>] [--iface <wg>] [--config <file> | --air-gap]",
                    other
                );
            }
        }
    }

    if air_gap && config_file.is_some() {
        anyhow::bail!("Cannot combine '--air-gap' with '--config'.");
    }

    if config_file.is_none() && !air_gap && alias.is_none() {
        anyhow::bail!(
            "Missing target alias, '--config <file>', or '--air-gap'. Usage: bunker up [<alias>] [--headless] [--netns <name>] [--config <file> | --air-gap]"
        );
    }

    Ok(UpOptions {
        netns,
        iface,
        headless,
        air_gap,
        config_file,
        alias,
    })
}

/// Builds a `BunkerUpRequest` for `bunker up` from parsed options, resolving aliases via `SessionStore` when needed.
fn build_up_request(opts: UpOptions) -> Result<BunkerUpRequest> {
    if opts.air_gap {
        let netns_name = opts
            .netns
            .or(opts.alias)
            .unwrap_or_else(|| DEFAULT_NETNS_NAME.to_string());
        validate_netns_name(&netns_name)?;
        let interface_name = opts.iface.unwrap_or_else(|| "lo".to_string());
        return Ok(BunkerUpRequest {
            netns_name,
            interface_name,
            headless: opts.headless,
            mode: BunkerMode::AirGapped,
        });
    }

    if let Some(cfg_path) = opts.config_file {
        let (_, wg_config) = parse_wg_config_file(Path::new(&cfg_path))?;
        let netns_name = opts.netns.or(opts.alias).unwrap_or_else(|| {
            if opts.headless {
                "vpn-relay".to_string()
            } else {
                DEFAULT_NETNS_NAME.to_string()
            }
        });
        validate_netns_name(&netns_name)?;
        let interface_name = bunker_ipc::derive_wg_iface(&netns_name, opts.iface.as_deref());
        return Ok(BunkerUpRequest {
            netns_name,
            interface_name,
            headless: opts.headless,
            mode: BunkerMode::WireGuard(wg_config),
        });
    }

    let alias_name = opts.alias.ok_or_else(|| {
        anyhow::anyhow!("Missing bunker alias. Usage: bunker up <alias> [--headless]")
    })?;
    validate_netns_name(&alias_name)?;

    warn_if_secret_permissions_insecure();
    let store = SessionStore::load()?;
    let session = store
        .sessions
        .iter()
        .find(|s| s.bunker_name == alias_name)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Bunker alias '{}' was not found in sessions.json. Create it with 'bunker new {} --config <file>' or pass '--config <file>'.",
                alias_name,
                alias_name
            )
        })?;

    let netns_name = opts.netns.unwrap_or_else(|| session.bunker_name.clone());
    validate_netns_name(&netns_name)?;
    let interface_name = if session.mode.is_air_gapped() {
        opts.iface.unwrap_or_else(|| "lo".to_string())
    } else {
        bunker_ipc::derive_wg_iface(&netns_name, opts.iface.as_deref())
    };
    let headless = opts.headless || session.headless;

    Ok(BunkerUpRequest {
        netns_name,
        interface_name,
        headless,
        mode: session.mode.clone(),
    })
}

/// Parsed arguments for `bunker new <alias> (--config <path> | --air-gap) [--headless] [--force]`.
#[derive(Debug, PartialEq, Eq)]
struct NewArgs {
    alias: String,
    config_path: Option<String>,
    air_gap: bool,
    headless: bool,
    force: bool,
}

/// Parses arguments for `bunker new`.
fn parse_new_args(args: &[String]) -> Result<NewArgs> {
    let mut alias: Option<String> = None;
    let mut config_path: Option<String> = None;
    let mut air_gap = false;
    let mut headless = false;
    let mut force = false;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "-c" | "--config" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| anyhow::anyhow!("Missing file path after '--config'"))?;
                config_path = Some(val.clone());
                idx += 1;
            }
            "--air-gap" => {
                air_gap = true;
                idx += 1;
            }
            "--headless" => {
                headless = true;
                idx += 1;
            }
            "--force" => {
                force = true;
                idx += 1;
            }
            arg if !arg.starts_with('-') && alias.is_none() => {
                alias = Some(arg.to_string());
                idx += 1;
            }
            other => {
                anyhow::bail!(
                    "Unknown argument '{}' for 'bunker new'. Usage: bunker new <alias> (--config <path> | --air-gap) [--headless] [--force]",
                    other
                );
            }
        }
    }

    let Some(alias) = alias else {
        anyhow::bail!(
            "Missing bunker alias. Usage: bunker new <alias> (--config <path> | --air-gap) [--headless] [--force]"
        );
    };
    validate_netns_name(&alias)?;

    if air_gap == config_path.is_some() {
        anyhow::bail!("Specify exactly one of '--config <path>' or '--air-gap' for 'bunker new'.");
    }

    Ok(NewArgs {
        alias,
        config_path,
        air_gap,
        headless,
        force,
    })
}

/// Fail-Closed check preventing mixing VPN and Air-Gap modes in an already active namespace.
fn ensure_no_active_mode_conflict(
    status: &BunkerStatus,
    netns_name: &str,
    requested_air_gap: bool,
) -> Result<()> {
    if let Some(inst) = status
        .instances
        .iter()
        .find(|i| i.netns_exists && i.netns_name == netns_name)
    {
        if inst.is_air_gapped != requested_air_gap {
            let active_mode = if inst.is_air_gapped {
                "Air-Gap"
            } else {
                "WireGuard VPN"
            };
            let target_mode = if requested_air_gap {
                "Air-Gap"
            } else {
                "WireGuard VPN"
            };
            anyhow::bail!(
                "Mode conflict (Fail-Closed): active bunker '{}' is running in {} mode and cannot be reused for {} mode. Tear it down first with 'bunker down {}'.",
                netns_name,
                active_mode,
                target_mode,
                netns_name
            );
        }
    }
    Ok(())
}

fn check_daemon_mode_conflict(
    socket_path: &str,
    netns_name: &str,
    requested_air_gap: bool,
) -> Result<()> {
    if let Ok(IpcResponse::Status(status)) = query_daemon(socket_path, &IpcRequest::GetStatus) {
        ensure_no_active_mode_conflict(&status, netns_name, requested_air_gap)?;
    }
    Ok(())
}

/// Handles `bunker new <alias> (--config <path> | --air-gap) [--headless] [--force]`.
fn handle_new_cmd(socket_path: &str, args: &[String]) -> Result<()> {
    let parsed = parse_new_args(args)?;

    let (mode, interface_name) = if let Some(cfg_path) = parsed.config_path {
        let (_, wg_config) = parse_wg_config_file(Path::new(&cfg_path))?;
        let iface = bunker_ipc::derive_wg_iface(&parsed.alias, None);
        (BunkerMode::WireGuard(wg_config), iface)
    } else {
        (BunkerMode::AirGapped, "lo".to_string())
    };

    warn_if_secret_permissions_insecure();

    let mut store = SessionStore::load()?;
    if !parsed.force && store.sessions.iter().any(|s| s.bunker_name == parsed.alias) {
        anyhow::bail!(
            "Bunker profile '{}' already exists. Choose a different name or pass '--force' to overwrite.",
            parsed.alias
        );
    }

    if !parsed.force {
        if let Ok(IpcResponse::Status(status)) = query_daemon(socket_path, &IpcRequest::GetStatus) {
            if status
                .instances
                .iter()
                .any(|i| i.netns_name == parsed.alias && i.netns_exists)
            {
                anyhow::bail!(
                    "Active bunker namespace '{}' already exists. Choose a different name, tear it down with 'bunker down {}', or pass '--force'.",
                    parsed.alias,
                    parsed.alias
                );
            }
        }
    }

    check_daemon_mode_conflict(socket_path, &parsed.alias, mode.is_air_gapped())?;

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if let Some(existing) = store
        .sessions
        .iter_mut()
        .find(|s| s.bunker_name == parsed.alias)
    {
        existing.mode = mode.clone();
        existing.headless = parsed.headless;
        existing.env_profile = if parsed.headless {
            bunker_store::BunkerEnvProfile::MinimalService
        } else {
            bunker_store::BunkerEnvProfile::DesktopInteractive
        };
        existing.isolate_app_profile = true;
        existing.isolated_dbus = !parsed.headless;
        existing.share_host_dbus = false;
        existing.compat_snap = false;
        existing.last_run_unix = now_unix;
    } else {
        store.sessions.push(BunkerSession {
            id: now_unix.to_string(),
            bunker_name: parsed.alias.clone(),
            headless: parsed.headless,
            env_profile: if parsed.headless {
                bunker_store::BunkerEnvProfile::MinimalService
            } else {
                bunker_store::BunkerEnvProfile::DesktopInteractive
            },
            mode: mode.clone(),
            note: None,
            app_preset: AppPreset::default(),
            custom_cmd: None,
            custom_env: None,
            last_run_unix: now_unix,
            is_pinned: false,
            autoconnect: false,
            isolate_app_profile: true,
            isolated_dbus: !parsed.headless,
            share_host_dbus: false,
            compat_snap: false,
        });
    }
    store.save()?;

    let req = BunkerUpRequest {
        netns_name: parsed.alias,
        interface_name,
        headless: parsed.headless,
        mode,
    };

    match query_daemon(socket_path, &IpcRequest::UpBunker(req))? {
        IpcResponse::OperationSuccess(msg) => {
            println!("🟢 {}", msg);
            Ok(())
        }
        IpcResponse::Error(err) => {
            eprintln!("⚠️  Daemon error: {}", err);
            std::process::exit(1);
        }
        other => anyhow::bail!("Unexpected daemon response: {:?}", other),
    }
}

/// Formats a `BunkerStatus` process tree into a human-readable string.
pub(crate) fn format_process_tree(status: &BunkerStatus) -> String {
    let mut out = String::new();
    if status.instances.is_empty() {
        let _ = writeln!(out, "No active bunkers found.");
        return out;
    }

    for (idx, inst) in status.instances.iter().enumerate() {
        if idx > 0 {
            let _ = writeln!(out);
        }

        let (badge, mode_label) = if inst.is_air_gapped {
            ("🛡️", "AIR-GAP")
        } else if inst.is_online {
            ("🟢", "ONLINE")
        } else {
            ("🔴", "OFFLINE")
        };

        let ip = inst.assigned_ip.as_deref().unwrap_or("unassigned");
        if inst.alias.is_empty() {
            let _ = writeln!(
                out,
                "{} {} [{}] | iface: {} | IP: {}",
                badge, inst.netns_name, mode_label, inst.interface_name, ip
            );
        } else {
            let _ = writeln!(
                out,
                "{} {} ({}) [{}] | iface: {} | IP: {}",
                badge, inst.netns_name, inst.alias, mode_label, inst.interface_name, ip
            );
        }

        if inst.processes.is_empty() {
            let _ = writeln!(out, "   └─ (no active processes)");
        } else {
            for (p_idx, proc_info) in inst.processes.iter().enumerate() {
                let branch = if p_idx + 1 == inst.processes.len() {
                    "└─"
                } else {
                    "├─"
                };
                let state_label = match proc_info.state {
                    ProcessState::Running => "RUN",
                    ProcessState::Paused => "PAUSED",
                };
                let _ = writeln!(
                    out,
                    "   {} PID {:<7} [{:<6}] {:<16} {}",
                    branch, proc_info.pid, state_label, proc_info.comm, proc_info.cmdline
                );
            }
        }
    }

    out
}

/// Formats a `BunkerStatus` struct as pretty-printed JSON.
fn format_status_json(status: &BunkerStatus) -> Result<String> {
    serde_json::to_string_pretty(status).context("Failed to serialize BunkerStatus to JSON")
}

/// Handles `bunker ps [--json]`.
fn handle_ps_cmd(socket_path: &str, args: &[String]) -> Result<()> {
    let mut json_mode = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json_mode = true,
            other => {
                anyhow::bail!(
                    "Unknown argument '{}' for 'bunker ps'. Usage: bunker ps [--json]",
                    other
                );
            }
        }
    }

    match query_daemon(socket_path, &IpcRequest::GetProcessTree)? {
        IpcResponse::Status(st) => {
            if json_mode {
                println!("{}", format_status_json(&st)?);
            } else {
                print!("{}", format_process_tree(&st));
            }
            Ok(())
        }
        IpcResponse::Error(err) => {
            eprintln!("⚠️  Daemon error: {}", err);
            std::process::exit(1);
        }
        other => anyhow::bail!("Unexpected daemon response: {:?}", other),
    }
}

/// Target signal action for `bunker stop`, `bunker resume`, and `bunker kill`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetSignalAction {
    Stop,
    Resume,
    Kill,
}

impl TargetSignalAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Resume => "resume",
            Self::Kill => "kill",
        }
    }
}

/// Parsed arguments for `bunker stop|resume|kill`.
#[derive(Debug, PartialEq, Eq)]
struct SignalArgs {
    netns: Option<String>,
    pid: Option<u32>,
}

/// Parses `[--netns <name>] [--pid <PID>]` or positional `<netns>` for `stop`/`resume`/`kill`.
fn parse_signal_args(action: TargetSignalAction, args: &[String]) -> Result<SignalArgs> {
    let mut netns: Option<String> = None;
    let mut pid: Option<u32> = None;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "-n" | "--netns" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| anyhow::anyhow!("Missing namespace name after '--netns'"))?;
                validate_netns_name(val)?;
                netns = Some(val.clone());
                idx += 1;
            }
            arg if arg.starts_with("--netns=") => {
                let val = arg.trim_start_matches("--netns=");
                validate_netns_name(val)?;
                netns = Some(val.to_string());
                idx += 1;
            }
            "-p" | "--pid" => {
                idx += 1;
                let val = args
                    .get(idx)
                    .ok_or_else(|| anyhow::anyhow!("Missing PID after '--pid'"))?;
                let parsed_pid = val
                    .parse::<u32>()
                    .with_context(|| format!("Invalid PID '{}'", val))?;
                pid = Some(parsed_pid);
                idx += 1;
            }
            arg if arg.starts_with("--pid=") => {
                let val = arg.trim_start_matches("--pid=");
                let parsed_pid = val
                    .parse::<u32>()
                    .with_context(|| format!("Invalid PID '{}'", val))?;
                pid = Some(parsed_pid);
                idx += 1;
            }
            arg if !arg.starts_with('-') && netns.is_none() => {
                validate_netns_name(arg)?;
                netns = Some(arg.to_string());
                idx += 1;
            }
            other => {
                anyhow::bail!(
                    "Unknown argument '{}' for 'bunker {}'. Usage: bunker {} [<netns>] [--netns <name>] [--pid <PID>]",
                    other,
                    action.as_str(),
                    action.as_str()
                );
            }
        }
    }

    if netns.is_none() && pid.is_none() {
        anyhow::bail!(
            "Specify a target bunker (<netns> / --netns <name>) or --pid <PID>. Usage: bunker {} [<netns>] [--netns <name>] [--pid <PID>]",
            action.as_str()
        );
    }

    Ok(SignalArgs { netns, pid })
}

/// Resolves the bunker `netns` owning `target_pid` via `IpcRequest::GetProcessTree`.
fn resolve_netns_for_pid(socket_path: &str, target_pid: u32) -> Result<String> {
    match query_daemon(socket_path, &IpcRequest::GetProcessTree)? {
        IpcResponse::Status(st) => {
            for inst in &st.instances {
                if inst.processes.iter().any(|p| p.pid == target_pid) {
                    return Ok(inst.netns_name.clone());
                }
            }
            anyhow::bail!(
                "PID {} was not found in any active bunker namespace.",
                target_pid
            );
        }
        IpcResponse::Error(err) => {
            anyhow::bail!("Daemon error while resolving PID {}: {}", target_pid, err);
        }
        other => anyhow::bail!("Unexpected daemon response: {:?}", other),
    }
}

/// Handles `bunker stop|resume|kill`.
fn handle_signal_cmd(socket_path: &str, action: TargetSignalAction, args: &[String]) -> Result<()> {
    let parsed = parse_signal_args(action, args)?;
    let netns = match parsed.netns {
        Some(ns) => ns,
        None => {
            let pid = parsed.pid.expect("pid must be Some when netns is None");
            resolve_netns_for_pid(socket_path, pid)?
        }
    };

    let request = match action {
        TargetSignalAction::Stop => IpcRequest::StopTarget {
            netns,
            pid: parsed.pid,
        },
        TargetSignalAction::Resume => IpcRequest::ResumeTarget {
            netns,
            pid: parsed.pid,
        },
        TargetSignalAction::Kill => IpcRequest::KillTarget {
            netns,
            pid: parsed.pid,
        },
    };

    match query_daemon(socket_path, &request)? {
        IpcResponse::OperationSuccess(msg) => {
            println!("🟢 {}", msg);
            Ok(())
        }
        IpcResponse::Error(err) => {
            eprintln!("⚠️  Daemon error: {}", err);
            std::process::exit(1);
        }
        other => anyhow::bail!("Unexpected daemon response: {:?}", other),
    }
}

/// Parses arguments for `bunker reconnect [<alias_or_netns>]`.
fn parse_reconnect_args(args: &[String]) -> Result<String> {
    if args.is_empty() {
        return Ok(DEFAULT_NETNS_NAME.to_string());
    }
    if args.len() > 1 {
        anyhow::bail!("Too many arguments. Usage: bunker reconnect [<alias_or_netns>]");
    }
    let target = &args[0];
    if target.starts_with('-') {
        anyhow::bail!(
            "Unknown option '{}' for 'bunker reconnect'. Usage: bunker reconnect [<alias_or_netns>]",
            target
        );
    }
    validate_netns_name(target)?;
    Ok(target.clone())
}

/// Handles `bunker reconnect [<alias_or_netns>]` (L3 manual recovery with SessionStore fallback).
fn handle_reconnect_cmd(socket_path: &str, args: &[String]) -> Result<()> {
    let netns_name = parse_reconnect_args(args)?;
    let resp = query_daemon(
        socket_path,
        &IpcRequest::ReconnectBunker {
            netns_name: netns_name.clone(),
        },
    )?;

    match resp {
        IpcResponse::OperationSuccess(msg) => {
            println!("🟢 {}", msg);
            Ok(())
        }
        IpcResponse::Error(err) => {
            if err.contains("not an active bunkerd-managed WireGuard tunnel") {
                if let Ok(store) = SessionStore::load() {
                    if let Some(session) = store
                        .sessions
                        .iter()
                        .find(|s| s.bunker_name == netns_name && s.mode.wg_config().is_some())
                    {
                        let spec = BunkerUpRequest {
                            netns_name: session.bunker_name.clone(),
                            interface_name: bunker_ipc::derive_wg_iface(&session.bunker_name, None),
                            headless: session.headless,
                            mode: session.mode.clone(),
                        };
                        match query_daemon(socket_path, &IpcRequest::UpBunker(spec))? {
                            IpcResponse::OperationSuccess(up_msg) => {
                                println!("🟢 {}", up_msg);
                                return Ok(());
                            }
                            IpcResponse::Error(up_err) => {
                                eprintln!("⚠️  Daemon error: {}", up_err);
                                std::process::exit(1);
                            }
                            other => {
                                anyhow::bail!("Unexpected daemon response: {:?}", other);
                            }
                        }
                    }
                }
            }
            eprintln!("⚠️  Daemon error: {}", err);
            std::process::exit(1);
        }
        other => anyhow::bail!("Unexpected daemon response: {:?}", other),
    }
}

/// Parses arguments for internal privileged entry `bunker internal-enter --netns <ns> [--compat-snap] [--share-dbus] [--no-dbus] [--host-profile] --uid <u32> --gid <u32> --user <str> [--env-file <path>] -- <cmd> [args...]`.
fn handle_internal_enter(args: &[String]) -> Result<()> {
    let mut netns = DEFAULT_NETNS_NAME.to_string();
    let mut uid_opt: Option<u32> = None;
    let mut gid_opt: Option<u32> = None;
    let mut user_opt: Option<String> = None;
    let mut env_file_opt: Option<String> = None;
    let mut compat_snap = false;
    let mut share_dbus = false;
    let mut no_dbus = false;
    let mut host_profile = false;
    let mut minimal_env = false;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--netns" => {
                idx += 1;
                netns = args.get(idx).cloned().unwrap_or_default();
                idx += 1;
            }
            "--compat-snap" | "--snap" => {
                compat_snap = true;
                idx += 1;
            }
            "--share-dbus" => {
                share_dbus = true;
                idx += 1;
            }
            "--no-dbus" => {
                no_dbus = true;
                idx += 1;
            }
            "--host-profile" => {
                host_profile = true;
                idx += 1;
            }
            "--minimal-env" => {
                minimal_env = true;
                idx += 1;
            }
            "--uid" => {
                idx += 1;
                uid_opt = args.get(idx).and_then(|s| s.parse().ok());
                idx += 1;
            }
            "--gid" => {
                idx += 1;
                gid_opt = args.get(idx).and_then(|s| s.parse().ok());
                idx += 1;
            }
            "--user" => {
                idx += 1;
                user_opt = args.get(idx).cloned();
                idx += 1;
            }
            "--env-file" => {
                idx += 1;
                env_file_opt = args.get(idx).cloned();
                idx += 1;
            }
            "--" => {
                idx += 1;
                break;
            }
            _ => break,
        }
    }

    if idx >= args.len() {
        anyhow::bail!("Missing target command for internal-enter");
    }

    let command = &args[idx];
    let cmd_args = &args[idx + 1..];
    let user = resolve_authenticated_sudo_user(uid_opt, gid_opt, user_opt.as_deref())?;

    let isolation = ExecIsolationOptions {
        compat_snap,
        share_dbus,
        no_dbus,
        host_profile,
        minimal_env,
    };

    enter_netns_and_drop_privs_with_env_file(
        &netns,
        &user,
        &[],
        env_file_opt.as_deref().map(Path::new),
        command,
        cmd_args,
        isolation,
    )
}

/// Handles internal runner `bunker exec-runner [--netns <ns>] [--compat-snap] [--share-dbus] [--no-dbus] [--minimal-env] --env-file <path> [--] <cmd> [args...]`.
fn handle_exec_runner(args: &[String]) -> Result<()> {
    let mut netns = DEFAULT_NETNS_NAME.to_string();
    let mut env_file_opt: Option<String> = None;
    let mut compat_snap = false;
    let mut share_dbus = false;
    let mut no_dbus = false;
    let mut minimal_env = false;
    let mut idx = 0;

    while idx < args.len() {
        match args[idx].as_str() {
            "--netns" => {
                idx += 1;
                netns = args.get(idx).cloned().unwrap_or_default();
                idx += 1;
            }
            "--compat-snap" | "--snap" => {
                compat_snap = true;
                idx += 1;
            }
            "--share-dbus" => {
                share_dbus = true;
                idx += 1;
            }
            "--no-dbus" => {
                no_dbus = true;
                idx += 1;
            }
            "--minimal-env" => {
                minimal_env = true;
                idx += 1;
            }
            "--env-file" => {
                idx += 1;
                env_file_opt = args.get(idx).cloned();
                idx += 1;
            }
            "--" => {
                idx += 1;
                break;
            }
            _ => break,
        }
    }

    if idx >= args.len() {
        anyhow::bail!("Missing target command for exec-runner");
    }

    let Some(env_file) = env_file_opt else {
        anyhow::bail!("Missing '--env-file' argument for exec-runner");
    };

    let command = &args[idx];
    let cmd_args = &args[idx + 1..];
    let isolation = ExecIsolationOptions {
        compat_snap,
        share_dbus,
        no_dbus,
        host_profile: false,
        minimal_env,
    };
    exec_runner(Path::new(&env_file), &netns, command, cmd_args, isolation)
}

fn handle_ui_cmd(args: &[String]) -> Result<()> {
    let ui_sock = std::env::var("BUNKER_UI_SOCKET").unwrap_or_else(|_| default_ui_socket_path());
    let sub = args.first().map(|s| s.as_str()).unwrap_or("show");
    match sub {
        "show" | "focus" => {
            send_ui_control_command(&ui_sock, &UiControlCommand::ShowWindow)?;
            println!("🟢 Sent ShowWindow command to bunker-ui.");
        }
        "quit" | "exit" | "stop" | "close" => {
            send_ui_control_command(&ui_sock, &UiControlCommand::QuitUi)?;
            println!("🟢 Sent QuitUi command to bunker-ui.");
        }
        other => {
            anyhow::bail!(
                "Unknown 'bunker ui' action '{}'. Available actions: show, quit",
                other
            );
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StorageCommand {
    Status { json: bool },
    Set(StorageSecurityMode),
}

fn parse_storage_args(args: &[String]) -> Result<StorageCommand> {
    if args.is_empty() {
        return Ok(StorageCommand::Status { json: false });
    }

    match args[0].as_str() {
        "status" => match args.len() {
            1 => Ok(StorageCommand::Status { json: false }),
            2 if args[1] == "--json" => Ok(StorageCommand::Status { json: true }),
            _ => anyhow::bail!("Usage: bunker storage status [--json]"),
        },
        "set" => {
            if args.len() != 2 {
                anyhow::bail!("Usage: bunker storage set <machine-bound|portable>");
            }
            let target_mode = match args[1].to_ascii_lowercase().as_str() {
                "machine-bound" | "machine" => StorageSecurityMode::MachineBound,
                "portable" | "portable-keyfile" | "keyfile" => {
                    StorageSecurityMode::PortableKeyfile
                }
                other => anyhow::bail!(
                    "Invalid storage security mode '{}'. Expected 'machine-bound' or 'portable'.",
                    other
                ),
            };
            Ok(StorageCommand::Set(target_mode))
        }
        other => anyhow::bail!(
            "Unknown storage subcommand '{}'. Usage: bunker storage [status [--json] | set <machine-bound|portable>]",
            other
        ),
    }
}

fn storage_mode_id(mode: StorageSecurityMode) -> &'static str {
    match mode {
        StorageSecurityMode::MachineBound => "machine-bound",
        StorageSecurityMode::PortableKeyfile => "portable",
    }
}

fn storage_mode_label(mode: StorageSecurityMode) -> &'static str {
    match mode {
        StorageSecurityMode::MachineBound => "Machine-Bound",
        StorageSecurityMode::PortableKeyfile => "Portable Keyfile",
    }
}

fn execute_storage_cmd(cmd: StorageCommand) -> Result<String> {
    match cmd {
        StorageCommand::Status { json } => {
            let store = SessionStore::load()?;
            let store_path = SessionStore::get_store_path()?;
            let vault_key_path = SessionStore::get_vault_key_path()?;
            let store_exists = store_path.exists();
            let vault_key_exists = vault_key_path.exists();
            let saved_profiles = store.sessions.len();

            if json {
                let payload = serde_json::json!({
                    "security_mode": storage_mode_id(store.security_mode),
                    "store_path": store_path.display().to_string(),
                    "store_exists": store_exists,
                    "vault_key_path": vault_key_path.display().to_string(),
                    "vault_key_exists": vault_key_exists,
                    "saved_profiles": saved_profiles,
                });
                let mut out = serde_json::to_string_pretty(&payload)
                    .context("Failed to serialize storage status to JSON")?;
                out.push('\n');
                Ok(out)
            } else {
                let mut out = String::new();
                writeln!(
                    out,
                    "Storage Security Mode: {}",
                    storage_mode_label(store.security_mode)
                )?;
                writeln!(
                    out,
                    "sessions.json: {} (exists: {}, saved profiles: {})",
                    store_path.display(),
                    if store_exists { "yes" } else { "no" },
                    saved_profiles
                )?;
                writeln!(
                    out,
                    ".vault.key:    {} (exists: {})",
                    vault_key_path.display(),
                    if vault_key_exists { "yes" } else { "no" }
                )?;
                Ok(out)
            }
        }
        StorageCommand::Set(target_mode) => {
            warn_if_secret_permissions_insecure();
            let mut store = SessionStore::load()?;
            store.security_mode = target_mode;
            store.save()?;

            let store_path = SessionStore::get_store_path()?;
            let vault_key_path = SessionStore::get_vault_key_path()?;
            let mut out = format!(
                "🟢 Storage security mode set to {} ({}). Re-encrypted {}.",
                storage_mode_label(target_mode),
                storage_mode_id(target_mode),
                store_path.display()
            );
            if target_mode == StorageSecurityMode::PortableKeyfile {
                let _ = write!(
                    out,
                    "\n   Back up {} alongside sessions.json to restore credentials on another host or OS.",
                    vault_key_path.display()
                );
            }
            out.push('\n');
            Ok(out)
        }
    }
}

fn handle_storage_cmd(args: &[String]) -> Result<()> {
    let cmd = parse_storage_args(args)?;
    let output = execute_storage_cmd(cmd)?;
    print!("{}", output);
    Ok(())
}

fn main() -> Result<()> {
    let mut all_args = std::env::args();
    let argv0 = all_args.next().unwrap_or_default();
    let raw_args: Vec<String> = all_args.collect();
    if adapters::netns_exec::is_desktop_opener_shim_argv0(&argv0) {
        return adapters::netns_exec::run_desktop_opener_shim(&argv0, &raw_args);
    }

    let socket_path =
        std::env::var("BUNKER_SOCKET").unwrap_or_else(|_| DEFAULT_SOCKET_PATH.to_string());

    if let Some(help_or_ver) = cli_help::maybe_handle_help_or_version(&raw_args)? {
        print!("{}", help_or_ver);
        return Ok(());
    }

    let cmd = raw_args.first().map(|s| s.as_str()).unwrap_or("status");

    match cmd {
        "setup" => {
            return setup_host_gateway();
        }
        "ui" => {
            return handle_ui_cmd(&raw_args[1..]);
        }
        "storage" => {
            return handle_storage_cmd(&raw_args[1..]);
        }
        "quit-ui" => {
            return handle_ui_cmd(&["quit".to_string()]);
        }
        "show-ui" => {
            return handle_ui_cmd(&["show".to_string()]);
        }
        "import" | "inspect-config" => {
            return handle_import_cmd(&raw_args[1..]);
        }
        "ps" => {
            return handle_ps_cmd(&socket_path, &raw_args[1..]);
        }
        "top" => {
            anyhow::bail!(
                "Command 'bunker top' requires BunkerDesk Pro Edition (see PRODUCT_EDITIONS.md). Use 'bunker ps' in Open Core."
            );
        }
        "license" => {
            anyhow::bail!(
                "Command 'bunker license' requires BunkerDesk Pro Edition (see PRODUCT_EDITIONS.md)."
            );
        }
        "new" => {
            return handle_new_cmd(&socket_path, &raw_args[1..]);
        }
        "reconnect" => {
            return handle_reconnect_cmd(&socket_path, &raw_args[1..]);
        }
        "stop" => {
            return handle_signal_cmd(&socket_path, TargetSignalAction::Stop, &raw_args[1..]);
        }
        "resume" => {
            return handle_signal_cmd(&socket_path, TargetSignalAction::Resume, &raw_args[1..]);
        }
        "kill" => {
            return handle_signal_cmd(&socket_path, TargetSignalAction::Kill, &raw_args[1..]);
        }
        "doctor" => {
            return doctor::handle_doctor_cmd(&raw_args[1..]);
        }
        "exec" | "run" => {
            let parsed = parse_exec_args(&raw_args[1..])?;
            if let Ok(false) = is_in_host_netns() {
                if !is_in_target_netns(&parsed.netns).unwrap_or(false) {
                    eprintln!(
                        "\x1b[33m⚠️  [BUNKERDESK WARNING] Current shell is inside a different isolated network namespace; switching into '{}' may require host privileges.\x1b[0m",
                        parsed.netns
                    );
                }
            }
            if let Some(client_name) = detect_host_daemon_client(&parsed.command) {
                eprintln!(
                    "\x1b[33m⚠️  [BUNKERDESK WARNING] '{}' controls an external host daemon/hypervisor running in the host network namespace; bunker network isolation does NOT apply to containers/VMs it spawns.\x1b[0m",
                    client_name
                );
            }
            if parsed.warn_offline {
                if let Ok(IpcResponse::Status(st)) =
                    query_daemon(&socket_path, &IpcRequest::GetStatus)
                {
                    if let Some(inst) = st.instances.iter().find(|i| i.netns_name == parsed.netns) {
                        if !inst.is_online {
                            eprintln!(
                                "\x1b[33m⚠️  [BUNKERDESK WARNING] Bunker '{}' is isolated, but tunnel is OFFLINE! External connectivity is unavailable (local stack only).\x1b[0m",
                                parsed.netns
                            );
                        }
                    }
                }
            }
            let isolation = ExecIsolationOptions {
                compat_snap: parsed.compat_snap,
                share_dbus: parsed.share_dbus,
                no_dbus: parsed.no_dbus,
                host_profile: parsed.host_profile,
                minimal_env: parsed.minimal_env,
            };
            return exec_in_bunker(
                &parsed.netns,
                &parsed.env_vars,
                isolation,
                &parsed.command,
                &parsed.cmd_args,
            );
        }
        "internal-enter" => {
            return handle_internal_enter(&raw_args[1..]);
        }
        "exec-runner" => {
            return handle_exec_runner(&raw_args[1..]);
        }
        "snap-dbus-proxy" => {
            return adapters::snap_dbus_proxy::handle_snap_dbus_proxy_cmd(&raw_args[1..]);
        }
        _ => {}
    }

    let request = match cmd {
        "ping" => IpcRequest::Ping,
        "status" => IpcRequest::GetStatus,
        "up" => {
            let opts = parse_up_options(&raw_args[1..])?;
            let spec = build_up_request(opts)?;
            check_daemon_mode_conflict(&socket_path, &spec.netns_name, spec.mode.is_air_gapped())?;
            IpcRequest::UpBunker(spec)
        }
        "down" => {
            let netns_name = raw_args
                .get(1)
                .cloned()
                .unwrap_or_else(|| DEFAULT_NETNS_NAME.to_string());
            IpcRequest::DownBunker { netns_name }
        }
        other => {
            anyhow::bail!(
                "Unknown command '{}'. Available commands: status, ps, top, ping, import, new, up, down, reconnect, stop, resume, kill, exec, doctor, ui, storage, setup, help",
                other
            );
        }
    };

    let response = query_daemon(&socket_path, &request)?;
    match response {
        IpcResponse::Pong => {
            println!("🟢 PONG: Connection to bunkerd established.");
        }
        IpcResponse::OperationSuccess(msg) => {
            println!("🟢 {}", msg);
        }
        IpcResponse::Status(st) => {
            if st.is_secure() {
                if st.air_gapped_bunkers > 0 {
                    println!(
                        "🟢 BUNKER ONLINE [VPN {}/{} | Air-Gap: {}]",
                        st.online_bunkers, st.active_bunkers, st.air_gapped_bunkers
                    );
                } else {
                    println!(
                        "🟢 BUNKER ONLINE [VPN {}/{}]",
                        st.online_bunkers, st.active_bunkers
                    );
                }
            } else {
                println!(
                    "🔴 BUNKER DEGRADED/OFFLINE [VPN {}/{}]",
                    st.online_bunkers, st.active_bunkers
                );
                if !st.degraded_bunkers.is_empty() {
                    println!("   Degraded: {}", st.degraded_bunkers.join(", "));
                }
            }

            for inst in &st.instances {
                let (badge, state_label) =
                    if inst.is_air_gapped && inst.netns_exists && inst.interface_up {
                        ("🛡️", "AIR-GAP (ISOLATED)")
                    } else if inst.is_secure() {
                        ("🟢", "ONLINE")
                    } else {
                        ("🔴", "OFFLINE")
                    };
                println!(
                    "   {} netns: {:<8} | iface: {:<8} (UP: {:<5}) | IP: {:<15} | target: {} ({})",
                    badge,
                    inst.netns_name,
                    inst.interface_name,
                    inst.interface_up,
                    inst.assigned_ip.as_deref().unwrap_or("unassigned"),
                    inst.probe_target.as_deref().unwrap_or("n/a"),
                    state_label
                );
                if let Some(hint) = &inst.health_hint {
                    println!("      ↳ hint: {}", hint);
                }
            }
        }
        IpcResponse::Error(err) => {
            eprintln!("⚠️  Daemon error: {}", err);
            std::process::exit(1);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use adapters::netns_exec::validate_netns_name;

    #[test]
    fn test_parse_exec_args_default_and_custom_netns() {
        let args = vec![
            "curl".to_string(),
            "-s".to_string(),
            "ifconfig.me".to_string(),
        ];
        let parsed = parse_exec_args(&args).expect("Failed to parse default exec args");
        assert_eq!(parsed.netns, "vpn");
        assert_eq!(parsed.command, "curl");
        assert_eq!(parsed.cmd_args, vec!["-s", "ifconfig.me"]);
        assert!(parsed.env_vars.is_empty());

        let custom = vec![
            "--netns".to_string(),
            "vpn-relay".to_string(),
            "ip".to_string(),
            "addr".to_string(),
        ];
        let parsed2 = parse_exec_args(&custom).expect("Failed to parse custom --netns exec args");
        assert_eq!(parsed2.netns, "vpn-relay");
        assert_eq!(parsed2.command, "ip");
        assert_eq!(parsed2.cmd_args, vec!["addr"]);
        assert!(parsed2.env_vars.is_empty());
    }

    #[test]
    fn test_parse_exec_args_with_env_flags() {
        let temp_dir = std::env::temp_dir();
        let env_file_path = temp_dir.join(format!(
            "test_bunker_cli_env_{}.env",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::write(&env_file_path, "FROM_FILE=file_val\nEXPORTED_FILE=123\n").unwrap();

        std::env::set_var("HOST_ENV_SECRET_987", "top_secret_val");

        let args = vec![
            "--netns".to_string(),
            "vpn-test".to_string(),
            "-e".to_string(),
            "EXPLICIT_KEY=val1".to_string(),
            "--env".to_string(),
            "HOST_ENV_SECRET_987".to_string(),
            "--env=EQUALS_SYNTAX=val2".to_string(),
            format!("--env-file={}", env_file_path.display()),
            "--".to_string(),
            "my_binary".to_string(),
            "--arg1".to_string(),
            "arg2".to_string(),
        ];

        let parsed = parse_exec_args(&args).expect("Failed to parse exec args with env flags");
        assert_eq!(parsed.netns, "vpn-test");
        assert_eq!(parsed.command, "my_binary");
        assert_eq!(parsed.cmd_args, vec!["--arg1", "arg2"]);

        let expected_vars = vec![
            ("EXPLICIT_KEY".to_string(), "val1".to_string()),
            (
                "HOST_ENV_SECRET_987".to_string(),
                "top_secret_val".to_string(),
            ),
            ("EQUALS_SYNTAX".to_string(), "val2".to_string()),
            ("FROM_FILE".to_string(), "file_val".to_string()),
            ("EXPORTED_FILE".to_string(), "123".to_string()),
        ];
        assert_eq!(parsed.env_vars, expected_vars);

        let _ = fs::remove_file(env_file_path);
        std::env::remove_var("HOST_ENV_SECRET_987");
    }

    #[test]
    fn test_parse_exec_args_errors() {
        // Missing command
        assert!(parse_exec_args(&[]).is_err());
        assert!(parse_exec_args(&["--netns".to_string(), "vpn".to_string()]).is_err());

        // Unknown flag
        assert!(parse_exec_args(&["--unknown-flag".to_string(), "curl".to_string()]).is_err());

        // Missing flag value
        assert!(parse_exec_args(&["--env".to_string()]).is_err());
        assert!(parse_exec_args(&["--env-file".to_string()]).is_err());
        assert!(parse_exec_args(&["-n".to_string()]).is_err());
    }

    #[test]
    fn test_parse_exec_args_with_compat_snap() {
        // Explicit flag
        let args = vec![
            "--compat-snap".to_string(),
            "curl".to_string(),
            "https://example.com".to_string(),
        ];
        let parsed = parse_exec_args(&args).expect("Failed to parse explicit compat-snap");
        assert!(parsed.compat_snap);
        assert_eq!(parsed.command, "curl");

        // Short alias --snap
        let args2 = vec!["--snap".to_string(), "my_browser".to_string()];
        let parsed2 = parse_exec_args(&args2).expect("Failed to parse alias --snap");
        assert!(parsed2.compat_snap);

        // Auto-detection for path starting with /snap/
        let snap_path_args = vec!["/snap/bin/firefox".to_string()];
        let parsed_snap = parse_exec_args(&snap_path_args).expect("Failed to parse snap path");
        assert!(parsed_snap.compat_snap);
        assert_eq!(parsed_snap.command, "/snap/bin/firefox");

        // Literal "snap" command auto-detection
        let literal_snap = vec!["snap".to_string(), "list".to_string()];
        let parsed_lit = parse_exec_args(&literal_snap).expect("Failed to parse literal snap");
        assert!(parsed_lit.compat_snap);
    }

    #[test]
    fn test_validate_netns_name_rejects_traversal() {
        assert!(validate_netns_name("vpn").is_ok());
        assert!(validate_netns_name("vpn-relay").is_ok());
        assert!(validate_netns_name("wg_01").is_ok());
        assert!(validate_netns_name("../etc").is_err());
        assert!(validate_netns_name("vpn/../../root").is_err());
        assert!(validate_netns_name("").is_err());
    }

    #[test]
    fn test_parse_exec_args_isolation_flags() {
        let default_parsed =
            parse_exec_args(&["firefox".to_string()]).expect("Failed default parse");
        assert!(!default_parsed.share_dbus);
        assert!(!default_parsed.no_dbus);
        assert!(!default_parsed.host_profile);
        assert!(!default_parsed.minimal_env);

        let opt_in_parsed = parse_exec_args(&[
            "--netns".to_string(),
            "vpn-nl".to_string(),
            "--share-dbus".to_string(),
            "--no-dbus".to_string(),
            "--host-profile".to_string(),
            "--minimal-env".to_string(),
            "firefox".to_string(),
            "https://example.com".to_string(),
        ])
        .expect("Failed opt-in parse");
        assert_eq!(opt_in_parsed.netns, "vpn-nl");
        assert!(opt_in_parsed.share_dbus);
        assert!(opt_in_parsed.no_dbus);
        assert!(opt_in_parsed.host_profile);
        assert!(opt_in_parsed.minimal_env);
        assert_eq!(opt_in_parsed.command, "firefox");
        assert_eq!(opt_in_parsed.cmd_args, vec!["https://example.com"]);
    }

    #[test]
    fn test_parse_signal_args_stop_resume_kill() {
        // Positional netns
        let s1 = parse_signal_args(TargetSignalAction::Stop, &["vpn-nl".to_string()])
            .expect("Failed positional stop");
        assert_eq!(s1.netns.as_deref(), Some("vpn-nl"));
        assert_eq!(s1.pid, None);

        // --pid only
        let s2 = parse_signal_args(
            TargetSignalAction::Resume,
            &["--pid".to_string(), "4242".to_string()],
        )
        .expect("Failed --pid resume");
        assert_eq!(s2.netns, None);
        assert_eq!(s2.pid, Some(4242));

        // --netns and --pid combined
        let s3 = parse_signal_args(
            TargetSignalAction::Kill,
            &[
                "--netns".to_string(),
                "vpn".to_string(),
                "--pid=999".to_string(),
            ],
        )
        .expect("Failed combined kill");
        assert_eq!(s3.netns.as_deref(), Some("vpn"));
        assert_eq!(s3.pid, Some(999));

        // Missing both netns and pid must fail
        assert!(parse_signal_args(TargetSignalAction::Stop, &[]).is_err());
        // Path traversal netns must fail
        assert!(parse_signal_args(TargetSignalAction::Kill, &["../bad".to_string()]).is_err());
    }

    #[test]
    fn test_parse_exec_warn_offline_and_up_air_gap() {
        let exec_default =
            parse_exec_args(&["curl".to_string()]).expect("Failed default exec parse");
        assert!(!exec_default.warn_offline);

        let exec_warn = parse_exec_args(&[
            "--netns".to_string(),
            "vpn-de".to_string(),
            "--warn-offline".to_string(),
            "firefox".to_string(),
        ])
        .expect("Failed --warn-offline exec parse");
        assert_eq!(exec_warn.netns, "vpn-de");
        assert!(exec_warn.warn_offline);
        assert_eq!(exec_warn.command, "firefox");

        let up_air = parse_up_options(&[
            "--air-gap".to_string(),
            "--netns".to_string(),
            "vault-offline".to_string(),
            "--headless".to_string(),
        ])
        .expect("Failed --air-gap up parse");
        assert!(up_air.air_gap);
        assert!(up_air.headless);
        assert_eq!(up_air.netns.as_deref(), Some("vault-offline"));
        let req = build_up_request(up_air).expect("Failed building air-gap UpBunker request");
        assert_eq!(req.netns_name, "vault-offline");
        assert_eq!(req.interface_name, "lo");
        assert_eq!(req.mode, BunkerMode::AirGapped);

        let up_alias = parse_up_options(&["work-vpn".to_string()]).expect("Failed alias up parse");
        assert_eq!(up_alias.alias.as_deref(), Some("work-vpn"));
        assert!(!up_alias.air_gap);
        assert!(up_alias.config_file.is_none());

        // Cannot combine --air-gap and --config
        assert!(parse_up_options(&[
            "--air-gap".to_string(),
            "--config".to_string(),
            "wg.conf".to_string()
        ])
        .is_err());
    }

    #[test]
    fn test_format_process_tree_and_json() {
        use bunker_ipc::{BunkerInstance, ProcessInfo};

        let status = BunkerStatus {
            netns_name: "vpn".to_string(),
            interface_name: "wg_vpn".to_string(),
            netns_exists: true,
            interface_exists: true,
            interface_up: true,
            assigned_ip: Some("10.128.0.2".to_string()),
            is_online: true,
            probe_target: Some("9.9.9.10".to_string()),
            active_bunkers: 2,
            online_bunkers: 1,
            air_gapped_bunkers: 1,
            degraded_bunkers: vec!["vpn-de".to_string()],
            instances: vec![
                BunkerInstance {
                    netns_name: "vpn".to_string(),
                    alias: "Main".to_string(),
                    interface_name: "wg_vpn".to_string(),
                    netns_exists: true,
                    interface_exists: true,
                    interface_up: true,
                    is_air_gapped: false,
                    assigned_ip: Some("10.128.0.2".to_string()),
                    external_ip: None,
                    is_online: true,
                    probe_target: Some("9.9.9.10".to_string()),
                    health_hint: None,
                    is_managed: false,
                    processes: vec![ProcessInfo {
                        pid: 101,
                        comm: "firefox".to_string(),
                        cmdline: "firefox --no-remote".to_string(),
                        state: ProcessState::Running,
                    }],
                },
                BunkerInstance {
                    netns_name: "vpn-de".to_string(),
                    alias: String::new(),
                    interface_name: "wg_de".to_string(),
                    netns_exists: true,
                    interface_exists: true,
                    interface_up: true,
                    is_air_gapped: false,
                    assigned_ip: Some("10.128.0.9".to_string()),
                    external_ip: None,
                    is_online: false,
                    probe_target: Some("9.9.9.10".to_string()),
                    health_hint: None,
                    is_managed: false,
                    processes: vec![ProcessInfo {
                        pid: 202,
                        comm: "transmission".to_string(),
                        cmdline: "transmission-gtk".to_string(),
                        state: ProcessState::Paused,
                    }],
                },
                BunkerInstance {
                    netns_name: "vault".to_string(),
                    alias: String::new(),
                    interface_name: "lo".to_string(),
                    netns_exists: true,
                    interface_exists: true,
                    interface_up: true,
                    is_air_gapped: true,
                    assigned_ip: Some("127.0.0.1".to_string()),
                    external_ip: None,
                    is_online: false,
                    probe_target: None,
                    health_hint: None,
                    is_managed: false,
                    processes: vec![],
                },
            ],
        };

        let tree = format_process_tree(&status);
        assert!(tree.contains("vpn (Main) [ONLINE]"));
        assert!(tree.contains("PID 101"));
        assert!(tree.contains("[RUN   ]"));
        assert!(tree.contains("firefox --no-remote"));
        assert!(tree.contains("vpn-de [OFFLINE]"));
        assert!(tree.contains("PID 202"));
        assert!(tree.contains("[PAUSED]"));
        assert!(tree.contains("vault [AIR-GAP]"));
        assert!(tree.contains("(no active processes)"));

        let json_out = format_status_json(&status).expect("Failed JSON serialization");
        let parsed: serde_json::Value =
            serde_json::from_str(&json_out).expect("Output must be valid JSON");
        assert_eq!(parsed["instances"][0]["netns_name"], "vpn");
        assert_eq!(parsed["instances"][1]["processes"][0]["state"], "Paused");
        assert_eq!(parsed["instances"][2]["is_air_gapped"], true);
    }

    #[test]
    fn test_parse_reconnect_args() {
        assert_eq!(
            parse_reconnect_args(&[]).expect("Empty args must default to vpn"),
            "vpn"
        );
        assert_eq!(
            parse_reconnect_args(&["vpn-de".to_string()]).expect("Valid netns must succeed"),
            "vpn-de"
        );
        assert!(parse_reconnect_args(&["--unknown".to_string()]).is_err());
        assert!(parse_reconnect_args(&["../bad".to_string()]).is_err());
        assert!(parse_reconnect_args(&["a".to_string(), "b".to_string()]).is_err());
    }

    #[test]
    fn test_parse_new_args_force_flag() {
        let normal = parse_new_args(&["work".to_string(), "--air-gap".to_string()])
            .expect("Failed normal new parse");
        assert_eq!(normal.alias, "work");
        assert!(normal.air_gap);
        assert!(!normal.force);

        let forced = parse_new_args(&[
            "work".to_string(),
            "--air-gap".to_string(),
            "--force".to_string(),
        ])
        .expect("Failed forced new parse");
        assert!(forced.force);
    }

    #[test]
    fn test_ensure_no_active_mode_conflict() {
        use bunker_ipc::BunkerInstance;

        let status = BunkerStatus {
            netns_name: "work".to_string(),
            interface_name: "lo".to_string(),
            netns_exists: true,
            interface_exists: true,
            interface_up: true,
            assigned_ip: Some("127.0.0.1".to_string()),
            is_online: false,
            probe_target: None,
            active_bunkers: 0,
            online_bunkers: 0,
            air_gapped_bunkers: 1,
            degraded_bunkers: vec![],
            instances: vec![
                BunkerInstance {
                    netns_name: "work".to_string(),
                    alias: String::new(),
                    interface_name: "lo".to_string(),
                    netns_exists: true,
                    interface_exists: true,
                    interface_up: true,
                    is_air_gapped: true,
                    assigned_ip: Some("127.0.0.1".to_string()),
                    external_ip: None,
                    is_online: false,
                    probe_target: None,
                    health_hint: None,
                    is_managed: true,
                    processes: vec![],
                },
                BunkerInstance {
                    netns_name: "vpn".to_string(),
                    alias: String::new(),
                    interface_name: "wg-vpn".to_string(),
                    netns_exists: false,
                    interface_exists: false,
                    interface_up: false,
                    is_air_gapped: false,
                    assigned_ip: None,
                    external_ip: None,
                    is_online: false,
                    probe_target: None,
                    health_hint: None,
                    is_managed: true,
                    processes: vec![],
                },
            ],
        };

        // Same mode (Air-Gap) is allowed
        assert!(ensure_no_active_mode_conflict(&status, "work", true).is_ok());
        // Stopped VPN instance (netns_exists: false) must not block Air-Gap launch on the same name
        assert!(ensure_no_active_mode_conflict(&status, "vpn", true).is_ok());
        // Different name is allowed
        assert!(ensure_no_active_mode_conflict(&status, "other", false).is_ok());
        // Mixing Air-Gap active namespace with WireGuard VPN must fail-closed
        let err = ensure_no_active_mode_conflict(&status, "work", false).unwrap_err();
        assert!(err.to_string().contains("Mode conflict"));
    }

    #[test]
    fn test_parse_storage_args() {
        assert_eq!(
            parse_storage_args(&[]).expect("Empty args must default to status"),
            StorageCommand::Status { json: false }
        );
        assert_eq!(
            parse_storage_args(&["status".into()]).expect("status must succeed"),
            StorageCommand::Status { json: false }
        );
        assert_eq!(
            parse_storage_args(&["status".into(), "--json".into()])
                .expect("status --json must succeed"),
            StorageCommand::Status { json: true }
        );
        assert_eq!(
            parse_storage_args(&["set".into(), "portable".into()])
                .expect("set portable must succeed"),
            StorageCommand::Set(StorageSecurityMode::PortableKeyfile)
        );
        assert_eq!(
            parse_storage_args(&["set".into(), "PORTABLE-KEYFILE".into()])
                .expect("set PORTABLE-KEYFILE alias must succeed"),
            StorageCommand::Set(StorageSecurityMode::PortableKeyfile)
        );
        assert_eq!(
            parse_storage_args(&["set".into(), "KeyFile".into()])
                .expect("set KeyFile alias must succeed"),
            StorageCommand::Set(StorageSecurityMode::PortableKeyfile)
        );
        assert_eq!(
            parse_storage_args(&["set".into(), "machine-bound".into()])
                .expect("set machine-bound must succeed"),
            StorageCommand::Set(StorageSecurityMode::MachineBound)
        );
        assert_eq!(
            parse_storage_args(&["set".into(), "Machine".into()])
                .expect("set Machine alias must succeed"),
            StorageCommand::Set(StorageSecurityMode::MachineBound)
        );

        assert!(parse_storage_args(&["unknown".into()]).is_err());
        assert!(parse_storage_args(&["--json".into()]).is_err());
        assert!(parse_storage_args(&["status".into(), "--yaml".into()]).is_err());
        assert!(parse_storage_args(&["status".into(), "--json".into(), "extra".into()]).is_err());
        assert!(parse_storage_args(&["set".into()]).is_err());
        assert!(parse_storage_args(&["set".into(), "invalid".into()]).is_err());
        assert!(parse_storage_args(&["set".into(), "portable".into(), "extra".into()]).is_err());
    }

    #[test]
    fn test_storage_roundtrip_xdg_state() {
        use bunker_ipc::{SecretString, WireGuardConfig};
        use bunker_store::{BunkerAppEntry, BunkerAppHistory, BunkerEnvProfile};
        use std::ffi::OsString;
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Mutex;

        static STORAGE_ENV_LOCK: Mutex<()> = Mutex::new(());

        struct XdgStateGuard {
            prev: Option<OsString>,
        }

        impl Drop for XdgStateGuard {
            fn drop(&mut self) {
                match &self.prev {
                    Some(v) => std::env::set_var("XDG_STATE_HOME", v),
                    None => std::env::remove_var("XDG_STATE_HOME"),
                }
            }
        }

        let _lock = STORAGE_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _guard = XdgStateGuard {
            prev: std::env::var_os("XDG_STATE_HOME"),
        };

        let unique_suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temp_root = std::env::temp_dir().join(format!(
            "bunker_storage_test_{}_{}",
            std::process::id(),
            unique_suffix
        ));
        fs::create_dir_all(&temp_root).expect("Failed to create temp XDG_STATE_HOME");
        std::env::set_var("XDG_STATE_HOME", &temp_root);

        let wg_priv = "PrivKeySecretForStorageRoundtripTest123456=";
        let wg_psk = "PskSecretForStorageRoundtripTest78901234=";
        let custom_env_secret = "API_TOKEN=SuperSecretEnvValueForStorageTest";

        let mut store = SessionStore {
            security_mode: StorageSecurityMode::MachineBound,
            sessions: vec![BunkerSession {
                id: "1700000000".to_string(),
                bunker_name: "vpn-relay".to_string(),
                headless: false,
                env_profile: BunkerEnvProfile::DesktopInteractive,
                mode: BunkerMode::WireGuard(WireGuardConfig {
                    address_ipv4: "10.64.0.2".to_string(),
                    private_key: SecretString::from(wg_priv),
                    mtu: 1320,
                    dns_ipv4: "10.128.0.1".to_string(),
                    peer_public_key: "PeerPubKey123=".to_string(),
                    preshared_key: Some(SecretString::from(wg_psk)),
                    endpoint: "198.51.100.10:51820".to_string(),
                    persistent_keepalive: 15,
                }),
                note: Some("Test relay".to_string()),
                app_preset: AppPreset::Terminal,
                custom_cmd: None,
                custom_env: None,
                last_run_unix: 1700000000,
                is_pinned: false,
                autoconnect: false,
                isolate_app_profile: true,
                isolated_dbus: true,
                share_host_dbus: false,
                compat_snap: false,
            }],
            ..SessionStore::default()
        };
        store.bunker_app_history.insert(
            "vpn-relay".to_string(),
            BunkerAppHistory {
                recent: vec![BunkerAppEntry {
                    id: "cmd:curl".to_string(),
                    name: "curl".to_string(),
                    exec_cmd: "curl".to_string(),
                    exec_args: vec![],
                    desktop_id: None,
                    custom_env: Some(custom_env_secret.to_string()),
                    env_profile: BunkerEnvProfile::MinimalService,
                    isolate_app_profile: false,
                    isolated_dbus: false,
                    share_host_dbus: false,
                    compat_snap: false,
                    last_run_unix: 1700000000,
                }],
                archived: vec![],
                migrated_legacy_preset: false,
            },
        );
        store
            .save()
            .expect("Initial MachineBound save must succeed");

        let set_portable_out =
            execute_storage_cmd(StorageCommand::Set(StorageSecurityMode::PortableKeyfile))
                .expect("Switching to PortableKeyfile must succeed");
        assert!(set_portable_out.contains("Portable Keyfile"));

        let vault_key_path = SessionStore::get_vault_key_path().unwrap();
        let store_path = SessionStore::get_store_path().unwrap();
        assert!(vault_key_path.exists());
        assert!(store_path.exists());
        assert_eq!(
            fs::metadata(&vault_key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&store_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let raw_sessions = fs::read_to_string(&store_path).unwrap();
        assert!(!raw_sessions.contains(wg_priv));
        assert!(!raw_sessions.contains(wg_psk));
        assert!(!raw_sessions.contains(custom_env_secret));

        let reloaded_portable = SessionStore::load().expect("Portable reload must succeed");
        assert_eq!(
            reloaded_portable.security_mode,
            StorageSecurityMode::PortableKeyfile
        );
        match &reloaded_portable.sessions[0].mode {
            BunkerMode::WireGuard(wg) => {
                assert_eq!(wg.private_key, wg_priv);
                assert_eq!(wg.preshared_key.as_ref().unwrap(), wg_psk);
            }
            other => panic!("Expected WireGuard mode, got {:?}", other),
        }
        assert_eq!(
            reloaded_portable.bunker_app_history["vpn-relay"].recent[0]
                .custom_env
                .as_deref(),
            Some(custom_env_secret)
        );

        let set_machine_out =
            execute_storage_cmd(StorageCommand::Set(StorageSecurityMode::MachineBound))
                .expect("Switching back to MachineBound must succeed");
        assert!(set_machine_out.contains("Machine-Bound"));

        let reloaded_machine = SessionStore::load().expect("MachineBound reload must succeed");
        assert_eq!(
            reloaded_machine.security_mode,
            StorageSecurityMode::MachineBound
        );
        assert_eq!(
            reloaded_machine.bunker_app_history["vpn-relay"].recent[0]
                .custom_env
                .as_deref(),
            Some(custom_env_secret)
        );

        let status_json = execute_storage_cmd(StorageCommand::Status { json: true })
            .expect("JSON status must succeed");
        let parsed: serde_json::Value =
            serde_json::from_str(&status_json).expect("Status JSON must be valid");
        assert_eq!(parsed["security_mode"], "machine-bound");
        assert_eq!(parsed["store_path"], store_path.display().to_string());
        assert_eq!(parsed["store_exists"], true);
        assert_eq!(
            parsed["vault_key_path"],
            vault_key_path.display().to_string()
        );
        assert_eq!(parsed["vault_key_exists"], true);
        assert_eq!(parsed["saved_profiles"], 1);

        let _ = fs::remove_dir_all(&temp_root);
    }
}
