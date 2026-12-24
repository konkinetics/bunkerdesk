//! Categorized CLI help and version formatting for `bunker`.

use anyhow::Result;

/// Returns the formatted `--version` string for BunkerDesk Open Core.
pub(crate) fn format_version() -> String {
    format!(
        "bunker {} (BunkerDesk Open Core)\n",
        env!("CARGO_PKG_VERSION")
    )
}

/// Returns the categorized global `--help` output for `bunker`.
pub(crate) fn format_global_help() -> String {
    let mut out = String::from(concat!(
        "bunker — Zero-Trust Topological VPN & Air-Gap Isolation CLI\n\n",
        "USAGE:\n",
        "  bunker <COMMAND> [OPTIONS] [ARGS...]\n",
        "  bunker help <COMMAND>\n\n",
        "MONITORING & DIAGNOSTICS:\n",
        "  status       Show live status of all discovered bunkers (default)\n",
        "  ps           List active bunkers and their isolated process trees\n",
        "  events       Show recent RAM-only tunnel lifecycle events\n",
        "  ping         Verify bunkerd IPC socket liveness (PONG)\n",
        "  doctor       Run 6-point host readiness check (--fix for secrets)\n\n",
        "LIFECYCLE & CONFIG:\n",
        "  new          Save a profile (or --air-gap) and bring up a bunker\n",
        "  up           Bring up a saved alias, WireGuard config, or Air-Gap\n",
        "  down         Tear down a bunker namespace\n",
        "  rm           Delete a saved bunker profile (and optional env data)\n",
        "  reconnect    Refresh endpoint of an active managed WireGuard bunker\n",
        "  import       Inspect and convert WireGuard .conf <-> .env profiles\n\n",
        "EXECUTION & PROCESS CONTROL:\n",
        "  exec         Launch an application inside an isolated bunker namespace\n",
        "  stop         Freeze (SIGSTOP) a PID or all processes in a bunker\n",
        "  resume       Resume (SIGCONT) a PID or all processes in a bunker\n",
        "  kill         Terminate a PID or bunker (SIGTERM->SIGKILL, or --force)\n\n",
        "SYSTEM & SETUP:\n",
        "  ui           Show/focus or quit the running bunker-ui tray app\n",
        "  storage      Inspect or switch encrypted credential storage mode\n",
        "  setup        One-time host setup for passwordless 'bunker exec'\n",
    ));

    out.push_str(concat!(
        "\nGLOBAL OPTIONS:\n",
        "  -h, --help     Print global or subcommand help\n",
        "  -V, --version  Print version and edition information\n\n",
        "Run 'bunker help <COMMAND>' or 'bunker <COMMAND> --help' for examples.\n",
    ));
    out
}

/// Returns detailed `USAGE`, `DESCRIPTION`, `OPTIONS`, and `EXAMPLES` for a subcommand.
pub(crate) fn format_subcommand_help(subcmd: &str) -> Option<&'static str> {
    match subcmd {
        "status" => Some(concat!(
            "bunker status — Show live status of all discovered VPN & Air-Gap bunkers\n\n",
            "USAGE:\n",
            "  bunker status\n",
            "  bunker\n\n",
            "DESCRIPTION:\n",
            "  Queries bunkerd over /run/bunkerdesk/daemon.sock and prints each\n",
            "  namespace's interface state, assigned tunnel IP, probe target, and\n",
            "  online/air-gap health badge.\n\n",
            "OPTIONS:\n",
            "  -h, --help   Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker status\n",
            "  BUNKER_SOCKET=/tmp/test.sock bunker status\n",
        )),
        "ps" => Some(concat!(
            "bunker ps — Show active bunkers and their isolated process trees\n\n",
            "USAGE:\n",
            "  bunker ps [--json]\n\n",
            "DESCRIPTION:\n",
            "  Displays all processes currently running inside each bunker network\n",
            "  namespace along with their PID, state (Running/Paused), and command.\n\n",
            "OPTIONS:\n",
            "  --json       Emit machine-readable JSON output\n",
            "  -h, --help   Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker ps\n",
            "  bunker ps --json\n",
        )),
        "events" => Some(concat!(
            "bunker events — Show recent RAM-only tunnel lifecycle events\n\n",
            "USAGE:\n",
            "  bunker events [<netns>] [-n|--netns <name>] [-l|--limit <N>] [--json]\n\n",
            "DESCRIPTION:\n",
            "  Queries the in-memory ring buffer in bunkerd for recent tunnel state\n",
            "  transitions (UP, DOWN, DEGRADED, L2_HEALED, L3_RECONNECTED).\n\n",
            "OPTIONS:\n",
            "  -n, --netns <name>   Filter events to a specific bunker namespace\n",
            "  -l, --limit <N>      Maximum number of most recent events to return\n",
            "  --json               Emit machine-readable JSON output\n",
            "  -h, --help           Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker events\n",
            "  bunker events work --limit 20\n",
            "  bunker events -n vpn --json\n",
        )),
        "ping" => Some(concat!(
            "bunker ping — Check liveness of the bunkerd daemon\n\n",
            "USAGE:\n",
            "  bunker ping\n\n",
            "DESCRIPTION:\n",
            "  Sends an IPC Ping request to bunkerd and expects a Pong response.\n\n",
            "OPTIONS:\n",
            "  -h, --help   Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker ping\n",
        )),
        "import" | "inspect-config" => Some(concat!(
            "bunker import — Inspect and convert WireGuard .conf <-> .env profiles\n\n",
            "USAGE:\n",
            "  bunker import <file.conf|file.env> [--out <path>]\n\n",
            "DESCRIPTION:\n",
            "  Parses a standard WireGuard .conf or BunkerDesk .env file, displays\n",
            "  a redacted topological summary, and optionally writes the converted\n",
            "  format with strict 0600 permissions.\n\n",
            "OPTIONS:\n",
            "  --out <path>   Write converted profile to <path> (mode 0600)\n",
            "  -h, --help     Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker import ./wg-nl.conf\n",
            "  bunker import ./wg-nl.conf --out ~/.config/bunkerdesk/profiles/nl.env\n",
        )),
        "new" => Some(concat!(
            "bunker new — Save a profile (or Air-Gap) and bring up a bunker\n\n",
            "USAGE:\n",
            "  bunker new <alias> (--config <path> | --air-gap) [--headless] [--force]\n\n",
            "DESCRIPTION:\n",
            "  Creates a named bunker session, stores its encrypted/0600 profile\n",
            "  (when --config is provided), and immediately brings up the namespace.\n\n",
            "OPTIONS:\n",
            "  --config <path>   WireGuard .conf or .env profile to import\n",
            "  --air-gap         Create an offline loopback-only Air-Gap sandbox\n",
            "  --headless        Provision in headless mode without desktop session\n",
            "  --force           Overwrite an existing profile with the same alias\n",
            "  -h, --help        Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker new vault --air-gap\n",
            "  bunker new work --config ./mullvad-se.conf\n",
            "  bunker new relay --config ./wg.conf --headless\n",
        )),
        "up" => Some(concat!(
            "bunker up — Bring up a saved alias, WireGuard config, or Air-Gap bunker\n\n",
            "USAGE:\n",
            "  bunker up [<alias>] [--headless] [--netns <name>] [--config <file> | --air-gap]\n\n",
            "DESCRIPTION:\n",
            "  Activates an existing saved bunker alias or provisions a namespace\n",
            "  from a WireGuard config file or --air-gap flag.\n\n",
            "OPTIONS:\n",
            "  --netns <name>    Target network namespace name (default: vpn)\n",
            "  --config <file>   Path to WireGuard .conf or .env file\n",
            "  --air-gap         Bring up in offline Air-Gap mode\n",
            "  --headless        Mark bunker as headless\n",
            "  -h, --help        Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker up work\n",
            "  bunker up --netns vpn --config ./wg.conf\n",
            "  bunker up --netns sandbox --air-gap\n",
        )),
        "down" => Some(concat!(
            "bunker down — Tear down a bunker network namespace\n\n",
            "USAGE:\n",
            "  bunker down [<netns_name>]\n\n",
            "DESCRIPTION:\n",
            "  Stops the managed DNS forwarder, removes the WireGuard interface,\n",
            "  and deletes the target network namespace (default: vpn).\n\n",
            "OPTIONS:\n",
            "  -h, --help   Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker down\n",
            "  bunker down work\n",
        )),
        "rm" => Some(concat!(
            "bunker rm — Delete a saved bunker profile and optional app data\n\n",
            "USAGE:\n",
            "  bunker rm <name> [--purge-data] [-f|--force]\n\n",
            "DESCRIPTION:\n",
            "  Removes saved profile records (session, MRU-4 history, and standalone\n",
            "  note) from sessions.json. Refuses to delete an active namespace unless\n",
            "  --force is passed (which tears it down first).\n\n",
            "OPTIONS:\n",
            "  --purge-data   Also delete $XDG_DATA_HOME/bunkerdesk/env/<name>\n",
            "  -f, --force    Tear down the bunker first if it is currently active\n",
            "  -h, --help     Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker rm old-vpn\n",
            "  bunker rm temp-box --force --purge-data\n",
        )),
        "reconnect" => Some(concat!(
            "bunker reconnect — Refresh endpoint of an active managed WireGuard bunker\n\n",
            "USAGE:\n",
            "  bunker reconnect [<alias_or_netns>]\n\n",
            "DESCRIPTION:\n",
            "  Re-resolves the WireGuard peer endpoint and refreshes the tunnel\n",
            "  without tearing down running applications inside the namespace.\n\n",
            "OPTIONS:\n",
            "  -h, --help   Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker reconnect\n",
            "  bunker reconnect work\n",
        )),
        "stop" => Some(concat!(
            "bunker stop — Freeze (SIGSTOP) a PID or all processes in a bunker\n\n",
            "USAGE:\n",
            "  bunker stop [<netns>] [--netns <name>] [--pid <PID>]\n\n",
            "DESCRIPTION:\n",
            "  Sends SIGSTOP to a specific PID or all processes inside the target\n",
            "  bunker namespace.\n\n",
            "OPTIONS:\n",
            "  --netns <name>   Target bunker namespace (default: vpn)\n",
            "  --pid <PID>      Freeze only the specified process ID\n",
            "  -h, --help       Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker stop work\n",
            "  bunker stop --netns work --pid 4242\n",
        )),
        "resume" => Some(concat!(
            "bunker resume — Resume (SIGCONT) a PID or all processes in a bunker\n\n",
            "USAGE:\n",
            "  bunker resume [<netns>] [--netns <name>] [--pid <PID>]\n\n",
            "DESCRIPTION:\n",
            "  Sends SIGCONT to previously frozen processes in a bunker namespace.\n\n",
            "OPTIONS:\n",
            "  --netns <name>   Target bunker namespace (default: vpn)\n",
            "  --pid <PID>      Resume only the specified process ID\n",
            "  -h, --help       Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker resume work\n",
            "  bunker resume --netns work --pid 4242\n",
        )),
        "kill" => Some(concat!(
            "bunker kill — Terminate a PID or all processes in a bunker\n\n",
            "USAGE:\n",
            "  bunker kill [<netns>] [--netns <name>] [--pid <PID>] [-f|--force]\n\n",
            "DESCRIPTION:\n",
            "  Sends SIGTERM and waits briefly before escalating to SIGKILL, or\n",
            "  sends SIGKILL immediately when -f/--force is specified.\n\n",
            "OPTIONS:\n",
            "  --netns <name>   Target bunker namespace (default: vpn)\n",
            "  --pid <PID>      Terminate only the specified process ID\n",
            "  -f, --force      Skip graceful SIGTERM and send SIGKILL immediately\n",
            "  -h, --help       Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker kill work\n",
            "  bunker kill --netns work --pid 4242\n",
            "  bunker kill --netns work --pid 4242 --force\n",
        )),
        "exec" | "run" => Some(concat!(
            "bunker exec — Launch an application inside an isolated bunker namespace\n\n",
            "USAGE:\n",
            "  bunker exec [OPTIONS] [--] <command> [args...]\n\n",
            "DESCRIPTION:\n",
            "  Enters the target bunker network namespace via the passwordless\n",
            "  gateway, drops all privileges back to the calling user, and executes\n",
            "  <command> with isolated DNS and browser/XDG profile directories.\n\n",
            "OPTIONS:\n",
            "  -n, --netns <name>     Target bunker namespace (default: vpn)\n",
            "  -e, --env <KEY[=VAL]>  Pass or import an environment variable\n",
            "  --env-file <path>      Load environment variables from a file\n",
            "  --compat-snap          Enable Ubuntu Snap / AppArmor compatibility\n",
            "  --share-dbus           Share host D-Bus session inside the bunker\n",
            "  --no-dbus              Disable D-Bus completely (unix:path=/dev/null)\n",
            "  --host-profile         Disable XDG/browser profile isolation\n",
            "  --minimal-env          Pass only minimal CLI/service environment variables\n",
            "  --warn-offline         Warn if the target VPN tunnel is offline\n",
            "  -h, --help             Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker exec --netns work curl -s https://ifconfig.me\n",
            "  bunker exec -n work firefox --no-remote\n",
            "  bunker exec -n vault --warn-offline python3 -m http.server\n",
            "  bunker exec -- firefox --help\n",
        )),
        "doctor" => Some(concat!(
            "bunker doctor — Run 6-point host readiness and security audit\n\n",
            "USAGE:\n",
            "  bunker doctor [--fix]\n\n",
            "DESCRIPTION:\n",
            "  Checks: [1/6] host tools (ip, wg, sysctl), [2/6] bunkerdesk group &\n",
            "  session membership, [3/6] daemon socket & bunkerd PONG health,\n",
            "  [4/6] passwordless gateway, [5/6] secret/license permissions, and\n",
            "  [6/6] host NSS/DNS IPC socket masking.\n\n",
            "OPTIONS:\n",
            "  --fix        Automatically remediate 0600/0700 secret permissions\n",
            "  -h, --help   Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker doctor\n",
            "  bunker doctor --fix\n",
        )),
        "ui" => Some(concat!(
            "bunker ui — Control a running bunker-ui desktop instance\n\n",
            "USAGE:\n",
            "  bunker ui <show|quit>\n\n",
            "DESCRIPTION:\n",
            "  Sends a control command over the per-user UI socket to focus/show\n",
            "  the dashboard window or cleanly exit the tray application.\n\n",
            "OPTIONS:\n",
            "  -h, --help   Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker ui show\n",
            "  bunker ui quit\n",
        )),
        "setup" => Some(concat!(
            "bunker setup — One-time host setup for passwordless 'bunker exec'\n\n",
            "USAGE:\n",
            "  sudo bunker setup\n\n",
            "DESCRIPTION:\n",
            "  Installs /etc/sudoers.d/zz-bunkerdesk (0440, validated via visudo -cf)\n",
            "  on FHS Linux distributions, or prints the declarative NixOS snippet.\n\n",
            "OPTIONS:\n",
            "  -h, --help   Show this help message\n\n",
            "EXAMPLES:\n",
            "  sudo bunker setup\n",
        )),
        "storage" => Some(concat!(
            "bunker storage — Inspect or switch encrypted credential storage mode\n\n",
            "USAGE:\n",
            "  bunker storage [status [--json]]\n",
            "  bunker storage set <machine-bound|portable>\n\n",
            "DESCRIPTION:\n",
            "  Displays or switches the encryption key strategy used for WireGuard\n",
            "  keys and custom shortcut environment variables in sessions.json.\n",
            "  Machine-Bound derives a key from /etc/machine-id and UID; Portable\n",
            "  Keyfile stores a random 256-bit key in .vault.key (mode 0600).\n\n",
            "OPTIONS:\n",
            "  --json       Emit machine-readable JSON status output\n",
            "  -h, --help   Show this help message\n\n",
            "EXAMPLES:\n",
            "  bunker storage\n",
            "  bunker storage status --json\n",
            "  bunker storage set portable\n",
            "  bunker storage set machine-bound\n",
        )),
        _ => None,
    }
}

/// Checks if `bunker exec` arguments request help BEFORE `<command>` and BEFORE `--`.
fn exec_requests_help(args: &[String]) -> bool {
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "-h" | "--help" => return true,
            "--" => return false,
            "-n" | "--netns" | "-e" | "--env" | "--env-file" => {
                idx += 2;
            }
            s if s.starts_with("--netns=")
                || s.starts_with("--env=")
                || s.starts_with("-e=")
                || s.starts_with("--env-file=") =>
            {
                idx += 1;
            }
            "--compat-snap" | "--snap" | "--share-dbus" | "--no-dbus" | "--host-profile"
            | "--minimal-env" | "--warn-offline" => {
                idx += 1;
            }
            s if !s.starts_with('-') => return false,
            _ => idx += 1,
        }
    }
    false
}

/// Intercepts `--version`, `-V`, `--help`, `-h`, `help [subcmd]`, and `<subcmd> --help`.
///
/// Returns `Ok(Some(output))` when help/version should be printed and the binary should exit `0`.
pub(crate) fn maybe_handle_help_or_version(raw_args: &[String]) -> Result<Option<String>> {
    let Some(cmd) = raw_args.first().map(|s| s.as_str()) else {
        return Ok(None);
    };

    match cmd {
        "--version" | "-V" => return Ok(Some(format_version())),
        "--help" | "-h" => return Ok(Some(format_global_help())),
        "help" => {
            if let Some(sub) = raw_args.get(1) {
                if let Some(doc) = format_subcommand_help(sub) {
                    return Ok(Some(doc.to_string()));
                }
                anyhow::bail!(
                    "Unknown help topic '{}'. Run 'bunker --help' for available commands.",
                    sub
                );
            }
            return Ok(Some(format_global_help()));
        }
        "exec" | "run" => {
            if exec_requests_help(&raw_args[1..]) {
                return Ok(format_subcommand_help("exec").map(ToString::to_string));
            }
            return Ok(None);
        }
        other => {
            if raw_args[1..].iter().any(|a| a == "--help" || a == "-h") {
                if let Some(doc) = format_subcommand_help(other) {
                    return Ok(Some(doc.to_string()));
                }
            }
        }
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_and_global_help() {
        let ver = maybe_handle_help_or_version(&["--version".into()])
            .unwrap()
            .expect("Must handle --version");
        assert!(ver.starts_with("bunker "));
        assert!(ver.contains("BunkerDesk Open Core"));

        let v_short = maybe_handle_help_or_version(&["-V".into()])
            .unwrap()
            .expect("Must handle -V");
        assert_eq!(ver, v_short);

        let help = maybe_handle_help_or_version(&["--help".into()])
            .unwrap()
            .expect("Must handle --help");
        assert!(help.contains("MONITORING & DIAGNOSTICS:"));
        assert!(help.contains("EXECUTION & PROCESS CONTROL:"));
    }

    #[test]
    fn test_subcommand_help_both_forms() {
        for sub in [
            "status",
            "ps",
            "events",
            "ping",
            "import",
            "new",
            "up",
            "down",
            "rm",
            "reconnect",
            "stop",
            "resume",
            "kill",
            "exec",
            "doctor",
            "ui",
            "storage",
            "setup",
        ] {
            let via_help = maybe_handle_help_or_version(&["help".into(), sub.into()])
                .unwrap()
                .expect("bunker help <subcmd> must succeed");
            let via_flag = maybe_handle_help_or_version(&[sub.into(), "--help".into()])
                .unwrap()
                .expect("bunker <subcmd> --help must succeed");
            assert_eq!(via_help, via_flag);
            assert!(via_help.contains("USAGE:"));
            assert!(via_help.contains("EXAMPLES:"));
        }
    }

    #[test]
    fn test_exec_help_vs_target_program_help_passthrough() {
        // `bunker exec --help` and `bunker exec -n work -h` show bunker exec help
        let direct = maybe_handle_help_or_version(&["exec".into(), "--help".into()])
            .unwrap()
            .expect("exec --help must show bunker exec help");
        assert!(direct.contains("bunker exec — Launch an application"));

        let after_opts =
            maybe_handle_help_or_version(&["exec".into(), "-n".into(), "work".into(), "-h".into()])
                .unwrap()
                .expect("exec -n work -h must show bunker exec help");
        assert_eq!(direct, after_opts);

        // `bunker exec curl --help` and `bunker exec -- firefox --help` MUST pass --help through
        assert_eq!(
            maybe_handle_help_or_version(&["exec".into(), "curl".into(), "--help".into()]).unwrap(),
            None
        );
        assert_eq!(
            maybe_handle_help_or_version(&[
                "exec".into(),
                "--".into(),
                "firefox".into(),
                "--help".into()
            ])
            .unwrap(),
            None
        );
    }

    #[test]
    fn test_help_strings_have_no_accidental_source_indentation() {
        assert!(!format_global_help().contains("\n         "));
        assert!(!format_subcommand_help("exec")
            .unwrap()
            .contains("\n             "));
    }

    #[test]
    fn test_format_version_ends_with_newline() {
        let ver = format_version();
        assert!(ver.ends_with('\n'));
        assert!(ver.contains(env!("CARGO_PKG_VERSION")));
    }
}
