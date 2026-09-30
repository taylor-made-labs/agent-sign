//! `lisa`: the command line for Lisa (formerly `agent-sign`).
//!
//! `lisa leases`, `status`, `revoke`, `doctor`, `--version`, `--help`. Any other
//! arguments are treated as git calling it as `gpg.ssh.program`, exactly as
//! `agent-sign` did, so `agent-sign` can be a link to this program. New setups
//! point git at `lisa-ssh-sign` instead.

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

use lisa::config::Config;
use lisa::protocol::{Request, Response, client_socket_path, send_request};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();

    // Check for diagnostic / utility subcommands
    if args.len() > 1 {
        let first_arg = args[1].as_str();
        if first_arg == "doctor" {
            return run_doctor();
        }
        if first_arg == "leases" || first_arg == "list-leases" {
            return run_leases();
        }
        if first_arg == "status" {
            return run_status();
        }
        if first_arg == "revoke" {
            return run_revoke(&args[2..]);
        }
        if first_arg == "--version" || first_arg == "-v" || first_arg == "-V" {
            println!("lisa {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        if first_arg == "--help" || first_arg == "-h" {
            print_help();
            return ExitCode::SUCCESS;
        }
    }

    // Anything else is git calling us as its signing program, as `agent-sign`
    // was. `lisa-ssh-sign` runs the same code.
    lisa::ssh_sign::run(&args[1..])
}

fn print_help() {
    println!("Lisa: git commit signing and leases for AI agents (formerly agent-sign)");
    println!();
    println!("USAGE:");
    println!("  lisa-ssh-sign <git-ssh-args...>    (Used internally by Git as gpg.ssh.program)");
    println!(
        "  lisa <git-ssh-args...>             (Same as lisa-ssh-sign; how agent-sign was used)"
    );
    println!(
        "  lisa leases                        (List active worker identity mandates / leases)"
    );
    println!("  lisa status                        (Check service health and list active leases)");
    println!(
        "  lisa revoke <repo>                 (Revoke active lease for a specific repository)"
    );
    println!("  lisa revoke --all                  (Revoke all active agent leases)");
    println!("  lisa doctor                        (Run full system diagnostics and check health)");
    println!("  lisa --version                     (Show version)");
    println!("  lisa --help                        (Show this message)");
    println!();
    println!("The old names agent-sign, agent-signd, and agent-git still work.");
}

fn run_leases() -> ExitCode {
    let socket_path = client_socket_path();

    match send_request(&socket_path, &Request::ListLeases) {
        Ok(Response::LeaseList { leases }) => {
            if leases.is_empty() {
                println!("No active agent leases found.");
                return ExitCode::SUCCESS;
            }

            println!(
                "\x1b[1m{:<24} {:<20} {:<12} {:<14} {:<18} {:<8}\x1b[0m",
                "REPOSITORY", "BRANCH / SCOPE", "MODE", "GRANTED", "EXPIRES", "COMMITS"
            );
            println!("{}", "─".repeat(98));

            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);

            for lease in leases {
                let granted_desc = format_relative_time(now.saturating_sub(lease.granted_at_epoch));
                let expires_desc = match lease.expires_in_secs {
                    Some(rem) => format!("in {}", format_relative_time(rem)),
                    None => "indefinite (lifetime)".to_string(),
                };
                let branch_display = if lease.branch.is_empty() || lease.branch == "*" {
                    "(all branches)".to_string()
                } else {
                    lease.branch
                };

                println!(
                    "{:<24} {:<20} {:<12} {:<14} {:<18} {:<8}",
                    truncate_str(&lease.repo, 22),
                    truncate_str(&branch_display, 18),
                    lease.mode,
                    format!("{} ago", granted_desc),
                    expires_desc,
                    lease.commit_count
                );
            }
            println!();
            ExitCode::SUCCESS
        }
        Ok(Response::Error { message }) => {
            eprintln!("[lisa] Daemon error: {}", message);
            ExitCode::from(1)
        }
        Ok(other) => {
            eprintln!("[lisa] Unexpected daemon response: {:?}", other);
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!(
                "[lisa] Failed to communicate with daemon at {}: {}",
                socket_path.display(),
                e
            );
            eprintln!("[lisa] Ensure `lisad` (formerly `agent-signd`) is running.");
            ExitCode::from(1)
        }
    }
}

fn run_status() -> ExitCode {
    let socket_path = client_socket_path();

    match send_request(&socket_path, &Request::Ping) {
        Ok(Response::Pong) | Ok(Response::Success) => {
            println!(
                "\x1b[32m✓\x1b[0m Daemon is active and healthy (socket: {})\n",
                socket_path.display()
            );
            run_leases()
        }
        Ok(other) => {
            println!(
                "\x1b[33m⚠\x1b[0m Daemon responded unexpectedly: {:?}\n",
                other
            );
            run_leases()
        }
        Err(e) => {
            eprintln!(
                "\x1b[31m✗\x1b[0m Daemon is not running or unreachable: {}",
                e
            );
            eprintln!("  Socket: {}", socket_path.display());
            ExitCode::from(1)
        }
    }
}

fn run_revoke(args: &[String]) -> ExitCode {
    let socket_path = client_socket_path();

    let mut all = false;
    let mut repo = String::new();
    let mut branch = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--all" | "-a" => {
                all = true;
            }
            "--branch" | "-b" => {
                if idx + 1 < args.len() {
                    branch = Some(args[idx + 1].clone());
                    idx += 1;
                }
            }
            r if !r.starts_with('-') && repo.is_empty() => {
                repo = r.to_string();
            }
            _ => {}
        }
        idx += 1;
    }

    if !all && repo.is_empty() {
        eprintln!("Usage: lisa revoke <repo> [--branch <branch>]");
        eprintln!("       lisa revoke --all");
        return ExitCode::from(1);
    }

    let req = Request::RevokeLease {
        repo: repo.clone(),
        branch,
        all,
    };
    match send_request(&socket_path, &req) {
        Ok(Response::Success) => {
            if all {
                println!("\x1b[32m✓\x1b[0m All active agent leases revoked.");
            } else {
                println!("\x1b[32m✓\x1b[0m Lease revoked for repository '{}'.", repo);
            }
            ExitCode::SUCCESS
        }
        Ok(Response::Error { message }) => {
            eprintln!("\x1b[31m✗\x1b[0m Revocation failed: {}", message);
            ExitCode::from(1)
        }
        Ok(other) => {
            eprintln!("[lisa] Unexpected daemon response: {:?}", other);
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!(
                "[lisa] Failed to communicate with daemon at {}: {}",
                socket_path.display(),
                e
            );
            eprintln!("[lisa] Ensure `lisad` (formerly `agent-signd`) is running.");
            ExitCode::from(1)
        }
    }
}

fn format_relative_time(secs: u64) -> String {
    if secs < 60 {
        format!("{}s", secs)
    } else if secs < 3600 {
        format!("{}m", secs / 60)
    } else if secs < 86400 {
        let hours = secs / 3600;
        let mins = (secs % 3600) / 60;
        if mins == 0 {
            format!("{}h", hours)
        } else {
            format!("{}h {}m", hours, mins)
        }
    } else {
        let days = secs / 86400;
        let hours = (secs % 86400) / 3600;
        if hours == 0 {
            format!("{}d", days)
        } else {
            format!("{}d {}h", days, hours)
        }
    }
}

fn truncate_str(s: &str, max_len: usize) -> String {
    if s.chars().count() > max_len {
        let truncated: String = s.chars().take(max_len.saturating_sub(1)).collect();
        format!("{}…", truncated)
    } else {
        s.to_string()
    }
}

fn run_doctor() -> ExitCode {
    println!("\x1b[1m══════════════════════════════════════════════════\x1b[0m");
    println!("\x1b[1m            Lisa Diagnostic Health Check          \x1b[0m");
    println!("\x1b[1m══════════════════════════════════════════════════\x1b[0m\n");

    let mut passes = 0;
    let mut warnings = 0;
    let mut failures = 0;

    let config = Config::load(None);

    // 1. Check Git configuration
    let gpg_format = Command::new("git")
        .args(["config", "--global", "gpg.format"])
        .output();
    let format_val = gpg_format
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    if format_val == "ssh" {
        println!("  \x1b[32m✓\x1b[0m Git signing format: ssh");
        passes += 1;
    } else {
        println!(
            "  \x1b[33m⚠\x1b[0m Git signing format: '{}' (expected 'ssh')",
            format_val
        );
        println!("    Hint: Run `git config --global gpg.format ssh`");
        warnings += 1;
    }

    // 2. Check Fallback Program
    let fallback = &config.ssh.fallback_program;
    let fallback_path = PathBuf::from(fallback);
    if fallback_path.exists()
        || Command::new("which")
            .arg(fallback)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    {
        println!("  \x1b[32m✓\x1b[0m Human fallback signer: {}", fallback);
        passes += 1;
    } else {
        println!(
            "  \x1b[31m✗\x1b[0m Human fallback signer not found: {}",
            fallback
        );
        println!(
            "    Hint: Check `fallback_program` in {}",
            lisa::paths::state_dir().join("config.toml").display()
        );
        failures += 1;
    }

    // 3. Check Agent Key Files
    let pub_key_path = config.ssh.agent_key_path.with_extension("pub");
    if config.ssh.agent_key_path.exists() && pub_key_path.exists() {
        println!(
            "  \x1b[32m✓\x1b[0m Agent keypair present: {}",
            config.ssh.agent_key_path.display()
        );
        passes += 1;
    } else {
        println!(
            "  \x1b[31m✗\x1b[0m Agent keypair missing at {}",
            config.ssh.agent_key_path.display()
        );
        println!("    Hint: Run `lisad setup` to generate keys");
        failures += 1;
    }

    // 4. Check Allowed Signers
    let allowed_file_out = Command::new("git")
        .args(["config", "--global", "gpg.ssh.allowedSignersFile"])
        .output();
    let allowed_path_str = allowed_file_out
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    if !allowed_path_str.is_empty() {
        let clean_path = allowed_path_str.replace("~", &std::env::var("HOME").unwrap_or_default());
        let allowed_path = PathBuf::from(&clean_path);
        if allowed_path.exists() {
            println!(
                "  \x1b[32m✓\x1b[0m Local allowed_signers registered: {}",
                clean_path
            );
            passes += 1;
        } else {
            println!(
                "  \x1b[33m⚠\x1b[0m allowed_signers file configured but does not exist at {}",
                clean_path
            );
            warnings += 1;
        }
    } else {
        println!("  \x1b[33m⚠\x1b[0m gpg.ssh.allowedSignersFile is not configured in git");
        warnings += 1;
    }

    // 5. Check Daemon Connection
    let socket_path = client_socket_path();

    let ping_req = Request::Ping;
    match send_request(&socket_path, &ping_req) {
        Ok(Response::Pong) => {
            println!(
                "  \x1b[32m✓\x1b[0m Daemon socket active and responsive: {}",
                socket_path.display()
            );
            passes += 1;
        }
        Ok(_) => {
            println!(
                "  \x1b[32m✓\x1b[0m Daemon responded at {}",
                socket_path.display()
            );
            passes += 1;
        }
        Err(e) => {
            println!("  \x1b[31m✗\x1b[0m Daemon connection failed: {}", e);
            println!("    Hint: Start the service with `lisad`");
            failures += 1;
        }
    }

    // 6. Check GitHub CLI registration
    if Command::new("which")
        .arg("gh")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        let gh_check = Command::new("gh").args(["ssh-key", "list"]).output();
        if let Ok(o) = gh_check {
            let out_str = String::from_utf8_lossy(&o.stdout);
            if pub_key_path.exists()
                && let Ok(pub_content) = fs::read_to_string(&pub_key_path)
            {
                let key_data = pub_content.split_whitespace().nth(1).unwrap_or("");
                if !key_data.is_empty() && out_str.contains(key_data) {
                    println!("  \x1b[32m✓\x1b[0m GitHub account: Agent signing key registered!");
                    passes += 1;
                } else {
                    println!(
                        "  \x1b[33m⚠\x1b[0m GitHub account: Agent key not found in `gh ssh-key list`"
                    );
                    println!(
                        "    Hint: Run `gh ssh-key add {} --type signing`",
                        pub_key_path.display()
                    );
                    warnings += 1;
                }
            }
        }
    }

    // 7. Check Directory Permissions & Lease Persistence Storage
    let agent_dir = lisa::paths::state_dir();
    if agent_dir.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(metadata) = fs::metadata(&agent_dir) {
                let mode = metadata.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    println!(
                        "  \x1b[33m⚠\x1b[0m {} permissions are {:04o} (recommended 0700)",
                        agent_dir.display(),
                        mode
                    );
                    warnings += 1;
                }
            }
        }
    }

    let leases_file = agent_dir.join("leases.json");
    if leases_file.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(metadata) = fs::metadata(&leases_file) {
                let mode = metadata.permissions().mode() & 0o777;
                if mode != 0o600 {
                    println!(
                        "  \x1b[33m⚠\x1b[0m Lease storage permissions are {:04o} (expected 0600) at {}",
                        mode,
                        leases_file.display()
                    );
                    warnings += 1;
                }
            }
        }

        match fs::read_to_string(&leases_file) {
            Ok(content) => match serde_json::from_str::<serde_json::Value>(&content) {
                Ok(val) => {
                    let count = val.as_object().map(|o| o.len()).unwrap_or(0);
                    println!(
                        "  \x1b[32m✓\x1b[0m Persistent lease storage verified: {} ({} mandate(s))",
                        leases_file.display(),
                        count
                    );
                    passes += 1;
                }
                Err(e) => {
                    println!(
                        "  \x1b[31m✗\x1b[0m Lease storage file corrupted: {} ({})",
                        leases_file.display(),
                        e
                    );
                    failures += 1;
                }
            },
            Err(e) => {
                println!(
                    "  \x1b[31m✗\x1b[0m Could not read lease storage file: {}",
                    e
                );
                failures += 1;
            }
        }
    } else {
        println!(
            "  \x1b[32m✓\x1b[0m Persistent lease storage ready (will initialize on first lease grant)"
        );
        passes += 1;
    }

    println!();
    if failures == 0 && warnings == 0 {
        println!(
            "\x1b[1;32mAll {} checks passed! System is fully operational.\x1b[0m\n",
            passes
        );
        ExitCode::SUCCESS
    } else if failures == 0 {
        println!(
            "\x1b[1;33m{} passed, {} warning(s). Lisa is usable.\x1b[0m\n",
            passes, warnings
        );
        ExitCode::SUCCESS
    } else {
        println!(
            "\x1b[1;31m{} passed, {} warning(s), {} failure(s). Please review hints above.\x1b[0m\n",
            passes, warnings, failures
        );
        ExitCode::from(1)
    }
}
