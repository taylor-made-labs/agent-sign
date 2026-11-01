//! `agent-signd`: the agent-sign service.
//!
//! One per user. It holds the agents' certificate authority and each agent
//! session's signing key (in memory only: the authority is made anew at each
//! start and its private half is never written anywhere), and the leases. It answers the
//! wrapper, the signing program, and the CLI over a Unix socket in the state
//! directory, signs each agent commit as that agent's own identity, and, only
//! when `[security] approval = "device-owner"`, asks the person to approve new
//! leases. `agent-signd` can be a link to this program; the LaunchAgent and
//! systemd unit installed by agent-sign start it by that name.
//!
//! **Finished work, off the commit's path.** A lease ends when the work it
//! was approved for is merged or deleted (`agent_sign::work`), which takes a
//! git run per lease. An agent commit checks only the lease it uses, at the
//! lease request, the token and the signature, so its cost doesn't grow with
//! the number of open leases (it used to check every lease each time, a few
//! hundred git runs at 20 leases: backlog d37fd952). Every other lease is
//! checked when the leases are listed, and by a background sweep every
//! [`WORK_SWEEP_INTERVAL`]. No git runs while the state lock is held: the
//! work to check is gathered under the lock, checked without it, and only
//! leases still there unchanged are ended (`end_finished_work_of`).
//!
//! The service is the authority on whose names get certificates: it reads
//! `[identity]` from the user's own config at start, and refuses a token for
//! an identity outside this machine's agents' domain or with an agent name
//! that isn't allowed or is a person's (see
//! `agent_sign::attribution::IdentityPolicy`; the people's accounts on the
//! machine are read once, at start: `agent_sign::accounts`; if that read
//! fails, the service refuses to start), and it
//! refuses to sign a commit whose committer date lies outside the signing
//! certificate's validity window (`SessionSigner::check_commit_date`): git
//! checks a certificate at the commit's own date, so a commit backdated or
//! postdated into another window must not get a signature at all. A token's
//! signature is also refused unless the commit's one committer line has the
//! token's principal as its email (P2, docs/caller-identity.md): read by a
//! person, a commit naming the person as committer would show the person
//! with a Good signature.
//!
//! **Approved commits** (`SignApproved`, docs/caller-identity.md path 1):
//! when `[approvals] commitments_key` is set, a commit approval signed by
//! that key gets the commit signed as the agent it names, with a one-off
//! key and certificate whose attestation records the approval's hash
//! (`agent_sign::commit_approval` checks the approval and the commit; this
//! file adds the protected branches, the nonce, recorded and synced under
//! the state lock before signing, and the principal never being one the
//! plain path signs as). No lease is asked for or left: the approval is the
//! authority, and a lease would let later callers sign in that working copy
//! without one. Nor does `max_commits_per_minute` apply: the rate there is
//! one signature per approval, each needing the commitments key, so the
//! commitments check decides how many commits an agent makes. Before any
//! lock is taken a request costs one signature check, so a flood of forged
//! approvals costs only CPU.
//!
//! **Launched sessions** (`LaunchSession`, docs/caller-identity.md path 2,
//! decision D4; `agent_sign::launch` and `agent_sign::session`): on Linux,
//! `agent-sign launch` asks for a session on this socket, and only a caller
//! running as this service's own account may (one-account mode; refused
//! once a system config exists). The service makes the session's id and its
//! principal (`<agent>.<8 hex>@<domain>`), after the same name rules as any
//! token, and never one a session, an approval or the plain path has had:
//! `~/.agent-sign/sessions.log` records every session's start and end, and
//! is read at start. It answers with the session's channel attached, and
//! serves every stream that comes in over that channel as the session
//! ([`Caller::Session`]): such a stream's tokens are bound to the session's
//! id, sign only on that session's channel, and get certificates whose
//! attestation records the launcher. The connection the launcher asked on is
//! the registration: when it closes, the session ends, its channel is shut,
//! its tokens and key are dropped, and its id is never used again. The
//! plain path (this socket) never gets a token for a launched session's
//! principal.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use clap::{Parser, Subcommand};

use agent_sign::agents_ca::{AgentsCa, CertificateIssuer, SessionSigner, SessionSigners};
use agent_sign::approval::{
    Approval, Asked, BranchReach, MAX_PENDING_REQUESTS, RefusalBackoff, auth_reason, confirm,
    has_unsafe_display_chars, platform_authenticator,
};
use agent_sign::attestation::{Attestation, Isolation};
use agent_sign::attribution::{AgentIdentity, IdentityPolicy};
use agent_sign::commit_approval::{ApprovalStore, CommitmentsKey};
use agent_sign::config::{ApprovalMode, Config};
use agent_sign::lease::{Coverage, LeaseEngine, LeasePolicy, WorkToCheck};
use agent_sign::protocol::{
    PendingInfo, RUN_TOKEN_LIFETIME, Request, Response, default_socket_path, send_response,
};

#[derive(Parser)]
#[command(
    name = "agent-signd",
    version = "0.1.0",
    about = "agent-sign service: holds the agents' certificate authority, their session keys, and leases"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[arg(long, help = "Path to Unix socket")]
    socket: Option<PathBuf>,

    #[arg(long, help = "Path to custom configuration TOML file")]
    config: Option<PathBuf>,

    #[arg(long, help = "Allow autonomous commits on main/master branches")]
    allow_main: bool,

    #[arg(
        long,
        help = "Auto-approve lease requests (for testing and non-interactive CI)"
    )]
    auto_approve: bool,
}

#[derive(Subcommand)]
enum Commands {
    /// Create the state and keys folders (the agents' certificate authority
    /// itself is made in memory each time the service starts)
    Setup,
    /// Query status of active daemon
    Status,
    /// Run daemon in foreground
    Run,
}

struct DaemonState {
    lease_engine: LeaseEngine,
    /// The agents' certificate authority, behind its port: today the one
    /// made in memory at this start (see `agent_sign::agents_ca`).
    ca: Box<dyn CertificateIssuer>,
    /// Each agent session's key and certificate, by principal; memory only.
    signers: SessionSigners,
    /// Which identities may get certificates: this machine's agents' domain
    /// and the allowed agent names, from the user's own `[identity]`.
    identity: IdentityPolicy,
    _config: Config,
    config_file: Option<PathBuf>,
    /// Single-use commit tokens: when each was issued, and as whom, in which
    /// repository and on which branch it signs.
    valid_tokens: HashMap<String, (Instant, RunToken)>,
    /// Run tokens: one per git run of an identified agent, usable for every
    /// commit that run makes until it ends.
    run_tokens: HashMap<String, RunToken>,
    /// Whether leases need the device owner's approval.
    approval: ApprovalMode,
    auto_approve: bool,
    /// Approval requests waiting for the person, one per repository and
    /// branch, keyed by `pending_key`.
    pending: HashMap<String, Arc<PendingAsk>>,
    /// Holds new requests back after a refused one (see `RefusalBackoff`).
    backoff: RefusalBackoff,
    /// The approval path, when `[approvals] commitments_key` is set.
    approvals: Option<ApprovalPath>,
    /// When every lease's work was last checked, by a listing or the
    /// background sweep; the sweep waits [`WORK_SWEEP_INTERVAL`] from here.
    last_work_sweep: Instant,
    /// The launched sessions in progress, by id.
    sessions: HashMap<String, Arc<LiveSession>>,
    /// Every principal a launched session has ever had (`sessions.log`,
    /// read at start, and this run's): never drawn again, and never signed
    /// by the plain path.
    launched: HashSet<String>,
    /// `~/.agent-sign/sessions.log`.
    session_log: agent_sign::session::SessionLog,
}

/// A session agent-sign's launcher started (see the module documentation).
struct LiveSession {
    /// The id the service made for it.
    id: String,
    /// As whom it signs, the only identity it ever signs as.
    identity: AgentIdentity,
    /// What its certificates record: the launcher, its uid, its isolation.
    attestation: Attestation,
    /// The service's end of the session's channel.
    channel: OwnedFd,
    /// The launcher's uid.
    uid: u32,
    /// Set when the launcher's registration closed.
    ended: AtomicBool,
}

/// Who is on the other end of a connection: decided by how it came in,
/// never by what it says.
#[derive(Clone)]
enum Caller {
    /// This service's socket: any process that can reach it, naming whom
    /// it likes (today's plain path).
    Plain,
    /// A stream that came in over a launched session's channel.
    Session(Arc<LiveSession>),
}

/// The approval path's settings and state (see the module documentation).
struct ApprovalPath {
    /// The commitments approval key: only its approvals are signed on.
    key: CommitmentsKey,
    /// This machine's `[identity] machine`, which every approval must name.
    machine: String,
    /// The used nonces and approved principals, on disk; held under the
    /// state lock, so checking a nonce and recording it are one step.
    store: ApprovalStore,
}

/// One approval request waiting for the person. Every commit asking for the
/// same repository and branch while it's open waits on this one answer, so
/// retries and parallel commits never open a second prompt.
struct PendingAsk {
    id: String,
    repo: String,
    branch: String,
    asked_at: Instant,
    /// Commits waiting on the answer. When the last one goes away (its
    /// program timed out or was stopped), the prompt is withdrawn.
    waiters: AtomicUsize,
    /// Set to close the prompt without an answer from it.
    cancel: AtomicBool,
    /// Set by `agent-sign deny`: the request is answered as denied.
    denied_by_command: AtomicBool,
    /// The response every waiting commit gets, once there is one.
    outcome: Mutex<Option<Response>>,
    done: Condvar,
}

/// A token's terms: as whom it signs, for which repository and branch (the
/// lease it was issued under), and when it was issued. Single-use commit
/// tokens carry the same terms, so every signature is checked against them.
#[derive(Clone)]
struct RunToken {
    identity: AgentIdentity,
    repo: String,
    branch: String,
    lease_id: String,
    issued: Instant,
    /// The launched session the token was issued to, when it was: it then
    /// signs only on that session's channel, while the session lasts.
    session: Option<String>,
    /// The session's attestation, which its certificate carries.
    attestation: Option<Attestation>,
}

/// How long a single-use commit token can wait to be used.
const COMMIT_TOKEN_LIFETIME: Duration = Duration::from_secs(60);

/// How often the background sweep checks every lease's work, counted from
/// the last full check (a listing counts). A minute: often enough that
/// finished work's leases don't linger, rare enough that a sweep (a git run
/// per lease) seldom coincides with a commit, and never within a minute of
/// a listing. Off the commit's path either way, and outside the lock.
const WORK_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

fn pending_key(repo: &str, branch: &str) -> String {
    format!("{repo}\n{branch}")
}

/// Whether the client on `stream` has gone away (closed its end) while
/// waiting. A connection carries one request, already read, so a
/// non-blocking read finds either nothing yet ("would block": still there)
/// or the end of the stream (gone).
fn client_gone(stream: &UnixStream) -> bool {
    use std::io::Read;
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let mut byte = [0u8; 1];
    let gone = match (&*stream).read(&mut byte) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => e.kind() != std::io::ErrorKind::WouldBlock,
    };
    let _ = stream.set_nonblocking(false);
    gone
}

/// Waits for `ask`'s answer while checking that this commit's program is
/// still there. `None` when it has gone: if it was the last one waiting, the
/// prompt is withdrawn.
fn wait_for_answer(ask: &PendingAsk, stream: &UnixStream) -> Option<Response> {
    let mut outcome = ask.outcome.lock().unwrap();
    loop {
        if let Some(response) = outcome.as_ref() {
            return Some(response.clone());
        }
        let (guard, _) = ask
            .done
            .wait_timeout(outcome, Duration::from_millis(200))
            .unwrap();
        outcome = guard;
        if outcome.is_none() && client_gone(stream) {
            if ask.waiters.fetch_sub(1, Ordering::SeqCst) == 1 {
                ask.cancel.store(true, Ordering::SeqCst);
            }
            return None;
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Setup) => run_setup(),
        Some(Commands::Status) => run_status(cli.socket.as_deref()),
        Some(Commands::Run) | None => run_daemon(
            cli.socket.as_deref(),
            cli.config.as_deref(),
            cli.allow_main,
            cli.auto_approve,
        ),
    }
}

/// The state directory, `~/.agent-sign` (see `agent_sign::paths`).
fn get_state_dir() -> PathBuf {
    agent_sign::paths::state_dir()
}

fn run_setup() -> Result<(), Box<dyn std::error::Error>> {
    let base_dir = get_state_dir();
    fs::create_dir_all(&base_dir)?;
    fs::set_permissions(&base_dir, fs::Permissions::from_mode(0o700))?;
    let keys_dir = agent_sign::agents_ca::keys_dir_in(&base_dir);
    fs::create_dir_all(&keys_dir)?;
    fs::set_permissions(&keys_dir, fs::Permissions::from_mode(0o700))?;

    println!("\n========================================================");
    println!(" agent-sign Setup Complete");
    println!("========================================================");
    println!(
        "The agents' certificate authority is made in memory each time the service\n\
         starts, and its private key is never written anywhere. A start never\n\
         changes what verifiers trust: `agent-sign trust install` adds the running\n\
         service's authority to {} and to agent-sign's block in\n\
         the file git's gpg.ssh.allowedSignersFile names.",
        keys_dir
            .join(agent_sign::agents_ca::CAS_HISTORY_FILE)
            .display()
    );
    println!(
        "\nThe installer adds that block and runs `agent-sign trust install` once the\n\
         service is up. After the service restarts, run it again."
    );
    println!("========================================================");

    Ok(())
}

/// Makes this start's agents' certificate authority, in memory, after
/// refusing a private key an earlier build left in a file. The authority
/// lives for this service's lifetime. The start writes only its public half:
/// the live key file (`agent_sign::agents_ca::write_live_key`) and the state
/// lock (`agent_sign::state_lock`), neither a trust entry. It never appends
/// to the authority history or rewrites the managed block in the person's
/// allowed-signers file: only `agent-sign trust install` writes trust
/// (decision D2; P3, docs/caller-identity.md), so starting another service
/// never changes what verifiers trust.
fn start_authority(
    base_dir: &Path,
    lock: &mut agent_sign::state_lock::StateLock,
) -> Result<AgentsCa, Box<dyn std::error::Error>> {
    let keys_dir = agent_sign::agents_ca::keys_dir_in(base_dir);
    agent_sign::agents_ca::refuse_unprotected_key(&keys_dir)?;
    let ca = AgentsCa::generate(&agent_sign::agents_ca::hostname());
    let line = ca.public_key_openssh();
    agent_sign::agents_ca::write_live_key(&keys_dir, &line)?;
    lock.record_live_authority(&line)?;
    // New this start, so nothing trusts it yet.
    eprintln!(
        "[agent-signd] made this start's agents' certificate authority in memory; it isn't \
         trusted yet: run `agent-sign trust install` to trust it"
    );
    Ok(ca)
}

fn run_status(custom_socket: Option<&Path>) -> Result<(), Box<dyn std::error::Error>> {
    let socket_path = custom_socket
        .map(PathBuf::from)
        .unwrap_or_else(default_socket_path);
    if !socket_path.exists() {
        println!(
            "Daemon is not running (socket not found at {})",
            socket_path.display()
        );
        return Ok(());
    }

    match agent_sign::protocol::send_request(&socket_path, &Request::Ping)? {
        Response::Pong => println!(
            "Daemon is active and healthy (socket: {})",
            socket_path.display()
        ),
        other => println!("Unexpected daemon response: {:?}", other),
    }

    if let Ok(Response::LeaseList { leases }) =
        agent_sign::protocol::send_request(&socket_path, &Request::ListLeases)
    {
        if leases.is_empty() {
            println!("Active Leases: None");
        } else {
            println!("\nActive Leases ({}):", leases.len());
            for lease in leases {
                let exp_str = match lease.expires_in_secs {
                    Some(s) => format!("expires in {}s", s),
                    None => "when revoked".to_string(),
                };
                println!(
                    "  - [{}] {} ({}) - {} commits [{}]",
                    lease.mode, lease.repo, lease.branch, lease.commit_count, exp_str
                );
            }
        }
    }

    Ok(())
}

fn run_daemon(
    custom_socket: Option<&Path>,
    custom_config: Option<&Path>,
    allow_main: bool,
    auto_approve: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Read and check the config before touching the key or the socket, so a
    // bad value stops the service without disturbing a running one.
    let mut config = if let Some(cfg_path) = custom_config {
        Config::load_from_file(cfg_path)?
    } else {
        // A setting that doesn't read (a misspelt approval mode, say) would
        // otherwise fall back to the defaults without a word.
        Config::check_file_in_home(&agent_sign::paths::home_dir())?;
        Config::try_load(None)?
    };
    let max_ceiling = config.security.max_ceiling_duration()?;
    let idle_limit = config.security.idle_limit_duration()?;
    let refusal_backoff = config.security.refusal_backoff_duration()?;
    if config.security.lease_mode == agent_sign::config::LeaseMode::Process {
        eprintln!(
            "[agent-signd] lease_mode = \"process\" is not tied to a process yet: leases end after default_lease_duration ({}), as in \"timed\" mode.",
            config.security.default_lease_duration
        );
    }

    // This start's agents' certificate authority, made in memory. The
    // shared agent key of earlier versions (`agent_ed25519`) is no longer
    // used.
    let base_dir = get_state_dir();
    // One service per state folder (decision D2): the exclusive state lock,
    // taken before anything in the state folder is written (the approval
    // store, the live key, a stale socket's removal), and held until this
    // process ends. A second service for the same state stops here.
    let mut state_lock = match agent_sign::state_lock::StateLock::acquire(&base_dir) {
        Ok(lock) => lock,
        Err(e) => {
            eprintln!("[agent-signd] refusing to start: {e}");
            std::process::exit(1);
        }
    };
    // The config's [identity] was checked when it loaded (a bad machine name
    // stops the service there, before the authority is made).
    // People's names, never certified as agents' (M2, 31 Oct 2026): the
    // reserved names and `[identity] people` (in the policy already), the
    // `[human]` the config file sets itself (never git's), and the people's
    // accounts on this machine, read once, now. None of it comes from git.
    let config_path = custom_config
        .map(Path::to_path_buf)
        .unwrap_or_else(|| agent_sign::paths::state_dir().join("config.toml"));
    let (human_name, human_email) = agent_sign::config::human_set_in_file(&config_path);
    // A failed read stops the service here, before its socket exists: run
    // with no accounts, it would certify an agent under any account holder's
    // name (31 Oct 2026 follow-up, item 3).
    let accounts = match agent_sign::accounts::persons_accounts() {
        Ok(accounts) => accounts,
        Err(e) => {
            eprintln!(
                "[agent-signd] refusing to start: {e}. agent-sign reads the people's accounts \
                 on this machine at start so that no agent is ever certified under a person's \
                 name, and without them it can't keep that promise. Check that the account \
                 database (/etc/passwd and the name service on Linux, Directory Services on \
                 macOS) can be read, then start the service again"
            );
            std::process::exit(1);
        }
    };
    let identity = config
        .identity
        .policy()
        .with_persons(agent_sign::attribution::PersonName::of_human(
            human_name.as_deref(),
            human_email.as_deref(),
        ))
        .with_persons(agent_sign::accounts::names_of(&accounts));
    eprintln!(
        "[agent-signd] agents' names: <agent>.<session>@{}",
        identity.domain
    );
    eprintln!(
        "[agent-signd] never an agent's name: root, admin, administrator{}{}{}",
        if config.identity.people.is_empty() {
            String::new()
        } else {
            format!(
                ", the {} people in [identity] people",
                config.identity.people.len()
            )
        },
        if human_name.is_some() || human_email.is_some() {
            ", the [human] name and email"
        } else {
            ""
        },
        if accounts.is_empty() {
            String::new()
        } else {
            format!(
                ", and the people's accounts on this machine ({})",
                accounts
                    .iter()
                    .map(|a| a.login.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    );
    // Before any private key exists: no core files, and (Linux) no other
    // program of this user can read this memory. Fails closed.
    agent_sign::hardening::protect_process_memory()?;
    // The approval path, when the user's config names the commitments key
    // (checked when the config loaded, with the machine it needs). Its store
    // must read in full, or the service doesn't start: a store it couldn't
    // trust would let a used approval sign again.
    let approvals = match &config.approvals.commitments_key {
        None => {
            eprintln!(
                "[agent-signd] approvals: off ([approvals] commitments_key isn't set), so \
                 SignApproved requests are refused"
            );
            None
        }
        Some(line) => {
            let key = CommitmentsKey::parse(line)
                .map_err(|e| format!("[approvals] commitments_key: {e}"))?;
            let machine = config
                .identity
                .machine
                .clone()
                .ok_or("[approvals] commitments_key needs [identity] machine")?;
            let store = ApprovalStore::open(&base_dir, agent_sign::agents_ca::now_secs())?;
            eprintln!(
                "[agent-signd] approvals: signs commits approved by the commitments key {} for \
                 machine {machine}",
                key.fingerprint()
            );
            Some(ApprovalPath {
                key,
                machine,
                store,
            })
        }
    };
    // Every principal a launched session ever had, so none is drawn again.
    // A log that can't be read stops the service: it couldn't keep that
    // promise.
    let session_log = agent_sign::session::SessionLog::in_state(&base_dir);
    let launched: HashSet<String> = match session_log.principals() {
        Ok(principals) => principals.into_iter().collect(),
        Err(e) => {
            eprintln!(
                "[agent-signd] refusing to start: {} can't be read ({e}), so the service \
                 couldn't tell which launched sessions' names were already used",
                base_dir
                    .join(agent_sign::session::SESSION_LOG_FILE)
                    .display()
            );
            std::process::exit(1);
        }
    };
    let ca = start_authority(&base_dir, &mut state_lock)?;

    let socket_path = custom_socket
        .map(PathBuf::from)
        .unwrap_or_else(default_socket_path);

    // Remove a stale socket, only after the state lock is held, so a second
    // service for this state can't delete a live service's socket. (A
    // `--socket` outside the state folder, shared by services for different
    // state folders, isn't covered by this lock.)
    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }

    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }

    if allow_main {
        config.security.allow_main_branch = true;
    }

    let effective_auto_approve = auto_approve || config.security.auto_approve;

    let storage_path = socket_path.parent().map(|p| p.join("leases.json"));
    let policy = LeasePolicy {
        mode: config.security.lease_mode,
        scope: config.security.lease_scope,
        default_ttl: config.security.lease_duration(),
        max_ceiling,
        idle_limit,
        block_branches: config.security.block_branches.clone(),
        allow_main_branch: config.security.allow_main_branch,
        allow_branch_switching: config.security.allow_branch_switching,
        max_commits_per_minute: config.security.max_commits_per_minute,
    };

    let approval = config.security.approval;
    // The approval mode in effect, said once at start: since "none" became
    // the default, a config that didn't say what the person thought it said
    // would otherwise go unnoticed (identity review, 28 Oct 2026).
    eprintln!(
        "[agent-signd] approval = \"{}\": {}",
        match approval {
            ApprovalMode::None => "none",
            ApprovalMode::DeviceOwner => "device-owner",
        },
        match (approval, effective_auto_approve) {
            (ApprovalMode::None, _) => "leases are granted without asking, and logged",
            (ApprovalMode::DeviceOwner, true) => {
                "but auto_approve is on, so leases are granted without asking"
            }
            (ApprovalMode::DeviceOwner, false) => "you approve each lease",
        }
    );
    let state = Arc::new(Mutex::new(DaemonState {
        lease_engine: LeaseEngine::new_with_storage(policy, storage_path),
        ca: Box::new(ca),
        signers: SessionSigners::default(),
        identity,
        _config: config,
        config_file: custom_config.map(Path::to_path_buf),
        valid_tokens: HashMap::new(),
        run_tokens: HashMap::new(),
        approval,
        auto_approve: effective_auto_approve,
        pending: HashMap::new(),
        backoff: RefusalBackoff::new(refusal_backoff),
        approvals,
        last_work_sweep: Instant::now(),
        sessions: HashMap::new(),
        launched,
        session_log,
    }));

    // Every lease's work, checked now and then, off any commit's path.
    {
        let state = Arc::clone(&state);
        std::thread::spawn(move || sweep_finished_work(&state));
    }

    // Leases that cover more than one repository can no longer be granted;
    // ones approved earlier still work, so say so in the log.
    if let Some(note) =
        agent_sign::protocol::wide_leases_note(&state.lock().unwrap().lease_engine.list_leases())
    {
        eprintln!("[agent-signd] {note}");
    }

    let listener = UnixListener::bind(&socket_path)?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;

    println!("agent-signd running on {}", socket_path.display());
    #[cfg(feature = "test-authenticator")]
    eprintln!(
        "[agent-signd] WARNING: this is a test build with a stand-in for the device owner (AGENT_SIGN_TEST_AUTH). It must never be installed."
    );

    for stream in listener.incoming() {
        match stream {
            Ok(mut s) => {
                let state_clone = Arc::clone(&state);
                std::thread::spawn(move || {
                    handle_client(&mut s, state_clone, Caller::Plain);
                });
            }
            Err(e) => {
                eprintln!("Socket accept error: {}", e);
            }
        }
    }

    Ok(())
}

/// Answers the one request on `stream`, from `caller`.
fn handle_client(stream: &mut UnixStream, state: Arc<Mutex<DaemonState>>, caller: Caller) {
    let reader_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to clone stream: {}", e);
            return;
        }
    };
    let mut reader = BufReader::new(reader_stream);
    let mut line = String::new();

    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
        return;
    }

    let request: Request = match serde_json::from_str(&line) {
        Ok(req) => req,
        Err(e) => {
            let _ = send_response(
                stream,
                &Response::Error {
                    message: e.to_string(),
                },
            );
            return;
        }
    };

    if let Caller::Session(session) = &caller {
        if !session_live(&state, session) {
            let _ = send_response(
                stream,
                &Response::Error {
                    message: "this launched session has ended, so its channel is refused".into(),
                },
            );
            return;
        }
        if !allowed_from_session(&request) {
            let _ = send_response(
                stream,
                &Response::Error {
                    message: "a launched session's channel takes only its own commits' requests"
                        .into(),
                },
            );
            return;
        }
    }

    let response = match request {
        Request::Ping => Response::Pong,
        Request::LaunchSession { agent } => {
            // The connection stays open as the session's registration.
            launch_session(stream, &state, &agent);
            return;
        }
        Request::SessionIdentity => match &caller {
            Caller::Session(session) => Response::SessionIdentity {
                identity: session.identity.clone(),
            },
            Caller::Plain => Response::Error {
                message: "not a launched session: only a stream over a session's own channel \
                          has a session identity"
                    .into(),
            },
        },
        Request::RequestLease {
            repo,
            branch,
            intent,
            duration_secs: _,
        } => {
            // A lease is only ever for a real repository: an absolute path.
            // Anything else (an old wrapper's "default-repo" placeholder, an
            // empty or relative path) is refused before anyone is asked.
            if !Path::new(&repo).is_absolute() {
                let _ = send_response(
                    stream,
                    &Response::Error {
                        message: format!(
                            "couldn't identify the repository ('{}' isn't a full path), so no approval was asked for",
                            repo
                        ),
                    },
                );
                return;
            }
            // What the person is shown must be what the agent really asked
            // about: a path that exists and holds a git working tree, with
            // no control, invisible or direction-changing characters in it
            // or in the branch name. Refused before anyone is asked.
            if has_unsafe_display_chars(&repo) || has_unsafe_display_chars(&branch) {
                let _ = send_response(
                    stream,
                    &Response::Error {
                        message: "the repository path or branch name contains control or invisible characters, so no approval was asked for".to_string(),
                    },
                );
                return;
            }
            // One name per repository: a link or `..` would otherwise get a
            // lease, and a rate window, of its own.
            let repo = canonical_repo(&repo);
            if !Path::new(&repo).join(".git").exists() {
                let _ = send_response(
                    stream,
                    &Response::Error {
                        message: format!(
                            "couldn't identify the repository ('{}' isn't an existing git working tree), so no approval was asked for",
                            repo
                        ),
                    },
                );
                return;
            }
            // End the leases this request could use whose work is
            // finished (the covering one, and the one that may follow the
            // agent to this branch), until none of them is: then a wider
            // lease left in force is checked too. Only these, so the cost
            // doesn't grow with the leases open elsewhere.
            while end_finished_work_of(&state, |st| {
                let engine = &st.lease_engine;
                let in_use: Vec<String> = [
                    engine.find_lease(&repo, &branch),
                    engine.get_active_lease(&repo),
                ]
                .into_iter()
                .flatten()
                .map(|lease| lease.id.clone())
                .collect();
                engine.work_to_check(|lease| in_use.contains(&lease.id))
            }) > 0
            {}
            // Check active lease state without holding the lock across the prompt
            let (blocked, covering, can_follow, grant_unasked, terms, reach, ends) = {
                let st = state.lock().unwrap();
                let engine = &st.lease_engine;
                let covering = engine
                    .find_lease(&repo, &branch)
                    .map(|lease| (lease.id.clone(), engine.effective_end(lease)));
                // A lease for this repository alone, approved to follow the
                // agent across branches, moves to the branch it's on now.
                let can_follow = engine.get_active_lease(&repo).is_some_and(|lease| {
                    lease.coverage == Coverage::Repository && engine.covers_every_branch(lease)
                });
                (
                    engine.is_branch_blocked(&branch),
                    covering,
                    can_follow,
                    // Nobody is asked with approval = "none", or when the
                    // person chose unattended approval.
                    st.approval == ApprovalMode::None || st.auto_approve,
                    engine.policy.describe_terms(&branch),
                    engine.policy.branch_reach(&branch),
                    engine.policy.end_phrase(),
                )
            };

            if blocked {
                // No lease ever covers a protected branch, so don't ask the
                // person for one only to refuse it afterwards.
                Response::Error {
                    message: format!(
                        "Branch '{}' is protected: agents can't commit there unless the person allows it, so no lease was asked for",
                        branch
                    ),
                }
            } else if let Some((lease_id, lease_exp)) = covering {
                Response::LeaseGranted {
                    lease_id,
                    expires_at_secs: lease_exp.unwrap_or(u64::MAX),
                }
            } else if can_follow {
                let mut st = state.lock().unwrap();
                match st.lease_engine.switch_branch(&repo, &branch) {
                    Ok(updated) => Response::LeaseGranted {
                        expires_at_secs: st
                            .lease_engine
                            .effective_end(&updated)
                            .unwrap_or(u64::MAX),
                        lease_id: updated.id,
                    },
                    Err(e) => Response::Error { message: e },
                }
            } else {
                // Nothing covers this commit: ask the person, outside the lock,
                // when approval = "device-owner". Granting without asking only
                // ever grants this repository.
                if !grant_unasked {
                    // The branch goes into the prompt's sentence, and the
                    // agent chose it: it must be a plain, valid branch name
                    // and the one the repository really has checked out.
                    if let Err(message) = check_asked_branch(&repo, &branch) {
                        let _ = send_response(stream, &Response::Error { message });
                        return;
                    }
                    let ask = match join_or_open_request(
                        &state, &repo, &branch, &intent, &terms, &reach, &ends,
                    ) {
                        Ok(ask) => ask,
                        Err(message) => {
                            let _ = send_response(stream, &Response::Error { message });
                            return;
                        }
                    };
                    // `None`: the commit's program is gone, so there's no one
                    // to answer.
                    if let Some(response) = wait_for_answer(&ask, stream) {
                        let _ = send_response(stream, &response);
                    }
                    return;
                }
                let mut st = state.lock().unwrap();
                let unasked = st.approval == ApprovalMode::None;
                match st.lease_engine.try_grant_for_work(
                    &repo,
                    &branch,
                    &intent,
                    Coverage::Repository,
                    work_at(&repo, &branch),
                ) {
                    Ok(lease) => {
                        // The record of what was granted without anyone's
                        // approval; each identity's use of it is logged as
                        // its tokens are issued.
                        if unasked {
                            eprintln!(
                                "[agent-signd] Granted lease {} for {repo} (branch '{branch}') without asking: approval = \"none\"",
                                lease.id
                            );
                        }
                        Response::LeaseGranted {
                            lease_id: lease.id,
                            expires_at_secs: lease.expires_at_secs.unwrap_or(u64::MAX),
                        }
                    }
                    Err(e) => Response::Error { message: e },
                }
            }
        }
        Request::IssueToken { .. } => Response::Error {
            // A wrapper from before per-agent identities, which doesn't say
            // who is committing. Nobody's commit is signed as an
            // "unidentified agent" any more (identity review, 28 Oct 2026).
            message: "this git wrapper is older than the agent-sign service and doesn't say which agent is committing: run agent-sign's installer again to update it".to_string(),
        },
        Request::IssueIdentifiedToken {
            repo,
            branch,
            identity,
        } => issue_token(&state, repo, branch, identity, false, &caller),
        Request::IssueRunToken {
            repo,
            branch,
            identity,
        } => issue_token(&state, repo, branch, identity, true, &caller),
        Request::SignCommit {
            token,
            buffer_b64,
            repo,
            branch,
        } => {
            match sign_candidate(&state, &token, &buffer_b64, repo, branch, &caller) {
                Ok(signature_pem) => Response::Signed { signature_pem },
                Err(message) => Response::Error { message },
            }
        }
        Request::SignApproved {
            approval,
            approval_signature,
            buffer_b64,
            repo,
            branch,
        } => match sign_approved(
            &state,
            &approval,
            &approval_signature,
            &buffer_b64,
            &repo,
            &branch,
        ) {
            Ok(signature_pem) => Response::Signed { signature_pem },
            Err(message) => {
                eprintln!("[agent-signd] Refused an approved commit: {message}");
                Response::Error { message }
            }
        },
        Request::GetStatus { repo } => {
            let st = state.lock().unwrap();
            let (active, lease_id, branch, expires_in_secs) =
                st.lease_engine.get_status(&canonical_repo(&repo));
            Response::Status {
                active,
                lease_id,
                branch,
                expires_in_secs,
            }
        }
        Request::ListLeases => {
            // Every lease's work, so the listing shows only what's in force.
            end_all_finished_work(&state);
            let st = state.lock().unwrap();
            let leases = st.lease_engine.list_leases();
            Response::LeaseList { leases }
        }
        Request::ListPending => {
            let st = state.lock().unwrap();
            let mut pending: Vec<PendingInfo> = st
                .pending
                .values()
                .map(|ask| PendingInfo {
                    id: ask.id.clone(),
                    repo: ask.repo.clone(),
                    branch: ask.branch.clone(),
                    waiting_secs: ask.asked_at.elapsed().as_secs(),
                    waiters: ask.waiters.load(Ordering::SeqCst),
                })
                .collect();
            pending.sort_by_key(|p| std::cmp::Reverse(p.waiting_secs));
            Response::PendingList { pending }
        }
        Request::DenyPending { id, all } => {
            let st = state.lock().unwrap();
            let matched: Vec<&Arc<PendingAsk>> = st
                .pending
                .values()
                .filter(|ask| all || id.as_deref() == Some(ask.id.as_str()))
                .collect();
            if matched.is_empty() {
                Response::Error {
                    message: if all {
                        "no approval requests are waiting".to_string()
                    } else {
                        format!(
                            "no waiting request with id '{}': `agent-sign pending` lists them",
                            id.unwrap_or_default()
                        )
                    },
                }
            } else {
                for ask in matched {
                    ask.denied_by_command.store(true, Ordering::SeqCst);
                    ask.cancel.store(true, Ordering::SeqCst);
                }
                Response::Success
            }
        }
        Request::RevokeLease {
            repo,
            branch: _,
            all,
        } => {
            let mut st = state.lock().unwrap();
            let result = if all {
                st.lease_engine.revoke_all_durable().map(|_| true)
            } else {
                match st.lease_engine.revoke_lease_durable(&repo) {
                    Ok(false) => st.lease_engine.revoke_lease_durable(&canonical_repo(&repo)),
                    result => result,
                }
            };
            match result {
                Ok(true) => Response::Success,
                Ok(false) => Response::Error { message: format!("no lease for '{repo}': give the repository's or folder's full path, or everywhere, as agent-sign leases shows it") },
                Err(message) => Response::Error { message },
            }
        }
    };

    let _ = send_response(stream, &response);
}

/// Drops commit tokens older than [`COMMIT_TOKEN_LIFETIME`] and run tokens
/// older than [`RUN_TOKEN_LIFETIME`].
fn prune_tokens(st: &mut DaemonState) {
    let now = Instant::now();
    st.valid_tokens
        .retain(|_, (created_at, _)| now.duration_since(*created_at) < COMMIT_TOKEN_LIFETIME);
    st.run_tokens
        .retain(|_, run| now.duration_since(run.issued) < RUN_TOKEN_LIFETIME);
}

/// The canonical path of a repository as a client named it, or the name
/// unchanged when it can't be resolved (it then matches no lease). Leases,
/// tokens and the rate window are all keyed by it, so a link to a repository
/// or a path with `..` in it is the same repository, with one lease and one
/// rate window (identity review, 28 Oct 2026).
fn canonical_repo(repo: &str) -> String {
    fs::canonicalize(repo)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| repo.to_string())
}

/// Whom a signature with `token` signs as, after checking that the git run
/// asking writes where the token allows: the repository and branch the
/// signing program reports must be the token's (a run token used to sign
/// anything for ten minutes, so `git rebase feature main` and `rebase --exec
/// 'cd /other && git commit'` made agent-signed commits on `main` and in
/// other repositories), the branch must not be protected, and for a run
/// token its lease must still be in force and the repository's rate window
/// not full (each signature counts). A single-use token is burned whatever
/// the answer.
fn consume_signature_token(
    st: &mut DaemonState,
    token: &str,
    repo: Option<String>,
    branch: Option<String>,
    caller: &Caller,
) -> Result<(RunToken, bool), String> {
    prune_tokens(st);
    // Who may use the token is checked before a single-use one is burned,
    // so a process that captured a session's token can't spoil it either.
    let held = st
        .valid_tokens
        .get(token)
        .map(|(_, terms)| terms)
        .or_else(|| st.run_tokens.get(token))
        .ok_or("Invalid, expired, or already consumed AGENT_EVENT_TOKEN")?;
    token_fits_caller(held, caller, &st.sessions)?;
    let (terms, run) = match st.valid_tokens.remove(token) {
        Some((_, terms)) => (terms, false),
        None => match st.run_tokens.get(token) {
            Some(run) => (run.clone(), true),
            None => return Err("Invalid, expired, or already consumed AGENT_EVENT_TOKEN".into()),
        },
    };
    let (Some(repo), Some(branch)) = (repo, branch) else {
        return Err("the signing program didn't identify its repository and branch".into());
    };
    if canonical_repo(&repo) != terms.repo || branch != terms.branch {
        return Err("this token signs only for its own repository and branch".into());
    }
    Ok((terms, run))
}

/// Whether `caller` may use a token with these `terms`: a launched
/// session's token only on that session's own channel while the session
/// lasts (bound to the session's id, not to the stream it was issued on: the
/// signing program asks on a stream of its own), and a plain token only on
/// the plain path.
fn token_fits_caller(
    terms: &RunToken,
    caller: &Caller,
    sessions: &HashMap<String, Arc<LiveSession>>,
) -> Result<(), String> {
    match (&terms.session, caller) {
        (None, Caller::Plain) => Ok(()),
        (Some(id), Caller::Session(session))
            if *id == session.id
                && !session.ended.load(Ordering::SeqCst)
                && sessions.contains_key(id) =>
        {
            Ok(())
        }
        (Some(_), _) => Err(
            "this token belongs to a launched session: it signs only on that session's own \
             channel, while the session lasts"
                .into(),
        ),
        (None, Caller::Session(_)) => {
            Err("a launched session signs only with tokens issued on its own channel".into())
        }
    }
}

fn sign_candidate(
    state: &Arc<Mutex<DaemonState>>,
    token: &str,
    encoded: &str,
    repo: Option<String>,
    branch: Option<String>,
    caller: &Caller,
) -> Result<String, String> {
    // Burn a one-use token even when candidate/config checking refuses it.
    let (terms, run, selected_config) = {
        let mut st = state.lock().unwrap();
        let (terms, run) = consume_signature_token(&mut st, token, repo, branch, caller)?;
        (terms, run, st.config_file.clone())
    };
    let buffer = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| "candidate is not valid base64")?;
    check_committer(&buffer, &terms.identity.principal)?;
    let config =
        Config::try_load_selected(selected_config.as_deref(), Some(Path::new(&terms.repo)))?;
    if agent_sign::lease::branch_matches_blocked(
        &terms.branch,
        &config.security.repo_block_branches,
    ) {
        return Err("candidate branch is protected by the selected repository policy".into());
    }
    agent_sign::guardrails::validate_candidate(Path::new(&terms.repo), &config, &buffer)?;
    // Complete all potentially blocking object/work reads before the last
    // time, generation and lease check and the actual signature. Only the
    // token's own lease is checked for finished work (an ended one is
    // refused below); the others are left to the listing and the sweep.
    end_finished_work_of(state, |st| {
        st.lease_engine
            .work_to_check(|lease| lease.id == terms.lease_id)
    });
    let mut st = state.lock().unwrap();
    if run {
        let current = st
            .lease_engine
            .find_lease(&terms.repo, &terms.branch)
            .ok_or("the signing lease has ended or was revoked")?;
        if current.id != terms.lease_id {
            return Err("the original signing lease was revoked or replaced".into());
        }
    }
    if st.lease_engine.is_branch_blocked(&terms.branch) {
        return Err(format!(
            "Branch '{}' is protected: no signature was made",
            terms.branch
        ));
    }
    let lifetime = if run {
        RUN_TOKEN_LIFETIME
    } else {
        COMMIT_TOKEN_LIFETIME
    };
    if terms.issued.elapsed() >= lifetime {
        return Err("token expired while checking its candidate".into());
    }
    let lease = st
        .lease_engine
        .find_lease(&terms.repo, &terms.branch)
        .ok_or("the signing lease has ended or was revoked")?;
    if lease.id != terms.lease_id {
        return Err("the original signing lease was revoked or replaced".into());
    }
    if let Some(id) = &terms.session
        && !st.sessions.contains_key(id)
    {
        return Err("the launched session ended before its commit was signed".into());
    }
    let st = &mut *st;
    let signer = match &terms.attestation {
        Some(attestation) => st.signers.signer_for_attested(
            st.ca.as_ref(),
            &terms.identity.principal,
            attestation,
        )?,
        None => st
            .signers
            .signer_for(st.ca.as_ref(), &terms.identity.principal)?,
    };
    signer.check_commit_date(&buffer)?;
    // Recorded as a use of the lease (its commit count and idle clock) only
    // now, once nothing can refuse the signature: a commit refused for its
    // date was recorded before (security review fix round, 31 Oct 2026, L8).
    if run {
        st.lease_engine
            .record_signature(&terms.repo, &terms.branch)?;
    }
    Ok(signer.sign_git_buffer(&buffer))
}

/// Refuses a commit `buffer` unless it has exactly one `committer` line and
/// that line's email is `principal`, the identity the signature is for (P2,
/// docs/caller-identity.md): a Good signature on a commit whose committer is
/// the person, or another agent, would read as theirs. The wrapper always
/// commits under the agent's own name and principal (see
/// `agent_sign::attribution::identity_env`), so only a hand-made request
/// is refused.
fn check_committer(buffer: &[u8], principal: &str) -> Result<(), String> {
    let text = std::str::from_utf8(buffer).map_err(|_| "the commit isn't UTF-8")?;
    let headers = text.split_once("\n\n").map_or(text, |(h, _)| h);
    let mut committers = headers
        .split('\n')
        .filter_map(|l| l.strip_prefix("committer "));
    let (Some(committer), None) = (committers.next(), committers.next()) else {
        return Err(
            "the commit doesn't have exactly one committer line, so it wasn't signed".into(),
        );
    };
    let email = committer
        .split_once('<')
        .and_then(|(_, rest)| rest.split_once('>'))
        .map(|(email, _)| email);
    if email != Some(principal) {
        return Err(format!(
            "the commit's committer isn't {principal}, the agent this signature is for, so it \
             wasn't signed: an agent's commit names the agent as its committer"
        ));
    }
    Ok(())
}

/// Whether the plain path (a token of today's git wrapper) is signing as
/// `principal` in this run: a token for it is outstanding, or its session
/// signer is held. The approval path refuses such a principal, so one name
/// is never claimed one way and established another.
fn plain_path_holds(st: &DaemonState, principal: &str) -> bool {
    st.signers.holds(principal)
        || st
            .valid_tokens
            .values()
            .any(|(_, t)| t.identity.principal == principal)
        || st
            .run_tokens
            .values()
            .any(|t| t.identity.principal == principal)
}

/// Signs the commit in `buffer_b64` as the agent a commit approval names
/// (see the module documentation and `agent_sign::commit_approval`). Every
/// check that needs no service state runs first, without the lock; then,
/// under the lock, the branch, the principal and the nonce are checked, the
/// nonce is recorded and synced to disk, and only then is the signature
/// made, with a one-off key whose certificate records the approval's hash.
/// A refusal before that leaves the approval unused.
fn sign_approved(
    state: &Arc<Mutex<DaemonState>>,
    approval: &str,
    approval_signature: &str,
    buffer_b64: &str,
    repo: &str,
    branch: &str,
) -> Result<String, String> {
    let (key, machine, policy, selected_config) = {
        let st = state.lock().unwrap();
        let Some(path) = &st.approvals else {
            return Err(
                "the approval path is off: agent-sign's config sets no [approvals] \
                 commitments_key"
                    .into(),
            );
        };
        (
            path.key.clone(),
            path.machine.clone(),
            st.identity.clone(),
            st.config_file.clone(),
        )
    };
    let buffer = base64::engine::general_purpose::STANDARD
        .decode(buffer_b64)
        .map_err(|_| "the commit is not valid base64")?;
    let canonical = fs::canonicalize(repo)
        .map(|p| p.to_string_lossy().into_owned())
        .map_err(|_| format!("approval refused: the working copy {repo:?} doesn't exist"))?;
    let approved = agent_sign::commit_approval::check(
        &agent_sign::commit_approval::Context {
            key: &key,
            machine: &machine,
            policy: &policy,
            now: agent_sign::agents_ca::now_secs(),
        },
        &agent_sign::commit_approval::Presented {
            text: approval,
            signature: approval_signature,
            buffer: &buffer,
            repo: &canonical,
            branch,
        },
    )?;
    // The repository's own protected branches (its file can only add some).
    let config =
        Config::try_load_selected(selected_config.as_deref(), Some(Path::new(&canonical)))?;
    if agent_sign::lease::branch_matches_blocked(branch, &config.security.repo_block_branches) {
        return Err(format!(
            "approval refused: branch '{branch}' is protected by the repository's policy"
        ));
    }

    let mut st = state.lock().unwrap();
    if st.lease_engine.is_branch_blocked(branch) {
        return Err(format!("approval refused: branch '{branch}' is protected"));
    }
    let principal = approved.approval.principal.as_str();
    if plain_path_holds(&st, principal) {
        return Err(format!(
            "approval refused: {principal} is signing through the git wrapper's plain path in \
             this run, so an approval can't name it too"
        ));
    }
    if st.launched.contains(principal) {
        return Err(format!(
            "approval refused: {principal} is a launched session's name, so an approval can't \
             name it too"
        ));
    }
    let st = &mut *st;
    let path = st.approvals.as_mut().ok_or("the approval path is off")?;
    if path.store.is_used(&approved.approval.nonce) {
        return Err("approval refused: it was already used".into());
    }
    let attestation = Attestation::Approval {
        sha256: approved.sha256.clone(),
    };
    let signer = SessionSigner::attested(
        st.ca.as_ref(),
        principal,
        agent_sign::agents_ca::now_secs(),
        &attestation,
    )?;
    signer.check_commit_date(&buffer)?;
    path.store.record(
        &approved.approval.nonce,
        approved.approval.expires_at,
        principal,
    )?;
    eprintln!(
        "[agent-signd] An approved commit signs as {principal} in {canonical:?} on branch \
         '{branch}' (approval sha256 {})",
        approved.sha256
    );
    Ok(signer.sign_git_buffer(&buffer))
}

/// Issues a token that signs as `identity` in `repo` on `branch`: a
/// single-use one for a commit, or (`run`) one for every commit a git run
/// makes. Either needs a lease in force for the repository and branch, which
/// also applies the branch rules and the rate limit, and every one issued is
/// logged: the record of which identity committed where.
fn issue_token(
    state: &Arc<Mutex<DaemonState>>,
    repo: String,
    branch: String,
    identity: AgentIdentity,
    run: bool,
    caller: &Caller,
) -> Response {
    // A launched session signs as itself, and only as itself: the identity
    // it names must be the one the service gave it.
    if let Caller::Session(session) = caller
        && identity != session.identity
    {
        return Response::Error {
            message: format!(
                "agent identity refused: a launched session signs only as itself ({}), and this \
                 request named {}",
                session.identity.principal, identity.principal
            ),
        };
    }
    let policy = state.lock().unwrap().identity.clone();
    if let Err(message) = policy.check(&identity) {
        return Response::Error { message };
    }
    let repo = canonical_repo(&repo);
    // End the lease this token would be issued under if its work is
    // finished, then any wider one found next; only these, as for a lease
    // request.
    while end_finished_work_of(state, |st| {
        let engine = &st.lease_engine;
        let in_use = engine
            .find_lease(&repo, &branch)
            .map(|lease| lease.id.clone());
        engine.work_to_check(|lease| Some(&lease.id) == in_use.as_ref())
    }) > 0
    {}
    let mut st = state.lock().unwrap();
    prune_tokens(&mut st);
    // A principal an approval was signed for is the approval path's alone:
    // the plain path, where the caller names itself, never signs as it.
    // Checked under the same lock hold that stores the token, so an approval
    // recorded meanwhile can't slip between the check and the token.
    if st
        .approvals
        .as_ref()
        .is_some_and(|a| a.store.was_approved(&identity.principal))
    {
        return Response::Error {
            message: format!(
                "agent identity refused: {} was named by a commit approval, so only an \
                 approval signs as it",
                identity.principal
            ),
        };
    }
    // A launched session's name is that session's alone: the plain path,
    // where the caller names itself, never signs as it.
    if matches!(caller, Caller::Plain) && st.launched.contains(&identity.principal) {
        return Response::Error {
            message: format!(
                "agent identity refused: {} is a launched session's name, so only that session, \
                 through its own channel, signs as it",
                identity.principal
            ),
        };
    }
    let (session, attestation) = match caller {
        Caller::Session(s) => (Some(s.id.clone()), Some(s.attestation.clone())),
        Caller::Plain => (None, None),
    };
    let issued = if run {
        st.lease_engine.issue_run_token(&repo, &branch)
    } else {
        st.lease_engine.issue_commit_token(&repo, &branch)
    };
    match issued {
        Ok(token) => {
            eprintln!(
                "[agent-signd] {} signs as {} in {repo} on branch '{branch}'",
                if run { "A git run" } else { "A commit" },
                identity.principal
            );
            let Some(lease_id) = st
                .lease_engine
                .find_lease(&repo, &branch)
                .map(|l| l.id.clone())
            else {
                return Response::Error {
                    message: "lease expired before its token could be issued".into(),
                };
            };
            let terms = RunToken {
                identity,
                repo,
                branch,
                lease_id,
                issued: Instant::now(),
                session,
                attestation,
            };
            if run {
                st.run_tokens.insert(token.clone(), terms);
            } else {
                st.valid_tokens
                    .insert(token.clone(), (Instant::now(), terms));
            }
            Response::TokenIssued { token }
        }
        Err(e) => Response::Error { message: e },
    }
}

/// Whether a launched session is still in progress.
fn session_live(state: &Arc<Mutex<DaemonState>>, session: &LiveSession) -> bool {
    !session.ended.load(Ordering::SeqCst)
        && state.lock().unwrap().sessions.contains_key(&session.id)
}

/// What a launched session's channel takes: its own commits' requests.
/// Leases are listed, revoked and denied by the person, on the service's
/// socket, never from inside a session.
fn allowed_from_session(request: &Request) -> bool {
    matches!(
        request,
        Request::Ping
            | Request::SessionIdentity
            | Request::RequestLease { .. }
            | Request::IssueIdentifiedToken { .. }
            | Request::IssueRunToken { .. }
            | Request::SignCommit { .. }
            | Request::SignApproved { .. }
            | Request::GetStatus { .. }
    )
}

/// Refuses a `LaunchSession` on `stream`, saying why, in the log too.
fn refuse_session(stream: &mut UnixStream, message: String) {
    eprintln!("[agent-signd] Refused to launch a session: {message}");
    let _ = send_response(stream, &Response::Error { message });
}

/// Starts a launched session for `agent` (see the module documentation),
/// answers with its channel attached, serves the channel, and holds the
/// session until the launcher's registration (`stream`) closes. Off Linux
/// there are no PID namespaces to keep a session apart from other processes
/// (see `agent_sign::launch`), so no session is started there.
fn launch_session(stream: &mut UnixStream, state: &Arc<Mutex<DaemonState>>, agent: &str) {
    if cfg!(not(target_os = "linux")) {
        refuse_session(
            stream,
            "launched sessions need Linux PID namespaces, and this system has none, so \
             agent-sign makes no attested session here"
                .into(),
        );
        return;
    }
    if let Some(path) = agent_sign::launch::system_config() {
        refuse_session(stream, agent_sign::launch::system_mode_refusal(&path));
        return;
    }
    // SAFETY: getuid takes no arguments and can't fail.
    let own = unsafe { libc::getuid() };
    match agent_sign::session::peer_uid(stream.as_raw_fd()) {
        Ok(uid) if uid == own => {}
        Ok(uid) => {
            refuse_session(
                stream,
                format!(
                    "in one-account mode only the service's own account launches sessions, and \
                     uid {uid} asked"
                ),
            );
            return;
        }
        Err(e) => {
            refuse_session(stream, format!("couldn't tell who asked ({e})"));
            return;
        }
    }
    // A launched session (in a PID namespace of its own) can't start another
    // one, which would let it pick itself a new name.
    match agent_sign::session::peer_in_other_pid_namespace(stream.as_raw_fd()) {
        Ok(false) => {}
        Ok(true) => {
            refuse_session(
                stream,
                "a launched session can't launch another session: only a process outside any \
                 sandbox launches"
                    .into(),
            );
            return;
        }
        Err(e) => {
            refuse_session(stream, format!("couldn't tell where the request came from ({e})"));
            return;
        }
    }
    let Some((slug, name)) = agent_sign::attribution::named_agent(agent) else {
        refuse_session(stream, "no agent name was given (--agent)".into());
        return;
    };
    let (session, client_end) = match start_session(state, &slug, &name, own) {
        Ok(started) => started,
        Err(message) => {
            refuse_session(stream, message);
            return;
        }
    };
    eprintln!(
        "[agent-signd] Launched session {} signs as {} (uid {own}, one account: isolated from \
         other launched sessions, not from other processes of this account)",
        session.id, session.identity.principal
    );
    let answer = match serde_json::to_string(&Response::SessionStarted {
        principal: session.identity.principal.clone(),
        session: session.id.clone(),
    }) {
        Ok(json) => format!("{json}\n"),
        Err(_) => {
            end_session(state, &session);
            return;
        }
    };
    if agent_sign::session::send_with_fd(
        stream.as_raw_fd(),
        answer.as_bytes(),
        client_end.as_raw_fd(),
    )
    .is_err()
    {
        end_session(state, &session);
        return;
    }
    drop(client_end);
    {
        let state = Arc::clone(state);
        let session = Arc::clone(&session);
        std::thread::spawn(move || serve_channel(state, session));
    }
    // The registration: the session lasts while the launcher keeps this
    // connection open. Anything it sends is ignored.
    let mut buf = [0u8; 256];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    end_session(state, &session);
}

/// Draws a new session for `slug` (display `name`) under the lock: its id,
/// a principal no session, approval or plain-path signer has had, after the
/// name rules; records its start in `sessions.log`, synced; and makes its
/// channel. Returns the session and the channel's end for the launcher.
fn start_session(
    state: &Arc<Mutex<DaemonState>>,
    slug: &str,
    name: &str,
    uid: u32,
) -> Result<(Arc<LiveSession>, OwnedFd), String> {
    let mut st = state.lock().unwrap();
    let mut drawn = None;
    for _ in 0..16 {
        let id = agent_sign::session::new_session_id();
        let identity = AgentIdentity::new(slug, name, Some(&id)).in_domain(&st.identity.domain);
        // The name rules first: a reserved or person's name, or one not
        // allowed, gets no session and the program never runs.
        st.identity.check(&identity)?;
        let principal = identity.principal.as_str();
        let used = st.launched.contains(principal)
            || plain_path_holds(&st, principal)
            || st
                .approvals
                .as_ref()
                .is_some_and(|a| a.store.was_approved(principal));
        if !used {
            drawn = Some((id, identity));
            break;
        }
    }
    let (id, identity) = drawn.ok_or("couldn't draw a session name never used before")?;
    st.session_log
        .append("start", &id, &identity.principal, uid)
        .map_err(|e| {
            format!("couldn't record the session in sessions.log ({e}), so none was started")
        })?;
    let (service_end, client_end) = agent_sign::session::seqpacket_pair()
        .map_err(|e| format!("couldn't make the session's channel ({e})"))?;
    let session = Arc::new(LiveSession {
        attestation: Attestation::Launcher {
            session: id.clone(),
            uid,
            isolation: Isolation::PidNamespace,
        },
        id,
        identity,
        channel: service_end,
        uid,
        ended: AtomicBool::new(false),
    });
    st.launched.insert(session.identity.principal.clone());
    st.sessions.insert(session.id.clone(), Arc::clone(&session));
    Ok((session, client_end))
}

/// Serves a launched session's channel: every stream a process of the
/// session sends over it is answered as that session, until the session
/// ends (its channel is then shut, and this returns).
fn serve_channel(state: Arc<Mutex<DaemonState>>, session: Arc<LiveSession>) {
    let fd = session.channel.as_raw_fd();
    loop {
        let mut buf = [0u8; 1];
        match agent_sign::session::recv_with_fd(fd, &mut buf) {
            Ok((0, None)) | Err(_) => break,
            Ok((_, None)) => continue,
            Ok((_, Some(stream_fd))) => {
                if session.ended.load(Ordering::SeqCst) {
                    break;
                }
                if !is_socket(&stream_fd) {
                    continue;
                }
                let mut stream = UnixStream::from(stream_fd);
                let state = Arc::clone(&state);
                let caller = Caller::Session(Arc::clone(&session));
                std::thread::spawn(move || handle_client(&mut stream, state, caller));
            }
        }
    }
}

/// Whether `fd` is a socket (a session sends the service one end of a
/// stream pair; anything else is ignored).
fn is_socket(fd: &OwnedFd) -> bool {
    // SAFETY: an all-zero stat is a valid buffer for fstat to fill.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat on a descriptor this process owns.
    unsafe {
        libc::fstat(fd.as_raw_fd(), &mut st) == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK
    }
}

/// Ends a launched session: its channel is shut (so every later request on
/// it is refused, and a process that outlived the launcher keeps a dead
/// channel), its tokens and key are dropped, and the end is logged. Its
/// principal stays in `launched`, so it is never drawn or signed again.
fn end_session(state: &Arc<Mutex<DaemonState>>, session: &LiveSession) {
    session.ended.store(true, Ordering::SeqCst);
    // SAFETY: shutdown on the service's own end of the channel, which the
    // session still holds open.
    unsafe {
        libc::shutdown(session.channel.as_raw_fd(), libc::SHUT_RDWR);
    }
    let mut st = state.lock().unwrap();
    st.sessions.remove(&session.id);
    st.valid_tokens
        .retain(|_, (_, t)| t.session.as_deref() != Some(session.id.as_str()));
    st.run_tokens
        .retain(|_, t| t.session.as_deref() != Some(session.id.as_str()));
    st.signers.forget(&session.identity.principal);
    if let Err(e) =
        st.session_log
            .append("end", &session.id, &session.identity.principal, session.uid)
    {
        eprintln!(
            "[agent-signd] couldn't record session {}'s end ({e})",
            session.id
        );
    }
    eprintln!(
        "[agent-signd] Session {} ({}) ended",
        session.id, session.identity.principal
    );
}

/// The work an approval asked from `repo` on `branch` is for, if the
/// branch's tip can be read (see `agent_sign::work`). A lease granted with
/// it ends when that work is merged or deleted.
fn work_at(repo: &str, branch: &str) -> Option<agent_sign::lease::Work> {
    let base = agent_sign::work::branch_tip(Path::new(repo), branch)?;
    Some(agent_sign::lease::Work {
        repo: repo.to_string(),
        branch: branch.to_string(),
        base,
    })
}

/// Ends the leases `pick` chooses whose work is finished, and says so in the
/// service's log. Returns how many ended.
///
/// The git runs (`agent_sign::work::work_state`) happen without the state
/// lock, so a slow check never holds up another client: `pick` gathers the
/// work under the lock, the lock is released while git runs, and it is taken
/// again to end only the leases still there unchanged (same lease, same
/// work; see `LeaseEngine::end_checked_work`).
fn end_finished_work_of(
    state: &Arc<Mutex<DaemonState>>,
    pick: impl FnOnce(&mut DaemonState) -> Vec<WorkToCheck>,
) -> usize {
    use agent_sign::work::WorkState;
    let to_check = pick(&mut state.lock().unwrap());
    if to_check.is_empty() {
        return 0;
    }
    let checked: Vec<(WorkToCheck, WorkState)> = to_check
        .into_iter()
        .map(|item| {
            let w = &item.work;
            let found = agent_sign::work::work_state(Path::new(&w.repo), &w.branch, &w.base);
            (item, found)
        })
        .collect();
    if checked
        .iter()
        .all(|(_, found)| *found == WorkState::Ongoing)
    {
        return 0;
    }
    let ended = state.lock().unwrap().lease_engine.end_checked_work(checked);
    for (lease, why) in &ended {
        let why = match why {
            WorkState::Merged => "was merged",
            _ => "was deleted",
        };
        eprintln!(
            "[agent-signd] Ended the approval for {} ({}): branch '{}' {}",
            lease.repo,
            lease.coverage.describe(),
            lease
                .work
                .as_ref()
                .map(|w| w.branch.as_str())
                .unwrap_or_default(),
            why
        );
    }
    ended.len()
}

/// Checks every lease's work (a listing, or the background sweep) and ends
/// the finished ones, restarting the sweep's interval.
fn end_all_finished_work(state: &Arc<Mutex<DaemonState>>) {
    end_finished_work_of(state, |st| {
        st.last_work_sweep = Instant::now();
        st.lease_engine.work_to_check(|_| true)
    });
}

/// The background sweep: every [`WORK_SWEEP_INTERVAL`] after the last full
/// check, every lease's work is checked, so leases for finished work end
/// even when nobody lists them and no agent commits under them.
fn sweep_finished_work(state: &Arc<Mutex<DaemonState>>) {
    loop {
        let due = state.lock().unwrap().last_work_sweep + WORK_SWEEP_INTERVAL;
        let now = Instant::now();
        if now < due {
            std::thread::sleep(due - now);
            continue;
        }
        end_all_finished_work(state);
    }
}

/// Joins the open request for this repository and branch, or opens one: a
/// prompt in its own thread, whose answer every waiting commit receives. The
/// lease, if approved, is granted once, by that thread.
fn join_or_open_request(
    state: &Arc<Mutex<DaemonState>>,
    repo: &str,
    branch: &str,
    intent: &str,
    terms: &agent_sign::lease::TermsText,
    reach: &BranchReach,
    ends: &str,
) -> Result<Arc<PendingAsk>, String> {
    let key = pending_key(repo, branch);
    let mut st = state.lock().unwrap();
    if let Some(ask) = st.pending.get(&key) {
        ask.waiters.fetch_add(1, Ordering::SeqCst);
        return Ok(Arc::clone(ask));
    }
    // A new request: not while approvals are being held back after a
    // refusal, and not past the number that may be open at once.
    if let Some(wait) = st.backoff.remaining(Instant::now()) {
        return Err(format!(
            "agent-sign is not asking again for {} more seconds: the last approval request was refused, and requests are held back after a refusal so that a prompt can't be repeated until someone gives in",
            wait.as_secs() + 1
        ));
    }
    if st.pending.len() >= MAX_PENDING_REQUESTS {
        return Err(format!(
            "agent-sign already has {MAX_PENDING_REQUESTS} approval requests waiting for an answer, so it is not asking about more (see `agent-sign pending`)"
        ));
    }
    let ask = Arc::new(PendingAsk {
        id: uuid::Uuid::new_v4().simple().to_string()[..8].to_string(),
        repo: repo.to_string(),
        branch: branch.to_string(),
        asked_at: Instant::now(),
        waiters: AtomicUsize::new(1),
        cancel: AtomicBool::new(false),
        denied_by_command: AtomicBool::new(false),
        outcome: Mutex::new(None),
        done: Condvar::new(),
    });
    st.pending.insert(key.clone(), Arc::clone(&ask));
    drop(st);

    let state = Arc::clone(state);
    let asking = Arc::clone(&ask);
    let (repo, branch, intent) = (repo.to_string(), branch.to_string(), intent.to_string());
    let (terms, reach, ends) = (terms.clone(), reach.clone(), ends.to_string());
    std::thread::spawn(move || {
        let approval = request_human_approval(&repo, &reach, &ends, &asking.cancel);
        // Read the branch's tip before taking the lock: git runs in a
        // repository the agent controls, and mustn't stall the service.
        let work = match approval {
            Approval::Approved(_) => work_at(&repo, &branch),
            _ => None,
        };
        // The deny check, the grant and leaving the list happen under the one
        // lock `agent-sign deny` also takes, so a deny that reports success
        // can never be followed by a grant.
        let response = {
            let mut st = state.lock().unwrap();
            let by_command = asking.denied_by_command.load(Ordering::SeqCst);
            let approval = if by_command {
                Approval::Denied
            } else {
                approval
            };
            // A refused prompt holds the next one back; an approval clears it.
            // A deny the person typed in a terminal (`agent-sign deny`) is
            // not a refused prompt.
            match &approval {
                Approval::Approved(_) => st.backoff.record_approval(),
                Approval::Denied | Approval::NotAuthenticated(_) if !by_command => {
                    st.backoff.record_refusal(Instant::now())
                }
                _ => {}
            }
            let response = match approval {
                Approval::Approved(coverage) => {
                    match st
                        .lease_engine
                        .try_grant_for_work(&repo, &branch, &intent, coverage, work)
                    {
                        Ok(lease) => {
                            // The prompt is too short to list a lease's terms,
                            // so the service's log records them in full.
                            eprintln!(
                                "[agent-signd] Approved a lease for {repo} (asked from branch '{branch}'). Covers: {}. Ends: {}.",
                                terms.covers, terms.ends
                            );
                            Response::LeaseGranted {
                                lease_id: lease.id,
                                expires_at_secs: lease.expires_at_secs.unwrap_or(u64::MAX),
                            }
                        }
                        Err(e) => Response::Error { message: e },
                    }
                }
                refused => Response::Error {
                    message: refused.refusal().unwrap_or_default(),
                },
            };
            // Out of the list in the same step, so a commit arriving now opens
            // a new request rather than joining one that's answered.
            st.pending.remove(&key);
            response
        };
        *asking.outcome.lock().unwrap() = Some(response);
        asking.done.notify_all();
    });
    Ok(ask)
}

/// One approval prompt at a time, across the whole service: several open at
/// once would each need a touch, and an agent could time one for a moment
/// the person expects a Touch ID prompt anyway.
static PROMPT_LOCK: Mutex<()> = Mutex::new(());

/// Asks the person to approve a lease: one prompt from the platform's own
/// authentication (on macOS, Touch ID or the login password) whose reason
/// says which branch of which repository is being approved. The repository
/// and branch were checked before this (an existing git working tree, no
/// control or invisible characters).
///
/// There is no dialog of our own: a click is not proof of a person, since any
/// program that controls the screen can click. What the lease covers isn't
/// chosen here either; it is the narrowest coverage, this repository (and,
/// unless the config lets leases follow the agent, this branch), and the
/// reason says exactly that ([`BranchReach`]). Cancel, failure, timeout or no
/// authenticator at all denies. Where there is no authenticator (Linux)
/// nobody is asked and the lease is refused: there is no terminal fallback,
/// because an agent can drive its own pseudo-terminal or type into the
/// person's, so a terminal answer proves nothing.
fn request_human_approval(
    repo: &str,
    reach: &BranchReach,
    ends: &str,
    cancel: &AtomicBool,
) -> Approval {
    let Some(authenticator) = platform_authenticator() else {
        eprintln!(
            "[agent-signd] No way to confirm an approval on this machine; signing lease denied. There is no clickable or terminal fallback: anything that can click or type could approve its own lease."
        );
        eprintln!(
            "[agent-signd] Hint: Linux can't approve leases yet. For an unattended machine you trust, use --auto-approve or AGENT_SIGN_AUTO_APPROVE=1."
        );
        return Approval::NoWayToAsk;
    };

    // Wait for our turn, giving up if every commit asking has gone.
    let _one_at_a_time = loop {
        match PROMPT_LOCK.try_lock() {
            Ok(guard) => break guard,
            Err(std::sync::TryLockError::Poisoned(e)) => break e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                if cancel.load(Ordering::SeqCst) {
                    return Approval::Withdrawn;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    };
    if cancel.load(Ordering::SeqCst) {
        return Approval::Withdrawn;
    }

    // Show the real place, not the spelling the agent used for it, and the
    // person's home folder as `~`.
    let shown_repo = fs::canonicalize(repo)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| repo.to_string());
    let home = fs::canonicalize(agent_sign::paths::home_dir())
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    // A linked worktree commits into another repository's object store: name
    // that one, but only when it confirms the worktree from its side. A
    // folder that merely claims it is shown as itself, marked unrecognized.
    let kind = agent_sign::repo_info::worktree_kind(Path::new(&shown_repo));
    let main = match &kind {
        agent_sign::repo_info::WorktreeKind::Linked(p) => Some(p.to_string_lossy().into_owned()),
        _ => None,
    };
    let unrecognized = kind == agent_sign::repo_info::WorktreeKind::Unrecognized;
    let asked = match &main {
        Some(main) => Asked {
            repo: main,
            worktree: Some(&shown_repo),
            unrecognized_worktree: false,
            home: home.as_deref(),
            reach,
            ends,
        },
        None => Asked {
            repo: &shown_repo,
            worktree: None,
            unrecognized_worktree: unrecognized,
            home: home.as_deref(),
            reach,
            ends,
        },
    };
    confirm(
        Coverage::Repository,
        authenticator.as_ref(),
        &auth_reason(&asked),
        cancel,
    )
}

/// Whether `branch` may go into an approval prompt about `repo`: a valid git
/// branch name made of plain characters, and the branch the repository has
/// checked out (read from its `HEAD`; `HEAD` for a detached one, as the
/// wrapper reports it). The error is sent to the agent.
fn check_asked_branch(repo: &str, branch: &str) -> Result<(), String> {
    agent_sign::repo_info::check_branch_name(branch)
        .map_err(|why| format!("{why}, so no approval was asked for"))?;
    match agent_sign::repo_info::current_branch(Path::new(repo)) {
        Some(current) if current == branch => Ok(()),
        _ => Err(format!(
            "branch '{branch}' isn't the branch checked out in the repository, so no approval was asked for"
        )),
    }
}
