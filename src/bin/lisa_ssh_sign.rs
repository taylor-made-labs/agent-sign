//! `lisa-ssh-sign`: the program git calls to sign (its `gpg.ssh.program`),
//! named like 1Password's `op-ssh-sign`.
//!
//! It only signs; the management commands live in `lisa`. The logic is in
//! `lisa::ssh_sign`, shared with `lisa` so that the old `agent-sign` name,
//! which now points to `lisa`, signs identically.

use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    lisa::ssh_sign::run(&args[1..])
}
