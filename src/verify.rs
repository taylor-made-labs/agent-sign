//! `agent-sign verify <rev>`: checks a commit's signature, then says how the
//! signer's identity was established (P8, docs/caller-identity.md).
//!
//! Why: `git log --show-signature` says a signature is Good for an agent's
//! principal, and nothing about whether that name was established or merely
//! claimed by a process in a shared account. agent-sign's certificates now
//! record that ([`crate::attestation`]), and this command reads it out.
//!
//! The order is the point (the critique of the build plan, 31 Oct 2026):
//! anybody can mint a certificate whose attestation extension says
//! "launcher" or "approval", so the extension means something only for a
//! certificate from an authority the verifier trusts. So nothing is read
//! from the certificate until `ssh-keygen -Y verify` has accepted the
//! signature, and when it hasn't, the command prints "not verified: <why>"
//! and no attestation, and exits non-zero. The check is the one git itself
//! makes, done here so it can't be redirected:
//! - against the allowed-signers file git names
//!   (`git config --get --path gpg.ssh.allowedSignersFile`, asked of the
//!   real git with no scope flag, so every way git can be configured counts,
//!   `GIT_CONFIG_COUNT` included);
//! - with `ssh-keygen` from `PATH`, never git's `gpg.ssh.program`, which can
//!   name any program (on an agent machine, agent-sign's own signer);
//! - for the commit's committer email as the principal, which the
//!   certificate must name;
//! - at the committer's date (`-Overify-time`), as git does, so a
//!   certificate that has since expired still verifies for commits made
//!   while it was valid.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::Engine;
use ssh_key::Certificate;

use crate::attestation::{Attestation, EXTENSION, describe_missing, describe_unreadable};

/// What a verified commit's signature says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The principal the signature is Good for (the committer's email).
    pub principal: String,
    /// How that identity was established, in plain words.
    pub attestation: String,
}

/// A commit object split into what was signed and its `gpgsig` signature,
/// or `None` when it carries no signature (or more than one).
pub fn split_signature(raw: &str) -> Option<(String, String)> {
    let (headers, message) = raw.split_once("\n\n")?;
    let mut payload = String::with_capacity(raw.len());
    let mut signature: Option<Vec<&str>> = None;
    let mut in_signature = false;
    for line in headers.split('\n') {
        if let Some(first) = line.strip_prefix("gpgsig ") {
            if signature.is_some() {
                return None;
            }
            signature = Some(vec![first]);
            in_signature = true;
            continue;
        }
        if in_signature {
            if let Some(more) = line.strip_prefix(' ') {
                signature.as_mut()?.push(more);
                continue;
            }
            in_signature = false;
        }
        payload.push_str(line);
        payload.push('\n');
    }
    payload.push('\n');
    payload.push_str(message);
    let mut signature = signature?.join("\n");
    signature.push('\n');
    Some((payload, signature))
}

/// Reads one SSH wire string from `bytes` at `at`, advancing it.
fn read_string<'a>(bytes: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
    let len = u32::from_be_bytes(bytes.get(*at..*at + 4)?.try_into().ok()?) as usize;
    let start = *at + 4;
    let out = bytes.get(start..start.checked_add(len)?)?;
    *at = start + len;
    Some(out)
}

/// The public key blob an armored SSHSIG carries (a certificate's, for an
/// agent's signature), or `None` when it isn't one.
pub fn sshsig_public_key(armored: &str) -> Option<Vec<u8>> {
    let body: String = armored
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(body)
        .ok()?;
    let rest = raw.strip_prefix(b"SSHSIG")?;
    let mut at = 4; // the version
    rest.get(..4)?;
    read_string(rest, &mut at).map(<[u8]>::to_vec)
}

/// The email of the commit's one `committer` line, and its time.
fn committer_of(payload: &str) -> Option<(String, u64)> {
    let headers = payload.split_once("\n\n").map_or(payload, |(h, _)| h);
    let mut committers = headers
        .split('\n')
        .filter_map(|l| l.strip_prefix("committer "));
    let line = committers.next()?;
    if committers.next().is_some() {
        return None;
    }
    let (_, rest) = line.split_once('<')?;
    let (email, _) = rest.split_once('>')?;
    let when = crate::agents_ca::committer_time(payload.as_bytes())?;
    Some((email.to_string(), when))
}

/// `secs` as ssh-keygen's `verify-time` (`YYYYMMDDHHMMSSZ`, UTC).
fn verify_time(secs: u64) -> String {
    crate::agents_ca::utc_timestamp(secs)
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == 'Z')
        .collect()
}

/// `text`'s first non-empty line, printable ASCII only and at most 200
/// characters: ssh-keygen's own words about a failure, safe to print.
fn first_line(text: &[u8]) -> String {
    String::from_utf8_lossy(text)
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(200)
        .collect()
}

/// A file holding a signature for ssh-keygen to read, removed when dropped.
struct SignatureFile(PathBuf);

impl SignatureFile {
    fn new(signature: &str) -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!(
            "agent-sign-verify-{}.sig",
            uuid::Uuid::new_v4().simple()
        ));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| format!("couldn't write the signature for ssh-keygen ({e})"))?;
        let made = Self(path);
        file.write_all(signature.as_bytes())
            .map_err(|e| format!("couldn't write the signature for ssh-keygen ({e})"))?;
        Ok(made)
    }
}

impl Drop for SignatureFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Runs the real git in `dir` with `args`: its output, or why it failed.
fn git(dir: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new(crate::paths::real_git())
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("couldn't run git ({e})"))?;
    if !out.status.success() {
        return Err(first_line(&out.stderr));
    }
    Ok(out.stdout)
}

/// Verifies the signature of commit `rev` in the repository at `dir`, and
/// only then reads how its identity was established (see the module
/// documentation). `Err` is the reason it isn't verified.
pub fn verify_commit(dir: &Path, rev: &str) -> Result<Verified, String> {
    if rev.starts_with('-') {
        return Err(format!("{rev:?} isn't a revision"));
    }
    let oid = git(
        dir,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{rev}^{{commit}}"),
        ],
    )
    .map_err(|_| format!("{rev:?} isn't a commit in this repository"))?;
    let oid = String::from_utf8_lossy(&oid).trim().to_string();
    let raw = git(dir, &["cat-file", "commit", &oid])?;
    let raw = String::from_utf8(raw).map_err(|_| "the commit isn't UTF-8".to_string())?;
    let (payload, signature) =
        split_signature(&raw).ok_or("the commit carries no (single) signature")?;
    if !signature.starts_with("-----BEGIN SSH SIGNATURE-----") {
        return Err("the commit's signature isn't an SSH signature".to_string());
    }
    let (principal, when) =
        committer_of(&payload).ok_or("the commit has no single committer with a date")?;

    // Whatever git names, read through git itself and with no scope flag.
    let allowed = git(
        dir,
        &["config", "--get", "--path", "gpg.ssh.allowedSignersFile"],
    )
    .ok()
    .map(|o| String::from_utf8_lossy(&o).trim().to_string())
    .filter(|f| !f.is_empty())
    .ok_or(
        "git names no allowed-signers file (gpg.ssh.allowedSignersFile), so there is nothing \
         to verify against",
    )?;

    // The certificate is only parsed here to refuse one for someone other
    // than the committer; nothing from it is printed before ssh-keygen
    // accepts the signature.
    let key_blob = sshsig_public_key(&signature).ok_or("the signature can't be read")?;
    let cert = Certificate::from_bytes(&key_blob).ok();
    if let Some(cert) = &cert
        && !cert.valid_principals().iter().any(|p| p == &principal)
    {
        return Err(format!(
            "the signature's certificate isn't for the commit's committer {principal}"
        ));
    }

    let sig_file = SignatureFile::new(&signature)?;
    let mut child = Command::new("ssh-keygen")
        .args([
            "-Y", "verify", "-n", "git", "-I", &principal, "-f", &allowed, "-s",
        ])
        .arg(&sig_file.0)
        .arg(format!("-Overify-time={}", verify_time(when)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("couldn't run ssh-keygen from PATH ({e})"))?;
    // ssh-keygen may stop reading early; its answer is what counts.
    let _ = child
        .stdin
        .take()
        .map(|mut stdin| stdin.write_all(payload.as_bytes()));
    let out = child
        .wait_with_output()
        .map_err(|e| format!("ssh-keygen didn't finish ({e})"))?;
    if !out.status.success() {
        let said = first_line(&out.stderr);
        return Err(format!(
            "ssh-keygen didn't accept the signature for {principal} under {allowed}{}",
            if said.is_empty() {
                String::new()
            } else {
                format!(" ({said})")
            }
        ));
    }

    // Verified: now, and only now, the attestation.
    let attestation = match &cert {
        None => "none: signed with a plain key, not an agents' certificate, so agent-sign \
                 records nothing about how the name was established"
            .to_string(),
        Some(cert) => match cert.extensions().get(EXTENSION) {
            None => describe_missing().to_string(),
            Some(value) => match Attestation::decode(value) {
                Some(a) => a.describe(),
                None => describe_unreadable(),
            },
        },
    };
    Ok(Verified {
        principal,
        attestation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_signature_is_cut_out_of_the_commit_exactly() {
        let unsigned =
            "tree t\nparent p\nauthor A <a@x> 1 +0000\ncommitter A <a@x> 1 +0000\n\nmsg\n";
        let signed = "tree t\nparent p\nauthor A <a@x> 1 +0000\ncommitter A <a@x> 1 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n AAAA\n -----END SSH SIGNATURE-----\n\nmsg\n";
        let (payload, sig) = split_signature(signed).unwrap();
        assert_eq!(payload, unsigned);
        assert_eq!(
            sig,
            "-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n"
        );
        assert_eq!(split_signature(unsigned), None);
        let twice = signed.replace("\n\nmsg", "\ngpgsig x\n\nmsg");
        assert_eq!(split_signature(&twice), None);
    }

    #[test]
    fn the_committer_and_its_time_are_read() {
        let p = "tree t\nauthor A <a@x> 1 +0000\ncommitter C <c@y> 1700000000 +0000\n\nm\n";
        assert_eq!(committer_of(p), Some(("c@y".to_string(), 1_700_000_000)));
        assert_eq!(verify_time(1_793_196_192), "20261028140312Z");
    }
}
