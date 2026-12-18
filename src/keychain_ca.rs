//! Optional persistent OS keychain storage for the agents' CA seed.
//!
//! By default (`[identity] ca_storage = "memory"`), `agent-signd` generates a
//! fresh in-memory CA on every start so no private key material is persisted
//! anywhere. Setting `[identity] ca_storage = "keychain"` stores the 32-byte
//! Ed25519 CA seed in the OS keychain (macOS Keychain via `/usr/bin/security -i`
//! over stdin; Linux Secret Service via `secret-tool` over stdin), so restarts
//! and reboots keep the same trusted authority without writing any private key
//! to a plain file on disk.
//!
//! Secrets are never passed on command-line arguments (`argv`), are wrapped in
//! `Zeroizing`, and failures fail closed (never falling back to an unprotected
//! file or silently rotating to an ephemeral CA when keychain storage was
//! requested).
//!
//! **Threat-model tradeoff:** `ca_storage = "memory"` (default) keeps the CA
//! private seed exclusively in `agent-signd`'s non-dumpable memory
//! (`PR_SET_DUMPABLE=0`), so no other same-account process can read it.
//! `ca_storage = "keychain"` persists the CA seed in the user's OS keychain so
//! one CA survives daemon restarts, which trades away that same-account memory
//! boundary: on Linux (Secret Service) and macOS (default login keychain ACL),
//! other processes in the same OS account may be able to read the keychain item.
//! Use `"memory"` (or isolate agents in a separate OS user / microVM) when you
//! want same-account processes prevented from reading the CA seed.

use std::io::Write;
use std::process::{Command, Stdio};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::agents_ca::AgentsCa;

/// Keychain service name under which the CA seed is stored.
pub const KEYCHAIN_SERVICE: &str = "agent-sign";

/// Where `agent-signd` keeps its local certificate authority's private seed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaStorage {
    /// Generate a fresh authority in memory on every start (default).
    #[default]
    Memory,
    /// Persist the 32-byte Ed25519 seed in the OS keychain (macOS Keychain or
    /// Linux freedesktop Secret Service via `secret-tool`).
    Keychain,
}

impl CaStorage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Keychain => "keychain",
        }
    }
}

/// Account key inside the OS keychain: `"ca-seed"` by default, or
/// `"ca-seed:<machine>"` when `[identity] machine` is set.
pub fn keychain_account(machine: Option<&str>) -> String {
    match machine {
        Some(m) if !m.is_empty() => format!("ca-seed:{m}"),
        _ => "ca-seed".to_string(),
    }
}

/// Minimal port for OS keychain seed storage, testable without touching the
/// host's real keychain.
pub trait KeychainStore {
    fn load_seed(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, String>;
    fn store_seed(&self, service: &str, account: &str, seed: &[u8; 32]) -> Result<(), String>;
}

/// Decode a base64-encoded 32-byte Ed25519 seed, zeroing intermediate buffers.
fn decode_seed(encoded: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let trimmed = encoded.trim();
    let decoded = Zeroizing::new(
        STANDARD
            .decode(trimmed)
            .map_err(|_| "OS keychain entry for agent-sign is not valid base64".to_string())?,
    );
    if decoded.len() != 32 {
        return Err(format!(
            "OS keychain entry for agent-sign has wrong length ({} bytes, expected 32)",
            decoded.len()
        ));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&decoded);
    Ok(seed)
}

/// Load an existing CA seed from `store`, or generate a new 32-byte seed, save
/// it to `store`, and return the resulting [`AgentsCa`]. Fails closed if the
/// store cannot be read or written.
pub fn load_or_create_ca<S: KeychainStore>(
    store: &S,
    machine: Option<&str>,
    host: &str,
) -> Result<(AgentsCa, bool), String> {
    let account = keychain_account(machine);
    if let Some(seed) = store.load_seed(KEYCHAIN_SERVICE, &account)? {
        return Ok((AgentsCa::from_seed(*seed, host), false));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *seed);
    store.store_seed(KEYCHAIN_SERVICE, &account, &seed)?;
    Ok((AgentsCa::from_seed(*seed, host), true))
}

/// Production OS keychain adapter (macOS Keychain / Linux `secret-tool`).
pub struct OsKeychain;

#[cfg(target_os = "macos")]
impl KeychainStore for OsKeychain {
    fn load_seed(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
        let out = Command::new("/usr/bin/security")
            .args(["find-generic-password", "-s", service, "-a", account, "-w"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("could not run /usr/bin/security to read macOS Keychain ({e})"))?;
        if out.status.success() {
            let text = Zeroizing::new(
                String::from_utf8(out.stdout)
                    .map_err(|_| "macOS Keychain entry is not valid UTF-8".to_string())?,
            );
            return decode_seed(&text).map(Some);
        }
        // Exit code 44 is errSecItemNotFound in /usr/bin/security.
        if out.status.code() == Some(44) {
            return Ok(None);
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "macOS Keychain lookup failed (exit {:?}): {}",
            out.status.code(),
            stderr.trim()
        ))
    }

    fn store_seed(&self, service: &str, account: &str, seed: &[u8; 32]) -> Result<(), String> {
        let encoded = Zeroizing::new(STANDARD.encode(seed));
        // Use interactive stdin mode (`security -i`) so the secret never
        // appears in process arguments (`argv` / `ps`).
        let mut child = Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                format!("could not run /usr/bin/security to write macOS Keychain ({e})")
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            let cmd = Zeroizing::new(format!(
                "add-generic-password -U -s \"{service}\" -a \"{account}\" -w \"{}\"\n",
                encoded.as_str()
            ));
            let write_res = stdin.write_all(cmd.as_bytes());
            drop(stdin);
            if let Err(e) = write_res {
                let _ = child.wait();
                return Err(format!("failed sending seed to /usr/bin/security ({e})"));
            }
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("waiting for /usr/bin/security failed ({e})"))?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() || !stderr.trim().is_empty() {
            return Err(format!(
                "macOS Keychain store failed (exit {:?}): {}",
                out.status.code(),
                stderr.trim()
            ));
        }
        // `security -i` can exit 0 even when an interactive command fails;
        // verify by reading the entry back and matching the exact seed bytes.
        match self.load_seed(service, account)? {
            Some(readback) if *readback == *seed => Ok(()),
            _ => Err(
                "macOS Keychain store did not persist the CA seed (read-back verification failed)"
                    .into(),
            ),
        }
    }
}

#[cfg(target_os = "linux")]
fn system_secret_tool() -> Result<&'static str, String> {
    for path in [
        "/usr/bin/secret-tool",
        "/bin/secret-tool",
        "/usr/local/bin/secret-tool",
    ] {
        if std::path::Path::new(path).is_file() {
            return Ok(path);
        }
    }
    Err(
        "could not find `secret-tool` in /usr/bin, /bin, or /usr/local/bin; install \
         libsecret-tools with an unlocked Secret Service (GNOME Keyring / KWallet), or set \
         `ca_storage = \"memory\"` in [identity]"
            .into(),
    )
}

#[cfg(target_os = "linux")]
impl KeychainStore for OsKeychain {
    fn load_seed(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
        let bin = system_secret_tool()?;
        let out = Command::new(bin)
            .args(["lookup", "service", service, "account", account])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| {
                format!(
                    "could not run `{bin}` for Linux keyring ({e}); install libsecret-tools \
                     with an unlocked Secret Service (GNOME Keyring / KWallet), or set \
                     `ca_storage = \"memory\"` in [identity]"
                )
            })?;
        if out.status.success() {
            let text = Zeroizing::new(
                String::from_utf8(out.stdout)
                    .map_err(|_| "Linux keyring entry is not valid UTF-8".to_string())?,
            );
            if text.trim().is_empty() {
                return Ok(None);
            }
            return decode_seed(&text).map(Some);
        }
        // `secret-tool lookup` exits 1 with empty stderr when no item matches.
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.code() == Some(1) && stderr.trim().is_empty() {
            return Ok(None);
        }
        Err(format!(
            "Linux keyring lookup via `{bin}` failed (exit {:?}): {}. Ensure your keyring \
             is unlocked or set `ca_storage = \"memory\"` in [identity]",
            out.status.code(),
            stderr.trim()
        ))
    }

    fn store_seed(&self, service: &str, account: &str, seed: &[u8; 32]) -> Result<(), String> {
        let bin = system_secret_tool()?;
        let encoded = Zeroizing::new(STANDARD.encode(seed));
        let mut child = Command::new(bin)
            .args([
                "store",
                "--label=agent-sign CA seed",
                "service",
                service,
                "account",
                account,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                format!(
                    "could not run `{bin}` to store seed ({e}); install libsecret-tools or \
                     set `ca_storage = \"memory\"` in [identity]"
                )
            })?;
        if let Some(mut stdin) = child.stdin.take() {
            let write_res = stdin.write_all(encoded.as_bytes());
            drop(stdin);
            if let Err(e) = write_res {
                let _ = child.wait();
                return Err(format!("failed piping seed to `{bin}` ({e})"));
            }
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("waiting for `{bin}` failed ({e})"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "Linux keyring store via `{bin}` failed (exit {:?}): {}",
                out.status.code(),
                stderr.trim()
            ));
        }
        match self.load_seed(service, account)? {
            Some(readback) if *readback == *seed => Ok(()),
            _ => Err(
                "Linux keyring store did not persist the CA seed (read-back verification failed)"
                    .into(),
            ),
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
impl KeychainStore for OsKeychain {
    fn load_seed(
        &self,
        _service: &str,
        _account: &str,
    ) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
        Err("OS keychain CA storage is only supported on macOS and Linux; set ca_storage = \"memory\"".into())
    }
    fn store_seed(&self, _service: &str, _account: &str, _seed: &[u8; 32]) -> Result<(), String> {
        Err("OS keychain CA storage is only supported on macOS and Linux; set ca_storage = \"memory\"".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents_ca::CertificateIssuer;
    use std::cell::RefCell;
    use std::collections::HashMap;

    #[derive(Default)]
    struct FakeKeychain {
        items: RefCell<HashMap<(String, String), String>>,
        fail_load: Option<String>,
        fail_store: Option<String>,
    }

    impl KeychainStore for FakeKeychain {
        fn load_seed(
            &self,
            service: &str,
            account: &str,
        ) -> Result<Option<Zeroizing<[u8; 32]>>, String> {
            if let Some(err) = &self.fail_load {
                return Err(err.clone());
            }
            match self
                .items
                .borrow()
                .get(&(service.to_string(), account.to_string()))
            {
                Some(raw) => decode_seed(raw).map(Some),
                None => Ok(None),
            }
        }

        fn store_seed(&self, service: &str, account: &str, seed: &[u8; 32]) -> Result<(), String> {
            if let Some(err) = &self.fail_store {
                return Err(err.clone());
            }
            self.items.borrow_mut().insert(
                (service.to_string(), account.to_string()),
                STANDARD.encode(seed),
            );
            Ok(())
        }
    }

    #[test]
    fn first_start_creates_and_second_start_reloads_same_authority() {
        let kc = FakeKeychain::default();
        let (first, created_first) = load_or_create_ca(&kc, None, "devbox").unwrap();
        assert!(created_first);
        let (second, created_second) = load_or_create_ca(&kc, None, "devbox").unwrap();
        assert!(!created_second);
        assert_eq!(first.public_key_openssh(), second.public_key_openssh());
    }

    #[test]
    fn machine_name_scopes_keychain_account() {
        let kc = FakeKeychain::default();
        let (a, _) = load_or_create_ca(&kc, Some("laptop"), "h").unwrap();
        let (b, _) = load_or_create_ca(&kc, Some("workstation"), "h").unwrap();
        assert_ne!(a.public_key_openssh(), b.public_key_openssh());
    }

    #[test]
    fn corrupted_keychain_entry_fails_closed() {
        let kc = FakeKeychain::default();
        kc.items.borrow_mut().insert(
            (KEYCHAIN_SERVICE.into(), "ca-seed".into()),
            STANDARD.encode([1u8; 16]),
        );
        let err = load_or_create_ca(&kc, None, "h").err().unwrap();
        assert!(err.contains("wrong length"), "{err}");
    }

    #[test]
    fn unavailable_keychain_fails_closed() {
        let kc = FakeKeychain {
            fail_load: Some("keyring locked".into()),
            ..Default::default()
        };
        let err = load_or_create_ca(&kc, None, "h").err().unwrap();
        assert!(err.contains("keyring locked"), "{err}");
    }
}
