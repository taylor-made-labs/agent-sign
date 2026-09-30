use crate::config::{LeaseMode, LeaseScope};
use crate::protocol::LeaseInfo;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lease {
    pub id: String,
    pub repo: String,
    pub branch: String,
    pub intent: String,
    pub mode: LeaseMode,
    pub scope: LeaseScope,
    pub granted_at_secs: u64,
    pub last_used_at_secs: u64,
    pub expires_at_secs: Option<u64>, // None represents indefinite identity mandate
    pub commit_count: u64,
}

impl Lease {
    pub fn is_expired(&self) -> bool {
        if let Some(exp) = self.expires_at_secs {
            current_epoch_secs() >= exp
        } else {
            false
        }
    }

    pub fn time_remaining_secs(&self) -> Option<u64> {
        self.expires_at_secs.map(|exp| {
            let now = current_epoch_secs();
            exp.saturating_sub(now)
        })
    }
}

#[derive(Debug, Clone)]
pub struct LeasePolicy {
    pub mode: LeaseMode,
    pub scope: LeaseScope,
    pub default_ttl: Duration,
    pub max_ceiling: Option<Duration>,
    pub block_branches: Vec<String>,
    pub allow_main_branch: bool,
    pub allow_branch_switching: bool,
    pub max_commits_per_minute: u32,
    pub auto_revoke_on_branch_delete: bool,
}

impl Default for LeasePolicy {
    fn default() -> Self {
        Self {
            mode: LeaseMode::Identity,
            scope: LeaseScope::Branch,
            default_ttl: Duration::from_secs(7200),
            max_ceiling: None,
            block_branches: vec!["main".to_string(), "master".to_string()],
            allow_main_branch: false,
            allow_branch_switching: true,
            max_commits_per_minute: 10,
            auto_revoke_on_branch_delete: true,
        }
    }
}

pub struct LeaseEngine {
    pub policy: LeasePolicy,
    storage_path: Option<PathBuf>,
    leases: HashMap<String, Lease>,
    commit_timestamps: HashMap<String, Vec<Instant>>,
}

impl LeaseEngine {
    pub fn new(policy: LeasePolicy) -> Self {
        Self {
            policy,
            storage_path: None,
            leases: HashMap::new(),
            commit_timestamps: HashMap::new(),
        }
    }

    pub fn new_with_storage(policy: LeasePolicy, storage_path: Option<PathBuf>) -> Self {
        let mut leases = HashMap::new();
        if let Some(ref path) = storage_path {
            if path.exists() {
                if let Ok(content) = fs::read_to_string(path) {
                    if let Ok(loaded) = serde_json::from_str::<HashMap<String, Lease>>(&content) {
                        // Prune expired leases upon loading
                        for (k, v) in loaded {
                            if !v.is_expired() {
                                leases.insert(k, v);
                            }
                        }
                    }
                }
            }
        }

        let engine = Self {
            policy,
            storage_path,
            leases,
            commit_timestamps: HashMap::new(),
        };
        engine.save_to_disk();
        engine
    }

    fn save_to_disk(&self) {
        let Some(ref path) = self.storage_path else {
            return;
        };

        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }

        let tmp_path = path.with_extension(format!("tmp.{}", Uuid::new_v4()));
        if let Ok(json) = serde_json::to_string_pretty(&self.leases) {
            if fs::write(&tmp_path, json).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
                }
                let _ = fs::rename(&tmp_path, path);
            }
        }
    }

    pub fn get_active_lease(&self, repo: &str) -> Option<&Lease> {
        if let Some(lease) = self.leases.get(repo) {
            if !lease.is_expired() {
                return Some(lease);
            }
        }
        None
    }

    pub fn has_active_lease(&self, repo: &str) -> bool {
        self.get_active_lease(repo).is_some()
    }

    pub fn is_branch_blocked(&self, branch: &str) -> bool {
        if self.policy.allow_main_branch {
            return false;
        }
        for blocked in &self.policy.block_branches {
            if branch == blocked
                || (blocked.ends_with('*') && branch.starts_with(blocked.trim_end_matches('*')))
            {
                return true;
            }
        }
        false
    }

    pub fn try_grant_lease(
        &mut self,
        repo: &str,
        branch: &str,
        intent: &str,
    ) -> Result<Lease, String> {
        // Enforce branch protection [INV-7] unless allow_main_branch is true
        if self.is_branch_blocked(branch) {
            return Err(format!(
                "Cannot grant lease: branch '{}' is a protected branch",
                branch
            ));
        }

        let now = current_epoch_secs();
        let expires_at_secs = match self.policy.mode {
            LeaseMode::Identity => {
                // If a max ceiling is configured, enforce it; otherwise indefinite
                self.policy.max_ceiling.map(|c| now + c.as_secs())
            }
            LeaseMode::Timed | LeaseMode::Process => {
                Some(now + self.policy.default_ttl.as_secs())
            }
        };

        let lease = Lease {
            id: Uuid::new_v4().to_string(),
            repo: repo.to_string(),
            branch: branch.to_string(),
            intent: intent.to_string(),
            mode: self.policy.mode,
            scope: self.policy.scope,
            granted_at_secs: now,
            last_used_at_secs: now,
            expires_at_secs,
            commit_count: 0,
        };

        self.leases.insert(repo.to_string(), lease.clone());
        self.save_to_disk();
        Ok(lease)
    }

    pub fn grant_lease(&mut self, repo: &str, branch: &str, intent: &str) -> Lease {
        self.try_grant_lease(repo, branch, intent)
            .expect("Failed to grant lease")
    }

    pub fn switch_branch(&mut self, repo: &str, new_branch: &str) -> Result<Lease, String> {
        if self.is_branch_blocked(new_branch) {
            return Err(format!(
                "Cannot switch lease: branch '{}' is a protected branch",
                new_branch
            ));
        }

        if let Some(lease) = self.leases.get_mut(repo) {
            if lease.is_expired() {
                return Err(format!("Lease for repository '{}' has expired", repo));
            }
            lease.branch = new_branch.to_string();
            lease.last_used_at_secs = current_epoch_secs();
            let updated = lease.clone();
            self.save_to_disk();
            Ok(updated)
        } else {
            Err(format!("No active lease found for repository '{}'", repo))
        }
    }

    pub fn revoke_lease(&mut self, repo: &str) -> bool {
        let removed = self.leases.remove(repo).is_some();
        if removed {
            self.save_to_disk();
        }
        removed
    }

    pub fn revoke_all(&mut self) -> usize {
        let count = self.leases.len();
        self.leases.clear();
        self.save_to_disk();
        count
    }

    pub fn get_status(&self, repo: &str) -> (bool, Option<String>, Option<String>, Option<u64>) {
        if let Some(lease) = self.get_active_lease(repo) {
            let remaining = lease
                .time_remaining_secs()
                .unwrap_or(u64::MAX); // Indefinite identity leases report max remaining
            (
                true,
                Some(lease.id.clone()),
                Some(lease.branch.clone()),
                Some(remaining),
            )
        } else {
            (false, None, None, None)
        }
    }

    pub fn list_leases(&self) -> Vec<LeaseInfo> {
        let mut list = Vec::new();
        for lease in self.leases.values() {
            if !lease.is_expired() {
                list.push(LeaseInfo {
                    lease_id: lease.id.clone(),
                    repo: lease.repo.clone(),
                    branch: lease.branch.clone(),
                    mode: format!("{:?}", lease.mode).to_lowercase(),
                    granted_at_epoch: lease.granted_at_secs,
                    last_used_epoch: lease.last_used_at_secs,
                    commit_count: lease.commit_count,
                    expires_in_secs: lease.time_remaining_secs(),
                });
            }
        }
        list.sort_by(|a, b| b.last_used_epoch.cmp(&a.last_used_epoch));
        list
    }

    pub fn issue_commit_token(&mut self, repo: &str, branch: &str) -> Result<String, String> {
        // 1. Verify active lease
        let lease = self
            .leases
            .get_mut(repo)
            .ok_or_else(|| format!("No lease found for repository '{}'", repo))?;

        if lease.is_expired() {
            return Err(format!("Lease for repository '{}' has expired", repo));
        }

        // Branch check: if scope is Branch, branch must match
        if lease.scope == LeaseScope::Branch && lease.branch != branch {
            return Err(format!(
                "Lease was granted for branch '{}', not '{}'",
                lease.branch, branch
            ));
        }

        // 2. Rate limiter check (sliding 60s window)
        let now = Instant::now();
        let timestamps = self.commit_timestamps.entry(repo.to_string()).or_default();
        timestamps.retain(|&t| now.duration_since(t) < Duration::from_secs(60));

        if timestamps.len() as u32 >= self.policy.max_commits_per_minute {
            return Err(format!(
                "Rate limit exceeded: maximum {} commits per minute allowed",
                self.policy.max_commits_per_minute
            ));
        }

        timestamps.push(now);

        // 3. Update lease statistics
        lease.commit_count += 1;
        lease.last_used_at_secs = current_epoch_secs();
        self.save_to_disk();

        // 4. Issue single-use event token
        Ok(format!("ev_{}", Uuid::new_v4()))
    }
}
