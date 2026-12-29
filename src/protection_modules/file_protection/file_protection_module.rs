//! protection_modules/file_protection/file_protection_module.rs
//!
//! macOS Granular File Protection (Mirrors Linux FileProtectionModule structure)
//!
//! - Fetches `/api/agent/file-policies?agentId={agentId}` and merges `POLICY_FILE_PROTECTION` rules.
//! - Enforces granular operations on macOS using `chflags` (uchg/schg) & POSIX `chmod`:
//!   * READ BLOCK: chmod -R 000 <path> (blocks read, open, copy, preview, delete)
//!   * WRITE BLOCK / READONLY: chmod -R a-w <path> (read allowed, write/save blocked)
//!   * DELETE / RENAME / CREATE BLOCK: chflags -R uchg,schg <path> (immutable; read allowed)
//! - Watches protected paths with `notify` (FSEvents on macOS) and posts `FileEventRequest`
//!   batches to `POST /api/agent/file-events`.

use std::any::Any;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use log::{info, warn};

use crate::core::communication::{FileEventDTO, FileEventRequest, ServerCommunicator};
use crate::policy::policy_constants::*;
use crate::policy::policy_engine::PolicyEngine;
use crate::protection_modules::ProtectionModule;

const PROTECTED_PATHS_STATE_FILE: &str = "/Library/Application Support/DLPAgent/protected_files.json";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OperationPolicy {
    pub read_blocked: bool,
    pub write_blocked: bool,
    pub delete_blocked: bool,
    pub rename_blocked: bool,
    pub create_blocked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GranularRule {
    pub path: String,
    #[serde(rename = "blockRead", default)]
    pub block_read: bool,
    #[serde(rename = "blockWrite", default)]
    pub block_write: bool,
    #[serde(rename = "blockDelete", default)]
    pub block_delete: bool,
    #[serde(rename = "blockRename", default)]
    pub block_rename: bool,
    #[serde(rename = "blockCreate", default)]
    pub block_create: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FilePolicyData {
    #[serde(rename = "rules", default)]
    pub rules: Vec<GranularRule>,
    #[serde(rename = "blockedExtensions", default)]
    pub blocked_extensions: Vec<String>,
    #[serde(rename = "globalReadOnly", default)]
    pub global_read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOpType {
    ReadOpen,
    WriteModify,
    DeleteUnlink,
    Rename,
    CreateNew,
}

pub struct FileProtectionModule {
    current_policy: Arc<RwLock<FilePolicyData>>,
    active_paths: HashMap<String, OperationPolicy>,
    watcher: Option<RecommendedWatcher>,
    watched_set: HashSet<String>,
    event_tx: mpsc::UnboundedSender<FileEventDTO>,
    event_rx: mpsc::UnboundedReceiver<FileEventDTO>,
    last_policy_fetch: u64,
}

impl FileProtectionModule {
    pub fn new() -> Self {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        FileProtectionModule {
            current_policy: Arc::new(RwLock::new(FilePolicyData::default())),
            active_paths: HashMap::new(),
            watcher: None,
            watched_set: HashSet::new(),
            event_tx,
            event_rx,
            last_policy_fetch: 0,
        }
    }

    pub fn unlock_all_protected_files() {
        if let Ok(raw) = std::fs::read_to_string(PROTECTED_PATHS_STATE_FILE) {
            if let Ok(paths) = serde_json::from_str::<HashSet<String>>(&raw) {
                for p in &paths {
                    release_macos_protection(p);
                }
            }
        }
    }

    fn save_protected_paths(paths: &HashSet<String>) {
        let p = Path::new(PROTECTED_PATHS_STATE_FILE);
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string(paths) {
            let _ = std::fs::write(p, json);
        }
    }

    async fn execute_monitoring(
        &mut self,
        policy_engine: &PolicyEngine,
        communicator: &ServerCommunicator,
        agent_id: u64,
        token: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let is_active = policy_engine.is_policy_active(FILE_PROTECTION_ENABLED);

        if !is_active {
            if !self.active_paths.is_empty() {
                info!("[FileProtection] Policy deactivated. Releasing macOS file locks...");
                for path in self.active_paths.keys() {
                    release_macos_protection(path);
                }
                self.active_paths.clear();
                self.watched_set.clear();
                self.watcher = None;
                Self::save_protected_paths(&HashSet::new());
            }
            return Ok(());
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Sync granular policies from `/api/agent/file-policies` every 15s + local POLICY_FILE_PROTECTION
        if now.saturating_sub(self.last_policy_fetch) >= 15 {
            self.last_policy_fetch = now;
            let mut desired: HashMap<String, OperationPolicy> = HashMap::new();

            // 1. Merge POLICY_FILE_PROTECTION JSON rules
            let json_policy: FilePolicyData = policy_engine.get_policy_json_data(FILE_PROTECTION_ENABLED);
            for r in &json_policy.rules {
                let p = r.path.trim().to_string();
                if p.is_empty() {
                    continue;
                }
                let entry = desired.entry(p).or_default();
                entry.read_blocked |= r.block_read;
                entry.write_blocked |= r.block_write;
                entry.delete_blocked |= r.block_delete;
                entry.rename_blocked |= r.block_rename;
                entry.create_blocked |= r.block_create;
            }
            *self.current_policy.write() = json_policy;

            // 2. Merge `/api/agent/file-policies` map (exact same keys as Linux)
            if let Ok(api_map) = communicator.get_file_policies(agent_id, token).await {
                merge_file_policy_map(&api_map, &mut desired);
            }

            // Release paths no longer protected
            let old_paths: Vec<String> = self.active_paths.keys().cloned().collect();
            for old_p in old_paths {
                if !desired.contains_key(&old_p) {
                    release_macos_protection(&old_p);
                    self.active_paths.remove(&old_p);
                }
            }

            // Apply macOS protection flags for new/updated paths
            for (path, op_pol) in &desired {
                if self.active_paths.get(path) != Some(op_pol) {
                    apply_macos_protection(path, op_pol);
                    self.active_paths.insert(path.clone(), op_pol.clone());
                }
            }

            let saved_set: HashSet<String> = desired.keys().cloned().collect();
            Self::save_protected_paths(&saved_set);
            self.sync_fsevents_watcher(&saved_set);
        }

        // Flush any queued FSEvents file events to `POST /api/agent/file-events`
        let mut batch = Vec::new();
        while let Ok(ev) = self.event_rx.try_recv() {
            batch.push(ev);
            if batch.len() >= 100 {
                break;
            }
        }
        if !batch.is_empty() {
            let req = FileEventRequest {
                agent_id,
                events: batch,
            };
            let _ = communicator.send_file_events(&req, token).await;
        }

        Ok(())
    }

    fn sync_fsevents_watcher(&mut self, paths: &HashSet<String>) {
        if paths == &self.watched_set && self.watcher.is_some() {
            return;
        }

        let tx = self.event_tx.clone();
        let active_snapshot = self.active_paths.clone();
        let watcher_res = notify::recommended_watcher(move |res: notify::Result<Event>| {
            if let Ok(ev) = res {
                let op = match ev.kind {
                    EventKind::Create(_) => "CREATE",
                    EventKind::Modify(_) => "WRITE",
                    EventKind::Remove(_) => "DELETE",
                    EventKind::Access(_) => "READ",
                    _ => "OTHER",
                };
                for p in &ev.paths {
                    let path_str = p.to_string_lossy().to_string();
                    let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_string();
                    let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
                    let blocked = is_op_blocked(&active_snapshot, &path_str, op);
                    let _ = tx.send(FileEventDTO {
                        operation: op.to_string(),
                        file_path: path_str,
                        file_extension: ext,
                        file_size: size,
                        process_name: "macOS-FS".to_string(),
                        process_id: std::process::id(),
                        user_id: whoami::username(),
                        timestamp: Some(chrono::Utc::now().to_rfc3339()),
                        blocked,
                        reason: if blocked {
                            Some(format!("Protected by macOS DLP File Policy ({})", op))
                        } else {
                            None
                        },
                    });
                }
            }
        });

        if let Ok(mut w) = watcher_res {
            for p in paths {
                if Path::new(p).exists() {
                    let _ = w.watch(Path::new(p), RecursiveMode::Recursive);
                }
            }
            self.watcher = Some(w);
            self.watched_set = paths.clone();
        }
    }

    pub fn evaluate_operation(&self, target_path: &str, op: FileOpType) -> bool {
        let policy = self.current_policy.read();
        let p = Path::new(target_path);

        if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            let dotted_ext = format!(".{}", ext.to_lowercase());
            if policy.blocked_extensions.contains(&dotted_ext) {
                return false;
            }
        }

        if policy.global_read_only && op != FileOpType::ReadOpen {
            return false;
        }

        for rule in &policy.rules {
            let rule_path = Path::new(&rule.path);
            if p == rule_path || p.starts_with(rule_path) {
                if rule.block_read {
                    return false;
                }
                match op {
                    FileOpType::ReadOpen => return true,
                    FileOpType::WriteModify => if rule.block_write { return false; },
                    FileOpType::DeleteUnlink => if rule.block_delete { return false; },
                    FileOpType::Rename => if rule.block_rename { return false; },
                    FileOpType::CreateNew => if rule.block_create { return false; },
                }
            }
        }
        true
    }
}

pub fn merge_file_policy_map(
    api_map: &HashMap<String, Vec<String>>,
    desired: &mut HashMap<String, OperationPolicy>,
) {
    let mut apply_keys = |keys: &[&str], setter: fn(&mut OperationPolicy)| {
        for k in keys {
            if let Some(paths) = api_map.get(*k) {
                for raw in paths {
                    let p = raw.trim().to_string();
                    if !p.is_empty() {
                        setter(desired.entry(p).or_default());
                    }
                }
            }
        }
    };

    apply_keys(&["block_read", "block_paths_read"], |o| o.read_blocked = true);
    apply_keys(&["block_write", "block_paths_write", "readonly_paths"], |o| o.write_blocked = true);
    apply_keys(&["block_delete", "block_paths_delete"], |o| o.delete_blocked = true);
    apply_keys(&["block_create", "block_paths_create"], |o| o.create_blocked = true);
    apply_keys(&["block_rename", "block_paths_rename"], |o| o.rename_blocked = true);
}

fn is_op_blocked(active: &HashMap<String, OperationPolicy>, path: &str, op: &str) -> bool {
    let p = Path::new(path);
    for (rule_path, pol) in active {
        let rp = Path::new(rule_path);
        if p == rp || p.starts_with(rp) {
            if pol.read_blocked {
                return true;
            }
            return match op {
                "WRITE" => pol.write_blocked,
                "DELETE" => pol.delete_blocked,
                "CREATE" => pol.create_blocked,
                _ => false,
            };
        }
    }
    false
}

fn apply_macos_protection(path: &str, pol: &OperationPolicy) {
    if !Path::new(path).exists() {
        warn!("[FileProtection] Target path does not exist: {}", path);
        return;
    }

    // Clear previous DLP ACLs/flags first so individual operations compose cleanly
    release_macos_protection(path);

    if pol.read_blocked {
        let _ = Command::new("chmod").args(["-R", "000", path]).output();
        let _ = Command::new("chflags").args(["-R", "uchg,schg", path]).output();
        info!("[FileProtection] 🔒 Applied READ-ALL BLOCK (chmod 000 + chflags uchg,schg): {}", path);
        return;
    }

    // Granular macOS APFS/HFS+ ACLs (`chmod +a`) allow independent single-operation blocking:
    // 1. WRITE only: denies write/append while keeping read, delete, create working.
    if pol.write_blocked {
        let _ = Command::new("chmod")
            .args(["-R", "+a", "everyone deny write,append", path])
            .output();
        info!("[FileProtection] 🔒 Applied WRITE-BLOCK (ACL deny write,append): {}", path);
    }

    // 2. CREATE only (folder): denies creating new files/subfolders while existing files stay readable & writable.
    if pol.create_blocked {
        let _ = Command::new("chmod")
            .args(["+a", "everyone deny add_file,add_subdirectory", path])
            .output();
        info!("[FileProtection] 🔒 Applied CREATE-BLOCK on folder (ACL deny add_file,add_subdirectory): {}", path);
    }

    // 3. DELETE / RENAME: denies delete/delete_child while keeping read & write (editing existing files) working.
    if pol.delete_blocked || pol.rename_blocked {
        let _ = Command::new("chmod")
            .args(["-R", "+a", "everyone deny delete,delete_child", path])
            .output();
        info!("[FileProtection] 🔒 Applied DELETE/RENAME-BLOCK (ACL deny delete,delete_child): {}", path);
    }
}

fn release_macos_protection(path: &str) {
    if !Path::new(path).exists() {
        return;
    }
    let _ = Command::new("chflags").args(["-R", "nouchg,noschg", path]).output();
    let _ = Command::new("chmod").args(["-R", "-N", path]).output();
    let _ = Command::new("chmod").args(["-R", "u+rwX,go+rX", path]).output();
    info!("[FileProtection] 🔓 Released protection ACLs & flags on: {}", path);
}

#[async_trait::async_trait]
impl ProtectionModule for FileProtectionModule {
    async fn execute(
        &mut self,
        policy_engine: &PolicyEngine,
        communicator: &ServerCommunicator,
        agent_id: u64,
        token: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        self.execute_monitoring(policy_engine, communicator, agent_id, token).await
    }

    fn get_name(&self) -> &str { "FileProtection" }
    fn as_any(&mut self) -> &mut dyn Any { self }
    fn as_any_mut(&mut self) -> &mut dyn Any { self }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_backend_file_policy_map_keys() {
        let mut api_map = HashMap::new();
        api_map.insert("block_read".into(), vec!["/Users/test/secret".into()]);
        api_map.insert("readonly_paths".into(), vec!["/Users/test/docs".into()]);
        api_map.insert("block_delete".into(), vec!["/Users/test/docs".into()]);

        let mut desired = HashMap::new();
        merge_file_policy_map(&api_map, &mut desired);

        assert!(desired["/Users/test/secret"].read_blocked);
        assert!(desired["/Users/test/docs"].write_blocked);
        assert!(desired["/Users/test/docs"].delete_blocked);
    }
}
