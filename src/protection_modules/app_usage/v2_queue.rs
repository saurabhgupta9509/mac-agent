//! protection_modules/app_usage/v2_queue.rs
//!
//! Encrypted local queue for App Usage v2 sessions and per-minute input activity.
//!
//! - Queue path: ~/Library/Application Support/DLPAgent/app_usage_v2.queue.enc
//! - Encryption: AES-256-GCM using `ring` with Keychain-stored 256-bit key.
//! - Deduplication: Keeps ONLY the latest `version` of each `session_id` and deduplicates
//!   minute records by `(minute, user)`.
//! - Offline retention: Survives 7 days offline (max age 7 days, max 20,000 records, 16 MB).
//! - ACK/Reject: Deletes queued sessions only when `(session_id, version)` is accepted or
//!   explicitly rejected (logged and dropped); never deletes a newer in-flight version.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use base64::engine::general_purpose::STANDARD as B64;
#[cfg(target_os = "macos")]
use base64::Engine as _;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::core::file_logger::FileLogger;

const KEYCHAIN_ACCOUNT: &str = "app_usage_v2_queue_key";
pub const MAX_BATCH_PER_REQUEST: usize = 500;
const MAX_QUEUE_RECORDS: usize = 20_000;
const MAX_QUEUE_BYTES: usize = 16 * 1024 * 1024; // 16 MB
const MAX_RECORD_AGE_SECS: u64 = 7 * 24 * 3600;  // 7 days

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedRecord {
    pub id: String,            // session_id for SESSION; "{minute}|{user}" for MINUTE_ACTIVITY
    pub version: u32,          // session version (0 for minutes)
    pub enqueued_at_epoch: u64,
    pub payload_type: String,  // "SESSION" | "MINUTE_ACTIVITY"
    pub payload: serde_json::Value,
}

pub struct EncryptedAppUsageQueue {
    queue_path: PathBuf,
    key_bytes: [u8; 32],
    max_records: usize,
    max_bytes: usize,
    max_age_secs: u64,
}

impl EncryptedAppUsageQueue {
    pub fn open_default() -> Result<Self, String> {
        let path = default_user_queue_path();
        let key_bytes = load_or_create_keychain_key()?;
        Self::open_with_key(path, key_bytes)
    }

    pub fn open_with_key(queue_path: PathBuf, key_bytes: [u8; 32]) -> Result<Self, String> {
        if let Some(parent) = queue_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create queue dir {}: {}", parent.display(), e))?;
        }
        Ok(Self {
            queue_path,
            key_bytes,
            max_records: MAX_QUEUE_RECORDS,
            max_bytes: MAX_QUEUE_BYTES,
            max_age_secs: MAX_RECORD_AGE_SECS,
        })
    }

    pub fn with_limits(mut self, max_records: usize, max_bytes: usize, max_age_secs: u64) -> Self {
        self.max_records = max_records;
        self.max_bytes = max_bytes;
        self.max_age_secs = max_age_secs;
        self
    }

    pub fn path(&self) -> &Path {
        &self.queue_path
    }

    /// Upsert a session keeping ONLY the latest version for `session_id`.
    pub fn enqueue_session(
        &self,
        session_id: &str,
        version: u32,
        payload: serde_json::Value,
    ) -> Result<(), String> {
        self.enqueue_session_at(session_id, version, payload, now_epoch_secs())
    }

    pub fn enqueue_session_at(
        &self,
        session_id: &str,
        version: u32,
        payload: serde_json::Value,
        now_epoch: u64,
    ) -> Result<(), String> {
        let mut records = self.load_records_at(now_epoch).unwrap_or_default();

        if let Some(existing) = records
            .iter_mut()
            .find(|r| r.payload_type == "SESSION" && r.id == session_id)
        {
            if version >= existing.version {
                existing.version = version;
                existing.enqueued_at_epoch = now_epoch;
                existing.payload = payload;
            }
        } else {
            records.push(QueuedRecord {
                id: session_id.to_string(),
                version,
                enqueued_at_epoch: now_epoch,
                payload_type: "SESSION".to_string(),
                payload,
            });
        }

        self.prune(&mut records, now_epoch);
        self.save_records(&records)
    }

    /// Upsert a per-minute activity record deduplicated by `(minute, user)`.
    pub fn enqueue_minute(
        &self,
        minute: &str,
        user: &str,
        had_input: bool,
        payload: serde_json::Value,
    ) -> Result<(), String> {
        self.enqueue_minute_at(minute, user, had_input, payload, now_epoch_secs())
    }

    pub fn enqueue_minute_at(
        &self,
        minute: &str,
        user: &str,
        had_input: bool,
        mut payload: serde_json::Value,
        now_epoch: u64,
    ) -> Result<(), String> {
        let mut records = self.load_records_at(now_epoch).unwrap_or_default();
        let key = format!("{}|{}", minute, user);

        if let Some(existing) = records
            .iter_mut()
            .find(|r| r.payload_type == "MINUTE_ACTIVITY" && r.id == key)
        {
            let prev_input = existing.payload.get("had_input").and_then(|v| v.as_bool()).unwrap_or(false);
            let combined = prev_input || had_input;
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("had_input".to_string(), serde_json::Value::Bool(combined));
            }
            existing.enqueued_at_epoch = now_epoch;
            existing.payload = payload;
        } else {
            records.push(QueuedRecord {
                id: key,
                version: 0,
                enqueued_at_epoch: now_epoch,
                payload_type: "MINUTE_ACTIVITY".to_string(),
                payload,
            });
        }

        self.prune(&mut records, now_epoch);
        self.save_records(&records)
    }

    pub fn load_records(&self) -> Result<Vec<QueuedRecord>, String> {
        self.load_records_at(now_epoch_secs())
    }

    pub fn load_records_at(&self, now_epoch: u64) -> Result<Vec<QueuedRecord>, String> {
        if !self.queue_path.exists() {
            return Ok(Vec::new());
        }

        let raw = fs::read(&self.queue_path)
            .map_err(|e| format!("Queue read error: {}", e))?;
        if raw.is_empty() {
            return Ok(Vec::new());
        }

        let plaintext = self.decrypt(&raw)?;
        let mut records: Vec<QueuedRecord> = serde_json::from_slice(&plaintext)
            .map_err(|e| format!("Queue JSON decode error: {}", e))?;

        let before = records.len();
        self.prune(&mut records, now_epoch);
        if records.len() != before {
            let _ = self.save_records(&records);
        }

        Ok(records)
    }

    /// Return up to 500 sessions and 500 minutes for the next v2 API batch.
    pub fn peek_batch(&self) -> Result<(Vec<serde_json::Value>, Vec<serde_json::Value>), String> {
        let records = self.load_records()?;
        let mut sessions = Vec::new();
        let mut minutes = Vec::new();

        for r in records {
            if r.payload_type == "SESSION" && sessions.len() < MAX_BATCH_PER_REQUEST {
                sessions.push(r.payload);
            } else if r.payload_type == "MINUTE_ACTIVITY" && minutes.len() < MAX_BATCH_PER_REQUEST {
                minutes.push(r.payload);
            }
            if sessions.len() >= MAX_BATCH_PER_REQUEST && minutes.len() >= MAX_BATCH_PER_REQUEST {
                break;
            }
        }
        Ok((sessions, minutes))
    }

    /// Delete ONLY accepted `(session_id, version)` and `(minute, user)` records,
    /// and log + drop explicitly rejected sessions. Never deletes newer versions.
    pub fn apply_server_ack(
        &self,
        accepted_sessions: &[(String, u32)],
        accepted_minutes: &[(String, String)],
        rejected_sessions: &[(String, String)],
    ) -> Result<(usize, usize), String> {
        if accepted_sessions.is_empty() && accepted_minutes.is_empty() && rejected_sessions.is_empty() {
            return Ok((0, 0));
        }

        let mut records = self.load_records()?;
        let mut deleted_accepted = 0usize;
        let mut dropped_rejected = 0usize;

        records.retain(|r| {
            if r.payload_type == "SESSION" {
                if accepted_sessions.iter().any(|(sid, ver)| sid == &r.id && *ver == r.version) {
                    deleted_accepted += 1;
                    return false;
                }
                if let Some((_, reason)) = rejected_sessions.iter().find(|(sid, _)| sid == &r.id) {
                    FileLogger::warn(&format!(
                        "[AppUsageV2Queue] Dropping server-rejected session '{}' (v{}): {}",
                        r.id, r.version, reason
                    ));
                    dropped_rejected += 1;
                    return false;
                }
                true
            } else if r.payload_type == "MINUTE_ACTIVITY" {
                if accepted_minutes
                    .iter()
                    .any(|(m, u)| r.id == format!("{}|{}", m, u))
                {
                    deleted_accepted += 1;
                    return false;
                }
                true
            } else {
                true
            }
        });

        if deleted_accepted > 0 || dropped_rejected > 0 {
            self.save_records(&records)?;
        }
        Ok((deleted_accepted, dropped_rejected))
    }

    pub fn len(&self) -> usize {
        self.load_records().map(|r| r.len()).unwrap_or(0)
    }

    fn prune(&self, records: &mut Vec<QueuedRecord>, now_epoch: u64) {
        // 1. Age limit (7 days)
        records.retain(|r| now_epoch.saturating_sub(r.enqueued_at_epoch) <= self.max_age_secs);

        // 2. Count limit (drop oldest first)
        if records.len() > self.max_records {
            let excess = records.len() - self.max_records;
            records.drain(0..excess);
        }

        // 3. Size limit (drop oldest first)
        while records.len() > 1 {
            if let Ok(bytes) = serde_json::to_vec(records) {
                if bytes.len() <= self.max_bytes {
                    break;
                }
                records.remove(0);
            } else {
                break;
            }
        }
    }

    fn save_records(&self, records: &[QueuedRecord]) -> Result<(), String> {
        let plaintext = serde_json::to_vec(records)
            .map_err(|e| format!("Queue JSON encode error: {}", e))?;
        let ciphertext = self.encrypt(&plaintext)?;

        let tmp_path = self.queue_path.with_extension("tmp");
        fs::write(&tmp_path, &ciphertext)
            .map_err(|e| format!("Queue tmp write error: {}", e))?;
        fs::rename(&tmp_path, &self.queue_path)
            .map_err(|e| format!("Queue rename error: {}", e))?;
        Ok(())
    }

    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let unbound = UnboundKey::new(&AES_256_GCM, &self.key_bytes)
            .map_err(|_| "Invalid AES-256-GCM key".to_string())?;
        let key = LessSafeKey::new(unbound);

        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| "Failed to generate nonce".to_string())?;

        let mut in_out = plaintext.to_vec();
        key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce_bytes), Aad::empty(), &mut in_out)
            .map_err(|_| "AES-GCM seal failed".to_string())?;

        let mut out = Vec::with_capacity(12 + in_out.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&in_out);
        Ok(out)
    }

    fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        if data.len() < 12 + 16 {
            return Err("Corrupt encrypted queue (too short)".to_string());
        }
        let unbound = UnboundKey::new(&AES_256_GCM, &self.key_bytes)
            .map_err(|_| "Invalid AES-256-GCM key".to_string())?;
        let key = LessSafeKey::new(unbound);

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&data[..12]);
        let mut in_out = data[12..].to_vec();

        let plaintext = key
            .open_in_place(Nonce::assume_unique_for_key(nonce_bytes), Aad::empty(), &mut in_out)
            .map_err(|_| "AES-GCM decrypt/auth failed".to_string())?;
        Ok(plaintext.to_vec())
    }
}

pub fn default_user_queue_path() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("DLPAgent")
                .join("app_usage_v2.queue.enc");
        }
    }
    std::env::temp_dir().join("dlpagent_app_usage_v2.queue.enc")
}

fn load_or_create_keychain_key() -> Result<[u8; 32], String> {
    #[cfg(target_os = "macos")]
    {
        use crate::platform::macos::keychain;
        if let Ok(encoded) = keychain::get_credential(KEYCHAIN_ACCOUNT) {
            if let Ok(decoded) = B64.decode(encoded.trim()) {
                if decoded.len() == 32 {
                    let mut k = [0u8; 32];
                    k.copy_from_slice(&decoded);
                    return Ok(k);
                }
            }
        }

        let rng = SystemRandom::new();
        let mut k = [0u8; 32];
        rng.fill(&mut k)
            .map_err(|_| "Failed to generate queue key".to_string())?;
        let encoded = B64.encode(k);
        if let Err(e) = keychain::store_credential(KEYCHAIN_ACCOUNT, &encoded) {
            FileLogger::warn(&format!("[AppUsageV2Queue] Keychain store warning: {}", e));
        }
        return Ok(k);
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = KEYCHAIN_ACCOUNT;
        let _ = &B64;
        FileLogger::debug("[AppUsageV2Queue] Non-macOS host: using ephemeral test key");
        Ok([0x42u8; 32])
    }
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_keeps_only_latest_version_and_handles_ack_reject() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("latest.queue.enc");
        let q = EncryptedAppUsageQueue::open_with_key(path.clone(), [7u8; 32]).unwrap();

        q.enqueue_session("s1", 1, serde_json::json!({"session_id":"s1","version":1,"app_name":"Safari"})).unwrap();
        q.enqueue_session("s1", 2, serde_json::json!({"session_id":"s1","version":2,"app_name":"Safari"})).unwrap();
        q.enqueue_session("s2", 1, serde_json::json!({"session_id":"s2","version":1,"app_name":"Xcode"})).unwrap();
        q.enqueue_minute("2026-12-28T10:00:00Z", "saurabh", true, serde_json::json!({"minute":"2026-12-28T10:00:00Z","user":"saurabh","had_input":true})).unwrap();

        // Raw file must be encrypted
        let raw_bytes = fs::read(&path).unwrap();
        assert!(!String::from_utf8_lossy(&raw_bytes).contains("Safari"));

        // Only 2 sessions (s1 v2, s2 v1) + 1 minute
        let loaded = q.load_records().unwrap();
        assert_eq!(loaded.len(), 3);
        let s1 = loaded.iter().find(|r| r.id == "s1").unwrap();
        assert_eq!(s1.version, 2);

        // ACK s1:v1 (stale!) must NOT delete s1:v2; reject s2 drops s2; ACK minute deletes minute
        let (acc, rej) = q.apply_server_ack(
            &[("s1".into(), 1)],
            &[("2026-12-28T10:00:00Z".into(), "saurabh".into())],
            &[("s2".into(), "invalid_state".into())],
        ).unwrap();
        assert_eq!(acc, 1);
        assert_eq!(rej, 1);

        let rem = q.load_records().unwrap();
        assert_eq!(rem.len(), 1);
        assert_eq!(rem[0].id, "s1");
        assert_eq!(rem[0].version, 2);
    }

    #[test]
    fn queue_survives_3_days_offline_and_caps_batch_at_500() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("3days.queue.enc");
        let q = EncryptedAppUsageQueue::open_with_key(path, [8u8; 32]).unwrap();

        let t_start = 1_800_000_000u64;
        for i in 0..600u64 {
            q.enqueue_session_at(
                &format!("sess-{}", i),
                1,
                serde_json::json!({"session_id": format!("sess-{}", i), "version": 1}),
                t_start + i * 300,
            ).unwrap();
        }
        // Check 3 days later (259,200 seconds)
        let t_3_days_later = t_start + 3 * 24 * 3600;
        let loaded = q.load_records_at(t_3_days_later).unwrap();
        assert_eq!(loaded.len(), 600);

        let (batch_s, _) = q.peek_batch().unwrap();
        assert_eq!(batch_s.len(), 500);
    }
}
