//! core/native_messaging.rs
//!
//! Chrome / Edge / Brave / Safari Native Messaging Host (`com.dlp.agent`).
//! Speaks standard 4-byte little-endian length-prefixed JSON over stdin/stdout.
//!
//! Responsibilities:
//! 1. Serves `get_policy` requests from `/Library/Application Support/DLPAgent/web_policy_cache.json`.
//! 2. Receives `web_event` telemetry (`BROWSE`, `BLOCKED_ACCESS`, `UPLOAD`, `DOWNLOAD`)
//!    and posts to `POST /api/agent/web-history-detailed` (and `/api/agent/alerts` if blocked).

use std::io::{self, Read, Write};
use serde::{Deserialize, Serialize};

use crate::core::communication::ServerCommunicator;
use crate::core::credential_store::CredentialStore;
use crate::core::file_logger::FileLogger;

pub const WEB_POLICY_CACHE_PATH: &str = "/Library/Application Support/DLPAgent/web_policy_cache.json";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CachedWebPolicy {
    pub blocked_domains: Vec<String>,
    pub partial_access_domains: Vec<String>,
    pub monitor_enabled: bool,
}

pub fn run_native_messaging_host() {
    FileLogger::info("[NativeHost] Started Native Messaging Host loop");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("Failed to build NativeHost runtime");

    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();

    loop {
        let mut len_buf = [0u8; 4];
        if stdin.read_exact(&mut len_buf).is_err() {
            break; // Browser closed pipe
        }
        let msg_len = u32::from_le_bytes(len_buf) as usize;
        if msg_len == 0 || msg_len > 1024 * 1024 {
            break;
        }

        let mut msg_buf = vec![0u8; msg_len];
        if stdin.read_exact(&mut msg_buf).is_err() {
            break;
        }

        let Ok(msg) = serde_json::from_slice::<serde_json::Value>(&msg_buf) else {
            continue;
        };

        let msg_type = msg.get("type").and_then(|v| v.as_str()).unwrap_or("");
        match msg_type {
            "get_policy" => {
                let policy = load_cached_web_policy();
                let reply = serde_json::json!({
                    "type": "policy_snapshot",
                    "blockedDomains": policy.blocked_domains,
                    "partialAccessDomains": policy.partial_access_domains,
                    "monitorEnabled": policy.monitor_enabled,
                });
                let _ = write_native_message(&mut stdout, &reply);
            }
            "web_event" => {
                if let Ok(creds) = CredentialStore::load() {
                    let token = creds.token.unwrap_or_default();
                    let comm = ServerCommunicator::new(creds.server_url);
                    let agent_id = creds.agent_id;

                    let url = msg.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let browser = msg.get("browser").and_then(|v| v.as_str()).unwrap_or("Browser").to_string();
                    let action = msg.get("action").and_then(|v| v.as_str()).unwrap_or("BROWSE").to_string();
                    let blocked = msg.get("blocked").and_then(|v| v.as_bool()).unwrap_or(false);
                    let file_info = msg.get("fileInfo").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let timestamp = msg
                        .get("timestamp")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| chrono::Utc::now().to_rfc3339());

                    let payload = serde_json::json!({
                        "agentId": agent_id,
                        "url": url,
                        "browser": browser,
                        "timestamp": timestamp,
                        "action": action,
                        "blocked": blocked,
                        "fileInfo": file_info,
                    });

                    rt.block_on(async {
                        let _ = comm.send_web_history_detailed(&token, &payload).await;
                        if blocked {
                            let alert = serde_json::json!({
                                "agentId": agent_id,
                                "alertType": format!("WEB_{}", action),
                                "description": format!("{} blocked {} on {} ({})", browser, action, url, file_info),
                                "severity": "HIGH",
                                "actionTaken": "BLOCKED",
                                "platform": "macOS",
                            });
                            let _ = comm.send_alert(agent_id, &token, &alert).await;
                        }
                    });
                }
            }
            _ => {}
        }
    }

    FileLogger::info("[NativeHost] Browser disconnected cleanly");
}

pub fn save_cached_web_policy(policy: &CachedWebPolicy) {
    if let Some(parent) = std::path::Path::new(WEB_POLICY_CACHE_PATH).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string(policy) {
        let _ = std::fs::write(WEB_POLICY_CACHE_PATH, json);
    }
}

pub fn load_cached_web_policy() -> CachedWebPolicy {
    std::fs::read_to_string(WEB_POLICY_CACHE_PATH)
        .ok()
        .and_then(|raw| serde_json::from_str::<CachedWebPolicy>(&raw).ok())
        .unwrap_or_default()
}

fn write_native_message<W: Write>(writer: &mut W, value: &serde_json::Value) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    let len_bytes = (bytes.len() as u32).to_le_bytes();
    writer.write_all(&len_bytes)?;
    writer.write_all(&bytes)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_messaging_4byte_le_framing_roundtrip() {
        let mut buf = Vec::new();
        let msg = serde_json::json!({"type": "policy_snapshot", "monitorEnabled": true});
        write_native_message(&mut buf, &msg).unwrap();

        let len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        assert_eq!(len, buf.len() - 4);
        let decoded: serde_json::Value = serde_json::from_slice(&buf[4..]).unwrap();
        assert_eq!(decoded["type"], "policy_snapshot");
        assert_eq!(decoded["monitorEnabled"], true);
    }
}
