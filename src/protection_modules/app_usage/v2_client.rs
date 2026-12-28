//! protection_modules/app_usage/v2_client.rs
//!
//! HTTP client for `POST /api/agent/v2/app-usage/{agentId}`.
//! Kept separate from legacy `communication.rs`.

use std::time::Duration;
use chrono::Utc;
use reqwest::Client;
use serde::Deserialize;

use crate::core::file_logger::FileLogger;
use crate::protection_modules::app_usage::v2_queue::EncryptedAppUsageQueue;
use crate::protection_modules::app_usage::v2_tracker::fmt_utc_z;

#[derive(Debug, Deserialize)]
pub struct V2ApiResponse {
    pub success: bool,
    pub data: Option<V2AckData>,
}

#[derive(Debug, Deserialize, Default)]
pub struct V2AckData {
    #[serde(default)]
    pub accepted: Vec<AcceptedSession>,
    #[serde(default)]
    pub accepted_minutes: Vec<AcceptedMinute>,
    #[serde(default)]
    pub rejected: Vec<RejectedSession>,
}

#[derive(Debug, Deserialize)]
pub struct AcceptedSession {
    pub session_id: String,
    pub version: u32,
}

#[derive(Debug, Deserialize)]
pub struct AcceptedMinute {
    pub minute: String,
    pub user: String,
}

#[derive(Debug, Deserialize)]
pub struct RejectedSession {
    pub session_id: String,
    pub reason: String,
}

pub struct AppUsageV2Client {
    base_url: String,
    client: Client,
}

impl AppUsageV2Client {
    pub fn new(base_url: &str) -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(15))
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap_or_default();
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client,
        }
    }

    /// Flush up to 500 sessions and 500 minutes to `POST /api/agent/v2/app-usage/{agentId}`.
    /// Deletes only accepted records; logs and drops rejected ones.
    pub async fn flush_once(
        &self,
        agent_id: u64,
        token: &str,
        queue: &EncryptedAppUsageQueue,
    ) -> Result<bool, String> {
        if agent_id == 0 || token.trim().is_empty() || self.base_url.is_empty() {
            return Ok(false);
        }

        let (sessions, minutes) = queue.peek_batch()?;
        if sessions.is_empty() && minutes.is_empty() {
            return Ok(false);
        }

        let payload = serde_json::json!({
            "platform": "macOS",
            "sent_at": fmt_utc_z(Utc::now()),
            "sessions": sessions,
            "minutes": minutes,
        });

        let url = format!("{}/api/agent/v2/app-usage/{}", self.base_url, agent_id);
        let resp = self
            .client
            .post(&url)
            .header("Authorization", format!("Bearer {}", token.trim_start_matches("Bearer ")))
            .json(&payload)
            .send()
            .await
            .map_err(|e| format!("v2 HTTP error: {}", e))?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();

        if !status.is_success() {
            return Err(format!("v2 HTTP {}: {}", status, body));
        }

        let parsed: V2ApiResponse = serde_json::from_str(&body)
            .map_err(|e| format!("v2 response parse error: {} (body={})", e, body))?;

        if !parsed.success {
            return Err(format!("v2 response success=false: {}", body));
        }

        let data = parsed.data.unwrap_or_default();
        let acc_s: Vec<(String, u32)> = data
            .accepted
            .into_iter()
            .map(|a| (a.session_id, a.version))
            .collect();
        let acc_m: Vec<(String, String)> = data
            .accepted_minutes
            .into_iter()
            .map(|m| (m.minute, m.user))
            .collect();
        let rej_s: Vec<(String, String)> = data
            .rejected
            .into_iter()
            .map(|r| (r.session_id, r.reason))
            .collect();

        let (deleted, dropped) = queue.apply_server_ack(&acc_s, &acc_m, &rej_s)?;
        FileLogger::info(&format!(
            "[AppUsageV2Client] Synced batch: accepted_deleted={}, rejected_dropped={}",
            deleted, dropped
        ));
        Ok(true)
    }
}
