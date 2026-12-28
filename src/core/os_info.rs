//! core/os_info.rs
//!
//! Scans the host OS (name, version, build, architecture, hostname) and reports it
//! to `POST /api/agent/system-info/{agentId}` so the backend & UI can display exact OS info.

use std::process::Command;
use std::time::Duration;
use reqwest::Client;
use serde::{Deserialize, Serialize};

use crate::core::file_logger::FileLogger;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OsInfoPayload {
    pub agent_id: u64,
    pub os: String,           // Normalized key for UI badges: "macOS" | "Windows" | "Linux"
    pub os_name: String,      // e.g. "macOS"
    pub os_version: String,   // e.g. "15.2"
    pub os_build: String,     // e.g. "24C101"
    pub arch: String,         // e.g. "arm64" | "x86_64"
    pub hostname: String,
    pub agent_version: String,
}

/// Scan the current machine's OS details.
pub fn scan_os_info(agent_id: u64) -> OsInfoPayload {
    let hostname = whoami::devicename();
    let arch = std::env::consts::ARCH.to_string();

    #[cfg(target_os = "macos")]
    {
        let os_name = run_cmd("sw_vers", &["-productName"]).unwrap_or_else(|| "macOS".to_string());
        let os_version = run_cmd("sw_vers", &["-productVersion"]).unwrap_or_else(|| "unknown".to_string());
        let os_build = run_cmd("sw_vers", &["-buildVersion"]).unwrap_or_else(|| "unknown".to_string());
        let hw_arch = run_cmd("uname", &["-m"]).unwrap_or(arch);

        OsInfoPayload {
            agent_id,
            os: "macOS".to_string(),
            os_name,
            os_version,
            os_build,
            arch: hw_arch,
            hostname,
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        OsInfoPayload {
            agent_id,
            os: std::env::consts::OS.to_string(),
            os_name: std::env::consts::OS.to_string(),
            os_version: "unknown".to_string(),
            os_build: "unknown".to_string(),
            arch,
            hostname,
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

/// Best-effort report of scanned OS info to `POST /api/agent/system-info/{agentId}`.
pub async fn report_os_info(base_url: &str, agent_id: u64, token: &str) {
    if base_url.trim().is_empty() || agent_id == 0 || token.trim().is_empty() {
        return;
    }

    let payload = scan_os_info(agent_id);
    let url = format!("{}/api/agent/system-info/{}", base_url.trim_end_matches('/'), agent_id);

    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap_or_default();

    match client
        .post(&url)
        .header("Authorization", format!("Bearer {}", token.trim_start_matches("Bearer ")))
        .json(&payload)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            FileLogger::info(&format!(
                "[OSInfo] Reported OS: {} {} ({}) to {}",
                payload.os_name, payload.os_version, payload.arch, url
            ));
        }
        Ok(resp) => {
            FileLogger::debug(&format!(
                "[OSInfo] Backend returned HTTP {} for {} (endpoint may not be added yet)",
                resp.status(),
                url
            ));
        }
        Err(e) => {
            FileLogger::debug(&format!("[OSInfo] Could not report OS info: {}", e));
        }
    }
}

#[cfg(target_os = "macos")]
fn run_cmd(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin).args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
fn run_cmd(_bin: &str, _args: &[&str]) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_os_info_populates_fields() {
        let info = scan_os_info(73);
        assert_eq!(info.agent_id, 73);
        assert!(!info.os.is_empty());
        assert!(!info.arch.is_empty());
        assert!(!info.hostname.is_empty());
    }
}
