//! protection_modules/app_usage/app_usage_module.rs
//!
//! ╔══════════════════════════════════════════════════════════════════════════════╗
//! ║         macOS App Usage Monitoring (Session-Based Fast Sync)                 ║
//! ║                                                                              ║
//! ║  FAST SYNC & EVENT-BASED UPDATES:                                           ║
//! ║  • On App Switch (Chrome -> Slack): Immediately ends Chrome session,        ║
//! ║    records duration, and flushes to pending batch.                          ║
//! ║  • Sync interval changed from 5 minutes to 30 SECONDS!                      ║
//! ║  • Real-time updates delivered to DLP Dashboard promptly.                   ║
//! ╚══════════════════════════════════════════════════════════════════════════════╝

use std::any::Any;
use std::collections::HashMap;
use std::error::Error;
use std::time::{SystemTime, UNIX_EPOCH};
use log::info;
use serde::{Deserialize, Serialize};

use crate::core::communication::ServerCommunicator;
use crate::policy::policy_engine::PolicyEngine;
use crate::policy::policy_constants::*;
use crate::protection_modules::ProtectionModule;

// Debounced event-driven reporting:
// - App switch must persist for 2s (prevents Cmd+Tab flicker noise)
// - Sends immediately on confirmed app switch / Idle / Locked
// - Sends keepalive every 30s on same app so backend extends wall-clock session without creating duplicates
const SAME_APP_HEARTBEAT_SECS: f64 = 30.0;
const SWITCH_DEBOUNCE_SECS: f64    = 2.0;
const IDLE_THRESHOLD_SECS: f64     = 300.0;
const MIN_APP_TIME_SECS: f64       = 2.0;
const IPC_FILE: &str               = "/Library/Application Support/DLPAgent/current_app.txt";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUsageData {
    pub timestamp: String,
    pub agent_id: u64,
    pub current_app: String,
    pub current_session_duration: f64,
    pub total_apps_tracked: u32,
    pub active_usage_time: f64,
    pub top_apps: Vec<serde_json::Value>,
    pub category_breakdown: HashMap<String, f64>,
    pub platform: String,
}

#[derive(Debug)]
struct AppSession {
    total_time: f64,
    session_count: u32,
}

pub struct AppUsageModule {
    current_app: Option<String>,
    app_start_time: Option<f64>,
    pending_app: Option<String>,
    pending_since: f64,
    app_sessions: HashMap<String, AppSession>,
    last_report_time: f64,
    idle: bool,
}

impl AppUsageModule {
    pub fn new() -> Self {
        AppUsageModule {
            current_app: None,
            app_start_time: None,
            pending_app: None,
            pending_since: 0.0,
            app_sessions: HashMap::new(),
            last_report_time: 0.0,
            idle: false,
        }
    }

    async fn execute_monitoring(
        &mut self,
        policy_engine: &PolicyEngine,
        communicator: &ServerCommunicator,
        agent_id: u64,
        token: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        // When App Usage v2 is enabled, completely disable the legacy daemon osascript tracker
        // so only the LaunchAgent v2 tracker owns App Usage tracking and reporting.
        if crate::protection_modules::app_usage::v2_tracker::is_app_usage_v2_enabled() {
            return Ok(());
        }

        if !policy_engine.is_policy_active(POLICY_APP_USAGE_MONITOR) {
            return Ok(());
        }

        let now = current_time_secs();
        let idle_secs = get_idle_time_secs();
        self.idle = idle_secs > IDLE_THRESHOLD_SECS;

        let raw_app = get_frontmost_app();
        let detected_app = if raw_app.eq_ignore_ascii_case("loginwindow") || raw_app.eq_ignore_ascii_case("ScreenSaverEngine") {
            "Locked".to_string()
        } else if self.idle {
            "Idle".to_string()
        } else if is_transient_system_ui(&raw_app) {
            // Keep tracking the previous real app instead of creating noise for Dock/Spotlight/NotificationCenter
            self.current_app.clone().unwrap_or(raw_app)
        } else {
            raw_app
        };

        if detected_app == "Unknown" {
            return Ok(());
        }

        // Write IPC state for user UI
        let _ = std::fs::create_dir_all("/Library/Application Support/DLPAgent");
        let _ = std::fs::write(IPC_FILE, &detected_app);

        let mut confirmed_switch = false;

        match &self.current_app {
            None => {
                // First observation: start immediately
                self.current_app = Some(detected_app.clone());
                self.app_start_time = Some(now);
                self.pending_app = None;
                confirmed_switch = true;
            }
            Some(curr) if curr == &detected_app => {
                // Same app remains active — clear any transient pending switch
                self.pending_app = None;
            }
            Some(curr) => {
                // Different app detected: debounce for SWITCH_DEBOUNCE_SECS (except Idle/Locked which apply immediately)
                let immediate = detected_app == "Idle" || detected_app == "Locked";
                if immediate {
                    self.commit_app_switch(curr.clone(), detected_app.clone(), now);
                    confirmed_switch = true;
                } else if self.pending_app.as_ref() == Some(&detected_app) {
                    if now - self.pending_since >= SWITCH_DEBOUNCE_SECS {
                        self.commit_app_switch(curr.clone(), detected_app.clone(), self.pending_since);
                        self.pending_app = None;
                        confirmed_switch = true;
                    }
                } else {
                    self.pending_app = Some(detected_app);
                    self.pending_since = now;
                }
            }
        }

        // Send immediately on confirmed switch, or every 30s keepalive for the current active session
        if confirmed_switch || (now - self.last_report_time >= SAME_APP_HEARTBEAT_SECS) {
            self.send_usage_report(communicator, agent_id, token, now).await?;
            self.last_report_time = now;
        }

        Ok(())
    }

    fn commit_app_switch(&mut self, prev_app: String, next_app: String, switch_time: f64) {
        if let Some(start) = self.app_start_time {
            let duration = (switch_time - start).max(0.0);
            if duration >= MIN_APP_TIME_SECS && prev_app != "Idle" && prev_app != "Locked" {
                let entry = self.app_sessions.entry(prev_app.clone()).or_insert(AppSession {
                    total_time: 0.0,
                    session_count: 0,
                });
                entry.total_time += duration;
                entry.session_count += 1;
                info!("[AppUsage] App switched '{}' ({:.1}s) -> '{}'", prev_app, duration, next_app);
            }
        }
        self.current_app = Some(next_app);
        self.app_start_time = Some(switch_time);
    }

    async fn send_usage_report(
        &mut self,
        communicator: &ServerCommunicator,
        agent_id: u64,
        token: &str,
        now: f64,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let current = self.current_app.clone().unwrap_or_else(|| "Unknown".to_string());
        let current_session_duration = self.app_start_time
            .map(|start| (now - start).max(0.0))
            .unwrap_or(0.0);

        let mut top_apps: Vec<(&String, &AppSession)> = self.app_sessions.iter().collect();
        top_apps.sort_by(|a, b| b.1.total_time.partial_cmp(&a.1.total_time).unwrap_or(std::cmp::Ordering::Equal));

        let top_apps_json: Vec<serde_json::Value> = top_apps.iter().take(10).map(|(name, session)| {
            serde_json::json!({
                "appName": name,
                "totalSeconds": session.total_time as u64,
                "sessionCount": session.session_count.max(1),
                "category": categorize_app(name),
            })
        }).collect();

        let mut categories: HashMap<String, f64> = HashMap::new();
        for (name, session) in &self.app_sessions {
            let cat = categorize_app(name);
            *categories.entry(cat).or_insert(0.0) += session.total_time;
        }

        let total_active: f64 = self.app_sessions.values().map(|s| s.total_time).sum::<f64>()
            + if current != "Idle" && current != "Locked" { current_session_duration } else { 0.0 };

        let payload = AppUsageData {
            timestamp: chrono::Utc::now().to_rfc3339(),
            agent_id,
            current_app: current.clone(),
            current_session_duration,
            total_apps_tracked: self.app_sessions.len() as u32,
            active_usage_time: total_active,
            top_apps: top_apps_json,
            category_breakdown: categories,
            platform: "macOS".to_string(),
        };

        communicator.send_app_usage(agent_id, token, &payload).await?;
        info!(
            "[AppUsage] Synced '{}' (session: {:.0}s, total active: {:.0}s)",
            current, current_session_duration, total_active
        );

        Ok(())
    }
}

fn is_transient_system_ui(app_name: &str) -> bool {
    matches!(
        app_name,
        "Unknown"
            | "Dock"
            | "Spotlight"
            | "NotificationCenter"
            | "ControlCenter"
            | "SystemUIServer"
            | "WindowManager"
            | "SecurityAgent"
            | "UserNotificationCenter"
            | "osascript"
    )
}

fn get_frontmost_app() -> String {
    // Primary: macOS built-in LaunchServices (`lsappinfo`) — 10x faster than osascript
    // and requires zero "System Events" Automation TCC permission.
    if let Ok(front_out) = std::process::Command::new("/usr/bin/lsappinfo")
        .arg("front")
        .output()
    {
        if front_out.status.success() {
            let asn = String::from_utf8_lossy(&front_out.stdout).trim().to_string();
            if !asn.is_empty() {
                if let Ok(info_out) = std::process::Command::new("/usr/bin/lsappinfo")
                    .args(["info", "-only", "name", &asn])
                    .output()
                {
                    if info_out.status.success() {
                        let raw = String::from_utf8_lossy(&info_out.stdout);
                        if let Some(name) = parse_lsappinfo_name(&raw) {
                            return name;
                        }
                    }
                }
            }
        }
    }

    // Fallback: osascript System Events
    let output = std::process::Command::new("osascript")
        .arg("-e")
        .arg("tell application \"System Events\" to get name of first application process whose frontmost is true")
        .output();

    if let Ok(o) = output {
        let name = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if !name.is_empty() && name != "null" {
            return name;
        }
    }
    "Unknown".to_string()
}

pub fn parse_lsappinfo_name(raw: &str) -> Option<String> {
    // lsappinfo info -only name outputs e.g. `"LSDisplayName"="Google Chrome"` or `"CFBundleName"="Terminal"`
    for line in raw.lines() {
        if let Some((_, rhs)) = line.split_once('=') {
            let cleaned = rhs.trim().trim_matches('"').trim();
            if !cleaned.is_empty() && cleaned != "null" {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

fn get_idle_time_secs() -> f64 {
    let output = std::process::Command::new("ioreg")
        .args(&["-c", "IOHIDSystem"])
        .output();

    if let Ok(o) = output {
        let text = String::from_utf8_lossy(&o.stdout);
        for line in text.lines() {
            if line.contains("HIDIdleTime") {
                if let Some(val) = line.split('=').nth(1) {
                    if let Ok(ns) = val.trim().parse::<u64>() {
                        return ns as f64 / 1_000_000_000.0;
                    }
                }
            }
        }
    }
    0.0
}

fn categorize_app(app_name: &str) -> String {
    let lower = app_name.to_lowercase();
    match lower.as_str() {
        n if n.contains("chrome") || n.contains("safari") || n.contains("firefox") || n.contains("brave") => "Browser",
        n if n.contains("slack") || n.contains("teams") || n.contains("zoom") || n.contains("discord") => "Communication",
        n if n.contains("code") || n.contains("xcode") || n.contains("terminal") || n.contains("iterm") => "Development",
        n if n.contains("word") || n.contains("excel") || n.contains("pages") || n.contains("numbers") => "Productivity",
        _ => "Other",
    }.to_string()
}

fn current_time_secs() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64()
}

#[async_trait::async_trait]
impl ProtectionModule for AppUsageModule {
    async fn execute(
        &mut self,
        policy_engine: &PolicyEngine,
        communicator: &ServerCommunicator,
        agent_id: u64,
        token: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        self.execute_monitoring(policy_engine, communicator, agent_id, token).await
    }

    fn get_name(&self) -> &str { "AppUsageMonitor" }
    fn as_any(&mut self) -> &mut dyn Any { self }
    fn as_any_mut(&mut self) -> &mut dyn Any { self }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lsappinfo_frontmost_app_name() {
        let sample = "\"LSDisplayName\"=\"Google Chrome\"\n";
        assert_eq!(parse_lsappinfo_name(sample), Some("Google Chrome".to_string()));
        assert_eq!(parse_lsappinfo_name("\"LSDisplayName\"=\"\""), None);
    }
}
