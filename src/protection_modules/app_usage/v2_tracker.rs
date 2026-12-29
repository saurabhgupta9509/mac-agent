//! protection_modules/app_usage/v2_tracker.rs
//!
//! App Usage v2 Tracker (LaunchAgent User-Session State Machine)
//!
//! Behind feature flag `is_app_usage_v2_enabled()` (default OFF).
//! Contract: `POST /api/agent/v2/app-usage/{agentId}`
//!
//! Duration rules:
//! - ACTIVE / IDLE / LOCKED: `duration_secs` from `CLOCK_UPTIME_RAW`, `end = start + monotonic_duration`.
//! - SLEEP / PC_OFF / NO_DATA: `duration_secs = end - start` (UTC wall-clock gap).
//!
//! Console-user rule:
//! - Only the active console user records; fast user switching out closes the open session
//!   and pauses recording until the user switches back in (no overlapping sessions).

use std::collections::HashSet;
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Timelike, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::protection_modules::app_usage::v2_queue::EncryptedAppUsageQueue;

pub const APP_USAGE_V2_FLAG_PATH: &str = "/Library/Application Support/DLPAgent/app_usage_v2.flag";
pub const IDLE_THRESHOLD_SECS: f64 = 300.0; // 5 minutes
pub const CHECKPOINT_INTERVAL_SECS: u64 = 15;
pub const SAFETY_CHECK_INTERVAL_SECS: u64 = 5;

/// Feature flag for App Usage v2. Default ON (rollback via `DLP_APP_USAGE_V2=0`).
pub fn is_app_usage_v2_enabled() -> bool {
    if let Ok(val) = std::env::var("DLP_APP_USAGE_V2") {
        let v = val.trim().to_ascii_lowercase();
        if v == "1" || v == "true" || v == "yes" {
            return true;
        }
        if v == "0" || v == "false" || v == "no" {
            return false;
        }
    }
    if std::path::Path::new("/Library/Application Support/DLPAgent/app_usage_v2.disable").exists() {
        return false;
    }
    true
}

/// Format UTC timestamp as ISO-8601 with trailing `Z`.
pub fn fmt_utc_z(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// States: ACTIVE, IDLE, LOCKED, SLEEP, PC_OFF, NO_DATA (priority highest -> lowest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SessionState {
    Active = 1,
    Idle = 2,
    Locked = 3,
    NoData = 4,
    Sleep = 5,
    PcOff = 6,
}

impl SessionState {
    pub fn uses_monotonic_duration(&self) -> bool {
        matches!(self, SessionState::Active | SessionState::Idle | SessionState::Locked)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUsageV2Session {
    pub session_id: String,
    pub user: String,
    pub state: SessionState,
    pub app_name: Option<String>,
    pub start: String, // UTC ISO-8601 with Z
    pub end: String,   // UTC ISO-8601 with Z
    pub duration_secs: f64,
    pub version: u32,
    #[serde(skip)]
    pub start_utc: DateTime<Utc>,
    #[serde(skip)]
    pub end_utc: DateTime<Utc>,
    #[serde(skip)]
    pub start_mono_ns: u64,
    #[serde(skip)]
    pub end_mono_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MinuteActivityRecord {
    pub minute: String, // UTC ISO-8601 with Z (e.g. 2026-12-28T09:40:00Z)
    pub user: String,
    pub had_input: bool,
}

#[derive(Debug, Clone)]
pub struct TrackerSnapshot {
    pub state: SessionState,
    pub app_name: Option<String>,
    pub session_id: Option<String>,
    pub version: u32,
    pub duration_secs: f64,
    pub is_console_user: bool,
}

pub struct AppUsageV2Tracker {
    user: String,
    queue: EncryptedAppUsageQueue,
    open_session: Option<AppUsageV2Session>,
    recent_closed: Vec<AppUsageV2Session>,
    active_conditions: HashSet<SessionState>,
    current_app: Option<String>,
    is_console_user: bool,
    current_minute_bucket: Option<String>,
    current_minute_had_input: bool,
}

impl AppUsageV2Tracker {
    pub fn new(_agent_id: u64, user: String, queue: EncryptedAppUsageQueue) -> Self {
        Self {
            user,
            queue,
            open_session: None,
            recent_closed: Vec::new(),
            active_conditions: HashSet::new(),
            current_app: None,
            is_console_user: true,
            current_minute_bucket: None,
            current_minute_had_input: false,
        }
    }

    pub fn current_snapshot(&self) -> TrackerSnapshot {
        match &self.open_session {
            Some(s) => TrackerSnapshot {
                state: s.state,
                app_name: s.app_name.clone(),
                session_id: Some(s.session_id.clone()),
                version: s.version,
                duration_secs: s.duration_secs,
                is_console_user: self.is_console_user,
            },
            None => TrackerSnapshot {
                state: SessionState::NoData,
                app_name: None,
                session_id: None,
                version: 0,
                duration_secs: 0.0,
                is_console_user: self.is_console_user,
            },
        }
    }

    fn effective_state(&self) -> SessionState {
        if self.active_conditions.contains(&SessionState::PcOff) {
            SessionState::PcOff
        } else if self.active_conditions.contains(&SessionState::Sleep) {
            SessionState::Sleep
        } else if self.active_conditions.contains(&SessionState::NoData) {
            SessionState::NoData
        } else if self.active_conditions.contains(&SessionState::Locked) {
            SessionState::Locked
        } else if self.active_conditions.contains(&SessionState::Idle) {
            SessionState::Idle
        } else {
            SessionState::Active
        }
    }

    pub fn on_app_activated(&mut self, app_name: &str, now_utc: DateTime<Utc>, now_mono_ns: u64) {
        let clean = app_name.trim();
        if clean.is_empty() {
            return;
        }
        self.current_app = Some(clean.to_string());

        if !self.is_console_user || self.effective_state() != SessionState::Active {
            return;
        }

        if let Some(ref open) = self.open_session {
            if open.state == SessionState::Active && open.app_name.as_deref() == Some(clean) {
                return;
            }
        }

        self.close_open_session(now_utc, now_mono_ns);
        self.open_new_session(SessionState::Active, Some(clean.to_string()), now_utc, now_mono_ns);
    }

    pub fn on_idle_poll(&mut self, idle_secs: f64, now_utc: DateTime<Utc>, now_mono_ns: u64) {
        if !self.is_console_user {
            return;
        }

        let had_input_recently = idle_secs < 60.0;
        self.record_minute_activity(now_utc, had_input_recently);

        if idle_secs >= IDLE_THRESHOLD_SECS {
            if !self.active_conditions.contains(&SessionState::Idle) {
                self.enter_idle_with_backdate(idle_secs, now_utc, now_mono_ns);
            }
        } else if self.active_conditions.contains(&SessionState::Idle) {
            self.active_conditions.remove(&SessionState::Idle);
            if self.effective_state() == SessionState::Active {
                self.close_open_session(now_utc, now_mono_ns);
                let app = self.current_app.clone().or_else(|| Some("Finder".to_string()));
                self.open_new_session(SessionState::Active, app, now_utc, now_mono_ns);
            }
        }
    }

    fn enter_idle_with_backdate(&mut self, idle_secs: f64, now_utc: DateTime<Utc>, now_mono_ns: u64) {
        let idle_ms = (idle_secs * 1000.0).round() as i64;
        let idle_ns = (idle_secs * 1_000_000_000.0).round() as u64;
        let idle_start_utc = now_utc - ChronoDuration::milliseconds(idle_ms);
        let idle_start_mono = now_mono_ns.saturating_sub(idle_ns);

        // 1. Trim ALL previously closed sessions after `idle_start_utc`
        for closed in &mut self.recent_closed {
            if closed.end_utc > idle_start_utc && closed.state.uses_monotonic_duration() {
                if closed.start_utc < idle_start_utc {
                    closed.end_mono_ns = idle_start_mono.max(closed.start_mono_ns);
                } else {
                    closed.end_mono_ns = closed.start_mono_ns;
                }
                Self::recompute_session_times(closed, idle_start_utc);
                closed.version += 1;
                Self::enqueue_session(&self.queue, closed);
            }
        }

        // 2. Trim & close currently open session back to `idle_start_utc`
        if let Some(mut open) = self.open_session.take() {
            if open.state.uses_monotonic_duration() {
                if open.start_utc < idle_start_utc {
                    open.end_mono_ns = idle_start_mono.max(open.start_mono_ns);
                } else {
                    open.end_mono_ns = open.start_mono_ns;
                }
                Self::recompute_session_times(&mut open, idle_start_utc);
            } else {
                Self::recompute_session_times(&mut open, now_utc);
            }
            open.version += 1;
            Self::enqueue_session(&self.queue, &open);
            self.push_recent_closed(open);
        }

        // 3. Enter IDLE state starting at `idle_start_utc`
        self.active_conditions.insert(SessionState::Idle);
        if self.effective_state() == SessionState::Idle {
            self.open_new_session(SessionState::Idle, None, idle_start_utc, idle_start_mono);
            if let Some(ref mut s) = self.open_session {
                s.end_mono_ns = now_mono_ns.max(s.start_mono_ns);
                Self::recompute_session_times(s, now_utc);
                Self::enqueue_session(&self.queue, s);
            }
        }
    }

    pub fn on_lock(&mut self, now_utc: DateTime<Utc>, now_mono_ns: u64) {
        if self.is_console_user {
            self.transition_condition(SessionState::Locked, true, now_utc, now_mono_ns);
        }
    }

    pub fn on_unlock(&mut self, now_utc: DateTime<Utc>, now_mono_ns: u64) {
        if self.is_console_user {
            self.transition_condition(SessionState::Locked, false, now_utc, now_mono_ns);
        }
    }

    pub fn on_sleep(&mut self, now_utc: DateTime<Utc>, now_mono_ns: u64) {
        if self.is_console_user {
            self.transition_condition(SessionState::Sleep, true, now_utc, now_mono_ns);
        }
    }

    pub fn on_wake(&mut self, now_utc: DateTime<Utc>, now_mono_ns: u64) {
        if self.is_console_user {
            self.transition_condition(SessionState::Sleep, false, now_utc, now_mono_ns);
        }
    }

    /// Fast user switch OUT: close current session and stop recording (no overlapping sessions).
    pub fn on_fast_user_switch_out(&mut self, now_utc: DateTime<Utc>, now_mono_ns: u64) {
        if self.is_console_user {
            self.close_open_session(now_utc, now_mono_ns);
            self.flush_current_minute();
            self.is_console_user = false;
        }
    }

    /// Fast user switch IN: resume recording as console user.
    pub fn on_fast_user_switch_in(&mut self, now_utc: DateTime<Utc>, now_mono_ns: u64) {
        if !self.is_console_user {
            self.is_console_user = true;
            let state = self.effective_state();
            let app = if state == SessionState::Active {
                self.current_app.clone().or_else(|| Some("Finder".to_string()))
            } else {
                None
            };
            self.open_new_session(state, app, now_utc, now_mono_ns);
        }
    }

    pub fn on_power_off(&mut self, now_utc: DateTime<Utc>, now_mono_ns: u64) {
        if self.is_console_user {
            self.transition_condition(SessionState::PcOff, true, now_utc, now_mono_ns);
        }
    }

    fn transition_condition(
        &mut self,
        cond: SessionState,
        active: bool,
        now_utc: DateTime<Utc>,
        now_mono_ns: u64,
    ) {
        let prev_eff = self.open_session.as_ref().map(|s| s.state);
        if active {
            self.active_conditions.insert(cond);
        } else {
            self.active_conditions.remove(&cond);
        }
        let next_eff = self.effective_state();

        if prev_eff != Some(next_eff) {
            self.close_open_session(now_utc, now_mono_ns);
            let app = if next_eff == SessionState::Active {
                self.current_app.clone().or_else(|| Some("Finder".to_string()))
            } else {
                None
            };
            self.open_new_session(next_eff, app, now_utc, now_mono_ns);
        }
    }

    /// Checkpoint open session every 15s: same `session_id`, higher `version`.
    pub fn checkpoint(&mut self, now_utc: DateTime<Utc>, now_mono_ns: u64) {
        if !self.is_console_user {
            return;
        }
        if let Some(ref mut s) = self.open_session {
            s.end_mono_ns = now_mono_ns.max(s.start_mono_ns);
            Self::recompute_session_times(s, now_utc);
            s.version += 1;
            Self::enqueue_session(&self.queue, s);
        }
    }

    /// Record a completed `SLEEP` / `PC_OFF` / `NO_DATA` gap (`duration = end - start`).
    pub fn record_gap_session(
        &self,
        state: SessionState,
        start_utc: DateTime<Utc>,
        end_utc: DateTime<Utc>,
    ) {
        let dur = (end_utc - start_utc).num_milliseconds().max(0) as f64 / 1000.0;
        let session = AppUsageV2Session {
            session_id: Uuid::new_v4().to_string(),
            user: self.user.clone(),
            state,
            app_name: None,
            start: fmt_utc_z(start_utc),
            end: fmt_utc_z(end_utc),
            duration_secs: dur,
            version: 1,
            start_utc,
            end_utc,
            start_mono_ns: 0,
            end_mono_ns: 0,
        };
        Self::enqueue_session(&self.queue, &session);
    }

    /// Fix #1:
    /// - ACTIVE / IDLE / LOCKED: `duration_secs = monotonic delta`, `end = start + monotonic duration`.
    /// - SLEEP / PC_OFF / NO_DATA: `duration_secs = end - start` (wall-clock UTC).
    fn recompute_session_times(s: &mut AppUsageV2Session, wall_end_utc: DateTime<Utc>) {
        if s.state.uses_monotonic_duration() {
            let mono_ns = s.end_mono_ns.saturating_sub(s.start_mono_ns);
            s.duration_secs = mono_ns as f64 / 1e9;
            let mono_ms = (mono_ns / 1_000_000) as i64;
            s.end_utc = s.start_utc + ChronoDuration::milliseconds(mono_ms);
            s.end = fmt_utc_z(s.end_utc);
        } else {
            s.end_utc = wall_end_utc.max(s.start_utc);
            s.end = fmt_utc_z(s.end_utc);
            s.duration_secs = (s.end_utc - s.start_utc).num_milliseconds().max(0) as f64 / 1000.0;
        }
    }

    fn open_new_session(
        &mut self,
        state: SessionState,
        app_name: Option<String>,
        now_utc: DateTime<Utc>,
        now_mono_ns: u64,
    ) {
        let ts = fmt_utc_z(now_utc);
        let s = AppUsageV2Session {
            session_id: Uuid::new_v4().to_string(),
            user: self.user.clone(),
            state,
            app_name,
            start: ts.clone(),
            end: ts,
            duration_secs: 0.0,
            version: 1,
            start_utc: now_utc,
            end_utc: now_utc,
            start_mono_ns: now_mono_ns,
            end_mono_ns: now_mono_ns,
        };
        Self::enqueue_session(&self.queue, &s);
        self.open_session = Some(s);
    }

    fn close_open_session(&mut self, now_utc: DateTime<Utc>, now_mono_ns: u64) {
        if let Some(mut s) = self.open_session.take() {
            s.end_mono_ns = now_mono_ns.max(s.start_mono_ns);
            Self::recompute_session_times(&mut s, now_utc);
            s.version += 1;
            Self::enqueue_session(&self.queue, &s);
            self.push_recent_closed(s);
        }
    }

    fn push_recent_closed(&mut self, session: AppUsageV2Session) {
        let cutoff = session.end_utc - ChronoDuration::minutes(20);
        self.recent_closed.retain(|s| s.end_utc >= cutoff);
        self.recent_closed.push(session);
    }

    fn record_minute_activity(&mut self, now_utc: DateTime<Utc>, had_input: bool) {
        let bucket = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:00Z",
            now_utc.format("%Y"),
            now_utc.format("%m"),
            now_utc.format("%d"),
            now_utc.hour(),
            now_utc.minute()
        );
        match &self.current_minute_bucket {
            Some(prev) if prev == &bucket => {
                if had_input {
                    self.current_minute_had_input = true;
                }
            }
            Some(_) => {
                self.flush_current_minute();
                self.current_minute_bucket = Some(bucket);
                self.current_minute_had_input = had_input;
            }
            None => {
                self.current_minute_bucket = Some(bucket);
                self.current_minute_had_input = had_input;
            }
        }
    }

    fn flush_current_minute(&mut self) {
        if let Some(prev) = self.current_minute_bucket.take() {
            let rec = MinuteActivityRecord {
                minute: prev.clone(),
                user: self.user.clone(),
                had_input: self.current_minute_had_input,
            };
            if let Ok(val) = serde_json::to_value(&rec) {
                let _ = self.queue.enqueue_minute(&prev, &self.user, rec.had_input, val);
            }
            self.current_minute_had_input = false;
        }
    }

    fn enqueue_session(queue: &EncryptedAppUsageQueue, session: &AppUsageV2Session) {
        if let Ok(val) = serde_json::to_value(session) {
            let _ = queue.enqueue_session(&session.session_id, session.version, val);
        }
    }
}

/// Check if `username` is currently the active macOS console user.
pub fn is_console_user_active(username: &str) -> bool {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("stat")
            .args(["-f", "%Su", "/dev/console"])
            .output()
        {
            let console_user = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return !console_user.is_empty() && console_user == username;
        }
        true
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = username;
        true
    }
}

/// Monotonic clock excluding sleep (`CLOCK_UPTIME_RAW` on macOS).
pub fn monotonic_uptime_raw_ns() -> u64 {
    #[cfg(target_os = "macos")]
    unsafe {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        if libc::clock_gettime(libc::CLOCK_UPTIME_RAW, &mut ts) == 0 {
            return (ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64);
        }
        0
    }
    #[cfg(not(target_os = "macos"))]
    {
        0
    }
}

/// Query macOS `CGEventSourceSecondsSinceLastEventType` without recording key contents.
pub fn seconds_since_last_input() -> f64 {
    #[cfg(target_os = "macos")]
    {
        #[link(name = "CoreGraphics", kind = "framework")]
        extern "C" {
            fn CGEventSourceSecondsSinceLastEventType(state_id: i32, event_type: u32) -> f64;
        }
        unsafe {
            let secs = CGEventSourceSecondsSinceLastEventType(0, u32::MAX);
            if secs.is_finite() && secs >= 0.0 { secs } else { 0.0 }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn make_tracker(user: &str) -> (tempfile::TempDir, AppUsageV2Tracker) {
        let dir = tempfile::tempdir().unwrap();
        let q = EncryptedAppUsageQueue::open_with_key(dir.path().join("q.enc"), [3u8; 32]).unwrap();
        let t = AppUsageV2Tracker::new(73, user.into(), q);
        (dir, t)
    }

    #[test]
    fn simulation_1h_sleep_and_monotonic_end_calculation() {
        let (_dir, mut t) = make_tracker("saurabh");
        let t0 = Utc.with_ymd_and_hms(2026, 12, 28, 10, 0, 0).unwrap();
        let m0 = 50_000_000_000u64;

        t.on_app_activated("Xcode", t0, m0);
        // Active for 10s monotonic
        let t1 = t0 + ChronoDuration::seconds(10);
        let m1 = m0 + 10_000_000_000;
        t.on_sleep(t1, m1);

        // 1 hour sleep; monotonic clock advances 0s during sleep
        let t_wake = t1 + ChronoDuration::hours(1);
        t.on_wake(t_wake, m1);

        let recs = t.queue.load_records().unwrap();
        let xcode = recs.iter().find(|r| r.payload["app_name"] == "Xcode").unwrap();
        assert_eq!(xcode.payload["duration_secs"], 10.0);
        assert_eq!(xcode.payload["end"], "2026-12-28T10:00:10Z");

        let sleep = recs.iter().find(|r| r.payload["state"] == "SLEEP").unwrap();
        assert_eq!(sleep.payload["duration_secs"], 3600.0);
        assert_eq!(sleep.payload["start"], "2026-12-28T10:00:10Z");
        assert_eq!(sleep.payload["end"], "2026-12-28T11:00:10Z");
    }

    #[test]
    fn simulation_4min_and_6min_idle_backdates_all_sessions() {
        let (_dir, mut t) = make_tracker("saurabh");
        let t0 = Utc.with_ymd_and_hms(2026, 12, 28, 10, 0, 0).unwrap();
        let m0 = 10_000_000_000u64;

        t.on_app_activated("Google Chrome", t0, m0);
        t.on_app_activated("Slack", t0 + ChronoDuration::minutes(2), m0 + 120_000_000_000);

        // 4m without input -> still ACTIVE
        t.on_idle_poll(240.0, t0 + ChronoDuration::minutes(4), m0 + 240_000_000_000);
        assert_eq!(t.current_snapshot().state, SessionState::Active);

        // 6m without input -> IDLE backdated to t0, trimming BOTH Chrome and Slack
        t.on_idle_poll(360.0, t0 + ChronoDuration::minutes(6), m0 + 360_000_000_000);
        assert_eq!(t.current_snapshot().state, SessionState::Idle);

        let recs = t.queue.load_records().unwrap();
        let chrome = recs.iter().find(|r| r.payload["app_name"] == "Google Chrome").unwrap();
        let slack = recs.iter().find(|r| r.payload["app_name"] == "Slack").unwrap();
        let idle = recs.iter().find(|r| r.payload["state"] == "IDLE").unwrap();

        assert_eq!(chrome.version, 3);
        assert_eq!(chrome.payload["duration_secs"], 0.0);
        assert_eq!(slack.version, 2);
        assert_eq!(slack.payload["duration_secs"], 0.0);
        assert_eq!(idle.payload["start"], "2026-12-28T10:00:00Z");
        assert_eq!(idle.payload["duration_secs"], 360.0);
    }

    #[test]
    fn simulation_user_switch_stops_recording_no_overlap() {
        let (_dir, mut t) = make_tracker("alice");
        let t0 = Utc.with_ymd_and_hms(2026, 12, 28, 12, 0, 0).unwrap();
        let m0 = 1_000_000_000u64;

        t.on_app_activated("Safari", t0, m0);
        assert!(t.current_snapshot().is_console_user);

        // Fast user switch out -> closes Safari and stops recording
        t.on_fast_user_switch_out(t0 + ChronoDuration::seconds(30), m0 + 30_000_000_000);
        assert!(!t.current_snapshot().is_console_user);
        assert_eq!(t.current_snapshot().session_id, None);

        // Background app events while switched out must NOT open a session
        t.on_app_activated("Terminal", t0 + ChronoDuration::seconds(45), m0 + 45_000_000_000);
        assert_eq!(t.current_snapshot().session_id, None);

        // Switch back in -> resumes with no overlap
        t.on_fast_user_switch_in(t0 + ChronoDuration::seconds(60), m0 + 60_000_000_000);
        assert!(t.current_snapshot().is_console_user);
        assert_eq!(t.current_snapshot().state, SessionState::Active);
    }

    #[test]
    fn simulation_midnight_crossing_session_and_minutes() {
        let (_dir, mut t) = make_tracker("saurabh");
        let t0 = Utc.with_ymd_and_hms(2026, 12, 28, 23, 59, 30).unwrap();
        let m0 = 1_000_000_000u64;

        t.on_app_activated("VS Code", t0, m0);
        t.on_idle_poll(5.0, t0, m0); // 23:59:00Z minute

        // Cross midnight to 00:01:30Z (120s monotonic)
        let t1 = Utc.with_ymd_and_hms(2026, 12, 29, 0, 1, 30).unwrap();
        let m1 = m0 + 120_000_000_000;
        t.on_idle_poll(2.0, t1, m1);
        t.checkpoint(t1, m1);

        let recs = t.queue.load_records().unwrap();
        let sess = recs.iter().find(|r| r.payload_type == "SESSION").unwrap();
        assert_eq!(sess.payload["start"], "2026-12-28T23:59:30Z");
        assert_eq!(sess.payload["end"], "2026-12-29T00:01:30Z");
        assert_eq!(sess.payload["duration_secs"], 120.0);

        let min_rec = recs.iter().find(|r| r.payload_type == "MINUTE_ACTIVITY").unwrap();
        assert_eq!(min_rec.payload["minute"], "2026-12-28T23:59:00Z");
        assert_eq!(min_rec.payload["had_input"], true);
    }
}
