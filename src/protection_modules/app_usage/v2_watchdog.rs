//! protection_modules/app_usage/v2_watchdog.rs
//!
//! LaunchDaemon-side crash & power-off watchdog for App Usage v2.
//!
//! - Watches each logged-in user's `--ui-helper` PID using macOS `kqueue` (`EVFILT_PROC` + `NOTE_EXIT`).
//! - Checks `kern.boottime` to distinguish a real Mac shutdown/reboot (`PC_OFF`)
//!   from a helper crash/kill (`NO_DATA`).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};

use crate::core::file_logger::FileLogger;
use crate::protection_modules::app_usage::v2_queue::{default_user_queue_path, EncryptedAppUsageQueue};
use crate::protection_modules::app_usage::v2_tracker::{is_console_user_active, AppUsageV2Tracker, SessionState};

const DATA_DIR: &str = "/Library/Application Support/DLPAgent";
const DAEMON_BOOT_FILE: &str = "/Library/Application Support/DLPAgent/daemon_boottime.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperRegistration {
    pub pid: u32,
    pub uid: u32,
    pub username: String,
    pub started_at_utc: String,
    pub boottime_sec: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DaemonBootState {
    boottime_sec: i64,
    last_alive_utc: String,
}

/// Called by `--ui-helper` (LaunchAgent) on startup to register its PID for kqueue watching.
pub fn register_ui_helper_pid(uid: u32, username: &str) {
    let _ = fs::create_dir_all(DATA_DIR);
    let reg = HelperRegistration {
        pid: std::process::id(),
        uid,
        username: username.to_string(),
        started_at_utc: Utc::now().to_rfc3339(),
        boottime_sec: current_kern_boottime_sec().unwrap_or(0),
    };
    let path = Path::new(DATA_DIR).join(format!("helper_{}.json", uid));
    if let Ok(json) = serde_json::to_string(&reg) {
        let _ = fs::write(path, json);
    }
}

/// Read `sysctl kern.boottime` as Unix epoch seconds.
pub fn current_kern_boottime_sec() -> Option<i64> {
    #[cfg(target_os = "macos")]
    unsafe {
        let mut mib = [libc::CTL_KERN, libc::KERN_BOOTTIME];
        let mut tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        };
        let mut size = std::mem::size_of::<libc::timeval>();
        if libc::sysctl(
            mib.as_mut_ptr(),
            2,
            &mut tv as *mut _ as *mut libc::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        ) == 0
        {
            return Some(tv.tv_sec as i64);
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// Evaluate boot-time change on daemon startup: if `kern.boottime` changed,
/// the Mac was powered off/rebooted -> report `PC_OFF` (not `NO_DATA`).
pub fn classify_gap_on_boot(
    prev_boottime_sec: Option<i64>,
    curr_boottime_sec: i64,
    last_alive_utc: DateTime<Utc>,
    curr_boot_utc: DateTime<Utc>,
) -> Option<(SessionState, DateTime<Utc>, DateTime<Utc>)> {
    match prev_boottime_sec {
        Some(prev) if prev != curr_boottime_sec && curr_boot_utc > last_alive_utc => {
            Some((SessionState::PcOff, last_alive_utc, curr_boot_utc))
        }
        _ => None,
    }
}

/// Daemon background watchdog: checks `kern.boottime` on startup and watches each
/// logged-in user's helper PID with `kqueue` `NOTE_EXIT`.
pub async fn run_daemon_watchdog(agent_id: u64, running: Arc<AtomicBool>) {
    FileLogger::info("[AppUsageV2Watchdog] Starting daemon crash/power-off watchdog...");

    // 1. Check kern.boottime for PC_OFF gap since last daemon run
    if let Some(curr_boot) = current_kern_boottime_sec() {
        let curr_boot_utc = Utc.timestamp_opt(curr_boot, 0).single().unwrap_or_else(Utc::now);
        if let Ok(raw) = fs::read_to_string(DAEMON_BOOT_FILE) {
            if let Ok(prev_state) = serde_json::from_str::<DaemonBootState>(&raw) {
                if let Ok(prev_alive) = DateTime::parse_from_rfc3339(&prev_state.last_alive_utc) {
                    if let Some((state, start, end)) = classify_gap_on_boot(
                        Some(prev_state.boottime_sec),
                        curr_boot,
                        prev_alive.with_timezone(&Utc),
                        curr_boot_utc,
                    ) {
                        FileLogger::info(&format!(
                            "[AppUsageV2Watchdog] Detected reboot/power-off: {:?} ({} -> {})",
                            state, start, end
                        ));
                        if let Ok(q) = EncryptedAppUsageQueue::open_default() {
                            let t = AppUsageV2Tracker::new(agent_id, "system".into(), q);
                            t.record_gap_session(state, start, end);
                        }
                    }
                }
            }
        }
        save_daemon_boot_state(curr_boot);
    }

    let mut watched_pids: HashMap<u32, u32> = HashMap::new(); // uid -> pid
    let exit_events: Arc<std::sync::Mutex<HashMap<u32, (String, DateTime<Utc>)>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));

    while running.load(Ordering::SeqCst) {
        if let Some(curr_boot) = current_kern_boottime_sec() {
            save_daemon_boot_state(curr_boot);
        }

        for reg in scan_helper_registrations() {
            // Only the active console user records; ignore non-console background user helpers
            if !is_console_user_active(&reg.username) {
                continue;
            }
            // If we recorded a NOTE_EXIT for this uid and a new PID appeared, emit NO_DATA gap
            let pending_exit = exit_events
                .lock()
                .ok()
                .and_then(|mut map| {
                    if watched_pids.get(&reg.uid).copied() != Some(reg.pid) {
                        map.remove(&reg.uid)
                    } else {
                        None
                    }
                });

            if let Some((uname, exit_utc)) = pending_exit {
                if let Ok(restart_utc) = DateTime::parse_from_rfc3339(&reg.started_at_utc) {
                    let restart = restart_utc.with_timezone(&Utc);
                    if restart > exit_utc {
                        FileLogger::warn(&format!(
                            "[AppUsageV2Watchdog] Helper restarted for '{}' (NO_DATA {} -> {})",
                            uname, exit_utc, restart
                        ));
                        let q_path = user_queue_path(&uname);
                        if let Ok(q) = EncryptedAppUsageQueue::open_with_key(q_path, [0u8; 32]) {
                            let _ = q;
                        }
                        if let Ok(q) = EncryptedAppUsageQueue::open_default() {
                            let t = AppUsageV2Tracker::new(agent_id, uname, q);
                            t.record_gap_session(SessionState::NoData, exit_utc, restart);
                        }
                    }
                }
            }

            if watched_pids.get(&reg.uid).copied() != Some(reg.pid) {
                watched_pids.insert(reg.uid, reg.pid);
                let pid = reg.pid;
                let uid = reg.uid;
                let uname = reg.username.clone();
                let run_flag = running.clone();
                let exits_ref = exit_events.clone();

                // Spawn blocking kqueue NOTE_EXIT watcher for this user's helper PID
                std::thread::spawn(move || {
                    if let Some(exit_time) = wait_pid_exit_kqueue(pid, &run_flag) {
                        FileLogger::warn(&format!(
                            "[AppUsageV2Watchdog] kqueue NOTE_EXIT for uid={} ({}) pid={} at {}",
                            uid, uname, pid, exit_time
                        ));
                        if let Ok(mut map) = exits_ref.lock() {
                            map.insert(uid, (uname, exit_time));
                        }
                    }
                });
            }
        }

        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

fn save_daemon_boot_state(boottime_sec: i64) {
    let _ = fs::create_dir_all(DATA_DIR);
    let state = DaemonBootState {
        boottime_sec,
        last_alive_utc: Utc::now().to_rfc3339(),
    };
    if let Ok(json) = serde_json::to_string(&state) {
        let _ = fs::write(DAEMON_BOOT_FILE, json);
    }
}

fn scan_helper_registrations() -> Vec<HelperRegistration> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(DATA_DIR) else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("helper_") && name.ends_with(".json") {
            if let Ok(raw) = fs::read_to_string(entry.path()) {
                if let Ok(reg) = serde_json::from_str::<HelperRegistration>(&raw) {
                    out.push(reg);
                }
            }
        }
    }
    out
}

fn user_queue_path(username: &str) -> PathBuf {
    let p = PathBuf::from("/Users")
        .join(username)
        .join("Library")
        .join("Application Support")
        .join("DLPAgent")
        .join("app_usage_v2.queue.enc");
    if p.parent().map(|d| d.exists()).unwrap_or(false) {
        p
    } else {
        default_user_queue_path()
    }
}

/// Block on macOS `kqueue` `EVFILT_PROC` / `NOTE_EXIT` for `pid`.
fn wait_pid_exit_kqueue(pid: u32, running: &AtomicBool) -> Option<DateTime<Utc>> {
    #[cfg(target_os = "macos")]
    unsafe {
        let kq = libc::kqueue();
        if kq < 0 {
            return None;
        }
        let kev = libc::kevent {
            ident: pid as usize,
            filter: libc::EVFILT_PROC,
            flags: libc::EV_ADD | libc::EV_ONESHOT,
            fflags: libc::NOTE_EXIT,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        let mut out_ev: libc::kevent = std::mem::zeroed();
        let timeout = libc::timespec {
            tv_sec: 2,
            tv_nsec: 0,
        };
        // Register filter
        if libc::kevent(kq, &kev, 1, std::ptr::null_mut(), 0, std::ptr::null()) < 0 {
            libc::close(kq);
            return Some(Utc::now()); // Process already exited
        }
        while running.load(Ordering::SeqCst) {
            let n = libc::kevent(kq, std::ptr::null(), 0, &mut out_ev, 1, &timeout);
            if n > 0 && (out_ev.fflags & libc::NOTE_EXIT) != 0 {
                libc::close(kq);
                return Some(Utc::now());
            }
            if n < 0 {
                break;
            }
        }
        libc::close(kq);
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (pid, running);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;

    #[test]
    fn simulation_pc_off_vs_no_data_on_boottime_change() {
        let t_alive = Utc::now() - ChronoDuration::minutes(30);
        let t_boot = Utc::now();

        // Different kern.boottime -> PC_OFF
        let res = classify_gap_on_boot(Some(1000), 2000, t_alive, t_boot);
        assert!(res.is_some());
        let (state, _, _) = res.unwrap();
        assert_eq!(state, SessionState::PcOff);

        // Same kern.boottime -> not PC_OFF (handled as NO_DATA by kqueue NOTE_EXIT)
        let res_same = classify_gap_on_boot(Some(2000), 2000, t_alive, t_boot);
        assert!(res_same.is_none());

        println!("[SIMULATION] kern.boottime changed (1000 -> 2000) => classified as {:?}", state);
    }

    #[test]
    fn simulation_agent_kill_records_no_data_gap() {
        let dir = tempfile::tempdir().unwrap();
        let q = EncryptedAppUsageQueue::open_with_key(dir.path().join("kill.enc"), [5u8; 32]).unwrap();
        let t = AppUsageV2Tracker::new(73, "saurabh".into(), q);

        let exit_utc = Utc::now() - ChronoDuration::seconds(12);
        let restart_utc = Utc::now();
        t.record_gap_session(SessionState::NoData, exit_utc, restart_utc);

        let q2 = EncryptedAppUsageQueue::open_with_key(dir.path().join("kill.enc"), [5u8; 32]).unwrap();
        let recs = q2.load_records().unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].payload["state"], "NO_DATA");
        let dur = recs[0].payload["duration_secs"].as_f64().unwrap();
        assert!((dur - 12.0).abs() < 0.2);
    }
}
