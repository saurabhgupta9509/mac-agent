//! platform/macos/ui_runloop.rs
//!
//! Real macOS main-thread RunLoop for `--ui-helper` (LaunchAgent).
//! Registers NSWorkspace & NSDistributedNotificationCenter observers on the main thread
//! and forwards all events to a background worker thread so the main RunLoop never blocks.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use chrono::{DateTime, Utc};
use tokio::sync::mpsc;

use crate::core::credential_store::CredentialStore;
use crate::core::file_logger::FileLogger;
use crate::protection_modules::app_usage::v2_client::AppUsageV2Client;
use crate::protection_modules::app_usage::v2_queue::EncryptedAppUsageQueue;
use crate::protection_modules::app_usage::v2_tracker::{
    is_console_user_active, monotonic_uptime_raw_ns, seconds_since_last_input, AppUsageV2Tracker,
    CHECKPOINT_INTERVAL_SECS, SAFETY_CHECK_INTERVAL_SECS,
};
use crate::protection_modules::app_usage::v2_watchdog::register_ui_helper_pid;

#[derive(Debug, Clone)]
pub enum UiTrackerEvent {
    AppActivated(String, DateTime<Utc>, u64),
    Lock(DateTime<Utc>, u64),
    Unlock(DateTime<Utc>, u64),
    Sleep(DateTime<Utc>, u64),
    Wake(DateTime<Utc>, u64),
    PowerOff(DateTime<Utc>, u64),
    SessionResign(DateTime<Utc>, u64),
    SessionBecomeActive(DateTime<Utc>, u64),
}

/// Entry point for App Usage v2 inside `run_ui_helper()`.
/// Runs a real RunLoop on the **current (main) thread** while all periodic polling,
/// idle checking, checkpointing, and encrypted queue writes run on a background thread.
pub fn run_v2_main_runloop(running: Arc<AtomicBool>) {
    let creds = CredentialStore::load().ok();
    let agent_id = creds.as_ref().map(|c| c.agent_id).unwrap_or(0);
    let server_url = creds.as_ref().map(|c| c.server_url.clone()).unwrap_or_default();
    let token = creds
        .as_ref()
        .and_then(|c| c.token.clone())
        .unwrap_or_default();
    let username = creds
        .as_ref()
        .map(|c| c.username.clone())
        .filter(|u| !u.is_empty())
        .unwrap_or_else(whoami::username);

    #[cfg(target_os = "macos")]
    {
        let uid = unsafe { libc::getuid() };
        register_ui_helper_pid(uid, &username);
    }
    #[cfg(not(target_os = "macos"))]
    {
        register_ui_helper_pid(501, &username);
    }

    let (tx, mut rx) = mpsc::unbounded_channel::<UiTrackerEvent>();

    // Offload all periodic work (5s safety check, idle poll, 15s checkpoint + v2 flush) off the main thread
    let worker_running = running.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("Failed to build AppUsageV2 worker runtime");

        rt.block_on(async move {
            let queue = match EncryptedAppUsageQueue::open_default() {
                Ok(q) => q,
                Err(e) => {
                    FileLogger::error(&format!("[AppUsageV2] Failed to open encrypted queue: {}", e));
                    return;
                }
            };
            let flush_queue = EncryptedAppUsageQueue::open_default().ok();
            let v2_client = AppUsageV2Client::new(&server_url);

            FileLogger::info(&format!(
                "[AppUsageV2] Worker started (agent_id={}, user={}, queue={})",
                agent_id,
                username,
                queue.path().display()
            ));

            let mut tracker = AppUsageV2Tracker::new(agent_id, username.clone(), queue);
            if !is_console_user_active(&username) {
                tracker.on_fast_user_switch_out(Utc::now(), monotonic_uptime_raw_ns());
            } else if let Some(app) = frontmost_app_name_nsworkspace() {
                tracker.on_app_activated(&app, Utc::now(), monotonic_uptime_raw_ns());
            }

            let mut safety_ticker = tokio::time::interval(Duration::from_secs(SAFETY_CHECK_INTERVAL_SECS));
            let mut idle_ticker = tokio::time::interval(Duration::from_secs(5));
            let mut checkpoint_ticker = tokio::time::interval(Duration::from_secs(CHECKPOINT_INTERVAL_SECS));

            while worker_running.load(Ordering::SeqCst) {
                tokio::select! {
                    Some(ev) = rx.recv() => {
                        match ev {
                            UiTrackerEvent::AppActivated(app, t, m) => tracker.on_app_activated(&app, t, m),
                            UiTrackerEvent::Lock(t, m) => tracker.on_lock(t, m),
                            UiTrackerEvent::Unlock(t, m) => tracker.on_unlock(t, m),
                            UiTrackerEvent::Sleep(t, m) => tracker.on_sleep(t, m),
                            UiTrackerEvent::Wake(t, m) => tracker.on_wake(t, m),
                            UiTrackerEvent::PowerOff(t, m) => tracker.on_power_off(t, m),
                            UiTrackerEvent::SessionResign(t, m) => tracker.on_fast_user_switch_out(t, m),
                            UiTrackerEvent::SessionBecomeActive(t, m) => tracker.on_fast_user_switch_in(t, m),
                        }
                    }
                    _ = safety_ticker.tick() => {
                        if !is_console_user_active(&username) {
                            tracker.on_fast_user_switch_out(Utc::now(), monotonic_uptime_raw_ns());
                        } else {
                            tracker.on_fast_user_switch_in(Utc::now(), monotonic_uptime_raw_ns());
                            if let Some(app) = frontmost_app_name_nsworkspace() {
                                tracker.on_app_activated(&app, Utc::now(), monotonic_uptime_raw_ns());
                            }
                        }
                    }
                    _ = idle_ticker.tick() => {
                        let idle_secs = seconds_since_last_input();
                        tracker.on_idle_poll(idle_secs, Utc::now(), monotonic_uptime_raw_ns());
                    }
                    _ = checkpoint_ticker.tick() => {
                        tracker.checkpoint(Utc::now(), monotonic_uptime_raw_ns());
                        if let Some(ref fq) = flush_queue {
                            if let Err(e) = v2_client.flush_once(agent_id, &token, fq).await {
                                FileLogger::warn(&format!("[AppUsageV2] Flush deferred (queued): {}", e));
                            }
                        }
                    }
                }
            }
        });
    });

    // Run real macOS RunLoop on the main thread
    run_platform_main_loop(tx, running);
}

#[cfg(target_os = "macos")]
fn run_platform_main_loop(tx: mpsc::UnboundedSender<UiTrackerEvent>, running: Arc<AtomicBool>) {
    use block2::RcBlock;
    use core_foundation::base::TCFType;
    use core_foundation::runloop::{CFRunLoopGetMain, CFRunLoopRun, CFRunLoopStop};
    use core_foundation::string::{CFString, CFStringRef};
    use objc2::runtime::AnyObject;
    use objc2::{class, msg_send};
    use std::ptr::NonNull;

    unsafe {
        let workspace: *mut AnyObject = msg_send![class!(NSWorkspace), sharedWorkspace];
        let ws_center: *mut AnyObject = msg_send![workspace, notificationCenter];
        let dist_center: *mut AnyObject = msg_send![class!(NSDistributedNotificationCenter), defaultCenter];

        let mut _tokens: Vec<*mut AnyObject> = Vec::new();

        // 1. App activation notification
        let tx_app = tx.clone();
        let app_block = RcBlock::new(move |notif: NonNull<AnyObject>| {
            let user_info: *mut AnyObject = msg_send![notif.as_ptr(), userInfo];
            if !user_info.is_null() {
                let key = CFString::new("NSWorkspaceApplicationKey");
                let app_obj: *mut AnyObject = msg_send![user_info, objectForKey: key.as_concrete_TypeRef() as *const AnyObject];
                if !app_obj.is_null() {
                    let name_ns: *mut AnyObject = msg_send![app_obj, localizedName];
                    if !name_ns.is_null() {
                        let name = CFString::wrap_under_get_rule(name_ns as CFStringRef).to_string();
                        let _ = tx_app.send(UiTrackerEvent::AppActivated(
                            name,
                            Utc::now(),
                            monotonic_uptime_raw_ns(),
                        ));
                    }
                }
            }
        });
        let name_app = CFString::new("NSWorkspaceDidActivateApplicationNotification");
        let tok: *mut AnyObject = msg_send![
            ws_center,
            addObserverForName: name_app.as_concrete_TypeRef() as *const AnyObject,
            object: std::ptr::null::<AnyObject>(),
            queue: std::ptr::null::<AnyObject>(),
            usingBlock: &*app_block
        ];
        _tokens.push(tok);

        // Helper macro to register simple workspace/distributed notifications
        macro_rules! observe {
            ($center:expr, $notif_name:expr, $variant:ident) => {{
                let tx_c = tx.clone();
                let blk = RcBlock::new(move |_notif: NonNull<AnyObject>| {
                    let _ = tx_c.send(UiTrackerEvent::$variant(
                        Utc::now(),
                        monotonic_uptime_raw_ns(),
                    ));
                });
                let n = CFString::new($notif_name);
                let t: *mut AnyObject = msg_send![
                    $center,
                    addObserverForName: n.as_concrete_TypeRef() as *const AnyObject,
                    object: std::ptr::null::<AnyObject>(),
                    queue: std::ptr::null::<AnyObject>(),
                    usingBlock: &*blk
                ];
                _tokens.push(t);
            }};
        }

        observe!(ws_center, "NSWorkspaceWillSleepNotification", Sleep);
        observe!(ws_center, "NSWorkspaceDidWakeNotification", Wake);
        observe!(ws_center, "NSWorkspaceWillPowerOffNotification", PowerOff);
        observe!(ws_center, "NSWorkspaceSessionDidResignActiveNotification", SessionResign);
        observe!(ws_center, "NSWorkspaceSessionDidBecomeActiveNotification", SessionBecomeActive);

        observe!(dist_center, "com.apple.screenIsLocked", Lock);
        observe!(dist_center, "com.apple.screenIsUnlocked", Unlock);

        // Stop CFRunLoop when `running` flips to false
        let run_flag = running.clone();
        std::thread::spawn(move || {
            while run_flag.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(250));
            }
            CFRunLoopStop(CFRunLoopGetMain());
        });

        FileLogger::info("[AppUsageV2] Entering main-thread CFRunLoop for NSWorkspace/Lock observers...");
        CFRunLoopRun();
    }
}

#[cfg(not(target_os = "macos"))]
fn run_platform_main_loop(_tx: mpsc::UnboundedSender<UiTrackerEvent>, running: Arc<AtomicBool>) {
    while running.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(target_os = "macos")]
fn frontmost_app_name_nsworkspace() -> Option<String> {
    use core_foundation::base::TCFType;
    use core_foundation::string::{CFString, CFStringRef};
    use objc2::runtime::AnyObject;
    use objc2::{class, msg_send};

    unsafe {
        let workspace: *mut AnyObject = msg_send![class!(NSWorkspace), sharedWorkspace];
        let app_obj: *mut AnyObject = msg_send![workspace, frontmostApplication];
        if app_obj.is_null() {
            return None;
        }
        let name_ns: *mut AnyObject = msg_send![app_obj, localizedName];
        if name_ns.is_null() {
            return None;
        }
        let s = CFString::wrap_under_get_rule(name_ns as CFStringRef).to_string();
        if s.is_empty() { None } else { Some(s) }
    }
}

#[cfg(not(target_os = "macos"))]
fn frontmost_app_name_nsworkspace() -> Option<String> {
    None
}
