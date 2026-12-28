//! platform/macos/disk_arbitration.rs
//!
//! macOS DiskArbitration framework bindings for event-driven hardware USB/storage blocking.
//!
//! How it works:
//! 1. Spawns a dedicated CFRunLoop thread and creates a `DASessionRef`.
//! 2. Registers `DARegisterDiskMountApprovalCallback` & `DARegisterDiskAppearedCallback`.
//! 3. Whenever any disk attempts to mount, macOS kernel pauses the mount and invokes our callback.
//! 4. If policy says BLOCK, we return `DADissenterCreate(kCFAllocatorDefault, kDAReturnNotPermitted, reason)`
//!    so the drive NEVER mounts to `/Volumes/` or Finder, and emit an alert event immediately.

use std::sync::Arc;
use crate::core::file_logger::FileLogger;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiskActionVerdict {
    Allow,
    Block(String),
}

#[derive(Debug, Clone)]
pub struct DiskEventInfo {
    pub bsd_name: String,
    pub is_removable: bool,
    pub protocol: String,
    pub media_name: String,
    pub volume_name: String,
    pub size_bytes: u64,
}

pub type MountApprovalHandler = Arc<dyn Fn(&DiskEventInfo) -> DiskActionVerdict + Send + Sync>;

pub struct DiskArbitrationSession {
    pub is_active: bool,
    handler: Option<MountApprovalHandler>,
}

impl DiskArbitrationSession {
    pub fn new() -> Self {
        DiskArbitrationSession {
            is_active: false,
            handler: None,
        }
    }

    /// Starts the real macOS DiskArbitration CFRunLoop thread with pre-mount approval interception.
    pub fn start_with_approval(&mut self, handler: MountApprovalHandler) -> Result<(), String> {
        FileLogger::info("[DiskArbitration] Initializing Event-Driven Kernel Mount Approval Interceptor...");
        self.handler = Some(handler.clone());
        self.is_active = true;

        #[cfg(target_os = "macos")]
        {
            std::thread::Builder::new()
                .name("dlp-disk-arbitration".to_string())
                .spawn(move || {
                    run_da_loop(handler);
                })
                .map_err(|e| format!("Failed to spawn DiskArbitration thread: {}", e))?;
        }

        FileLogger::info("[DiskArbitration] Pre-mount approval callback active.");
        Ok(())
    }

    pub fn evaluate_mount_request(&self, info: &DiskEventInfo) -> bool {
        if let Some(ref h) = self.handler {
            match h(info) {
                DiskActionVerdict::Allow => true,
                DiskActionVerdict::Block(reason) => {
                    FileLogger::warn(&format!(
                        "[DiskArbitration] 🚫 PRE-MOUNT DENIED for '{}': {}",
                        info.bsd_name, reason
                    ));
                    false
                }
            }
        } else {
            true
        }
    }
}

#[cfg(target_os = "macos")]
fn run_da_loop(handler: MountApprovalHandler) {
    use core_foundation::base::{kCFAllocatorDefault, CFAllocatorRef, CFRelease, CFTypeRef, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::dictionary::CFDictionaryRef;
    use core_foundation::number::CFNumber;
    use core_foundation::runloop::{kCFRunLoopDefaultMode, CFRunLoopGetCurrent, CFRunLoopRun, CFRunLoopRef};
    use core_foundation::string::{CFString, CFStringRef};
    use std::ffi::{c_void, CStr};
    use std::os::raw::c_char;

    type DASessionRef = *mut c_void;
    type DADiskRef = *const c_void;
    type DADissenterRef = *const c_void;

    // kDAReturnNotPermitted = err_local | err_local_diskarbitration | 0x02 = 0xF8DA0002u32 as i32
    const K_DA_RETURN_NOT_PERMITTED: i32 = 0xF8DA_0002u32 as i32;

    #[link(name = "DiskArbitration", kind = "framework")]
    extern "C" {
        fn DASessionCreate(allocator: CFAllocatorRef) -> DASessionRef;
        fn DASessionScheduleWithRunLoop(
            session: DASessionRef,
            run_loop: CFRunLoopRef,
            run_loop_mode: CFStringRef,
        );
        fn DARegisterDiskMountApprovalCallback(
            session: DASessionRef,
            match_dict: CFDictionaryRef,
            callback: extern "C" fn(disk: DADiskRef, context: *mut c_void) -> DADissenterRef,
            context: *mut c_void,
        );
        fn DADiskGetBSDName(disk: DADiskRef) -> *const c_char;
        fn DADiskCopyDescription(disk: DADiskRef) -> CFDictionaryRef;
        fn DADissenterCreate(
            allocator: CFAllocatorRef,
            status: i32,
            status_string: CFStringRef,
        ) -> DADissenterRef;
    }

    unsafe fn dict_get_str(dict: CFDictionaryRef, key: &str) -> String {
        extern "C" {
            fn CFDictionaryGetValue(theDict: CFDictionaryRef, key: *const c_void) -> *const c_void;
        }
        let cf_key = CFString::new(key);
        let val = CFDictionaryGetValue(dict, cf_key.as_concrete_TypeRef() as *const c_void);
        if val.is_null() {
            return String::new();
        }
        CFString::wrap_under_get_rule(val as CFStringRef).to_string()
    }

    unsafe fn dict_get_bool(dict: CFDictionaryRef, key: &str) -> bool {
        extern "C" {
            fn CFDictionaryGetValue(theDict: CFDictionaryRef, key: *const c_void) -> *const c_void;
        }
        let cf_key = CFString::new(key);
        let val = CFDictionaryGetValue(dict, cf_key.as_concrete_TypeRef() as *const c_void);
        if val.is_null() {
            return false;
        }
        bool::from(CFBoolean::wrap_under_get_rule(val as _))
    }

    unsafe fn dict_get_u64(dict: CFDictionaryRef, key: &str) -> u64 {
        extern "C" {
            fn CFDictionaryGetValue(theDict: CFDictionaryRef, key: *const c_void) -> *const c_void;
        }
        let cf_key = CFString::new(key);
        let val = CFDictionaryGetValue(dict, cf_key.as_concrete_TypeRef() as *const c_void);
        if val.is_null() {
            return 0;
        }
        CFNumber::wrap_under_get_rule(val as _)
            .to_i64()
            .unwrap_or(0)
            .max(0) as u64
    }

    extern "C" fn mount_approval_cb(disk: DADiskRef, context: *mut c_void) -> DADissenterRef {
        if disk.is_null() || context.is_null() {
            return std::ptr::null();
        }
        unsafe {
            let handler_ref = &*(context as *const MountApprovalHandler);
            let bsd_ptr = DADiskGetBSDName(disk);
            let bsd_name = if !bsd_ptr.is_null() {
                CStr::from_ptr(bsd_ptr).to_string_lossy().to_string()
            } else {
                String::new()
            };

            let desc = DADiskCopyDescription(disk);
            let mut info = DiskEventInfo {
                bsd_name,
                is_removable: false,
                protocol: String::new(),
                media_name: String::new(),
                volume_name: String::new(),
                size_bytes: 0,
            };

            if !desc.is_null() {
                let removable = dict_get_bool(desc, "DAMediaRemovable");
                let ejectable = dict_get_bool(desc, "DAMediaEjectable");
                let internal = dict_get_bool(desc, "DADeviceInternal");
                info.protocol = dict_get_str(desc, "DADeviceProtocol");
                info.media_name = dict_get_str(desc, "DAMediaName");
                info.volume_name = dict_get_str(desc, "DAVolumeName");
                info.size_bytes = dict_get_u64(desc, "DAMediaSize");
                let proto_lower = info.protocol.to_ascii_lowercase();
                info.is_removable = removable
                    || ejectable
                    || !internal
                    || proto_lower.contains("usb")
                    || proto_lower.contains("sd");
                CFRelease(desc as CFTypeRef);
            }

            match handler_ref(&info) {
                DiskActionVerdict::Allow => std::ptr::null(),
                DiskActionVerdict::Block(reason) => {
                    let cf_reason = CFString::new(&reason);
                    DADissenterCreate(
                        kCFAllocatorDefault,
                        K_DA_RETURN_NOT_PERMITTED,
                        cf_reason.as_concrete_TypeRef(),
                    )
                }
            }
        }
    }

    unsafe {
        let session = DASessionCreate(kCFAllocatorDefault);
        if session.is_null() {
            FileLogger::error("[DiskArbitration] DASessionCreate failed.");
            return;
        }
        let ctx = Box::into_raw(Box::new(handler)) as *mut c_void;
        DARegisterDiskMountApprovalCallback(session, std::ptr::null(), mount_approval_cb, ctx);
        DASessionScheduleWithRunLoop(session, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
        FileLogger::info("[DiskArbitration] CFRunLoop started for pre-mount interception.");
        CFRunLoopRun();
    }
}
