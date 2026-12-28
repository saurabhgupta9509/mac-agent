//! protection_modules/usb_protection/usb_monitor.rs
//!
//! Event-driven macOS IOKit USB & Mobile hotplug listener.
//! Uses `IOServiceAddMatchingNotification(kIOMatchedNotification)` on `IOUSBHostDevice`
//! scheduled on a dedicated CFRunLoop thread.

use std::sync::Arc;
use crate::core::file_logger::FileLogger;

#[derive(Debug, Clone)]
pub struct UsbHotplugEvent {
    pub vendor_id: u16,
    pub product_id: u16,
    pub vendor_name: String,
    pub product_name: String,
    pub serial_number: String,
    pub is_mobile: bool,
}

pub type UsbHotplugHandler = Arc<dyn Fn(UsbHotplugEvent) + Send + Sync>;

pub struct UsbMonitor;

impl UsbMonitor {
    pub fn start_with_handler(handler: UsbHotplugHandler) {
        FileLogger::info("[UsbMonitor] Starting event-driven IOKit IOUSBHostDevice hotplug listener...");

        #[cfg(target_os = "macos")]
        {
            let _ = std::thread::Builder::new()
                .name("dlp-iokit-usb".to_string())
                .spawn(move || {
                    run_iokit_usb_loop(handler);
                });
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = handler;
        }
    }
}

pub fn is_mobile_usb_device(vendor_id: u16, vendor_name: &str, product_name: &str) -> bool {
    let combined = format!("{} {}", vendor_name, product_name).to_ascii_lowercase();
    let known_mobile_vid = matches!(
        vendor_id,
        0x05ac // Apple (iPhone/iPad)
            | 0x04e8 // Samsung
            | 0x18d1 // Google Pixel
            | 0x2717 // Xiaomi
            | 0x2a70 // OnePlus
            | 0x22d9 // Oppo
            | 0x2e04 // Vivo
            | 0x12d1 // Huawei
            | 0x0bb4 // HTC
            | 0x22b8 // Motorola
    );
    let mobile_kw = combined.contains("iphone")
        || combined.contains("ipad")
        || combined.contains("android")
        || combined.contains("phone")
        || combined.contains("galaxy")
        || combined.contains("pixel")
        || combined.contains("redmi")
        || combined.contains("mtp")
        || combined.contains("ptp");

    if vendor_id == 0x05ac {
        // Ignore Apple internal keyboards/trackpads/T2/cameras; match only iPhone/iPad
        combined.contains("iphone") || combined.contains("ipad")
    } else {
        known_mobile_vid || mobile_kw
    }
}

#[cfg(target_os = "macos")]
fn run_iokit_usb_loop(handler: UsbHotplugHandler) {
    use core_foundation::base::{kCFAllocatorDefault, CFAllocatorRef, CFTypeRef, TCFType};
    use core_foundation::dictionary::CFMutableDictionaryRef;
    use core_foundation::number::CFNumber;
    use core_foundation::runloop::{
        kCFRunLoopDefaultMode, CFRunLoopAddSource, CFRunLoopGetCurrent, CFRunLoopRun,
        CFRunLoopSourceRef,
    };
    use core_foundation::string::{CFString, CFStringRef};
    use std::ffi::{c_void, CString};
    use std::os::raw::c_char;

    type IONotificationPortRef = *mut c_void;
    type IOIterator = u32;
    type IOObject = u32;

    #[link(name = "IOKit", kind = "framework")]
    extern "C" {
        static kIOMasterPortDefault: u32;
        fn IOServiceMatching(name: *const c_char) -> CFMutableDictionaryRef;
        fn IONotificationPortCreate(master_port: u32) -> IONotificationPortRef;
        fn IONotificationPortGetRunLoopSource(notify: IONotificationPortRef) -> CFRunLoopSourceRef;
        fn IOServiceAddMatchingNotification(
            notify_port: IONotificationPortRef,
            notification_type: *const c_char,
            matching: CFMutableDictionaryRef,
            callback: extern "C" fn(refcon: *mut c_void, iterator: IOIterator),
            refcon: *mut c_void,
            notification: *mut IOIterator,
        ) -> i32;
        fn IOIteratorNext(iterator: IOIterator) -> IOObject;
        fn IOObjectRelease(object: IOObject) -> i32;
        fn IORegistryEntryCreateCFProperty(
            entry: IOObject,
            key: CFStringRef,
            allocator: CFAllocatorRef,
            options: u32,
        ) -> CFTypeRef;
    }

    unsafe fn prop_str(entry: IOObject, key: &str) -> String {
        let cf_key = CFString::new(key);
        let val = IORegistryEntryCreateCFProperty(entry, cf_key.as_concrete_TypeRef(), kCFAllocatorDefault, 0);
        if val.is_null() {
            return String::new();
        }
        CFString::wrap_under_create_rule(val as CFStringRef).to_string()
    }

    unsafe fn prop_u16(entry: IOObject, key: &str) -> u16 {
        let cf_key = CFString::new(key);
        let val = IORegistryEntryCreateCFProperty(entry, cf_key.as_concrete_TypeRef(), kCFAllocatorDefault, 0);
        if val.is_null() {
            return 0;
        }
        CFNumber::wrap_under_create_rule(val as _)
            .to_i64()
            .unwrap_or(0)
            .clamp(0, u16::MAX as i64) as u16
    }

    extern "C" fn device_matched_cb(refcon: *mut c_void, iterator: IOIterator) {
        if refcon.is_null() {
            return;
        }
        unsafe {
            let handler_ref = &*(refcon as *const UsbHotplugHandler);
            loop {
                let device = IOIteratorNext(iterator);
                if device == 0 {
                    break;
                }
                let vid = prop_u16(device, "idVendor");
                let pid = prop_u16(device, "idProduct");
                let vendor_name = prop_str(device, "USB Vendor Name");
                let product_name = prop_str(device, "USB Product Name");
                let serial_number = prop_str(device, "USB Serial Number");
                IOObjectRelease(device);

                if vid == 0 && pid == 0 {
                    continue;
                }
                let is_mobile = is_mobile_usb_device(vid, &vendor_name, &product_name);
                handler_ref(UsbHotplugEvent {
                    vendor_id: vid,
                    product_id: pid,
                    vendor_name,
                    product_name,
                    serial_number,
                    is_mobile,
                });
            }
        }
    }

    unsafe {
        let notify_port = IONotificationPortCreate(kIOMasterPortDefault);
        if notify_port.is_null() {
            FileLogger::error("[UsbMonitor] IONotificationPortCreate failed.");
            return;
        }
        let rl_source = IONotificationPortGetRunLoopSource(notify_port);
        CFRunLoopAddSource(CFRunLoopGetCurrent(), rl_source, kCFRunLoopDefaultMode);

        let class_name = CString::new("IOUSBHostDevice").unwrap();
        let matching = IOServiceMatching(class_name.as_ptr());
        let notif_type = CString::new("IOServiceFirstMatch").unwrap();
        let ctx = Box::into_raw(Box::new(handler)) as *mut c_void;
        let mut iter: IOIterator = 0;

        let kr = IOServiceAddMatchingNotification(
            notify_port,
            notif_type.as_ptr(),
            matching,
            device_matched_cb,
            ctx,
            &mut iter,
        );
        if kr == 0 {
            // Drain initial iterator to arm future notifications
            device_matched_cb(ctx, iter);
            FileLogger::info("[UsbMonitor] IOKit IOUSBHostDevice hotplug CFRunLoop active.");
            CFRunLoopRun();
        } else {
            FileLogger::error(&format!("[UsbMonitor] IOServiceAddMatchingNotification failed: {}", kr));
        }
    }
}
