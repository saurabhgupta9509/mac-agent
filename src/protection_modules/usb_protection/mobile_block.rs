//! protection_modules/usb_protection/mobile_block.rs
//! Blocks MTP/PTP mobile file transfer sessions on macOS.

use std::process::Command;

/// Terminate macOS mobile file-transfer helpers (MTP/PTP/iOS transfer).
pub fn block_mtp_ptp_devices() {
    let procs = [
        "Android File Transfer",
        "MacDroid",
        "OpenMTP",
        "Image Capture",
        "ptpcamerad",
    ];
    for proc in &procs {
        let _ = Command::new("pkill").args(["-9", "-f", proc]).output();
    }
}
