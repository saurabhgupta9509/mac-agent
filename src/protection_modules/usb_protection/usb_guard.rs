//! protection_modules/usb_protection/usb_guard.rs
//!
//! ╔══════════════════════════════════════════════════════════════════════════════╗
//! ║        macOS External Device Protection (Event-Driven + Fail-Safe)          ║
//! ║                                                                              ║
//! ║  [TIER 1] EVENT-DRIVEN PRE-MOUNT BLOCKING (DiskArbitration CFRunLoop)       ║
//! ║  • DARegisterDiskMountApprovalCallback intercepts mount BEFORE /Volumes/.   ║
//! ║  • Returns DADissenter (kDAReturnNotPermitted) AND queues immediate alert.  ║
//! ║                                                                              ║
//! ║  [TIER 2] EVENT-DRIVEN IOKIT HOTPLUG (Mobile MTP/PTP + USB Devices)         ║
//! ║  • IOServiceAddMatchingNotification(IOUSBHostDevice) detects phones & USBs. ║
//! ║  • Kills transfer helpers & queues MOBILE_DEVICE_BLOCK alert immediately.   ║
//! ║                                                                              ║
//! ║  [TIER 3] ACTIVE MOUNT WATCHDOG FALLBACK                                     ║
//! ║  • Scans /Volumes/ as fallback for already-mounted drives before startup.   ║
//! ╚══════════════════════════════════════════════════════════════════════════════╝

use std::any::Any;
use std::collections::HashSet;
use std::error::Error;
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use log::{info, warn};

use crate::policy::policy_engine::PolicyEngine;
use crate::core::communication::ServerCommunicator;
use crate::protection_modules::ProtectionModule;
use crate::policy::policy_constants::*;
use crate::platform::macos::disk_arbitration::{DiskActionVerdict, DiskArbitrationSession, DiskEventInfo};
use crate::protection_modules::usb_protection::mobile_block;
use crate::protection_modules::usb_protection::usb_monitor::{UsbHotplugEvent, UsbMonitor};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExternalDeviceType {
    UsbFlash,
    ExternalSsd,
    SdCard,
    Mobile,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UsbPolicyData {
    #[serde(rename = "blockUsb")]
    pub block_usb: Option<bool>,
    #[serde(rename = "blockSsd")]
    pub block_ssd: Option<bool>,
    #[serde(rename = "blockSdCard")]
    pub block_sd_card: Option<bool>,
    #[serde(rename = "blockMobile")]
    pub block_mobile: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalDeviceInfo {
    pub bsd_name: String,
    pub mount_point: String,
    pub volume_name: String,
    pub serial_number: String,
    pub total_size: u64,
    pub device_type: ExternalDeviceType,
    pub insertion_time: u64,
}

#[derive(Debug, Clone)]
struct PendingUsbAlert {
    alert_type: String,
    description: String,
    device_info: String,
    severity: String,
    action_taken: String,
}

#[derive(Debug, Clone, Default)]
struct PolicyStateSnapshot {
    block_usb_active: bool,
    block_mobile_active: bool,
    usb_policy: UsbPolicyData,
}

pub struct UsbProtectionModule {
    known_devices: HashSet<String>,
    policy_state: Arc<RwLock<PolicyStateSnapshot>>,
    alert_rx: mpsc::UnboundedReceiver<PendingUsbAlert>,
    _da_session: DiskArbitrationSession,
}

impl UsbProtectionModule {
    pub fn new() -> Self {
        let policy_holder = Arc::new(RwLock::new(PolicyStateSnapshot::default()));
        let (alert_tx, alert_rx) = mpsc::unbounded_channel::<PendingUsbAlert>();

        // ── Tier 1: Event-Driven DiskArbitration Pre-Mount Interceptor ────────
        let mut session = DiskArbitrationSession::new();
        let da_policy = policy_holder.clone();
        let da_tx = alert_tx.clone();
        let _ = session.start_with_approval(Arc::new(move |info: &DiskEventInfo| {
            if !info.is_removable {
                return DiskActionVerdict::Allow;
            }

            let state = da_policy.read().clone();
            if !state.block_usb_active && !state.block_mobile_active {
                return DiskActionVerdict::Allow;
            }

            let dev_type = classify_device(&info.protocol, &info.media_name, info.size_bytes);
            let should_block = should_block_storage_type(&state, &dev_type);

            if should_block {
                let (label, alert_type) = device_type_labels(&dev_type);
                let dev_name = if !info.volume_name.is_empty() {
                    info.volume_name.clone()
                } else if !info.media_name.is_empty() {
                    info.media_name.clone()
                } else {
                    info.bsd_name.clone()
                };
                let desc = format!(
                    "Blocked mount attempt for {}: {} (Protocol={}, BSD={}, Size={} bytes)",
                    label, dev_name, info.protocol, info.bsd_name, info.size_bytes
                );
                let d_info = format!(
                    "Type: {}, Protocol: {}, BSD: {}, Volume: {}, Size: {} bytes",
                    label, info.protocol, info.bsd_name, dev_name, info.size_bytes
                );
                let _ = da_tx.send(PendingUsbAlert {
                    alert_type: alert_type.to_string(),
                    description: desc,
                    device_info: d_info,
                    severity: "CRITICAL".to_string(),
                    action_taken: "BLOCKED".to_string(),
                });
                DiskActionVerdict::Block(format!("{} blocked by DLP policy ({})", label, info.bsd_name))
            } else {
                DiskActionVerdict::Allow
            }
        }));

        // ── Tier 2: Event-Driven IOKit USB/Mobile Hotplug Listener ────────────
        let io_policy = policy_holder.clone();
        let io_tx = alert_tx;
        UsbMonitor::start_with_handler(Arc::new(move |ev: UsbHotplugEvent| {
            let state = io_policy.read().clone();
            let block_mobile = state.block_mobile_active
                || (state.block_usb_active && state.usb_policy.block_mobile.unwrap_or(false));

            if ev.is_mobile && block_mobile {
                mobile_block::block_mtp_ptp_devices();
                let desc = format!(
                    "Blocked unauthorized Mobile Device (MTP/PTP): {} {} (VID={:04x} PID={:04x} Serial={})",
                    ev.vendor_name, ev.product_name, ev.vendor_id, ev.product_id, ev.serial_number
                );
                let d_info = format!(
                    "Type: Mobile Smartphone (MTP/PTP), Vendor ID: {:04x}, Product ID: {:04x}, Serial: {}, Model: {} {}",
                    ev.vendor_id, ev.product_id, ev.serial_number, ev.vendor_name, ev.product_name
                );
                let _ = io_tx.send(PendingUsbAlert {
                    alert_type: "MOBILE_DEVICE_BLOCK".to_string(),
                    description: desc,
                    device_info: d_info,
                    severity: "CRITICAL".to_string(),
                    action_taken: "BLOCKED".to_string(),
                });
            }
        }));

        UsbProtectionModule {
            known_devices: HashSet::new(),
            policy_state: policy_holder,
            alert_rx,
            _da_session: session,
        }
    }

    async fn execute_monitoring(
        &mut self,
        policy_engine: &PolicyEngine,
        communicator: &ServerCommunicator,
        agent_id: u64,
        token: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let block_usb_active = policy_engine.is_policy_active(POLICY_USB_STORAGE_BLOCK);
        let block_mobile_active = policy_engine.is_policy_active(POLICY_MOBILE_DEVICE_BLOCK);

        let usb_policy: UsbPolicyData = if block_usb_active {
            policy_engine.get_policy_json_data(POLICY_USB_STORAGE_BLOCK)
        } else if block_mobile_active {
            policy_engine.get_policy_json_data(POLICY_MOBILE_DEVICE_BLOCK)
        } else {
            UsbPolicyData::default()
        };

        let snapshot = PolicyStateSnapshot {
            block_usb_active,
            block_mobile_active,
            usb_policy: usb_policy.clone(),
        };
        *self.policy_state.write() = snapshot.clone();

        // Drain all event-driven alerts queued by DiskArbitration / IOKit callbacks
        while let Ok(alert) = self.alert_rx.try_recv() {
            let payload = serde_json::json!({
                "agentId": agent_id,
                "alertType": alert.alert_type,
                "description": alert.description,
                "deviceInfo": alert.device_info,
                "severity": alert.severity,
                "actionTaken": alert.action_taken,
                "agentHostname": whoami::devicename(),
                "platform": "macOS",
            });
            let _ = communicator.send_alert(agent_id, token, &payload).await;
        }

        // Tier 3 Fallback: Scan currently mounted volumes (e.g. plugged in before agent started)
        let current_devices = self.scan_external_devices();
        for device in &current_devices {
            let is_new = !self.known_devices.contains(&device.serial_number);
            let should_block = should_block_storage_type(&snapshot, &device.device_type);

            if is_new {
                info!("🎯 External volume detected: {} ({:?})", device.serial_number, device.device_type);
                self.known_devices.insert(device.serial_number.clone());

                if should_block {
                    warn!("🚫 External device BLOCKED by policy: {}", device.bsd_name);
                    self.block_and_eject(device, communicator, agent_id, token).await?;
                    continue;
                }

                if policy_engine.is_policy_active(POLICY_USB_DEVICE_MONITOR) {
                    self.send_device_event(device, "MONITORED", "MEDIUM", communicator, agent_id, token).await?;
                }
            } else if should_block {
                self.eject_silently(device);
            }
        }

        let block_mobile = block_mobile_active || usb_policy.block_mobile.unwrap_or(false);
        if block_mobile {
            mobile_block::block_mtp_ptp_devices();
        }

        let current_serials: HashSet<String> = current_devices
            .iter()
            .map(|d| d.serial_number.clone())
            .collect();
        self.known_devices.retain(|s| current_serials.contains(s));

        Ok(())
    }

    fn scan_external_devices(&self) -> Vec<ExternalDeviceInfo> {
        let mut devices = Vec::new();
        let volumes = match std::fs::read_dir("/Volumes") {
            Ok(v) => v,
            Err(_) => return devices,
        };

        for entry in volumes.flatten() {
            let path = entry.path();
            let vol_name = entry.file_name().to_string_lossy().to_string();
            if vol_name == "Macintosh HD" || vol_name.starts_with('.') {
                continue;
            }
            if let Some(device) = self.get_device_info_for_volume(&path, &vol_name) {
                devices.push(device);
            }
        }
        devices
    }

    fn get_device_info_for_volume(&self, path: &std::path::Path, vol_name: &str) -> Option<ExternalDeviceInfo> {
        let output = Command::new("diskutil")
            .arg("info")
            .arg(path.to_str()?)
            .output()
            .ok()?;

        let info = String::from_utf8_lossy(&output.stdout);
        let protocol = extract_field(&info, "Protocol:").unwrap_or_default();
        let media_type = extract_field(&info, "Media Type:").unwrap_or_default();
        let removable_val = extract_field(&info, "Removable Media:").unwrap_or_default();
        let internal_val = extract_field(&info, "Device Location:").unwrap_or_default();

        let proto_lower = protocol.to_ascii_lowercase();
        let rem_lower = removable_val.to_ascii_lowercase();
        let loc_lower = internal_val.to_ascii_lowercase();

        let is_removable = rem_lower == "yes"
            || rem_lower == "removable"
            || loc_lower.contains("external")
            || proto_lower.contains("usb")
            || proto_lower.contains("sd");

        if !is_removable {
            return None;
        }

        let bsd_name = extract_field(&info, "Device Node:")
            .unwrap_or_default()
            .trim_start_matches("/dev/")
            .to_string();

        let total_size = extract_field(&info, "Disk Size:")
            .map(|s| parse_disk_size_bytes(&s))
            .unwrap_or(0);

        let device_type = classify_device(&protocol, &media_type, total_size);
        let serial = extract_field(&info, "Volume UUID:").unwrap_or_else(|| bsd_name.clone());

        Some(ExternalDeviceInfo {
            bsd_name,
            mount_point: path.to_string_lossy().to_string(),
            volume_name: vol_name.to_string(),
            serial_number: serial,
            total_size,
            device_type,
            insertion_time: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        })
    }

    async fn block_and_eject(
        &self,
        device: &ExternalDeviceInfo,
        communicator: &ServerCommunicator,
        agent_id: u64,
        token: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        self.eject_silently(device);
        info!("🛡️ [UsbGuard] Force unmounted and ejected: {}", device.bsd_name);
        self.send_device_event(device, "BLOCKED", "CRITICAL", communicator, agent_id, token).await?;
        Ok(())
    }

    fn eject_silently(&self, device: &ExternalDeviceInfo) {
        let _ = Command::new("diskutil")
            .args(["unmount", "force", &device.mount_point])
            .output();
        let _ = Command::new("diskutil")
            .args(["eject", &format!("/dev/{}", device.bsd_name)])
            .output();
    }

    async fn send_device_event(
        &self,
        device: &ExternalDeviceInfo,
        action: &str,
        severity: &str,
        communicator: &ServerCommunicator,
        agent_id: u64,
        token: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let (label, base_alert_type) = device_type_labels(&device.device_type);
        let alert_type = if action == "BLOCKED" {
            base_alert_type.to_string()
        } else {
            format!("EXTERNAL_DEVICE_{}", action)
        };
        let description = format!(
            "{} {}: {} (BSD={}, Mount={}, Size={} bytes)",
            action, label, device.volume_name, device.bsd_name, device.mount_point, device.total_size
        );
        let device_info = format!(
            "Type: {}, Volume: {}, BSD: {}, Serial: {}, Size: {} bytes",
            label, device.volume_name, device.bsd_name, device.serial_number, device.total_size
        );

        let payload = serde_json::json!({
            "agentId": agent_id,
            "alertType": alert_type,
            "description": description,
            "deviceInfo": device_info,
            "severity": severity,
            "actionTaken": action,
            "agentHostname": whoami::devicename(),
            "platform": "macOS",
        });

        communicator.send_alert(agent_id, token, &payload).await?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl ProtectionModule for UsbProtectionModule {
    async fn execute(
        &mut self,
        policy_engine: &PolicyEngine,
        communicator: &ServerCommunicator,
        agent_id: u64,
        token: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        self.execute_monitoring(policy_engine, communicator, agent_id, token).await
    }

    fn get_name(&self) -> &str { "ExternalDeviceProtection" }
    fn as_any(&mut self) -> &mut dyn Any { self }
    fn as_any_mut(&mut self) -> &mut dyn Any { self }
}

fn should_block_storage_type(state: &PolicyStateSnapshot, dev_type: &ExternalDeviceType) -> bool {
    let has_storage_block = state.usb_policy.block_usb.unwrap_or(false)
        || state.usb_policy.block_ssd.unwrap_or(false)
        || state.usb_policy.block_sd_card.unwrap_or(false);
    let block_active = state.block_usb_active || (state.block_mobile_active && has_storage_block);
    if !block_active {
        return false;
    }

    match dev_type {
        ExternalDeviceType::UsbFlash => state.usb_policy.block_usb.unwrap_or(true),
        ExternalDeviceType::ExternalSsd => state.usb_policy.block_ssd.unwrap_or(true),
        ExternalDeviceType::SdCard => state.usb_policy.block_sd_card.unwrap_or(true),
        ExternalDeviceType::Unknown => true,
        ExternalDeviceType::Mobile => state.usb_policy.block_mobile.unwrap_or(state.block_mobile_active),
    }
}

fn device_type_labels(dev_type: &ExternalDeviceType) -> (&'static str, &'static str) {
    match dev_type {
        ExternalDeviceType::UsbFlash => ("USB Flash Drive", "USB_DEVICE_BLOCK"),
        ExternalDeviceType::ExternalSsd => ("External SSD/HDD", "EXTERNAL_SSD_BLOCK"),
        ExternalDeviceType::SdCard => ("SD/MMC Card", "SD_CARD_BLOCK"),
        ExternalDeviceType::Mobile => ("Mobile Smartphone (MTP/PTP)", "MOBILE_DEVICE_BLOCK"),
        ExternalDeviceType::Unknown => ("USB Storage Device", "USB_DEVICE_BLOCK"),
    }
}

fn extract_field(info: &str, key: &str) -> Option<String> {
    for line in info.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with(key) {
            return trimmed.splitn(2, ':').nth(1).map(|s| s.trim().to_string());
        }
    }
    None
}

/// Parses `diskutil info` Disk Size e.g. `"31.0 GB (31012345678 Bytes) (exactly ...)"` -> `31012345678`.
pub fn parse_disk_size_bytes(raw: &str) -> u64 {
    if let Some(idx) = raw.find('(') {
        let after = &raw[idx + 1..];
        if let Some(num_str) = after.split_whitespace().next() {
            if let Ok(bytes) = num_str.parse::<u64>() {
                return bytes;
            }
        }
    }
    raw.split_whitespace()
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

pub fn classify_device(protocol: &str, media_type: &str, size_bytes: u64) -> ExternalDeviceType {
    let proto_lower = protocol.to_ascii_lowercase();
    let media_lower = media_type.to_ascii_lowercase();

    if proto_lower.contains("sd") || media_lower.contains("sd card") || media_lower.contains("card reader") {
        return ExternalDeviceType::SdCard;
    }
    if media_lower.contains("ssd")
        || media_lower.contains("nvme")
        || proto_lower.contains("thunderbolt")
        || size_bytes > 64 * 1024 * 1024 * 1024
    {
        return ExternalDeviceType::ExternalSsd;
    }
    if proto_lower.contains("usb") {
        return ExternalDeviceType::UsbFlash;
    }
    ExternalDeviceType::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_diskutil_size_bytes_and_classifies_devices() {
        let size_usb = parse_disk_size_bytes("31.0 GB (31012345678 Bytes) (exactly 60571008 512-Byte-Blocks)");
        assert_eq!(size_usb, 31012345678);
        assert_eq!(classify_device("USB", "Generic", size_usb), ExternalDeviceType::UsbFlash);

        let size_ssd = parse_disk_size_bytes("1.0 TB (1000204886016 Bytes)");
        assert_eq!(size_ssd, 1000204886016);
        assert_eq!(classify_device("USB", "External SSD", size_ssd), ExternalDeviceType::ExternalSsd);
        assert_eq!(classify_device("Secure Digital", "SD Card", 64_000_000_000), ExternalDeviceType::SdCard);
    }
}
