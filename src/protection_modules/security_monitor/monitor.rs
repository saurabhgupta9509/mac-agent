//! protection_modules/security_monitor/monitor.rs
//!
//! macOS Security Monitor — Silent Screen Capture + Apple Vision OCR + High-Accuracy PII Engine.
//!
//! Matches Linux/Backend `OcrAgentController.java` contract:
//! - Policy check: `POLICY_OCR_MONITOR` ("OCR_MONITOR")
//! - Capture: `screencapture -x -t png` (silent: no shutter sound, no flash/thumbnail)
//! - OCR: Built-in macOS Apple Vision (`VNRecognizeTextRequest`) with `tesseract` fallback
//! - PII Engine: Aadhaar (Verhoeff checksum + context), PAN, Credit Card (Luhn checksum),
//!   SSN, IFSC, Passport, Email, Phone, Credentials, Sensitive Labels
//! - APIs: `/api/agent/ocr/screenshot`, `/api/agent/ocr/live`, `/api/agent/ocr/status`,
//!   `/api/agent/ocr/violation`, and `/api/agent/alerts`

use std::any::Any;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use log::{error, info, warn};
use regex::Regex;

use crate::core::communication::ServerCommunicator;
use crate::policy::policy_constants::POLICY_OCR_MONITOR;
use crate::policy::policy_engine::PolicyEngine;
use crate::protection_modules::ProtectionModule;

const SCREENSHOT_INTERVAL_SECS: u64 = 5;
const SCREENSHOTS_DIR: &str = "/Library/Application Support/DLPAgent/screenshots";

#[derive(Debug, Clone)]
pub struct PiiViolation {
    pub rule_type: String,
    pub matched_text: String,
    pub confidence: f32,
    pub severity: &'static str,
    pub score_weight: f32,
}

pub struct SecurityMonitorModule {
    pub agent_id: u64,
    pub last_screenshot_time: u64,
    pub violation_count: Arc<AtomicU32>,
    pub screenshots_dir: PathBuf,
    was_enabled: bool,
    ocr_busy: Arc<AtomicBool>,
}

impl SecurityMonitorModule {
    pub fn new(agent_id: u64) -> Self {
        let dir = PathBuf::from(SCREENSHOTS_DIR);
        let _ = std::fs::create_dir_all(&dir);
        SecurityMonitorModule {
            agent_id,
            last_screenshot_time: 0,
            violation_count: Arc::new(AtomicU32::new(0)),
            screenshots_dir: dir,
            was_enabled: false,
            ocr_busy: Arc::new(AtomicBool::new(false)),
        }
    }

    async fn execute_monitoring(
        &mut self,
        policy_engine: &PolicyEngine,
        communicator: &ServerCommunicator,
        agent_id: u64,
        token: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let enabled = policy_engine.is_policy_active(POLICY_OCR_MONITOR);

        if !enabled {
            if self.was_enabled {
                self.was_enabled = false;
                let status_payload = serde_json::json!({
                    "agent_id": agent_id,
                    "ocr_enabled": false,
                    "threat_arrow": "STABLE",
                    "trend_color": "gray",
                    "last_screenshot_time": chrono::Utc::now().to_rfc3339(),
                    "threat_score": 0.0,
                    "violations_last_24h": self.violation_count.load(Ordering::Relaxed),
                    "agent_hostname": whoami::devicename(),
                    "username": whoami::username(),
                });
                let _ = communicator.send_ocr_status(token, &status_payload).await;
            }
            return Ok(());
        }
        self.was_enabled = true;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        if now.saturating_sub(self.last_screenshot_time) < SCREENSHOT_INTERVAL_SECS {
            return Ok(());
        }

        // Non-blocking guard: never stall AgentCore's 2s module loop if previous OCR frame is still processing
        if self.ocr_busy.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            return Ok(());
        }
        self.last_screenshot_time = now;

        let busy_flag = self.ocr_busy.clone();
        let violation_counter = self.violation_count.clone();
        let screenshots_dir = self.screenshots_dir.clone();
        let comm = communicator.clone();
        let tok = token.to_string();

        tokio::spawn(async move {
            let res = process_ocr_frame(agent_id, &tok, &comm, &screenshots_dir, &violation_counter, now).await;
            if let Err(e) = res {
                error!("[SecurityMonitor] Background OCR worker error: {}", e);
            }
            busy_flag.store(false, Ordering::SeqCst);
        });

        Ok(())
    }
}

async fn process_ocr_frame(
    agent_id: u64,
    token: &str,
    communicator: &ServerCommunicator,
    screenshots_dir: &Path,
    violation_counter: &AtomicU32,
    now: u64,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    // ── STEP 1: Silent Screenshot Capture (blocking subprocess offloaded) ──
    let file_name = format!("screen_{}.png", now);
    let screenshot_path = screenshots_dir.join(&file_name);
    let capture_path = screenshot_path.clone();

    let captured = tokio::task::spawn_blocking(move || capture_screenshot_macos(&capture_path))
        .await
        .map_err(|e| format!("spawn_blocking capture join error: {}", e))??;
    if !captured {
        return Ok(());
    }

    let img_bytes = std::fs::read(&screenshot_path).unwrap_or_default();
    if img_bytes.is_empty() {
        let _ = std::fs::remove_file(&screenshot_path);
        return Ok(());
    }

    // ── STEP 2: Native Apple Vision OCR (offloaded so async runtime stays responsive) ──
    let ocr_path = screenshot_path.clone();
    let ocr_text = tokio::task::spawn_blocking(move || run_ocr_on_image(&ocr_path))
        .await
        .unwrap_or_default();

    // ── STEP 3: High-Accuracy PII Rule Engine ────────────────────────────
    let violations = scan_text_for_violations(&ocr_text);
    let threat_score = compute_threat_score(&violations);

    // ── STEP 4: Upload Screenshot & Post Live + Status to OcrAgentController ──
    let azure_path = communicator
        .upload_ocr_screenshot(agent_id, token, img_bytes.clone(), &file_name)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| screenshot_path.to_string_lossy().to_string());

    let now_iso = chrono::Utc::now().to_rfc3339();
    let primary_context = violations
        .first()
        .map(|v| v.rule_type.clone())
        .unwrap_or_else(|| "GENERAL".to_string());

    let live_payload = serde_json::json!({
        "agent_id": agent_id,
        "timestamp": now_iso,
        "screenshot_path": azure_path,
        "extracted_text": &ocr_text[..ocr_text.len().min(4000)],
        "content_type": if violations.is_empty() { "NORMAL" } else { "SENSITIVE_PII" },
        "language": "en",
        "readability_score": if ocr_text.trim().is_empty() { 0.0 } else { 0.92 },
        "threat_score": threat_score,
        "violation_count": violations.len(),
        "primary_context": primary_context,
        "active": true,
    });
    let _ = communicator.send_ocr_live(token, &live_payload).await;

    let new_total_violations = if violations.is_empty() {
        violation_counter.load(Ordering::Relaxed)
    } else {
        violation_counter.fetch_add(violations.len() as u32, Ordering::SeqCst) + violations.len() as u32
    };

    let trend_color = if threat_score >= 70.0 {
        "red"
    } else if threat_score >= 30.0 {
        "orange"
    } else {
        "green"
    };
    let status_payload = serde_json::json!({
        "agent_id": agent_id,
        "ocr_enabled": true,
        "threat_arrow": if violations.is_empty() { "STABLE" } else { "UP" },
        "trend_color": trend_color,
        "last_screenshot_time": now_iso,
        "threat_score": threat_score,
        "violations_last_24h": new_total_violations,
        "agent_hostname": whoami::devicename(),
        "username": whoami::username(),
    });
    let _ = communicator.send_ocr_status(token, &status_payload).await;

    // ── STEP 5: Post Violations & Unified Alerts ─────────────────────────
    if !violations.is_empty() {
        warn!("[SecurityMonitor] 🚨 {} PII violations detected (score={:.1})", violations.len(), threat_score);

        for v in &violations {
            let _ = communicator
                .send_ocr_violation(
                    agent_id,
                    token,
                    &v.rule_type,
                    &v.matched_text,
                    v.confidence,
                    threat_score,
                    &azure_path,
                    img_bytes.clone(),
                    &file_name,
                )
                .await;
        }

        let alert_summary: Vec<String> = violations
            .iter()
            .map(|v| format!("{}: {}", v.rule_type, v.matched_text))
            .collect();
        let alert_payload = serde_json::json!({
            "agentId": agent_id,
            "agentHostname": whoami::devicename(),
            "alertType": "OCR_VIOLATION",
            "description": format!("Sensitive PII detected on screen: {}", alert_summary.join(" | ")),
            "fileDetails": format!("Screenshot: {}", azure_path),
            "severity": if threat_score >= 70.0 { "HIGH" } else { "MEDIUM" },
            "actionTaken": "DETECTED",
            "platform": "macOS",
        });
        let _ = communicator.send_alert(agent_id, token, &alert_payload).await;
    }

    let _ = std::fs::remove_file(&screenshot_path);
    Ok(())
}

/// Silent screenshot capture (`screencapture -x -t png`: no sound, no thumbnail/flash).
/// Runs in the active console user's Aqua session when invoked from the root LaunchDaemon.
fn capture_screenshot_macos(output_path: &Path) -> Result<bool, Box<dyn Error + Send + Sync>> {
    let out_str = output_path.to_str().unwrap_or("");
    if out_str.is_empty() {
        return Ok(false);
    }

    // Try inside active console user's GUI session first (required for root LaunchDaemon)
    if let Some(uid) = active_console_uid() {
        let res = Command::new("launchctl")
            .args(["asuser", &uid.to_string(), "/usr/sbin/screencapture", "-x", "-t", "png", out_str])
            .output();
        if let Ok(o) = res {
            if o.status.success() && output_path.exists() {
                return Ok(true);
            }
        }
    }

    // Fallback: direct screencapture
    let result = Command::new("/usr/sbin/screencapture")
        .args(["-x", "-t", "png", out_str])
        .output()?;

    if result.status.success() && output_path.exists() {
        return Ok(true);
    }

    error!("[SecurityMonitor] Silent screenshot capture failed.");
    Ok(false)
}

fn active_console_uid() -> Option<u32> {
    let out = Command::new("stat").args(["-f", "%u", "/dev/console"]).output().ok()?;
    let uid = String::from_utf8_lossy(&out.stdout).trim().parse::<u32>().ok()?;
    if uid > 500 { Some(uid) } else { None }
}

/// Built-in macOS Apple Vision OCR (`VNRecognizeTextRequest`), with `tesseract` CLI fallback.
fn run_ocr_on_image(image_path: &Path) -> String {
    let path_str = image_path.to_str().unwrap_or("");
    if path_str.is_empty() {
        return String::new();
    }

    // Method 1: Native macOS Vision.framework via swift (accurate, zero external install)
    #[cfg(target_os = "macos")]
    {
        let swift_code = r#"
import Foundation
import Vision
import AppKit

let args = CommandLine.arguments
guard args.count > 1, let img = NSImage(contentsOfFile: args[1]),
      let cgImg = img.cgImage(forProposedRect: nil, context: nil, hints: nil) else { exit(1) }

let req = VNRecognizeTextRequest()
req.recognitionLevel = .accurate
req.usesLanguageCorrection = true
let handler = VNImageRequestHandler(cgImage: cgImg, options: [:])
try? handler.perform([req])
let lines = (req.results ?? []).compactMap { $0.topCandidates(1).first?.string }
print(lines.joined(separator: "\n"))
"#;
        if let Ok(out) = Command::new("/usr/bin/swift")
            .args(["-e", swift_code, path_str])
            .output()
        {
            if out.status.success() {
                let txt = String::from_utf8_lossy(&out.stdout).to_string();
                if !txt.trim().is_empty() {
                    return txt;
                }
            }
        }
    }

    // Method 2: Tesseract CLI fallback
    if let Ok(o) = Command::new("tesseract")
        .args([path_str, "stdout", "--psm", "1", "--oem", "3"])
        .output()
    {
        if o.status.success() {
            return String::from_utf8_lossy(&o.stdout).to_string();
        }
    }

    info!("[SecurityMonitor] OCR produced empty text for {}", path_str);
    String::new()
}

/// High-accuracy PII detector with Verhoeff (Aadhaar), Luhn (Credit Card), PAN, SSN, IFSC, etc.
pub fn scan_text_for_violations(text: &str) -> Vec<PiiViolation> {
    let mut violations = Vec::new();
    let lower = text.to_ascii_lowercase();

    // 1. Aadhaar Card (12 digits: XXXX XXXX XXXX / XXXXXXXXXXXX + Verhoeff checksum)
    let aadhaar_re = Regex::new(r"\b([2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4})\b").unwrap();
    let has_aadhaar_ctx = lower.contains("aadhaar")
        || lower.contains("aadhar")
        || lower.contains("uidai")
        || lower.contains("government of india")
        || lower.contains("unique identification")
        || lower.contains("dob")
        || lower.contains("yob");

    for cap in aadhaar_re.captures_iter(text) {
        let raw = &cap[1];
        let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() == 12 && verhoeff_validate(&digits) {
            let conf = if has_aadhaar_ctx { 0.99 } else { 0.88 };
            violations.push(PiiViolation {
                rule_type: "AADHAAR".to_string(),
                matched_text: mask_aadhaar(&digits),
                confidence: conf,
                severity: "HIGH",
                score_weight: 45.0,
            });
            break;
        }
    }

    // 2. PAN Card (ABCDE1234F)
    let pan_re = Regex::new(r"\b([A-Z]{3}[ABCFGHLJPTF][A-Z][0-9]{4}[A-Z])\b").unwrap();
    if let Some(m) = pan_re.find(text) {
        violations.push(PiiViolation {
            rule_type: "PAN_CARD".to_string(),
            matched_text: mask_keep_last4(m.as_str()),
            confidence: 0.96,
            severity: "HIGH",
            score_weight: 40.0,
        });
    }

    // 3. Credit / Debit Card (13-19 digits + Luhn checksum)
    let cc_re = Regex::new(r"\b((?:\d[\s-]?){13,19})\b").unwrap();
    for cap in cc_re.captures_iter(text) {
        let digits: String = cap[1].chars().filter(|c| c.is_ascii_digit()).collect();
        if (13..=19).contains(&digits.len()) && luhn_validate(&digits) {
            violations.push(PiiViolation {
                rule_type: "CREDIT_CARD".to_string(),
                matched_text: mask_keep_last4(&digits),
                confidence: 0.97,
                severity: "HIGH",
                score_weight: 45.0,
            });
            break;
        }
    }

    // 4. US SSN (XXX-XX-XXXX, excluding invalid prefixes 000/666/9xx)
    let ssn_re = Regex::new(r"\b(\d{3})-(\d{2})-(\d{4})\b").unwrap();
    for cap in ssn_re.captures_iter(text) {
        let area: u32 = cap[1].parse().unwrap_or(0);
        let group: u32 = cap[2].parse().unwrap_or(0);
        let serial: u32 = cap[3].parse().unwrap_or(0);
        if area != 0 && area != 666 && area < 900 && group != 0 && serial != 0 {
            violations.push(PiiViolation {
                rule_type: "SSN".to_string(),
                matched_text: format!("***-**-{}", &cap[3]),
                confidence: 0.94,
                severity: "HIGH",
                score_weight: 40.0,
            });
            break;
        }
    }

    // 5. IFSC Code
    let ifsc_re = Regex::new(r"\b([A-Z]{4}0[A-Z0-9]{6})\b").unwrap();
    if let Some(m) = ifsc_re.find(text) {
        violations.push(PiiViolation {
            rule_type: "IFSC_CODE".to_string(),
            matched_text: m.as_str().to_string(),
            confidence: 0.90,
            severity: "MEDIUM",
            score_weight: 25.0,
        });
    }

    // 6. Credentials / API Keys
    let cred_re = Regex::new(r"(?i)\b(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*\S+").unwrap();
    if cred_re.is_match(text) {
        violations.push(PiiViolation {
            rule_type: "CREDENTIAL".to_string(),
            matched_text: "[REDACTED_CREDENTIAL]".to_string(),
            confidence: 0.92,
            severity: "HIGH",
            score_weight: 40.0,
        });
    }

    // 7. Email & Phone
    let email_re = Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap();
    if let Some(m) = email_re.find(text) {
        violations.push(PiiViolation {
            rule_type: "EMAIL".to_string(),
            matched_text: m.as_str().to_string(),
            confidence: 0.85,
            severity: "MEDIUM",
            score_weight: 15.0,
        });
    }

    let phone_re = Regex::new(r"(?:\+91[\s-]?)?\b[6-9]\d{9}\b").unwrap();
    if let Some(m) = phone_re.find(text) {
        violations.push(PiiViolation {
            rule_type: "PHONE_NUMBER".to_string(),
            matched_text: mask_keep_last4(m.as_str()),
            confidence: 0.80,
            severity: "MEDIUM",
            score_weight: 15.0,
        });
    }

    // 8. Sensitive Labels
    let label_re = Regex::new(r"(?i)\b(confidential|top secret|strictly private|internal only)\b").unwrap();
    if let Some(m) = label_re.find(text) {
        violations.push(PiiViolation {
            rule_type: "SENSITIVE_LABEL".to_string(),
            matched_text: m.as_str().to_string(),
            confidence: 0.78,
            severity: "LOW",
            score_weight: 15.0,
        });
    }

    violations
}

fn compute_threat_score(violations: &[PiiViolation]) -> f32 {
    let sum: f32 = violations.iter().map(|v| v.score_weight).sum();
    sum.min(100.0)
}

fn mask_aadhaar(digits: &str) -> String {
    format!("XXXX-XXXX-{}", &digits[8..12])
}

fn mask_keep_last4(s: &str) -> String {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() <= 4 {
        return "****".to_string();
    }
    format!("****{}", &clean[clean.len() - 4..])
}

/// Official UIDAI Verhoeff checksum algorithm for 12-digit Aadhaar validation.
pub fn verhoeff_validate(num: &str) -> bool {
    const D: [[usize; 10]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
        [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
        [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
        [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
        [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
        [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    ];
    const P: [[usize; 10]; 8] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
        [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
        [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
        [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
        [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
        [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
    ];

    let mut c = 0usize;
    for (i, ch) in num.chars().rev().enumerate() {
        let Some(digit) = ch.to_digit(10) else {
            return false;
        };
        c = D[c][P[i % 8][digit as usize]];
    }
    c == 0
}

/// Luhn checksum for payment cards.
pub fn luhn_validate(num: &str) -> bool {
    let mut sum = 0u32;
    let mut dbl = false;
    for ch in num.chars().rev() {
        let Some(mut d) = ch.to_digit(10) else {
            return false;
        };
        if dbl {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        dbl = !dbl;
    }
    sum % 10 == 0
}

#[async_trait::async_trait]
impl ProtectionModule for SecurityMonitorModule {
    async fn execute(
        &mut self,
        policy_engine: &PolicyEngine,
        communicator: &ServerCommunicator,
        agent_id: u64,
        token: &str,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        self.execute_monitoring(policy_engine, communicator, agent_id, token).await
    }

    fn get_name(&self) -> &str { "SecurityMonitor" }
    fn as_any(&mut self) -> &mut dyn Any { self }
    fn as_any_mut(&mut self) -> &mut dyn Any { self }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_aadhaar_verhoeff_pan_and_luhn_accurately() {
        // Known valid Verhoeff 12-digit test number: 234123412346 (2341 2341 2346)
        assert!(verhoeff_validate("234123412346"));
        assert!(!verhoeff_validate("234123412345")); // Invalid checksum rejected

        let sample = "Government of India\nAadhaar No: 2341 2341 2346\nPAN: ABCPE1234F\nPhone: 9876543210";
        let violations = scan_text_for_violations(sample);

        assert!(violations.iter().any(|v| v.rule_type == "AADHAAR" && v.confidence > 0.95));
        assert!(violations.iter().any(|v| v.rule_type == "PAN_CARD"));
        assert!(violations.iter().any(|v| v.rule_type == "PHONE_NUMBER"));
    }
}
