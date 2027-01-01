//! Shared static-triage report data structures and lightweight hashing utilities.
//! Used by both the lean `CrackOrTrap` UI executable and the standalone `crackortrap-static` worker.

#![allow(dead_code)]

use anyhow::{Context, Result};
use md5::Md5;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeSectionInfo {
    pub name: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub entropy: f64,
    pub permissions: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeAnalysis {
    pub architecture: String,
    pub subsystem: String,
    pub is_dll: bool,
    pub is_dotnet: bool,
    pub compile_time_utc: String,
    pub timestamp_anomaly: Option<String>,
    pub has_embedded_signature_table: bool,
    pub tls_callbacks_present: bool,
    pub total_imports: usize,
    pub imported_dll_count: usize,
    pub imported_dlls_sample: Vec<String>,
    pub suspicious_api_imports: BTreeMap<String, Vec<String>>,
    pub sections: Vec<PeSectionInfo>,
    pub rwx_sections: Vec<String>,
    pub high_entropy_sections: Vec<String>,
    pub packer_hints: Vec<String>,
    pub likely_packed: bool,
    pub overlay_size_bytes: u64,
    pub overlay_size_human: String,
    pub overlay_ratio_percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveAnalysis {
    #[serde(default)]
    pub format_note: String,
    pub total_entries: usize,
    pub is_password_protected: bool,
    pub encrypted_entry_count: usize,
    pub risky_nested_files: Vec<String>,
    pub sample_entries: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LnkAnalysis {
    pub target_path: Option<String>,
    pub relative_path: Option<String>,
    pub arguments: Option<String>,
    pub working_dir: Option<String>,
    pub icon_location: Option<String>,
    pub show_command: String,
    pub suspicious_indicators: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StringRedFlag {
    pub indicator: String,
    pub severity: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IocStrings {
    pub scanned_partially: bool,
    pub external_urls: Vec<String>,
    pub external_ips: Vec<String>,
    pub suspicious_string_hits: Vec<StringRedFlag>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraMatch {
    pub rule: String,
    pub category: String,
    pub severity: String,
    pub description: String,
    pub matched_patterns: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct YaraScanReport {
    pub engine: String,
    pub available: bool,
    pub rule_files: Vec<String>,
    #[serde(default)]
    pub loaded_rule_count: usize,
    pub matches: Vec<YaraMatch>,
    pub errors: Vec<String>,
}

/// Where Windows says a file came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileOrigin {
    /// Windows security zone: 3 = internet, 4 = restricted sites.
    pub zone: u8,
    #[serde(default)]
    pub download_url: Option<String>,
    #[serde(default)]
    pub page_url: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonKind {
    Identical,
    /// A few bytes differ and nothing was added.
    SmallPatch,
    /// Nothing was added, but too much differs for a simple patch.
    LargeChange,
    /// New sections, functions, addresses or appended data.
    AddedContent,
    /// So different that it is another build or another program.
    DifferentProgram,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionChange {
    pub name: String,
    /// `added`, `removed` or `changed`.
    pub change: String,
    pub bytes: u64,
}

/// What differs between the scanned file and the clean original the user picked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileComparison {
    pub original_name: String,
    pub original_sha256: String,
    pub original_signature: String,
    pub kind: ComparisonKind,
    pub changed_bytes: u64,
    pub changed_percent: f64,
    pub size_difference: i64,
    pub sections: Vec<SectionChange>,
    /// Section the program now starts in, when that changed.
    pub new_start_section: Option<String>,
    /// Added data after the last section, without signatures.
    pub appended_bytes: u64,
    pub added_imports: Vec<String>,
    /// Added functions that malware often uses, as `group: function`.
    pub added_risky_imports: Vec<String>,
    pub removed_imports: usize,
    pub added_addresses: Vec<String>,
    pub added_indicators: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalStaticReport {
    pub file_name: String,
    pub file_path: String,
    pub extension: String,
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
    pub size_bytes: u64,
    pub size_human: String,
    pub magic_hex: String,
    pub detected_format: String,
    pub overall_entropy: f64,
    pub authenticode: Value,
    pub pe_analysis: Option<PeAnalysis>,
    pub archive_analysis: Option<ArchiveAnalysis>,
    #[serde(default)]
    pub lnk_analysis: Option<LnkAnalysis>,
    pub ioc_strings: IocStrings,
    pub yarax: YaraScanReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<FileOrigin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparison: Option<FileComparison>,
}

pub fn format_size(num_bytes: u64) -> String {
    let mut size = num_bytes as f64;
    for unit in ["B", "KB", "MB", "GB", "TB"] {
        if size < 1024.0 || unit == "TB" {
            return if unit == "B" {
                format!("{num_bytes} B")
            } else {
                format!("{size:.2} {unit}")
            };
        }
        size /= 1024.0;
    }
    format!("{num_bytes} B")
}

pub fn entropy_from_counts(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut ent = 0.0;
    for &c in counts {
        if c > 0 {
            let p = c as f64 / total_f;
            ent -= p * p.log2();
        }
    }
    (ent * 10000.0).round() / 10000.0
}

#[allow(dead_code)]
pub fn slice_entropy(data: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    entropy_from_counts(&counts, data.len() as u64)
}

pub fn detect_format(magic: &[u8], ext: &str) -> String {
    if magic.starts_with(b"MZ") {
        return "Windows PE Executable / DLL (MZ)".into();
    }
    if magic.starts_with(b"PK\x05\x06") {
        return format!("Empty ZIP Archive ({ext})");
    }
    if magic.starts_with(b"PK\x03\x04") {
        let e = if ext.is_empty() { ".zip" } else { ext };
        return format!("ZIP / Office / JAR Archive ({e})");
    }
    if magic.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return "7-Zip Archive".into();
    }
    if magic.starts_with(b"Rar!\x1a\x07") {
        return "RAR Archive".into();
    }
    if magic.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return format!("Windows Installer / OLE Compound File ({ext})");
    }
    if magic.starts_with(b"%PDF-") {
        return "PDF Document".into();
    }
    if magic.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        return "PNG Image".into();
    }
    if magic.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return "JPEG Image".into();
    }
    if magic.starts_with(b"MSCF") {
        return "Microsoft Cabinet Archive (.cab)".into();
    }
    if magic.starts_with(&[0x1F, 0x8B]) {
        return "GZIP Archive".into();
    }
    if magic.starts_with(b"BZh") {
        return "BZIP2 Archive".into();
    }
    if magic.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00]) {
        return "XZ Archive".into();
    }
    if magic.starts_with(b"GIF8") {
        return "GIF Image".into();
    }
    if magic.starts_with(b"\x7fELF") {
        return "Linux ELF Binary".into();
    }
    if magic.starts_with(&[0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]) {
        return "Windows Shortcut (.lnk)".into();
    }
    if matches!(ext, ".iso" | ".img" | ".vhd" | ".vhdx") {
        return format!("Disk Image ({ext})");
    }
    if magic.is_empty() {
        return "Empty file (0 bytes)".into();
    }
    if matches!(
        ext,
        ".vbe" | ".jse" | ".wsf" | ".wsh" | ".psm1" | ".sh" | ".ps1" | ".bat" | ".cmd" | ".vbs" | ".js" | ".py" | ".hta" | ".reg"
    ) {
        return format!("Script / Text File ({ext})");
    }
    let e = if ext.is_empty() { "no extension" } else { ext };
    format!("Unknown / Raw ({e})")
}

pub struct BasicFileMetrics {
    pub file_name: String,
    pub abs_path: String,
    pub ext: String,
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
    pub total_size: u64,
    pub magic_bytes: Vec<u8>,
    pub magic_hex: String,
    pub detected_format: String,
    pub overall_entropy: f64,
}

pub fn compute_basic_metrics(
    filepath: &Path,
    checkpoint: &impl Fn() -> Result<bool>,
) -> Result<BasicFileMetrics> {
    let mut file = File::open(filepath)
        .with_context(|| format!("Unable to open file {}", filepath.display()))?;

    let mut sha256_h = Sha256::new();
    let mut sha1_h = Sha1::new();
    let mut md5_h = Md5::new();
    let mut counts = [0u64; 256];
    let mut total_size: u64 = 0;
    let mut magic_bytes = Vec::new();
    let mut buf = vec![0u8; 1024 * 1024];

    loop {
        checkpoint()?;
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        if magic_bytes.is_empty() {
            magic_bytes.extend_from_slice(&slice[..n.min(32)]);
        }
        sha256_h.update(slice);
        sha1_h.update(slice);
        md5_h.update(slice);
        for &b in slice {
            counts[b as usize] += 1;
        }
        total_size += n as u64;
    }

    let file_name = filepath
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".into());
    let ext = filepath
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_lowercase()))
        .unwrap_or_default();
    let abs_path = fs::canonicalize(filepath)
        .unwrap_or_else(|_| filepath.to_path_buf())
        .display()
        .to_string()
        .trim_start_matches(r"\\?\")
        .to_string();

    let overall_entropy = entropy_from_counts(&counts, total_size);
    let magic_hex = hex::encode_upper(&magic_bytes[..magic_bytes.len().min(16)]);
    let detected_format = detect_format(&magic_bytes, &ext);

    Ok(BasicFileMetrics {
        file_name,
        abs_path,
        ext,
        sha256: hex::encode(sha256_h.finalize()),
        sha1: hex::encode(sha1_h.finalize()),
        md5: hex::encode(md5_h.finalize()),
        total_size,
        magic_bytes,
        magic_hex,
        detected_format,
        overall_entropy,
    })
}

/// Fast streaming SHA-256 + byte size calculation (~10-50ms) so all cloud & offline scanners
/// can start immediately in parallel with Local PE & YARA-X instead of waiting for static analysis first.
pub fn compute_fast_sha256_and_size(filepath: &Path) -> Result<(String, u64)> {
    let mut file = File::open(filepath)
        .with_context(|| format!("Unable to open file {}", filepath.display()))?;
    let mut sha256_h = Sha256::new();
    let mut total_size: u64 = 0;
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        sha256_h.update(&buf[..n]);
        total_size += n as u64;
    }
    Ok((hex::encode(sha256_h.finalize()), total_size))
}

pub fn build_hash_only_report(
    metrics: BasicFileMetrics,
    authenticode_status: &str,
    yara_engine_label: &str,
    yara_error: Option<String>,
) -> LocalStaticReport {
    LocalStaticReport {
        file_name: metrics.file_name,
        file_path: metrics.abs_path,
        extension: metrics.ext,
        sha256: metrics.sha256,
        sha1: metrics.sha1,
        md5: metrics.md5,
        size_bytes: metrics.total_size,
        size_human: format_size(metrics.total_size),
        magic_hex: metrics.magic_hex,
        detected_format: metrics.detected_format,
        overall_entropy: metrics.overall_entropy,
        authenticode: json!({"Status": authenticode_status}),
        pe_analysis: None,
        archive_analysis: None,
        lnk_analysis: None,
        ioc_strings: IocStrings {
            scanned_partially: false,
            external_urls: vec![],
            external_ips: vec![],
            suspicious_string_hits: vec![],
        },
        yarax: YaraScanReport {
            engine: yara_engine_label.into(),
            available: false,
            rule_files: vec![],
            loaded_rule_count: 0,
            matches: vec![],
            errors: yara_error.into_iter().collect(),
        },
        origin: None,
        comparison: None,
    }
}
