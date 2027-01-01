//! Scanners that run on this PC: Defender, Detect It Easy, capa and FLOSS.

use super::*;

/// Newest installed Defender command-line scanner. Platform folders are versions such as
/// `4.18.24090.11-0`, which have to be compared as numbers rather than as text.
pub(super) fn find_defender_cli() -> Option<PathBuf> {
    fn version_key(path: &Path) -> Vec<u64> {
        path.file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default()
            .split(['.', '-'])
            .map(|p| p.parse().unwrap_or(0))
            .collect()
    }
    let env_dir = |name: &str, default: &str| {
        PathBuf::from(std::env::var_os(name).unwrap_or_else(|| default.into()))
    };
    let platform = env_dir("ProgramData", r"C:\ProgramData").join(r"Microsoft\Windows Defender\Platform");
    let mut found: Vec<PathBuf> = std::fs::read_dir(platform)
        .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.join("MpCmdRun.exe").is_file()).collect())
        .unwrap_or_default();
    found.sort_by_key(|p| version_key(p));
    found
        .pop()
        .map(|dir| dir.join("MpCmdRun.exe"))
        .or_else(|| {
            let p = env_dir("ProgramFiles", r"C:\Program Files").join(r"Windows Defender\MpCmdRun.exe");
            p.is_file().then_some(p)
        })
}

/// Read an MpCmdRun result: `Ok(Some(name))` = threat, `Ok(None)` = clean, `Err` = the scan did not run.
/// MpCmdRun also exits with 2 when it fails (service disabled, access denied, another AV active),
/// so the exit code alone cannot tell a detection from an error.
pub(super) fn parse_defender_output(exit_code: Option<i32>, stdout: &str, stderr: &str) -> Result<Option<String>> {
    let named_threat = stdout.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        let value = value.trim();
        (key.trim().eq_ignore_ascii_case("Threat") && !value.is_empty()).then(|| value.to_string())
    });
    if named_threat.is_some() {
        return Ok(named_threat);
    }
    let all = format!("{stdout}\n{stderr}");
    let low = all.to_lowercase();
    if low.contains("found no threats") {
        return Ok(None);
    }
    let failure = all
        .lines()
        .map(str::trim)
        .find(|l| {
            let l = l.to_lowercase();
            l.contains("hr =") || l.contains("hr=") || l.contains("failed") || l.contains("error")
        })
        .map(|l| l.chars().take(200).collect::<String>());
    match (exit_code, failure) {
        (Some(0), None) => Ok(None),
        // Localized Windows: no English text to match, but 2 without an error line means a detection.
        (Some(2), None) if !stdout.trim().is_empty() => Ok(Some("Threat detected by Microsoft Defender".into())),
        (code, detail) => Err(anyhow!(
            "Windows Defender could not scan this file (exit {}): {}. Defender may be turned off or replaced by another antivirus.",
            code.map_or("unknown".to_string(), |c| c.to_string()),
            detail.unwrap_or_else(|| "no details reported".into())
        )),
    }
}

/// Local Windows Defender offline scan via MpCmdRun.exe (zero API key, read-only with -DisableRemediation).
pub(super) async fn scan_windows_defender<F>(
    filepath: &Path,
    sha256: &str,
    profile: &ScannerProfile,
    timeout_override: Option<SingleScanTimeout>,
    status_cb: &mut F,
) -> Result<ScanIntelligence>
where
    F: FnMut(&str),
{
    if !cfg!(windows) {
        return Err(anyhow!("Local Windows Defender is only available on Windows."));
    }
    let timeout_secs = resolve_offline_timeout_secs(profile, None, timeout_override);
    status_cb(&format!(
        "Running offline Windows Defender (MpCmdRun.exe) scan ({})...",
        format_timeout_label(timeout_secs),
    ));

    let mp_exe = find_defender_cli()
        .ok_or_else(|| anyhow!("MpCmdRun.exe not found on this Windows system."))?;
    let mp_exe_str = mp_exe.display().to_string();
    let args = [
        "-Scan", "-ScanType", "3", "-File", &filepath.to_string_lossy(), "-DisableRemediation",
    ].map(str::to_owned);
    let (exit_code, stdout, stderr, timed_out) = run_silent_tool(mp_exe, args, timeout_secs).await?;
    if timed_out {
        return Err(anyhow!(
            "Local Windows Defender timed out after {}s.",
            timeout_secs.unwrap_or(0)
        ));
    }
    let threat_name = parse_defender_output(exit_code, &stdout, &stderr)?;
    let exit_code = exit_code.unwrap_or(-1);
    let detected = threat_name.is_some();
    let mut vt_like = Map::new();
    if detected {
        let lbl = threat_name
            .clone()
            .unwrap_or_else(|| "Windows Defender Threat Detected".into());
        vt_like.insert("Microsoft Defender (Local)".into(), json!({"category": "malicious", "result": lbl}));
    } else {
        vt_like.insert("Microsoft Defender (Local)".into(), json!({"category": "undetected", "result": null}));
    }

    let mut notes = vec![format!("Offline MpCmdRun exit code: {exit_code}")];
    if !stderr.trim().is_empty() {
        notes.push(stderr.trim().chars().take(160).collect());
    }

    Ok(ScanIntelligence {
        provider: "Local Windows Defender (Offline)".into(),
        sha256: sha256.to_string(),
        web_url: "https://www.microsoft.com/en-us/wdsi/threats".into(),
        found_in_db: true,
        uploaded_fresh: false,
        rescanned: false,
        skipped_upload_reason: None,
        stats: ScanStats {
            malicious: if detected { 1 } else { 0 },
            suspicious: 0,
            undetected: if detected { 0 } else { 1 },
            harmless: 0,
        },
        popular_threat_label: threat_name.clone().or_else(|| Some("Clean (Offline Defender)".into())),
        reputation: None,
        total_votes: None,
        first_seen: None,
        last_analysis: Some(Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string()),
        times_submitted: None,
        tags: vec!["offline".into(), "microsoft-defender".into()],
        names_seen: vec![],
        categorized_detections: categorize_vt_results(&vt_like),
        sandbox_verdicts: json!({}),
        crowdsourced_yara: vec![],
        crowdsourced_ids: vec![],
        sigma_results: vec![],
        behaviour_summary: json!({}),
        mitre_attack: json!({}),
        community_comments: vec![],
        relationships: json!({}),
        provider_raw_summary: json!({
            "mpcmdrun_path": mp_exe_str,
            "exit_code": exit_code,
            "threat": threat_name,
            "raw_output": stdout,
            "stderr": stderr,
        }),
        enrichment_notes: notes,
    })
}

/// Offline Detect It Easy (`diec.exe`) packer, protector, crypter, compiler & installer identifier (zero upload, silent).
pub(super) async fn scan_die<F>(
    filepath: &Path,
    sha256: &str,
    profile: &ScannerProfile,
    timeout_override: Option<SingleScanTimeout>,
    status_cb: &mut F,
) -> Result<ScanIntelligence>
where
    F: FnMut(&str),
{
    let diec_exe = find_bundled_tool("die/diec.exe")
        .or_else(|| find_bundled_tool("diec.exe"))
        .ok_or_else(|| {
            anyhow!("tools/die/diec.exe not found. Extract Detect It Easy Windows release into tools/die/.")
        })?;

    let timeout_secs = resolve_offline_timeout_secs(profile, Some(90), timeout_override);
    status_cb(&format!(
        "Running offline Detect It Easy (diec.exe, {})...",
        format_timeout_label(timeout_secs),
    ));

    let args = vec![
        "--json".to_string(),
        filepath.to_string_lossy().to_string(),
    ];
    let (exit_code, stdout, stderr, timed_out) = run_silent_tool(diec_exe, args, timeout_secs).await?;
    if timed_out {
        return Err(anyhow!(
            "Detect It Easy timed out after {}s.",
            timeout_secs.unwrap_or(90)
        ));
    }

    let json_start = stdout.find('{');
    let parsed: Value = match json_start.and_then(|i| serde_json::from_str::<Value>(&stdout[i..]).ok()) {
        Some(v) => v,
        None => {
            let err_preview: String = stderr.trim().chars().take(180).collect();
            return Err(anyhow!(
                "Detect It Easy returned no JSON output (exit {:?}): {}",
                exit_code,
                if err_preview.is_empty() { "unsupported file or empty output" } else { &err_preview }
            ));
        }
    };

    let mut detections: Vec<Value> = Vec::new();
    let mut filetypes: Vec<String> = Vec::new();
    let mut tags_set: BTreeSet<String> = BTreeSet::new();
    tags_set.insert("offline".into());
    tags_set.insert("detect-it-easy".into());

    let mut vt_like = Map::new();
    let mut packer_hits = 0u64;
    let mut headline_parts: Vec<String> = Vec::new();
    let mut secondary_parts: Vec<String> = Vec::new();

    if let Some(arr) = parsed.get("detects").and_then(|v| v.as_array()) {
        for block in arr {
            let ftype = block.get("filetype").and_then(|v| v.as_str()).unwrap_or("").trim();
            let part = block.get("parentfilepart").and_then(|v| v.as_str()).unwrap_or("Header").trim();
            let offset = block.get("offset").and_then(|v| v.as_str()).unwrap_or("0").trim();
            let blk_size = block.get("size").and_then(|v| v.as_str()).unwrap_or("").trim();
            if !ftype.is_empty() && !filetypes.iter().any(|x| x == ftype) {
                filetypes.push(ftype.to_string());
                tags_set.insert(ftype.to_lowercase());
            }
            if let Some(vals) = block.get("values").and_then(|v| v.as_array()) {
                for val in vals {
                    let dtype = val.get("type").and_then(|v| v.as_str()).unwrap_or("info").trim();
                    let name = val.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let version = val.get("version").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let info = val.get("info").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let full_str = val.get("string").and_then(|v| v.as_str()).unwrap_or("").trim();

                    let low_type = dtype.to_lowercase();
                    let is_packer_or_prot = matches!(
                        low_type.as_str(),
                        "packer"
                            | "protector"
                            | "crypter"
                            | "cryptor"
                            | "obfuscator"
                            | "joiner"
                            | "binder"
                            | "protector data"
                    ) || low_type.contains("pack")
                        || low_type.contains("protect")
                        || low_type.contains("crypt")
                        || low_type.contains("obfusc");

                    if !low_type.is_empty() {
                        tags_set.insert(low_type.clone());
                    }

                    let short_item = if version.is_empty() {
                        format!("{dtype}: {name}")
                    } else {
                        format!("{dtype}: {name} ({version})")
                    };

                    if is_packer_or_prot {
                        packer_hits += 1;
                        if headline_parts.len() < 3 {
                            headline_parts.push(short_item.clone());
                        }
                        vt_like.insert(
                            format!("DIE {dtype}: {name}"),
                            json!({
                                "category": "suspicious",
                                "result": format!("Packed/Protected ({full_str})"),
                            }),
                        );
                    } else if matches!(low_type.as_str(), "compiler" | "installer" | "sfx" | "language" | "runtime")
                        && secondary_parts.len() < 2
                    {
                        secondary_parts.push(short_item);
                    }

                    detections.push(json!({
                        "filetype": ftype,
                        "part": part,
                        "offset": offset,
                        "size": blk_size,
                        "type": dtype,
                        "name": name,
                        "version": version,
                        "info": info,
                        "string": full_str,
                        "is_packer_or_protector": is_packer_or_prot,
                    }));
                }
            }
        }
    }

    // Sort packers/protectors/crypters to the top for instant visual triage
    detections.sort_by_key(|d| {
        let is_p = d.get("is_packer_or_protector").and_then(|v| v.as_bool()).unwrap_or(false);
        let t = d.get("type").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
        let rank = if is_p {
            0u8
        } else if t == "installer" || t == "sfx" {
            1u8
        } else if t == "compiler" || t == "language" || t == "runtime" {
            2u8
        } else if t == "linker" || t == "library" {
            3u8
        } else {
            4u8
        };
        (rank, t)
    });

    let mut summary_parts = headline_parts;
    summary_parts.extend(secondary_parts);
    let label = if !summary_parts.is_empty() {
        summary_parts.join(" | ")
    } else if !filetypes.is_empty() {
        format!("Type: {}", filetypes.join(", "))
    } else {
        "No signatures matched".into()
    };

    let notes = vec![format!(
        "Detect It Easy (offline): {} {} identified ({} packer/protector/crypter hits) — File types: {}",
        detections.len(),
        if detections.len() == 1 { "signature" } else { "signatures" },
        packer_hits,
        if filetypes.is_empty() { "Unknown".into() } else { filetypes.join(", ") }
    )];

    Ok(ScanIntelligence {
        provider: "Detect It Easy — Packer/Compiler ID (Offline)".into(),
        sha256: sha256.to_string(),
        web_url: "https://github.com/horsicq/Detect-It-Easy".into(),
        found_in_db: true,
        uploaded_fresh: false,
        rescanned: false,
        skipped_upload_reason: None,
        stats: ScanStats {
            malicious: 0,
            suspicious: packer_hits,
            undetected: if packer_hits == 0 { 1 } else { 0 },
            harmless: 0,
        },
        popular_threat_label: Some(label),
        reputation: None,
        total_votes: None,
        first_seen: None,
        last_analysis: Some(Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string()),
        times_submitted: None,
        tags: tags_set.into_iter().take(20).collect(),
        names_seen: vec![],
        categorized_detections: categorize_vt_results(&vt_like),
        sandbox_verdicts: json!({}),
        crowdsourced_yara: vec![],
        crowdsourced_ids: vec![],
        sigma_results: vec![],
        behaviour_summary: json!({}),
        mitre_attack: json!({}),
        community_comments: vec![],
        relationships: json!({}),
        provider_raw_summary: json!({
            "filetypes": filetypes,
            "packer_or_protector_count": packer_hits,
            "total_detections": detections.len(),
            "die_detections": detections,
        }),
        enrichment_notes: notes,
    })
}

pub(super) fn executable_magic(filepath: &Path) -> [u8; 4] {
    let mut magic = [0u8; 4];
    if let Ok(mut file) = std::fs::File::open(filepath) {
        let _ = file.read(&mut magic);
    }
    magic
}

pub(super) fn auto_offline_size_timeout(size_bytes: u64, large_file_secs: u64) -> u64 {
    const MIB: u64 = 1024 * 1024;
    match size_bytes {
        size if size >= 48 * MIB => large_file_secs * 2,
        size if size > 16 * MIB => large_file_secs,
        size if size >= 5 * MIB => 300,
        _ => 120,
    }
}

pub(super) fn resolve_offline_timeout_secs(
    profile: &ScannerProfile,
    default_secs: Option<u64>,
    timeout_override: Option<SingleScanTimeout>,
) -> Option<u64> {
    let configured = match profile.offline_timeout_mode {
        OfflineTimeoutMode::Default => default_secs,
        OfflineTimeoutMode::Unlimited => None,
        OfflineTimeoutMode::Custom => {
            if profile.offline_timeout_secs == 0 {
                None
            } else {
                Some(profile.offline_timeout_secs)
            }
        }
    };
    resolve_timeout_secs(timeout_override, configured)
}

/// Offline Mandiant FLARE `capa` capability & MITRE ATT&CK analyzer (zero upload, read-only, silent).
pub(super) async fn scan_capa<F>(
    filepath: &Path,
    sha256: &str,
    size_bytes: u64,
    profile: &ScannerProfile,
    timeout_override: Option<SingleScanTimeout>,
    status_cb: &mut F,
) -> Result<ScanIntelligence>
where
    F: FnMut(&str),
{
    let magic = executable_magic(filepath);
    if !magic.starts_with(b"MZ") && &magic != b"\x7fELF" {
        return Ok(ScanIntelligence {
            provider: "Mandiant FLARE capa (Offline)".into(),
            sha256: sha256.to_string(),
            web_url: "https://github.com/mandiant/capa".into(),
            found_in_db: false,
            uploaded_fresh: false,
            rescanned: false,
            skipped_upload_reason: Some("Not applicable — Mandiant capa analyzes Windows PE (.exe/.dll/.sys) and Linux ELF binaries only.".into()),
            stats: ScanStats { malicious: 0, suspicious: 0, undetected: 0, harmless: 0 },
            popular_threat_label: Some("N/A (PE / ELF binaries only)".into()),
            reputation: None,
            total_votes: None,
            first_seen: None,
            last_analysis: Some(Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string()),
            times_submitted: None,
            tags: vec!["offline".into(), "mandiant-capa".into(), "non-executable".into()],
            names_seen: vec![],
            categorized_detections: CategorizedDetections::default(),
            sandbox_verdicts: json!({}),
            crowdsourced_yara: vec![],
            crowdsourced_ids: vec![],
            sigma_results: vec![],
            behaviour_summary: json!({}),
            mitre_attack: json!({}),
            community_comments: vec![],
            relationships: json!({}),
            provider_raw_summary: json!({"note": "Skipped: file is not a PE or ELF executable."}),
            enrichment_notes: vec!["Skipped automatically: Mandiant capa only supports PE (.exe/.dll/.sys) and ELF executables.".into()],
        });
    }

    let capa_exe = find_bundled_tool("capa.exe").ok_or_else(|| {
        anyhow!("tools/capa.exe not found. Download standalone capa.exe from github.com/mandiant/capa/releases into tools/.")
    })?;

    let default_secs = auto_offline_size_timeout(size_bytes, 600);
    let timeout_secs = resolve_offline_timeout_secs(profile, Some(default_secs), timeout_override);
    status_cb(&format!(
        "Running offline Mandiant capa ({:.2} MiB, {})…",
        size_bytes as f64 / (1024.0 * 1024.0),
        format_timeout_label(timeout_secs),
    ));

    let target = filepath.to_string_lossy();
    let args = ["-q", "-j", "--", &target].map(str::to_owned);
    let (exit_code, stdout, stderr, timed_out) = run_silent_tool(capa_exe, args, timeout_secs).await?;
    if timed_out {
        return Err(anyhow!(
            "Mandiant capa did not finish within {}s on this {:.1} MiB binary. No capa findings are available.",
            timeout_secs.unwrap_or(default_secs),
            size_bytes as f64 / (1024.0 * 1024.0)
        ));
    }

    let json_start = stdout.find('{');
    let parsed: Value = match json_start.and_then(|i| serde_json::from_str::<Value>(&stdout[i..]).ok()) {
        Some(v) => v,
        None => {
            let err_preview: String = stderr.trim().chars().take(180).collect();
            return Err(anyhow!(
                "Mandiant capa could not analyze this file format (exit {:?}): {}",
                exit_code,
                if err_preview.is_empty() { "unsupported format or packed binary" } else { &err_preview }
            ));
        }
    };

    let mut capabilities: Vec<Value> = Vec::new();
    let mut mitre_map: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
    let mut tags_set: BTreeSet<String> = BTreeSet::new();
    tags_set.insert("offline".into());
    tags_set.insert("mandiant-capa".into());

    let mut vt_like = Map::new();
    let mut high_risk_count = 0u64;
    let mut susp_count = 0u64;

    if let Some(rules) = parsed.get("rules").and_then(|v| v.as_object()) {
        for (rule_name, rule_val) in rules {
            let meta = rule_val.get("meta").unwrap_or(&Value::Null);
            // Skip internal library/subscope helper rules if marked `lib: true`
            if meta.get("lib").and_then(|v| v.as_bool()).unwrap_or(false) {
                continue;
            }
            let ns = meta
                .get("namespace")
                .and_then(|v| v.as_str())
                .unwrap_or("general")
                .to_string();
            let match_count = rule_val
                .get("matches")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(1);

            if let Some(top_ns) = ns.split('/').next() {
                if !top_ns.is_empty() {
                    tags_set.insert(top_ns.to_string());
                }
            }

            let mut atk_labels: Vec<String> = Vec::new();
            if let Some(attacks) = meta.get("attack").and_then(|v| v.as_array()) {
                for a in attacks {
                    let tactic = a.get("tactic").and_then(|v| v.as_str()).unwrap_or("Other");
                    let tech = a.get("technique").and_then(|v| v.as_str()).unwrap_or("");
                    let sub = a.get("subtechnique").and_then(|v| v.as_str()).unwrap_or("");
                    let tid = a.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    let full_nm = if sub.is_empty() {
                        tech.to_string()
                    } else {
                        format!("{tech} :: {sub}")
                    };
                    if !tid.is_empty() || !full_nm.is_empty() {
                        atk_labels.push(format!("{tid} {full_nm}").trim().to_string());
                        mitre_map
                            .entry(tactic.to_string())
                            .or_default()
                            .insert(tid.to_string(), json!({"id": tid, "name": full_nm}));
                    }
                }
            }

            let mut mbc_labels: Vec<String> = Vec::new();
            if let Some(mbcs) = meta.get("mbc").and_then(|v| v.as_array()) {
                for m in mbcs {
                    let mid = m.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    let beh = m.get("behavior").and_then(|v| v.as_str()).unwrap_or("");
                    let meth = m.get("method").and_then(|v| v.as_str()).unwrap_or("");
                    let lbl = if meth.is_empty() {
                        format!("{mid} {beh}")
                    } else {
                        format!("{mid} {beh} :: {meth}")
                    };
                    if !lbl.trim().is_empty() {
                        mbc_labels.push(lbl.trim().to_string());
                    }
                }
            }

            // Classify capability severity for clear triage (separating real stealer/C2/persistence from normal PE code)
            let low_ns = ns.to_lowercase();
            let low_rn = rule_name.to_lowercase();
            let severity = if low_ns.contains("credential-access")
                || low_ns.contains("collection/keylog")
                || low_ns.contains("collection/screenshot")
                || low_ns.contains("impact/ransomware")
                || low_rn.contains("browser")
                || low_rn.contains("steal")
                || low_rn.contains("discord")
                || low_rn.contains("wallet")
                || low_rn.contains("defender")
                || low_rn.contains("disable")
                || low_rn.contains("process hollowing")
                || low_rn.contains("inject")
            {
                high_risk_count += 1;
                vt_like.insert(
                    format!("capa: {}", rule_name),
                    json!({"category": "suspicious", "result": format!("[{ns}] {rule_name}")}),
                );
                "high"
            } else if low_ns.contains("persistence")
                || low_ns.contains("c2")
                || low_ns.contains("anti-analysis")
                || low_ns.contains("defense-evasion")
                || low_ns.contains("communication/http")
            {
                susp_count += 1;
                "medium"
            } else {
                "info"
            };

            let scope_str = meta
                .get("scopes")
                .and_then(|s| s.get("static"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let desc_str = meta
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let refs: Vec<String> = meta
                .get("references")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();

            capabilities.push(json!({
                "name": rule_name,
                "namespace": ns,
                "severity": severity,
                "scope": scope_str,
                "description": desc_str,
                "references": refs,
                "matches": match_count,
                "attack": atk_labels,
                "mbc": mbc_labels,
            }));
        }
    }

    // Sort high-severity capabilities to the top, then medium, then info
    capabilities.sort_by_key(|c| {
        let sev = match c.get("severity").and_then(|v| v.as_str()).unwrap_or("info") {
            "high" => 0u8,
            "medium" => 1u8,
            _ => 2u8,
        };
        let ns = c.get("namespace").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let nm = c.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        (sev, ns, nm)
    });

    let total_caps = capabilities.len();
    let mut mitre_out = Map::new();
    for (tac, techs) in mitre_map {
        mitre_out.insert(tac, Value::Array(techs.into_values().collect()));
    }

    let capa_ver = parsed
        .pointer("/meta/version")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .trim_start_matches('v');
    let notes = vec![format!(
        "Mandiant capa v{capa_ver} (offline): {total_caps} capabilities matched ({high_risk_count} high-risk, {susp_count} medium-risk)"
    )];

    let label = if high_risk_count > 0 {
        format!("{total_caps} capabilities ({high_risk_count} high-risk)")
    } else if total_caps > 0 {
        format!("{total_caps} capabilities mapped")
    } else {
        "0 capabilities matched".into()
    };

    Ok(ScanIntelligence {
        provider: "Mandiant FLARE capa (Offline)".into(),
        sha256: sha256.to_string(),
        web_url: "https://github.com/mandiant/capa".into(),
        found_in_db: true,
        uploaded_fresh: false,
        rescanned: false,
        skipped_upload_reason: None,
        stats: ScanStats {
            // Capabilities are leads for an analyst, not detections by an antivirus engine.
            malicious: 0,
            suspicious: high_risk_count,
            undetected: u64::from(high_risk_count == 0),
            harmless: 0,
        },
        popular_threat_label: Some(label),
        reputation: None,
        total_votes: None,
        first_seen: None,
        last_analysis: Some(Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string()),
        times_submitted: None,
        tags: tags_set.into_iter().take(24).collect(),
        names_seen: vec![],
        categorized_detections: categorize_capabilities(&vt_like),
        sandbox_verdicts: json!({}),
        crowdsourced_yara: vec![],
        crowdsourced_ids: vec![],
        sigma_results: vec![],
        behaviour_summary: json!({}),
        mitre_attack: Value::Object(mitre_out),
        community_comments: vec![],
        relationships: json!({}),
        provider_raw_summary: json!({
            "capa_version": capa_ver,
            "capa_meta": parsed.get("meta").cloned().unwrap_or_else(|| json!({})),
            "total_capabilities": total_caps,
            "high_risk_count": high_risk_count,
            "medium_risk_count": susp_count,
            "capa_capabilities": capabilities,
        }),
        enrichment_notes: notes,
    })
}

/// Offline Mandiant FLARE `FLOSS` deobfuscated/stack/tight string extractor (zero upload, read-only, silent).
pub(super) async fn scan_floss<F>(
    filepath: &Path,
    sha256: &str,
    size_bytes: u64,
    profile: &ScannerProfile,
    timeout_override: Option<SingleScanTimeout>,
    status_cb: &mut F,
) -> Result<ScanIntelligence>
where
    F: FnMut(&str),
{
    let magic = executable_magic(filepath);
    if !magic.starts_with(b"MZ") && &magic != b"\x7fELF" {
        return Ok(ScanIntelligence {
            provider: "Mandiant FLARE FLOSS (Offline)".into(),
            sha256: sha256.to_string(),
            web_url: "https://github.com/mandiant/flare-floss".into(),
            found_in_db: false,
            uploaded_fresh: false,
            rescanned: false,
            skipped_upload_reason: Some("Not applicable — Mandiant FLOSS analyzes Windows PE (.exe/.dll/.sys) and Linux ELF binaries only.".into()),
            stats: ScanStats { malicious: 0, suspicious: 0, undetected: 0, harmless: 0 },
            popular_threat_label: Some("N/A (PE / ELF binaries only)".into()),
            reputation: None,
            total_votes: None,
            first_seen: None,
            last_analysis: Some(Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string()),
            times_submitted: None,
            tags: vec!["offline".into(), "mandiant-floss".into(), "non-executable".into()],
            names_seen: vec![],
            categorized_detections: CategorizedDetections::default(),
            sandbox_verdicts: json!({}),
            crowdsourced_yara: vec![],
            crowdsourced_ids: vec![],
            sigma_results: vec![],
            behaviour_summary: json!({}),
            mitre_attack: json!({}),
            community_comments: vec![],
            relationships: json!({}),
            provider_raw_summary: json!({"note": "Skipped: file is not a PE or ELF executable."}),
            enrichment_notes: vec!["Skipped automatically: Mandiant FLOSS only supports PE (.exe/.dll/.sys) and ELF executables.".into()],
        });
    }

    let floss_exe = find_bundled_tool("floss.exe").ok_or_else(|| {
        anyhow!("tools/floss.exe not found. Download standalone floss.exe from github.com/mandiant/flare-floss/releases into tools/.")
    })?;

    let large_file = size_bytes > 16 * 1024 * 1024;
    let default_secs = auto_offline_size_timeout(size_bytes, 300);
    let timeout_secs = resolve_offline_timeout_secs(profile, Some(default_secs), timeout_override);
    status_cb(&format!(
        "Running offline Mandiant FLOSS deobfuscation ({:.2} MiB, {})…",
        size_bytes as f64 / (1024.0 * 1024.0),
        format_timeout_label(timeout_secs),
    ));

    let target = filepath.to_string_lossy();
    // FLOSS can only emulate Windows PE code. On ELF it extracts static strings.
    let is_pe = magic.starts_with(b"MZ");
    let mut args = vec!["-q", "-j"];
    if large_file {
        args.push("--large-file");
    }
    args.extend(["--only", "static", "stack", "tight", "decoded", "--", &target]);
    let mut analysis_limit = (!is_pe)
        .then_some("FLOSS deobfuscation only supports Windows PE files. Static strings were extracted.");
    let output = if is_pe {
        run_silent_tool(floss_exe.clone(), args.into_iter().map(str::to_owned), timeout_secs).await?
    } else {
        (Some(0), String::new(), String::new(), false)
    };
    if output.3 {
        analysis_limit = Some("Full deobfuscation timed out. FLOSS extracted static strings only.");
    } else if is_pe && (output.0 != Some(0) || !output.1.contains('{')) {
        // Packed, .NET and damaged files make the emulation step fail while static strings still work.
        analysis_limit = Some("Full deobfuscation failed. FLOSS extracted static strings only.");
    }
    let static_only = analysis_limit.is_some();
    let fallback_timeout = resolve_offline_timeout_secs(profile, Some(120), timeout_override);
    let (exit_code, stdout, stderr, timed_out) = if static_only {
        status_cb("Running FLOSS static string extraction…");
        let args = ["-q", "-j", "--only", "static", "--", &target].map(str::to_owned);
        run_silent_tool(floss_exe, args, fallback_timeout).await?
    } else {
        output
    };
    if timed_out {
        if static_only {
            return Err(anyhow!(
                "Mandiant FLOSS could not complete deobfuscation and the static string fallback timed out after {}s.",
                fallback_timeout.unwrap_or(120)
            ));
        }
        return Err(anyhow!(
            "Mandiant FLOSS timed out after {}s on this {:.1} MiB binary.",
            timeout_secs.unwrap_or(default_secs),
            size_bytes as f64 / (1024.0 * 1024.0)
        ));
    }

    let json_start = stdout.find('{');
    let parsed: Value = match json_start.and_then(|i| serde_json::from_str::<Value>(&stdout[i..]).ok()) {
        Some(v) => v,
        None => {
            let err_preview: String = stderr.trim().chars().take(180).collect();
            return Err(anyhow!(
                "Mandiant FLOSS could not analyze this file (exit {:?}): {}",
                exit_code,
                if err_preview.is_empty() { "unsupported file format" } else { &err_preview }
            ));
        }
    };

    let extract_str_list = |key: &str| -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        if let Some(arr) = parsed.pointer(&format!("/strings/{key}")).and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.get("string").and_then(|v| v.as_str()) {
                    let trimmed = s.trim();
                    if trimmed.len() >= 4 && seen.insert(trimmed.to_string()) {
                        out.push(trimmed.to_string());
                    }
                }
            }
        }
        out
    };

    let decoded_strings = extract_str_list("decoded_strings");
    let stack_strings = extract_str_list("stack_strings");
    let tight_strings = extract_str_list("tight_strings");
    let static_strings = extract_str_list("static_strings");

    // Scan all deobfuscated strings for hidden high-signal IOCs (loaded from rules/indicators.toml)
    let ind = crate::rules_data::load_indicators(None);
    let high_ioc_patterns = &ind.floss.high_ioc_patterns;

    let mut ioc_hits: Vec<Value> = Vec::new();
    let mut vt_like = Map::new();
    let mut high_hits = 0u64;
    let mut high_kinds: BTreeSet<String> = BTreeSet::new();
    let mut susp_hits = 0u64;

    for (kind, list) in [
        ("decoded", &decoded_strings),
        ("stack", &stack_strings),
        ("tight", &tight_strings),
    ] {
        for s in list {
            let low = s.to_lowercase();
            let mut matched_high = false;
            for entry in high_ioc_patterns {
                if low.contains(entry.pattern.as_str()) {
                    let desc = entry.description.as_str();
                    matched_high = true;
                    high_hits += 1;
                    high_kinds.insert(desc.to_string());
                    ioc_hits.push(json!({
                        "severity": "HIGH",
                        "source": kind,
                        "category": desc,
                        "value": s,
                    }));
                    vt_like.insert(
                        format!("FLOSS ({kind}) #{high_hits}"),
                        json!({"category": "malicious", "result": format!("{desc}: {}", s.chars().take(80).collect::<String>())}),
                    );
                    break;
                }
            }
            if !matched_high && (low.contains("http://") || low.contains("https://")) {
                // Ignore benign standard XML/Microsoft schema URLs
                if !low.contains("schemas.microsoft.com")
                    && !low.contains("www.w3.org")
                    && !low.contains("crl.microsoft.com")
                    && !low.contains("digicert.com")
                    && !low.contains("sectigo.com")
                {
                    susp_hits += 1;
                    ioc_hits.push(json!({
                        "severity": "MEDIUM",
                        "source": kind,
                        "category": "Hidden Deobfuscated URL",
                        "value": s,
                    }));
                    vt_like.insert(
                        format!("FLOSS URL #{susp_hits}"),
                        json!({"category": "suspicious", "result": format!("Hidden URL ({kind}): {}", s.chars().take(90).collect::<String>())}),
                    );
                }
            }
        }
    }

    let total_deob = decoded_strings.len() + stack_strings.len() + tight_strings.len();
    let floss_ver = parsed
        .pointer("/metadata/version")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .trim_start_matches('v');

    let label = if static_only {
        format!("{} static strings extracted", static_strings.len())
    } else if high_hits > 0 {
        format!("{high_hits} hidden IOCs ({total_deob} deobfuscated strings)")
    } else if susp_hits > 0 {
        format!("{susp_hits} hidden URLs ({total_deob} deobfuscated strings)")
    } else {
        format!("{total_deob} hidden string{} (0 malicious IOCs)", if total_deob == 1 { "" } else { "s" })
    };

    let mut notes = vec![format!(
        "Mandiant FLOSS v{floss_ver} (offline): {} decoded, {} stack, {} tight strings extracted ({} IOC hits)",
        decoded_strings.len(),
        stack_strings.len(),
        tight_strings.len(),
        ioc_hits.len()
    )];
    if let Some(limit) = analysis_limit {
        notes.push(limit.into());
    }

    Ok(ScanIntelligence {
        provider: "Mandiant FLARE FLOSS (Offline)".into(),
        sha256: sha256.to_string(),
        web_url: "https://github.com/mandiant/flare-floss".into(),
        found_in_db: true,
        uploaded_fresh: false,
        rescanned: false,
        skipped_upload_reason: None,
        stats: ScanStats {
            // One hit per kind of indicator, so 50 copies of one string do not look like 50 detections.
            malicious: high_kinds.len() as u64,
            suspicious: susp_hits,
            undetected: if !static_only && high_hits == 0 && susp_hits == 0 { 1 } else { 0 },
            harmless: 0,
        },
        popular_threat_label: Some(label),
        reputation: None,
        total_votes: None,
        first_seen: None,
        last_analysis: Some(Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string()),
        times_submitted: None,
        tags: vec!["offline".into(), "mandiant-floss".into(), if static_only { "static-strings" } else { "deobfuscation" }.into()],
        names_seen: vec![],
        categorized_detections: categorize_vt_results(&vt_like),
        sandbox_verdicts: json!({}),
        crowdsourced_yara: vec![],
        crowdsourced_ids: vec![],
        sigma_results: vec![],
        behaviour_summary: json!({}),
        mitre_attack: json!({}),
        community_comments: vec![],
        relationships: json!({}),
        provider_raw_summary: json!({
            "floss_version": floss_ver,
            "analysis_limit": analysis_limit,
            "floss_meta": parsed.get("metadata").cloned().unwrap_or_else(|| json!({})),
            "floss_results": {
                "decoded_count": decoded_strings.len(),
                "stack_count": stack_strings.len(),
                "tight_count": tight_strings.len(),
                "static_count": static_strings.len(),
                "ioc_hits": ioc_hits,
                "decoded_strings": decoded_strings.into_iter().take(2000).collect::<Vec<_>>(),
                "stack_strings": stack_strings.into_iter().take(2000).collect::<Vec<_>>(),
                "tight_strings": tight_strings.into_iter().take(2000).collect::<Vec<_>>(),
                "static_strings": static_strings.into_iter().take(2000).collect::<Vec<_>>(),
            },
        }),
        enrichment_notes: notes,
    })
}
