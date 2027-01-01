//! Hybrid Analysis (Falcon Sandbox v2).

use super::*;

pub(super) fn is_sandbox_eligible_file(filepath: &Path) -> bool {
    let magic = executable_magic(filepath);
    if magic.starts_with(b"MZ")
        || &magic == b"\x7fELF"
        || magic.starts_with(b"PK\x03\x04")
        || magic.starts_with(&[0xD0, 0xCF, 0x11, 0xE0])
        || magic.starts_with(b"%PDF")
        || magic.starts_with(&[0x4C, 0x00, 0x00, 0x00])
        || magic.starts_with(b"Rar!")
        || magic.starts_with(b"7z")
    {
        return true;
    }
    let ext = filepath
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "exe"
            | "dll"
            | "sys"
            | "scr"
            | "msi"
            | "msp"
            | "lnk"
            | "bat"
            | "cmd"
            | "ps1"
            | "vbs"
            | "js"
            | "jse"
            | "wsf"
            | "hta"
            | "jar"
            | "zip"
            | "7z"
            | "rar"
            | "iso"
            | "pdf"
            | "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "ppt"
            | "pptx"
    )
}

pub(super) fn extract_ha_report_id(raw: &Value) -> Option<String> {
    for key in ["reports", "related_reports"] {
        if let Some(arr) = raw.get(key).and_then(|v| v.as_array()) {
            // Prefer an object entry explicitly marked SUCCESS, else first non-empty string or object id
            if let Some(obj) = arr
                .iter()
                .find(|r| r.get("state").and_then(|s| s.as_str()) == Some("SUCCESS"))
            {
                if let Some(id) = obj.get("id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    return Some(id.to_string());
                }
            }
            for item in arr {
                if let Some(id) = item.as_str().filter(|s| !s.is_empty()) {
                    return Some(id.to_string());
                }
                if let Some(id) = item.get("id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    return Some(id.to_string());
                }
            }
        }
    }
    None
}

pub(super) fn summarize_ha_mitre(report: &Value) -> Value {
    let Some(arr) = report.get("mitre_attcks").and_then(|v| v.as_array()) else {
        return json!({});
    };
    let mut tactics_map: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
    for item in arr {
        let tactic = item
            .get("tactic")
            .and_then(|v| v.as_str())
            .unwrap_or("Other")
            .trim()
            .to_string();
        let id = item
            .get("attck_id")
            .or_else(|| item.get("id"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let name = item
            .get("technique")
            .or_else(|| item.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if id.is_empty() && name.is_empty() {
            continue;
        }
        let mal_cnt = item
            .get("malicious_identifiers_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let susp_cnt = item
            .get("suspicious_identifiers_count")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let key = format!("{id}:{name}");
        tactics_map.entry(tactic).or_default().entry(key).or_insert_with(|| {
            json!({
                "id": id,
                "name": name,
                "sandbox": "Falcon Sandbox",
                "signatures": format!("malicious:{mal_cnt}, suspicious:{susp_cnt}"),
            })
        });
    }
    let mut out = Map::new();
    for (tac, techs) in tactics_map {
        out.insert(tac, Value::Array(techs.into_values().collect()));
    }
    Value::Object(out)
}

pub(super) fn summarize_ha_behaviour(report: &Value) -> Value {
    let mut out = Map::new();
    if let Some(domains) = report.get("domains").and_then(|v| v.as_array()) {
        if !domains.is_empty() {
            out.insert("dns_lookups".into(), trim_value_slice(&Value::Array(domains.clone()), 40));
        }
    }
    if let Some(hosts) = report.get("hosts").and_then(|v| v.as_array()) {
        if !hosts.is_empty() {
            out.insert("ip_traffic".into(), trim_value_slice(&Value::Array(hosts.clone()), 40));
        }
    }
    if let Some(chosts) = report.get("compromised_hosts").and_then(|v| v.as_array()) {
        if !chosts.is_empty() {
            out.insert("memory_pattern_ips".into(), trim_value_slice(&Value::Array(chosts.clone()), 40));
        }
    }
    if let Some(warns) = report.get("warnings").and_then(|v| v.as_array()) {
        if !warns.is_empty() {
            out.insert("text_highlighted".into(), trim_value_slice(&Value::Array(warns.clone()), 25));
        }
    }
    if let Some(procs) = report.get("processes").and_then(|v| v.as_array()) {
        let names: Vec<Value> = procs
            .iter()
            .take(35)
            .filter_map(|p| {
                let nm = p.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = p.get("normalized_path").or_else(|| p.get("command_line")).and_then(|v| v.as_str()).unwrap_or("");
                if !nm.is_empty() && !args.is_empty() {
                    Some(Value::String(format!("{nm} — {args}")))
                } else if !nm.is_empty() {
                    Some(Value::String(nm.to_string()))
                } else {
                    None
                }
            })
            .collect();
        if !names.is_empty() {
            out.insert("processes_created".into(), Value::Array(names));
        }
    }
    if let Some(files) = report.get("extracted_files").and_then(|v| v.as_array()) {
        let dropped: Vec<Value> = files
            .iter()
            .take(35)
            .filter_map(|f| {
                let nm = f.get("name").and_then(|v| v.as_str())?;
                let tl = f.get("threat_level_readable").and_then(|v| v.as_str()).unwrap_or("");
                if tl.is_empty() {
                    Some(Value::String(nm.to_string()))
                } else {
                    Some(Value::String(format!("{nm} [{tl}]")))
                }
            })
            .collect();
        if !dropped.is_empty() {
            out.insert("files_dropped".into(), Value::Array(dropped));
        }
    }
    if let Some(sigs) = report.get("signatures").and_then(|v| v.as_array()) {
        let mut notable_items: Vec<&Value> = sigs
            .iter()
            .filter(|s| s.get("threat_level").and_then(|v| v.as_i64()).unwrap_or(0) >= 1)
            .collect();
        notable_items.sort_by(|a, b| {
            let ta = a.get("threat_level").and_then(|v| v.as_i64()).unwrap_or(0);
            let tb = b.get("threat_level").and_then(|v| v.as_i64()).unwrap_or(0);
            tb.cmp(&ta)
        });
        let notable: Vec<Value> = notable_items
            .into_iter()
            .take(35)
            .filter_map(|s| {
                let name = s.get("name").and_then(|v| v.as_str())?;
                let cat = s.get("category").and_then(|v| v.as_str()).unwrap_or("");
                let tl = s.get("threat_level_human").and_then(|v| v.as_str()).unwrap_or("");
                Some(Value::String(format!("[{tl}] {cat}: {name}")))
            })
            .collect();
        if !notable.is_empty() {
            out.insert("calls_highlighted".into(), Value::Array(notable));
        }
    }
    Value::Object(out)
}

/// Hybrid Analysis (Falcon Sandbox v2) hash lookup + automatic Quick Scan upload.
pub(super) async fn scan_hybrid_analysis<F>(
    client: &Client,
    profile: &ScannerProfile,
    filepath: &Path,
    sha256: &str,
    size_bytes: u64,
    allow_upload: bool,
    timeout_override: Option<SingleScanTimeout>,
    status_cb: &mut F,
) -> Result<ScanIntelligence>
where
    F: FnMut(&str),
{
    let api_key = profile.api_key.trim();
    if api_key.is_empty() {
        return Err(anyhow!("Hybrid Analysis API key is empty. Set it in [API & Scanners]."));
    }
    let base = profile.effective_url(ScannerProvider::HybridAnalysis);
    status_cb("Querying Hybrid Analysis overview by SHA-256...");

    let resp = client
        .get(format!("{base}/overview/{sha256}"))
        .header("api-key", api_key)
        .header("User-Agent", "Falcon Sandbox")
        .header("accept", "application/json")
        .send()
        .await?;

    let mut uploaded_fresh = false;
    let mut skipped_reason: Option<String> = None;
    let mut notes: Vec<String> = Vec::new();
    let mut report_summary: Option<Value> = None;
    let (mut found, mut raw) = if resp.status().is_success() {
        (true, resp.json::<Value>().await?)
    } else if resp.status() == StatusCode::NOT_FOUND {
        (false, json!({}))
    } else {
        return Err(api_failure("Hybrid Analysis", resp).await);
    };

    // If hash not in Hybrid Analysis yet, try full Falcon Sandbox VM submission (up to 100 MB),
    // with automatic fallback to Quick Scan (`scan_type=all`) if the API key is Quick-Scan-only.
    if !found {
        if !allow_upload {
            skipped_reason = Some("Upload disabled (Hash-Only mode)".into());
        } else if size_bytes == 0 {
            skipped_reason = Some("Empty 0-byte file cannot be scanned".into());
        } else if size_bytes > 100 * 1024 * 1024 {
            skipped_reason = Some(format!(
                "File exceeds Hybrid Analysis 100 MB upload limit ({:.1} MB)",
                size_bytes as f64 / (1024.0 * 1024.0)
            ));
        } else {
            let file_bytes = tokio::fs::read(filepath).await?;
            let fname = filepath
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "sample.bin".into());

            // 1. Try full Falcon Sandbox VM detonation (Windows 11 x64 = 140, fallback Windows 10 x64 = 160)
            let mut submitted_job_id: Option<String> = None;
            let mut vm_fallback_reason: Option<String> = None;
            for (env_id, env_label) in [("140", "Windows 11 64-bit"), ("160", "Windows 10 64-bit")] {
                status_cb(&format!(
                    "Hash not in Hybrid Analysis. Submitting ({:.2} MB) to Falcon Sandbox VM ({env_label})...",
                    size_bytes as f64 / (1024.0 * 1024.0)
                ));
                let part = multipart::Part::bytes(file_bytes.clone())
                    .file_name(fname.clone())
                    .mime_str("application/octet-stream")?;
                let form = multipart::Form::new()
                    .text("environment_id", env_id)
                    .part("file", part);

                let sub_res = client
                    .post(format!("{base}/submit/file"))
                    .header("api-key", api_key)
                    .header("User-Agent", "Falcon Sandbox")
                    .header("accept", "application/json")
                    .multipart(form)
                    .timeout(Duration::from_secs(180))
                    .send()
                    .await;

                match sub_res {
                    Ok(up) if up.status().is_success() => {
                        uploaded_fresh = true;
                        if let Ok(sj) = up.json::<Value>().await {
                            if let Some(jid) = sj.get("job_id").and_then(|v| v.as_str()) {
                                submitted_job_id = Some(jid.to_string());
                            }
                        }
                        break;
                    }
                    Ok(up) => {
                        let code = up.status();
                        let txt = up.text().await.unwrap_or_default();
                        vm_fallback_reason = Some(format!(
                            "VM submit ({env_label}) HTTP {}: {}",
                            code.as_u16(),
                            txt.chars().take(110).collect::<String>()
                        ));
                        // 403/401 means API key doesn't allow full VM submission — jump straight to Quick Scan
                        if code == StatusCode::FORBIDDEN || code == StatusCode::UNAUTHORIZED {
                            break;
                        }
                    }
                    Err(e) => {
                        vm_fallback_reason = Some(format!("VM submit failed: {e}"));
                        break;
                    }
                }
            }

            if let Some(ref job_id) = submitted_job_id {
                let start = Instant::now();
                let poll_limit = resolve_timeout_secs(timeout_override, Some(240));
                let mut vm_state = String::new();
                while poll_limit.is_none_or(|limit| start.elapsed().as_secs() < limit) {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    status_cb(&format!(
                        "Polling Falcon Sandbox VM ({}s elapsed, state: {})...",
                        start.elapsed().as_secs(),
                        if vm_state.is_empty() { "IN_QUEUE" } else { &vm_state }
                    ));
                    if let Ok(sr) = client
                        .get(format!("{base}/report/{job_id}/state"))
                        .header("api-key", api_key)
                        .header("User-Agent", "Falcon Sandbox")
                        .header("accept", "application/json")
                        .send()
                        .await
                    {
                        if sr.status().is_success() {
                            if let Ok(sj) = sr.json::<Value>().await {
                                vm_state = sj.get("state").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                if vm_state.eq_ignore_ascii_case("SUCCESS")
                                    || vm_state.eq_ignore_ascii_case("ERROR")
                                {
                                    break;
                                }
                            }
                        }
                    }
                }

                if vm_state.eq_ignore_ascii_case("SUCCESS") {
                    if let Ok(sum_r) = client
                        .get(format!("{base}/report/{job_id}/summary"))
                        .header("api-key", api_key)
                        .header("User-Agent", "Falcon Sandbox")
                        .header("accept", "application/json")
                        .send()
                        .await
                    {
                        if sum_r.status().is_success() {
                            if let Ok(sum_j) = sum_r.json::<Value>().await {
                                report_summary = Some(sum_j);
                                found = true;
                            }
                        }
                    }
                } else if vm_state.eq_ignore_ascii_case("ERROR") {
                    notes.push(format!(
                        "Falcon Sandbox could not run this file in its VM (job {job_id} ended with an error)."
                    ));
                } else {
                    notes.push(format!(
                        "Falcon Sandbox VM job {job_id} is still running (state: {}) — click OPEN ON WEB or re-scan in 1–2 minutes.",
                        if vm_state.is_empty() { "IN_PROGRESS" } else { &vm_state }
                    ));
                }

                if let Ok(ov) = client
                    .get(format!("{base}/overview/{sha256}"))
                    .header("api-key", api_key)
                    .header("User-Agent", "Falcon Sandbox")
                    .header("accept", "application/json")
                    .send()
                    .await
                {
                    if ov.status().is_success() {
                        if let Ok(ovj) = ov.json::<Value>().await {
                            raw = ovj;
                            found = true;
                        }
                    }
                }
            } else {
                // 2. Fallback to Quick Scan (`scan_type=all`) when VM submit isn't available on this API key
                if let Some(reason) = vm_fallback_reason {
                    notes.push(format!("Full VM submit unavailable ({reason}); running Quick Scan."));
                }
                status_cb(&format!(
                    "Uploading ({:.2} MB) to Hybrid Analysis Quick Scan...",
                    size_bytes as f64 / (1024.0 * 1024.0)
                ));
                let part = multipart::Part::bytes(file_bytes)
                    .file_name(fname)
                    .mime_str("application/octet-stream")?;
                let form = multipart::Form::new()
                    .text("scan_type", "all")
                    .part("file", part);

                let up = client
                    .post(format!("{base}/quick-scan/file"))
                    .header("api-key", api_key)
                    .header("User-Agent", "Falcon Sandbox")
                    .header("accept", "application/json")
                    .multipart(form)
                    .timeout(Duration::from_secs(180))
                    .send()
                    .await?;

                if up.status().is_success() {
                    uploaded_fresh = true;
                    let mut qj: Value = up.json().await?;
                    let scan_id = qj.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let mut finished = qj.get("finished").and_then(|v| v.as_bool()).unwrap_or(false);

                    let start = Instant::now();
                    let poll_limit = resolve_timeout_secs(timeout_override, Some(180));
                    while !finished && !scan_id.is_empty() && poll_limit.is_none_or(|limit| start.elapsed().as_secs() < limit) {
                        tokio::time::sleep(Duration::from_secs(8)).await;
                        status_cb(&format!(
                            "Polling Hybrid Analysis Quick Scan ({}s elapsed)...",
                            start.elapsed().as_secs()
                        ));
                        if let Ok(pr) = client
                            .get(format!("{base}/quick-scan/{scan_id}"))
                            .header("api-key", api_key)
                            .header("User-Agent", "Falcon Sandbox")
                            .header("accept", "application/json")
                            .send()
                            .await
                        {
                            if pr.status().is_success() {
                                if let Ok(pj) = pr.json::<Value>().await {
                                    finished = pj.get("finished").and_then(|v| v.as_bool()).unwrap_or(false);
                                    qj = pj;
                                }
                            }
                        }
                    }

                    // Prefer enriched /overview/{sha256} if populated, otherwise use quick-scan JSON
                    if let Ok(ov) = client
                        .get(format!("{base}/overview/{sha256}"))
                        .header("api-key", api_key)
                        .header("User-Agent", "Falcon Sandbox")
                        .header("accept", "application/json")
                        .send()
                        .await
                    {
                        if ov.status().is_success() {
                            if let Ok(ovj) = ov.json::<Value>().await {
                                raw = ovj;
                                found = true;
                            }
                        }
                    }
                    if !found {
                        raw = qj;
                        found = true;
                    }
                } else {
                    let code = up.status();
                    let txt = up.text().await.unwrap_or_default();
                    skipped_reason = Some(format!(
                        "Quick Scan upload HTTP {}: {}",
                        code.as_u16(),
                        txt.chars().take(120).collect::<String>()
                    ));
                }
            }
        }
    }

    // Even on an existing hash hit, pull the latest completed VM sandbox report summary if available!
    if found && report_summary.is_none() {
        if let Some(rid) = extract_ha_report_id(&raw) {
            status_cb(&format!("Fetching full Falcon Sandbox VM report ({rid})..."));
            match client
                .get(format!("{base}/report/{rid}/summary"))
                .header("api-key", api_key)
                .header("User-Agent", "Falcon Sandbox")
                .header("accept", "application/json")
                .send()
                .await
            {
                Ok(sr) if sr.status().is_success() => {
                    if let Ok(sj) = sr.json::<Value>().await {
                        report_summary = Some(sj);
                    }
                }
                Ok(sr) => {
                    notes.push(format!(
                        "VM report summary ({rid}) returned HTTP {}",
                        sr.status().as_u16()
                    ));
                }
                Err(e) => {
                    notes.push(format!("VM report summary fetch error: {e}"));
                }
            }
        }
    }

    // Merge key VM report fields into `raw` so both UI and AI see threat_score, environment, signatures, and MITRE
    let (ha_mitre, ha_behaviour) = if let Some(ref rpt) = report_summary {
        let mitre = summarize_ha_mitre(rpt);
        let beh = summarize_ha_behaviour(rpt);
        if let Some(raw_obj) = raw.as_object_mut() {
            for k in [
                "verdict",
                "threat_score",
                "av_detect",
                "vx_family",
                "environment_description",
                "type",
                "architecture",
                "submit_name",
                "signatures",
            ] {
                if raw_obj.get(k).map(|v| v.is_null()).unwrap_or(true) {
                    if let Some(rv) = rpt.get(k) {
                        if !rv.is_null() {
                            raw_obj.insert(k.to_string(), rv.clone());
                        }
                    }
                }
            }
            if let Some(sigs_arr) = rpt.get("signatures").and_then(|v| v.as_array()) {
                // Sort signatures by threat_level descending so Malicious (2) & Suspicious (1)
                // always appear at the top instead of being buried after 160+ Informative items!
                let mut sorted_sigs = sigs_arr.clone();
                sorted_sigs.sort_by(|a, b| {
                    let ta = a.get("threat_level").and_then(|v| v.as_i64()).unwrap_or(0);
                    let tb = b.get("threat_level").and_then(|v| v.as_i64()).unwrap_or(0);
                    tb.cmp(&ta)
                });
                let mut risk_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for s in &sorted_sigs {
                    let tl = s.get("threat_level").and_then(|v| v.as_i64()).unwrap_or(0);
                    if tl >= 1 {
                        let cat = s.get("category").and_then(|v| v.as_str()).unwrap_or("Other").to_string();
                        if let Some(nm) = s.get("name").and_then(|v| v.as_str()) {
                            risk_groups.entry(cat).or_default().push(nm.to_string());
                        }
                    }
                }
                if !risk_groups.is_empty() {
                    raw_obj.insert("risk_assessment".into(), json!(risk_groups));
                }
                raw_obj.insert("signatures".into(), Value::Array(sorted_sigs));
            }
            raw_obj.insert("vm_report_summary".into(), rpt.clone());
        } else {
            raw = rpt.clone();
        }
        (mitre, beh)
    } else {
        (json!({}), json!({}))
    };

    // Parse scanner verdicts from scanners_v2 (object) or scanners (array)
    // Filter out null entries so SANDBOX VERDICTS never displays raw `null` rows!
    let mut vt_like_results = Map::new();
    let mut clean_sandbox_verdicts = Map::new();
    let mut mal_engines = 0u64;
    let mut susp_engines = 0u64;
    let mut clean_engines = 0u64;

    if let Some(sv2) = raw.get("scanners_v2").and_then(|v| v.as_object()) {
        for (engine_key, info) in sv2 {
            if info.is_null() {
                continue;
            }
            let name = info.get("name").and_then(|v| v.as_str()).unwrap_or(engine_key);
            let status = info.get("status").and_then(|v| v.as_str()).unwrap_or("");
            let positives = info.get("positives").and_then(|v| v.as_u64()).unwrap_or(0);
            let total_opt = info.get("total").and_then(|v| v.as_u64());
            let percent_opt = info.get("percent").and_then(|v| v.as_u64());

            let detail_txt = match (total_opt, percent_opt) {
                (Some(tot), _) if tot > 0 => format!("{positives}/{tot}"),
                (_, Some(pct)) if pct > 0 => format!("{pct}% confidence"),
                _ if positives > 0 => format!("{positives} positives"),
                _ => String::new(),
            };
            let mut sb_entry = Map::new();
            sb_entry.insert("category".into(), json!(status));
            if let Some(pct) = percent_opt {
                if pct > 0 {
                    sb_entry.insert("confidence".into(), json!(pct));
                }
            }
            if !detail_txt.is_empty() {
                sb_entry.insert("malware_classification".into(), json!([detail_txt]));
            }
            clean_sandbox_verdicts.insert(name.to_string(), Value::Object(sb_entry));

            if status.eq_ignore_ascii_case("malicious") || positives > 0 {
                if let Some(tot) = total_opt.filter(|&t| t > 0) {
                    let mal_n = positives.max(1);
                    mal_engines += mal_n;
                    clean_engines += tot.saturating_sub(mal_n);
                } else {
                    mal_engines += 1;
                }
                let lbl = if let Some(tot) = total_opt.filter(|&t| t > 0) {
                    format!("{status} ({positives}/{tot})")
                } else if let Some(pct) = percent_opt.filter(|&p| p > 0) {
                    format!("{status} ({pct}%)")
                } else if positives > 0 {
                    format!("{status} ({positives} positives)")
                } else {
                    status.to_string()
                };
                vt_like_results.insert(name.to_string(), json!({"category": "malicious", "result": lbl}));
            } else if status.eq_ignore_ascii_case("suspicious") {
                susp_engines += 1;
                vt_like_results.insert(name.to_string(), json!({"category": "suspicious", "result": status}));
            } else if !status.is_empty() && !status.eq_ignore_ascii_case("in-queue") && !status.eq_ignore_ascii_case("no-result") {
                if let Some(tot) = total_opt.filter(|&t| t > 0) {
                    clean_engines += tot;
                } else {
                    clean_engines += 1;
                }
                vt_like_results.insert(name.to_string(), json!({"category": "undetected", "result": null}));
            }
        }
    } else if let Some(arr) = raw.get("scanners").and_then(|v| v.as_array()) {
        for info in arr {
            let name = info.get("name").and_then(|v| v.as_str()).unwrap_or("scanner");
            let status = info.get("status").and_then(|v| v.as_str()).unwrap_or("");
            let positives = info.get("positives").and_then(|v| v.as_u64()).unwrap_or(0);
            let total_opt = info.get("total").and_then(|v| v.as_u64());
            let percent_opt = info.get("percent").and_then(|v| v.as_u64());
            if !status.is_empty() && !status.eq_ignore_ascii_case("no-result") {
                let mut sb_entry = Map::new();
                sb_entry.insert("category".into(), json!(status));
                if let Some(tot) = total_opt.filter(|&t| t > 0) {
                    sb_entry.insert("malware_classification".into(), json!([format!("{positives}/{tot}")]));
                } else if let Some(pct) = percent_opt.filter(|&p| p > 0) {
                    sb_entry.insert("confidence".into(), json!(pct));
                }
                clean_sandbox_verdicts.insert(name.to_string(), Value::Object(sb_entry));
            }
            if status.eq_ignore_ascii_case("malicious") || positives > 0 {
                if let Some(tot) = total_opt.filter(|&t| t > 0) {
                    let mal_n = positives.max(1);
                    mal_engines += mal_n;
                    clean_engines += tot.saturating_sub(mal_n);
                } else {
                    mal_engines += 1;
                }
                let lbl = if let Some(pct) = percent_opt.filter(|&p| p > 0) {
                    format!("{status} ({pct}%)")
                } else {
                    format!("{status} ({positives})")
                };
                vt_like_results.insert(name.to_string(), json!({"category": "malicious", "result": lbl}));
            } else if status.eq_ignore_ascii_case("suspicious") {
                susp_engines += 1;
                vt_like_results.insert(name.to_string(), json!({"category": "suspicious", "result": status}));
            } else if !status.is_empty() && !status.eq_ignore_ascii_case("no-result") {
                clean_engines += total_opt.filter(|&t| t > 0).unwrap_or(1);
                vt_like_results.insert(name.to_string(), json!({"category": "undetected", "result": null}));
            }
        }
    }

    let multiscan = raw.get("multiscan_result").and_then(|v| v.as_u64()).unwrap_or(0);
    let verdict = raw.get("verdict").and_then(|v| v.as_str()).map(String::from);
    let vx_family = raw.get("vx_family").and_then(|v| v.as_str()).map(String::from);
    let mut tags_set: BTreeSet<String> = BTreeSet::new();
    for path in ["/tags", "/classification_tags", "/vm_report_summary/tags", "/vm_report_summary/classification_tags"] {
        if let Some(arr) = raw.pointer(path).and_then(|v| v.as_array()) {
            for t in arr {
                if let Some(s) = t.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    tags_set.insert(s.to_string());
                }
            }
        }
    }
    let tags: Vec<String> = tags_set.into_iter().collect();

    let final_mal = if mal_engines > 0 {
        mal_engines
    } else if verdict.as_deref() == Some("malicious") {
        multiscan.max(1)
    } else {
        0
    };
    let final_susp = if susp_engines > 0 {
        susp_engines
    } else if verdict.as_deref() == Some("suspicious") {
        1
    } else {
        0
    };
    let final_undet = if clean_engines > 0 {
        clean_engines
    } else if found && final_mal == 0 && final_susp == 0 {
        1
    } else {
        0
    };

    if let Some(ref sr) = skipped_reason {
        notes.push(sr.clone());
    }

    Ok(ScanIntelligence {
        provider: "Hybrid Analysis (Falcon Sandbox v2)".into(),
        sha256: sha256.to_string(),
        web_url: format!("https://hybrid-analysis.com/sample/{sha256}"),
        found_in_db: found,
        uploaded_fresh,
        rescanned: false,
        skipped_upload_reason: skipped_reason,
        stats: ScanStats {
            malicious: final_mal,
            suspicious: final_susp,
            undetected: final_undet,
            harmless: 0,
        },
        popular_threat_label: vx_family.or(verdict),
        reputation: raw.get("threat_score").and_then(|v| v.as_i64()),
        total_votes: None,
        first_seen: raw.get("submitted_at").and_then(|v| v.as_str()).map(String::from),
        last_analysis: raw
            .get("analysis_start_time")
            .and_then(|v| v.as_str())
            .map(String::from),
        times_submitted: None,
        tags,
        names_seen: vec![],
        categorized_detections: categorize_vt_results(&vt_like_results),
        sandbox_verdicts: Value::Object(clean_sandbox_verdicts),
        crowdsourced_yara: vec![],
        crowdsourced_ids: vec![],
        sigma_results: vec![],
        behaviour_summary: ha_behaviour,
        mitre_attack: ha_mitre,
        community_comments: vec![],
        relationships: json!({}),
        provider_raw_summary: raw,
        enrichment_notes: notes,
    })
}
