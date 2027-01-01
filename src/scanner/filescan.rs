//! FileScan.io.

use super::*;

pub(super) async fn fetch_filescan_report(
    client: &Client,
    base: &str,
    api_key: &str,
    fid: &str,
) -> Option<Value> {
    let rich_url = format!(
        "{base}/scan/{fid}/report?filter=general&filter=finalVerdict&filter=allSignalGroups&filter=allTags&filter=resources&filter=yara&filter=iocs&filter=extracted&filter=osintLookup&sorting=allSignalGroups(averageSignalStrength:desc)"
    );
    if let Ok(rr) = client
        .get(&rich_url)
        .header("X-Api-Key", api_key)
        .header("accept", "application/json")
        .send()
        .await
    {
        if rr.status().is_success() {
            if let Ok(val) = rr.json::<Value>().await {
                // Check if YARA / resources / IOCs came back; if not, try unfiltered full report once
                let first = val.get("reports").and_then(|v| {
                    v.as_object()
                        .and_then(|m| m.values().next())
                        .or_else(|| v.as_array().and_then(|a| a.first()))
                });
                let has_extra = first.is_some_and(|r| {
                    r.get("yara").is_some()
                        || r.get("yaraMatches").is_some()
                        || r.get("allYaraMatches").is_some()
                        || r.get("resources").is_some()
                        || r.get("extractedFiles").is_some()
                        || r.get("iocs").is_some()
                }) || val.get("reports").and_then(|v| v.as_object()).is_some_and(|m| m.len() > 1);
                if has_extra {
                    return Some(val);
                }
                // Try unfiltered full report so YARA matches, extracted files, and IOCs are included
                if let Ok(full_r) = client
                    .get(format!("{base}/scan/{fid}/report"))
                    .header("X-Api-Key", api_key)
                    .header("accept", "application/json")
                    .send()
                    .await
                {
                    if full_r.status().is_success() {
                        if let Ok(full_v) = full_r.json::<Value>().await {
                            return Some(full_v);
                        }
                    }
                }
                return Some(val);
            }
        }
    }
    // Fallback to unfiltered report endpoint directly
    if let Ok(full_r) = client
        .get(format!("{base}/scan/{fid}/report"))
        .header("X-Api-Key", api_key)
        .header("accept", "application/json")
        .send()
        .await
    {
        if full_r.status().is_success() {
            if let Ok(full_v) = full_r.json::<Value>().await {
                return Some(full_v);
            }
        }
    }
    None
}

/// A FileScan.io flow holds one report per extracted file, keyed by random UUID.
/// Use the report of the scanned file itself, not whichever UUID happens to sort first.
pub(super) fn pick_filescan_report<'a>(raw: &'a Value, sha256: &str) -> Option<&'a Value> {
    let reports: Vec<&Value> = match raw.get("reports")? {
        Value::Object(map) => map.values().collect(),
        Value::Array(items) => items.iter().collect(),
        _ => return None,
    };
    reports
        .iter()
        .copied()
        .find(|r| {
            ["/file/hash", "/file/sha256", "/resources/file/hash"]
                .iter()
                .filter_map(|p| r.pointer(p).and_then(|v| v.as_str()))
                .any(|h| h.eq_ignore_ascii_case(sha256))
        })
        .or_else(|| reports.first().copied())
}

pub(super) fn pick_latest_filescan_flow_id(reputation_json: &Value) -> Option<String> {
    let arr = reputation_json.get("filescan_reports").and_then(|v| v.as_array())?;
    arr.iter()
        .filter_map(|r| {
            let fid = r.get("flow_id").and_then(|v| v.as_str()).filter(|s| !s.is_empty())?;
            let date = r
                .get("created_date")
                .or_else(|| r.get("report_date"))
                .or_else(|| r.get("date"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            Some((date.to_string(), fid.to_string()))
        })
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, fid)| fid)
}

pub(super) fn parse_filescan_enrichment(
    raw: &Value,
    root_sha256: &str,
) -> (Vec<Value>, Vec<Value>, Value, Value) {
    let mut yara_hits: Vec<Value> = Vec::new();
    let mut yara_seen: BTreeSet<String> = BTreeSet::new();
    let mut extracted_files: Vec<Value> = Vec::new();
    let mut extracted_seen: BTreeSet<String> = BTreeSet::new();
    let mut urls: BTreeSet<String> = BTreeSet::new();
    let mut domains: BTreeSet<String> = BTreeSet::new();
    let mut ips: BTreeSet<String> = BTreeSet::new();
    let mut reg_keys: BTreeSet<String> = BTreeSet::new();

    let mut report_nodes: Vec<&Value> = Vec::new();
    if let Some(rmap) = raw.get("reports").and_then(|v| v.as_object()) {
        for v in rmap.values() {
            report_nodes.push(v);
        }
    } else if let Some(rarr) = raw.get("reports").and_then(|v| v.as_array()) {
        for v in rarr {
            report_nodes.push(v);
        }
    }

    let push_yara = |name: &str, desc: &str, yara_seen: &mut BTreeSet<String>, yara_hits: &mut Vec<Value>| {
        let nm = name.trim();
        if !nm.is_empty() && yara_seen.insert(nm.to_lowercase()) && yara_hits.len() < 40 {
            yara_hits.push(json!({
                "rule_name": nm,
                "description": desc.trim(),
            }));
        }
    };

    for rpt in &report_nodes {
        // 1. Sub-report extracted files (reports in the same flow with a different hash or non-root entry)
        if let Some(file_obj) = rpt.get("file").and_then(|v| v.as_object()) {
            let fhash = file_obj.get("hash").and_then(|v| v.as_str()).unwrap_or("");
            if !fhash.is_empty() && !fhash.eq_ignore_ascii_case(root_sha256) && extracted_seen.insert(fhash.to_lowercase()) {
                let fname = file_obj.get("name").and_then(|v| v.as_str()).unwrap_or("extracted");
                let fmime = file_obj.get("mimeType").or_else(|| file_obj.get("type")).and_then(|v| v.as_str()).unwrap_or("");
                let fsize = file_obj.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                let fverdict = rpt.pointer("/finalVerdict/verdictLabel")
                    .or_else(|| rpt.pointer("/finalVerdict/verdict"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                extracted_files.push(json!({
                    "name": fname,
                    "mime_type": fmime,
                    "size": fsize,
                    "sha256": fhash,
                    "verdict": fverdict,
                }));
            }
        }

        // 2. Resources / extractedFiles arrays
        for res_key in ["resources", "extractedFiles", "extracted_files"] {
            if let Some(arr) = rpt.get(res_key).and_then(|v| v.as_array()) {
                for item in arr.iter().take(40) {
                    let fhash = item
                        .get("hash")
                        .or_else(|| item.get("sha256"))
                        .or_else(|| item.pointer("/file/hash"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let fname = item
                        .get("name")
                        .or_else(|| item.get("fileName"))
                        .or_else(|| item.pointer("/file/name"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("resource");
                    let fmime = item
                        .get("mimeType")
                        .or_else(|| item.get("fileType"))
                        .or_else(|| item.get("type"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let fsize = item.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                    let fverdict = item
                        .pointer("/finalVerdict/verdictLabel")
                        .or_else(|| item.pointer("/finalVerdict/verdict"))
                        .or_else(|| item.get("verdict"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let dedup_key = if !fhash.is_empty() {
                        fhash.to_lowercase()
                    } else {
                        format!("{fname}:{fmime}:{fsize}")
                    };
                    if !fhash.eq_ignore_ascii_case(root_sha256) && extracted_seen.insert(dedup_key) && extracted_files.len() < 40 {
                        extracted_files.push(json!({
                            "name": fname,
                            "mime_type": fmime,
                            "size": fsize,
                            "sha256": fhash,
                            "verdict": fverdict,
                        }));
                    }
                }
            }
        }

        // 3. YARA matches (supports array or object shapes used by FileScan.io)
        for ykey in ["yara", "yaraMatches", "allYaraMatches", "yara_matches", "matchedYaraRules"] {
            if let Some(yv) = rpt.get(ykey) {
                if let Some(arr) = yv.as_array() {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            push_yara(s, "", &mut yara_seen, &mut yara_hits);
                        } else if let Some(obj) = item.as_object() {
                            let rn = obj
                                .get("ruleName")
                                .or_else(|| obj.get("rule_name"))
                                .or_else(|| obj.get("name"))
                                .or_else(|| obj.get("rule"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let desc = obj
                                .get("description")
                                .or_else(|| item.pointer("/meta/description"))
                                .or_else(|| obj.get("namespace"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let author = obj
                                .get("author")
                                .or_else(|| item.pointer("/meta/author"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let full_desc = match (desc.is_empty(), author.is_empty()) {
                                (false, false) => format!("{desc} (by {author})"),
                                (false, true) => desc.to_string(),
                                (true, false) => format!("Author: {author}"),
                                (true, true) => String::new(),
                            };
                            push_yara(rn, &full_desc, &mut yara_seen, &mut yara_hits);
                        }
                    }
                } else if let Some(yobj) = yv.as_object() {
                    for subkey in ["matches", "matchedRules", "rules", "yaraMatches"] {
                        if let Some(arr) = yobj.get(subkey).and_then(|v| v.as_array()) {
                            for item in arr {
                                let rn = item
                                    .get("ruleName")
                                    .or_else(|| item.get("name"))
                                    .or_else(|| item.get("rule"))
                                    .and_then(|v| v.as_str())
                                    .or_else(|| item.as_str())
                                    .unwrap_or("");
                                let desc = item
                                    .get("description")
                                    .or_else(|| item.pointer("/meta/description"))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                push_yara(rn, desc, &mut yara_seen, &mut yara_hits);
                            }
                        }
                    }
                }
            }
        }
        if let Some(gen_rule) = rpt.get("autogeneratedYaraRule").or_else(|| rpt.get("generatedYaraRule")) {
            if let Some(rn) = gen_rule.get("name").or_else(|| gen_rule.get("ruleName")).and_then(|v| v.as_str()) {
                push_yara(rn, "Auto-generated FileScan.io YARA rule", &mut yara_seen, &mut yara_hits);
            }
        }

        // 4. IOCs & OSINT (URLs, Domains, IPs, Registry paths)
        for ioc_root in [
            rpt.get("iocs"),
            rpt.get("extractedIndicators"),
            rpt.get("osintLookup"),
            Some(*rpt),
        ]
        .into_iter()
        .flatten()
        {
            for uk in ["urls", "extractedUrls", "extracted_urls"] {
                if let Some(arr) = ioc_root.get(uk).and_then(|v| v.as_array()) {
                    for item in arr.iter().take(30) {
                        if let Some(s) = item.as_str().or_else(|| item.get("url").or_else(|| item.get("value")).and_then(|v| v.as_str())) {
                            if !s.is_empty() {
                                urls.insert(s.to_string());
                            }
                        }
                    }
                }
            }
            for dk in ["domains", "extractedDomains", "extracted_domains"] {
                if let Some(arr) = ioc_root.get(dk).and_then(|v| v.as_array()) {
                    for item in arr.iter().take(30) {
                        if let Some(s) = item.as_str().or_else(|| item.get("domain").or_else(|| item.get("value")).and_then(|v| v.as_str())) {
                            if !s.is_empty() {
                                domains.insert(s.to_string());
                            }
                        }
                    }
                }
            }
            for ik in ["ips", "ipAddresses", "extractedIps", "extracted_ips"] {
                if let Some(arr) = ioc_root.get(ik).and_then(|v| v.as_array()) {
                    for item in arr.iter().take(30) {
                        if let Some(s) = item.as_str().or_else(|| item.get("ip").or_else(|| item.get("address")).or_else(|| item.get("value")).and_then(|v| v.as_str())) {
                            if !s.is_empty() {
                                ips.insert(s.to_string());
                            }
                        }
                    }
                }
            }
            for rk in ["registryPathways", "registryKeys", "registry_keys"] {
                if let Some(arr) = ioc_root.get(rk).and_then(|v| v.as_array()) {
                    for item in arr.iter().take(30) {
                        if let Some(s) = item.as_str().or_else(|| item.get("path").or_else(|| item.get("value")).and_then(|v| v.as_str())) {
                            if !s.is_empty() {
                                reg_keys.insert(s.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    let mut beh = Map::new();
    if !extracted_files.is_empty() {
        let dropped_labels: Vec<Value> = extracted_files
            .iter()
            .take(30)
            .map(|f| {
                let nm = f.get("name").and_then(|v| v.as_str()).unwrap_or("file");
                let mime = f.get("mime_type").and_then(|v| v.as_str()).unwrap_or("");
                let v = f.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
                let sha = f.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
                let short_sha: String = sha.chars().take(16).collect();
                Value::String(format!(
                    "{nm}{}{}{}",
                    if mime.is_empty() { String::new() } else { format!(" ({mime})") },
                    if v.is_empty() { String::new() } else { format!(" [{v}]") },
                    if short_sha.is_empty() { String::new() } else { format!(" — {short_sha}...") }
                ))
            })
            .collect();
        beh.insert("files_dropped".into(), Value::Array(dropped_labels));
    }
    if !domains.is_empty() {
        beh.insert("dns_lookups".into(), Value::Array(domains.iter().cloned().map(Value::String).collect()));
    }
    if !ips.is_empty() {
        beh.insert("ip_traffic".into(), Value::Array(ips.iter().cloned().map(Value::String).collect()));
    }
    if !urls.is_empty() {
        beh.insert("memory_pattern_urls".into(), Value::Array(urls.iter().cloned().map(Value::String).collect()));
    }
    if !reg_keys.is_empty() {
        beh.insert("registry_keys_set".into(), Value::Array(reg_keys.iter().cloned().map(Value::String).collect()));
    }

    let mut rel = Map::new();
    if !urls.is_empty() {
        rel.insert("extracted_urls".into(), Value::Array(urls.into_iter().map(Value::String).collect()));
    }
    if !domains.is_empty() {
        rel.insert("extracted_domains".into(), Value::Array(domains.into_iter().map(Value::String).collect()));
    }
    if !ips.is_empty() {
        rel.insert("extracted_ips".into(), Value::Array(ips.into_iter().map(Value::String).collect()));
    }
    if !extracted_files.is_empty() {
        rel.insert("extracted_files".into(), Value::Array(extracted_files.clone()));
    }

    (yara_hits, extracted_files, Value::Object(beh), Value::Object(rel))
}

/// FileScan.io (OPSWAT Adaptive Sandbox) hash reputation + optional file upload.
pub(super) async fn scan_filescan<F>(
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
        return Err(anyhow!("FileScan.io API key is empty. Set it in [API & Scanners]."));
    }
    let base = profile.effective_url(ScannerProvider::Filescan);
    status_cb("Checking FileScan.io reputation by SHA-256...");

    let rep_resp = client
        .get(format!("{base}/reputation/hash?sha256={sha256}"))
        .header("X-Api-Key", api_key)
        .header("accept", "application/json")
        .send()
        .await?;

    let mut found = false;
    let mut uploaded_fresh = false;
    let mut raw = json!({});
    let mut flow_id: Option<String> = None;
    let mut notes = Vec::new();

    if rep_resp.status().is_success() {
        let rj: Value = rep_resp.json().await?;
        let overall = rj.get("overall_verdict").and_then(|v| v.as_str()).unwrap_or("unknown");
        flow_id = pick_latest_filescan_flow_id(&rj);
        if overall != "unknown" && !overall.is_empty() {
            found = true;
            raw = rj;
            // Enrich with full report (verdictLabel, allSignalGroups, allTags, YARA, extracted files, IOCs)
            if let Some(ref fid) = flow_id {
                if let Some(full_rpt) = fetch_filescan_report(client, &base, api_key, fid).await {
                    raw = full_rpt;
                }
            }
        }
    } else if rep_resp.status() != StatusCode::NOT_FOUND {
        return Err(api_failure("FileScan.io", rep_resp).await);
    }

    let blocked = upload_blocked_reason("FileScan.io", 100, size_bytes, allow_upload);
    if !found && blocked.is_none() {
        status_cb(&format!(
            "Not in FileScan.io. Uploading ({:.2} MB) for adaptive scan...",
            size_bytes as f64 / (1024.0 * 1024.0)
        ));
        let file_bytes = tokio::fs::read(filepath).await?;
        let fname = filepath
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "sample.bin".into());
        let form = multipart::Form::new().part("file", multipart::Part::bytes(file_bytes).file_name(fname));

        let up = client
            .post(format!("{base}/scan/file"))
            .header("X-Api-Key", api_key)
            .header("accept", "application/json")
            .multipart(form)
            .timeout(Duration::from_secs(180))
            .send()
            .await?;

        if up.status().is_success() {
            uploaded_fresh = true;
            let uj: Value = up.json().await?;
            if let Some(fid) = uj.get("flow_id").and_then(|v| v.as_str()) {
                flow_id = Some(fid.to_string());
                let start = Instant::now();
                let poll_limit = resolve_timeout_secs(timeout_override, Some(240));
                // Large PE files (50–100 MB) can take 2–3.5 minutes on FileScan.io's free tier
                while poll_limit.is_none_or(|limit| start.elapsed().as_secs() < limit) {
                    tokio::time::sleep(Duration::from_secs(7)).await;
                    status_cb(&format!(
                        "Polling FileScan.io adaptive scan ({}s elapsed)...",
                        start.elapsed().as_secs()
                    ));
                    if let Some(pj) = fetch_filescan_report(client, &base, api_key, fid).await {
                        let all_fin = pj.get("allFinished").and_then(|v| v.as_bool()).unwrap_or(false)
                            || pj.get("state").and_then(|v| v.as_str()) == Some("finished");
                        if all_fin {
                            raw = pj;
                            found = true;
                            break;
                        }
                    }
                }
                if !found {
                    notes.push("FileScan.io is still processing this large file — click OPEN ON WEB or rescan in ~1 minute for the finished verdict.".into());
                }
            }
        } else {
            let code = up.status();
            let txt = up.text().await.unwrap_or_default();
            notes.push(format!(
                "FileScan.io upload HTTP {}: {}",
                code.as_u16(),
                txt.chars().take(120).collect::<String>()
            ));
        }
    }

    // FileScan.io `/scan/{fid}/report` returns `reports` as a JSON object keyed by report UUID!
    let first_report = pick_filescan_report(&raw, sha256);

    let verdict_raw = first_report
        .and_then(|r| r.pointer("/finalVerdict/verdict"))
        .or_else(|| raw.get("overall_verdict"))
        .or_else(|| raw.pointer("/filescan_reports/0/verdict"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let verdict_label = first_report
        .and_then(|r| r.pointer("/finalVerdict/verdictLabel"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let threat_level = first_report
        .and_then(|r| r.pointer("/finalVerdict/threatLevel"))
        .and_then(|v| v.as_f64());

    let verdict_str = verdict_raw.to_lowercase();
    let is_mal = verdict_str == "malicious"
        || verdict_str == "likely_malicious"
        || verdict_label.eq_ignore_ascii_case("confirmed_threat");
    let is_susp = !is_mal && verdict_str.contains("suspicious");

    let display_label = if !verdict_label.is_empty() {
        format!("{} ({})", verdict_label.replace('_', " ").to_uppercase(), verdict_raw.to_uppercase())
    } else if !verdict_raw.is_empty() {
        verdict_raw.to_uppercase()
    } else {
        String::new()
    };

    if let Some(tl) = threat_level {
        notes.push(format!("FileScan.io Threat Level: {:.0}%", tl * 100.0));
    }

    let tags: Vec<String> = first_report
        .and_then(|r| {
            r.get("allTags")
                .or_else(|| r.get("tags"))
                .and_then(|v| v.as_array())
        })
        .map(|arr| {
            arr.iter()
                .filter(|t| !t.get("suppressed").and_then(|s| s.as_bool()).unwrap_or(false))
                .filter_map(|t| {
                    t.as_str()
                        .or_else(|| t.pointer("/tag/name").and_then(|x| x.as_str()))
                        .or_else(|| t.get("name").and_then(|x| x.as_str()))
                        .map(String::from)
                })
                .take(30)
                .collect()
        })
        .unwrap_or_default();

    // Parse ALL Threat Indicators (`allSignalGroups`) + MITRE ATT&CK techniques exactly like FileScan.io website!
    let mut threat_indicators: Vec<Value> = Vec::new();
    let mut mitre_map: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();
    if let Some(groups) = first_report
        .and_then(|r| r.get("allSignalGroups"))
        .and_then(|v| v.as_array())
    {
        for grp in groups {
            let gid = grp.get("identifier").and_then(|v| v.as_str()).unwrap_or("SIG");
            let gdesc = grp.get("description").and_then(|v| v.as_str()).unwrap_or("");
            let gv = grp.pointer("/verdict/verdict").and_then(|v| v.as_str()).unwrap_or("UNKNOWN");
            let gvl = grp.pointer("/verdict/verdictLabel").and_then(|v| v.as_str()).unwrap_or("");
            let gtl = grp.pointer("/verdict/threatLevel").and_then(|v| v.as_f64()).unwrap_or(0.0);

            let sig_items: Vec<Value> = grp
                .get("signals")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .take(25)
                        .map(|s| {
                            json!({
                                "text": s.get("signalReadable").and_then(|v| v.as_str()).unwrap_or(""),
                                "strength": s.get("strength").and_then(|v| v.as_f64()).unwrap_or(0.0),
                                "origin": s.get("originPath").and_then(|v| v.as_str()).unwrap_or(""),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();

            // Extract MITRE techniques from `allMitreTechniques` (can be an object OR an array!)
            let mut grp_mitre_labels: Vec<String> = Vec::new();
            if let Some(mt) = grp.get("allMitreTechniques") {
                let items: Vec<&Value> = if let Some(arr) = mt.as_array() {
                    arr.iter().collect()
                } else if mt.is_object() {
                    vec![mt]
                } else {
                    vec![]
                };
                for m in items {
                    let tid = m.get("ID").or_else(|| m.get("id")).and_then(|v| v.as_str()).unwrap_or("");
                    let tname = m.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let tac_id = m.pointer("/relatedTactic/ID").and_then(|v| v.as_str()).unwrap_or("");
                    let tac_nm = m.pointer("/relatedTactic/name").and_then(|v| v.as_str()).unwrap_or("Other");
                    if !tid.is_empty() || !tname.is_empty() {
                        grp_mitre_labels.push(format!("{tac_nm}: {tname} ({tid})"));
                        let tac_key = if tac_id.is_empty() {
                            tac_nm.to_string()
                        } else {
                            format!("{tac_id} {tac_nm}")
                        };
                        mitre_map
                            .entry(tac_key)
                            .or_default()
                            .insert(tid.to_string(), json!({"id": tid, "name": tname}));
                    }
                }
            }

            threat_indicators.push(json!({
                "id": gid,
                "description": gdesc,
                "verdict": gv,
                "verdict_label": gvl,
                "threat_level": gtl,
                "mitre": grp_mitre_labels,
                "signals": sig_items,
            }));
        }
    }

    // Sort threat indicators by severity (MALICIOUS -> LIKELY_MALICIOUS/high_risk -> SUSPICIOUS/low_risk -> UNKNOWN -> NO_THREAT)
    threat_indicators.sort_by(|a, b| {
        let rank = |ind: &Value| -> u8 {
            let v = ind.get("verdict").and_then(|x| x.as_str()).unwrap_or("").to_uppercase();
            let vl = ind.get("verdict_label").and_then(|x| x.as_str()).unwrap_or("").to_lowercase();
            if v == "MALICIOUS" || vl == "confirmed_threat" {
                0
            } else if v == "LIKELY_MALICIOUS" || vl == "high_risk" {
                1
            } else if v == "SUSPICIOUS" || vl == "low_risk" || vl == "medium_risk" {
                2
            } else if v == "UNKNOWN" || vl == "undetermined" {
                3
            } else {
                4
            }
        };
        rank(a).cmp(&rank(b)).then_with(|| {
            let ta = a.get("threat_level").and_then(|x| x.as_f64()).unwrap_or(0.0);
            let tb = b.get("threat_level").and_then(|x| x.as_f64()).unwrap_or(0.0);
            tb.partial_cmp(&ta).unwrap_or(std::cmp::Ordering::Equal)
        })
    });

    let (fs_yara, fs_extracted, fs_behaviour, fs_relationships) =
        parse_filescan_enrichment(&raw, sha256);

    let mut mitre_out = Map::new();
    for (tac, techs) in mitre_map {
        mitre_out.insert(tac, Value::Array(techs.into_values().collect()));
    }

    let web_url = match flow_id {
        Some(ref fid) => format!("https://www.filescan.io/uploads/{fid}"),
        None => format!("https://www.filescan.io/search-result?query={sha256}"),
    };

    let mut vt_like = Map::new();
    if is_mal {
        vt_like.insert(
            "FileScan.io".into(),
            json!({"category": "malicious", "result": if display_label.is_empty() { verdict_str.clone() } else { display_label.clone() }}),
        );
    } else if is_susp {
        vt_like.insert(
            "FileScan.io".into(),
            json!({"category": "suspicious", "result": if display_label.is_empty() { verdict_str.clone() } else { display_label.clone() }}),
        );
    }

    let structured_summary = json!({
        "flow_id": flow_id,
        "scan_started": raw.get("scanStartedDate"),
        "file_size": raw.get("fileSize"),
        "state": raw.get("state"),
        "final_verdict": first_report.and_then(|r| r.get("finalVerdict")),
        "threat_indicators": threat_indicators,
        "extracted_files": fs_extracted,
        "raw": raw,
    });

    Ok(ScanIntelligence {
        provider: "FileScan.io (OPSWAT Sandbox)".into(),
        sha256: sha256.to_string(),
        web_url,
        found_in_db: found,
        uploaded_fresh,
        rescanned: false,
        skipped_upload_reason: if found || uploaded_fresh { None } else { blocked },
        stats: ScanStats {
            malicious: if is_mal { 1 } else { 0 },
            suspicious: if is_susp { 1 } else { 0 },
            undetected: if found && !is_mal && !is_susp { 1 } else { 0 },
            harmless: 0,
        },
        popular_threat_label: if !display_label.is_empty() {
            Some(display_label)
        } else {
            None
        },
        reputation: threat_level.map(|tl| (tl * 100.0).round() as i64),
        total_votes: None,
        first_seen: raw
            .get("scanStartedDate")
            .and_then(|v| v.as_str())
            .map(String::from),
        last_analysis: None,
        times_submitted: None,
        tags,
        names_seen: first_report
            .and_then(|r| r.pointer("/file/name").and_then(|v| v.as_str()))
            .map(|n| vec![n.to_string()])
            .unwrap_or_default(),
        categorized_detections: categorize_vt_results(&vt_like),
        sandbox_verdicts: first_report
            .and_then(|r| r.get("finalVerdict"))
            .cloned()
            .unwrap_or_else(|| json!({})),
        crowdsourced_yara: fs_yara,
        crowdsourced_ids: vec![],
        sigma_results: vec![],
        behaviour_summary: fs_behaviour,
        mitre_attack: Value::Object(mitre_out),
        community_comments: vec![],
        relationships: fs_relationships,
        provider_raw_summary: structured_summary,
        enrichment_notes: notes,
    })
}
