//! VirusTotal v3.

use super::*;

pub(super) fn summarize_vt_behaviour(raw: &Value) -> Value {
    let Some(obj) = raw.as_object() else {
        return json!({});
    };
    let keys = [
        "verdicts",
        "verdict_confidence",
        "tags",
        "processes_created",
        "command_executions",
        "processes_injected",
        "processes_terminated",
        "services_created",
        "services_started",
        "services_opened",
        "files_dropped",
        "files_written",
        "files_deleted",
        "registry_keys_set",
        "registry_keys_deleted",
        "dns_lookups",
        "ip_traffic",
        "http_conversations",
        "memory_pattern_urls",
        "memory_pattern_domains",
        "memory_pattern_ips",
        "mutexes_created",
        "mutexes_opened",
        "modules_loaded",
        "calls_highlighted",
        "text_highlighted",
        "mitre_attack_techniques",
        "mbc",
    ];
    let mut out = Map::new();
    for k in keys {
        if let Some(val) = obj.get(k) {
            let empty = match val {
                Value::Null => true,
                Value::Array(a) => a.is_empty(),
                Value::Object(m) => m.is_empty(),
                _ => false,
            };
            if !empty {
                out.insert(k.to_string(), trim_value_slice(val, 40));
            }
        }
    }

    let ind = crate::rules_data::load_indicators(None);
    let sensitive_terms = &ind.behavior.sensitive_terms;

    for open_key in ["files_opened", "registry_keys_opened"] {
        if let Some(arr) = obj.get(open_key).and_then(|v| v.as_array()) {
            let hits: Vec<Value> = arr
                .iter()
                .filter(|item| {
                    // The JSON form doubles every backslash, which would hide `...\\run` style terms.
                    let s = match item.as_str() {
                        Some(s) => s.to_lowercase(),
                        None => item.to_string().replace("\\\\", "\\").to_lowercase(),
                    };
                    sensitive_terms.iter().any(|t| s.contains(t.as_str()))
                })
                .take(35)
                .cloned()
                .collect();
            if !hits.is_empty() {
                out.insert(format!("sensitive_{open_key}"), Value::Array(hits));
            }
        }
    }

    if let Some(tree) = obj.get("processes_tree") {
        out.insert("processes_tree".into(), trim_value_slice(tree, 15));
    }

    Value::Object(out)
}

pub(super) fn merge_vt_sandboxes_from_behaviours(sandbox_verdicts: &mut Value, behaviours_data: &Value) {
    let Some(arr) = behaviours_data.as_array() else {
        return;
    };
    if !sandbox_verdicts.is_object() {
        *sandbox_verdicts = json!({});
    }
    let Some(map) = sandbox_verdicts.as_object_mut() else {
        return;
    };
    for item in arr {
        let Some(attrs) = item.get("attributes") else {
            continue;
        };
        let sb_name = attrs
            .get("sandbox_name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Unknown Sandbox");
        if map.keys().any(|k| k.eq_ignore_ascii_case(sb_name)) {
            continue;
        }
        let verdicts: Vec<String> = attrs
            .get("verdicts")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let mitre_n = attrs
            .get("mitre_attack_techniques")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        let proc_n = attrs
            .get("processes_created")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        let dropped_n = attrs
            .get("files_dropped")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        let ip_n = attrs
            .get("ip_traffic")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        let dns_n = attrs
            .get("dns_lookups")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);

        let mut details = Vec::new();
        if mitre_n > 0 {
            details.push(format!("{mitre_n} MITRE"));
        }
        if proc_n > 0 {
            details.push(format!("{proc_n} procs"));
        }
        if dropped_n > 0 {
            details.push(format!("{dropped_n} dropped"));
        }
        if ip_n + dns_n > 0 {
            details.push(format!("{} network", ip_n + dns_n));
        }

        let category = if !verdicts.is_empty() {
            verdicts.join(", ")
        } else if !details.is_empty() {
            "report available".to_string()
        } else {
            "analyzed (no detections)".to_string()
        };
        let classification: Vec<String> = if details.is_empty() {
            vec![]
        } else {
            vec![details.join(", ")]
        };
        map.insert(
            sb_name.to_string(),
            json!({
                "sandbox_name": sb_name,
                "category": category,
                "malware_classification": classification,
            }),
        );
    }
}

pub(super) fn merge_vt_sandboxes_from_mitre(sandbox_verdicts: &mut Value, mitre_raw: &Value) {
    let Some(obj) = mitre_raw.as_object() else {
        return;
    };
    if !sandbox_verdicts.is_object() {
        *sandbox_verdicts = json!({});
    }
    let Some(map) = sandbox_verdicts.as_object_mut() else {
        return;
    };
    for (sb_name, sb_data) in obj {
        if map.keys().any(|k| k.eq_ignore_ascii_case(sb_name)) {
            continue;
        }
        let tech_count: usize = sb_data
            .get("tactics")
            .and_then(|v| v.as_array())
            .map(|tactics| {
                tactics
                    .iter()
                    .filter_map(|t| t.get("techniques").and_then(|v| v.as_array()).map(|a| a.len()))
                    .sum()
            })
            .unwrap_or(0);
        let desc = if tech_count > 0 {
            vec![format!("{tech_count} MITRE ATT&CK techniques")]
        } else {
            vec![]
        };
        map.insert(
            sb_name.clone(),
            json!({
                "sandbox_name": sb_name,
                "category": if tech_count > 0 { "behavioral report" } else { "analyzed" },
                "malware_classification": desc,
            }),
        );
    }
}

pub(super) fn summarize_vt_mitre(raw: &Value) -> Value {
    let Some(obj) = raw.as_object() else {
        return json!({});
    };
    let mut tactics_map: BTreeMap<String, BTreeMap<String, Value>> = BTreeMap::new();

    for (sandbox_name, sb_data) in obj {
        let Some(tactics) = sb_data.get("tactics").and_then(|v| v.as_array()) else {
            continue;
        };
        for tactic in tactics {
            let t_id = tactic.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let t_name = tactic
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("Unknown");
            let t_key = format!("{t_id} {t_name}").trim().to_string();
            let entry = tactics_map.entry(t_key).or_default();

            if let Some(techs) = tactic.get("techniques").and_then(|v| v.as_array()) {
                for tech in techs {
                    let id = tech.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    let name = tech.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let sigs: Vec<String> = tech
                        .get("signatures")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .take(3)
                                .filter_map(|s| s.get("description").and_then(|d| d.as_str()))
                                .map(|s| s.to_string())
                                .collect()
                        })
                        .unwrap_or_default();
                    let k = format!("{id}:{name}");
                    entry.entry(k).or_insert_with(|| {
                        json!({
                            "id": id,
                            "name": name,
                            "sandbox": sandbox_name,
                            "signatures": sigs.join("; "),
                        })
                    });
                }
            }
        }
    }

    let mut out = Map::new();
    for (tactic, techs) in tactics_map {
        out.insert(tactic, Value::Array(techs.into_values().collect()));
    }
    Value::Object(out)
}

pub(super) async fn scan_virustotal<F>(
    client: &Client,
    profile: &ScannerProfile,
    filepath: &Path,
    sha256: &str,
    size_bytes: u64,
    force_rescan: bool,
    allow_upload: bool,
    deep_relationships: bool,
    timeout_override: Option<SingleScanTimeout>,
    status_cb: &mut F,
) -> Result<ScanIntelligence>
where
    F: FnMut(&str),
{
    let api_key = profile.api_key.trim();
    if api_key.is_empty() {
        return Err(anyhow!(
            "VirusTotal API key is empty. Set it in [API & Scanners]."
        ));
    }
    let base = profile.effective_url(ScannerProvider::Virustotal);
    let web_url = format!("https://www.virustotal.com/gui/file/{sha256}");

    let mut intel = ScanIntelligence {
        provider: "VirusTotal API v3".into(),
        sha256: sha256.to_string(),
        web_url,
        found_in_db: false,
        uploaded_fresh: false,
        rescanned: false,
        skipped_upload_reason: None,
        stats: ScanStats {
            malicious: 0,
            suspicious: 0,
            undetected: 0,
            harmless: 0,
        },
        popular_threat_label: None,
        reputation: None,
        total_votes: None,
        first_seen: None,
        last_analysis: None,
        times_submitted: None,
        tags: vec![],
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
        provider_raw_summary: json!({}),
        enrichment_notes: vec![],
    };

    status_cb("Checking VirusTotal database by SHA-256 hash...");
    let file_url = format!("{base}/files/{sha256}");
    let resp = client
        .get(&file_url)
        .header("x-apikey", api_key)
        .send()
        .await
        .context("Failed to connect to VirusTotal API")?;

    let mut file_attrs: Option<Value> = match resp.status() {
        StatusCode::OK => {
            intel.found_in_db = true;
            status_cb("Existing VirusTotal report found.");
            let body: Value = resp.json().await?;
            body.pointer("/data/attributes").cloned()
        }
        StatusCode::NOT_FOUND => {
            status_cb("Hash not in VirusTotal database.");
            None
        }
        _ => return Err(api_failure("VirusTotal", resp).await),
    };

    let vt_poll_limit = resolve_timeout_secs(timeout_override, Some(600));

    // Optional force rescan
    if file_attrs.is_some() && force_rescan {
        status_cb("Requesting fresh VirusTotal re-analysis...");
        let rescan_resp = client
            .post(format!("{base}/files/{sha256}/analyse"))
            .header("x-apikey", api_key)
            .send()
            .await?;
        if !rescan_resp.status().is_success() {
            let e = api_failure("VirusTotal re-analysis", rescan_resp).await;
            intel.enrichment_notes.push(format!("{e}. Showing the existing report."));
        } else {
            let rj: Value = rescan_resp.json().await?;
            if let Some(aid) = rj.pointer("/data/id").and_then(|v| v.as_str()) {
                intel.rescanned = true;
                let finished = poll_vt_analysis(
                    client,
                    &base,
                    api_key,
                    aid,
                    profile.poll_interval_secs.max(10),
                    vt_poll_limit,
                    status_cb,
                )
                .await;
                if finished.is_none() {
                    intel.enrichment_notes.push(
                        "The fresh re-analysis did not finish in time. The results below are from the previous VirusTotal analysis.".into(),
                    );
                }
                if let Ok(r2) = client.get(&file_url).header("x-apikey", api_key).send().await {
                    if r2.status().is_success() {
                        if let Ok(b2) = r2.json::<Value>().await {
                            file_attrs = b2.pointer("/data/attributes").cloned();
                        }
                    }
                }
            }
        }
    }

    // Upload if not found
    if file_attrs.is_none() {
        if !allow_upload {
            intel.skipped_upload_reason = Some("Upload disabled (--no-upload)".into());
            return Ok(intel);
        }
        if size_bytes == 0 {
            intel.skipped_upload_reason = Some("Empty 0-byte file cannot be scanned".into());
            return Ok(intel);
        }
        if size_bytes > MAX_VT_UPLOAD_BYTES {
            intel.skipped_upload_reason = Some(format!(
                "File exceeds VirusTotal 650 MB limit ({:.1} MB). Local static + YARA-X triage only.",
                size_bytes as f64 / (1024.0 * 1024.0)
            ));
            return Ok(intel);
        }

        let upload_target = if size_bytes > VT_DIRECT_UPLOAD_LIMIT {
            status_cb(&format!(
                "Requesting large-file upload URL ({:.1} MB)...",
                size_bytes as f64 / (1024.0 * 1024.0)
            ));
            let u_resp = client
                .get(format!("{base}/files/upload_url"))
                .header("x-apikey", api_key)
                .send()
                .await?;
            if !u_resp.status().is_success() {
                return Err(api_failure("VirusTotal large-file upload", u_resp).await);
            }
            let uj: Value = u_resp.json().await?;
            uj.get("data")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("Missing data URL in /files/upload_url response"))?
                .to_string()
        } else {
            format!("{base}/files")
        };

        status_cb(&format!(
            "Uploading file ({:.2} MB) to VirusTotal...",
            size_bytes as f64 / (1024.0 * 1024.0)
        ));
        let file_bytes = tokio::fs::read(filepath).await?;
        let fname = filepath
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "sample.bin".into());
        let part = multipart::Part::bytes(file_bytes).file_name(fname);
        let form = multipart::Form::new().part("file", part);

        let up_resp = client
            .post(&upload_target)
            .header("x-apikey", api_key)
            .multipart(form)
            .timeout(upload_timeout(size_bytes))
            .send()
            .await
            .context("File upload to VirusTotal failed")?;

        if !up_resp.status().is_success() {
            return Err(api_failure("VirusTotal upload", up_resp).await);
        }

        let up_json: Value = up_resp.json().await?;
        let analysis_id = up_json
            .pointer("/data/id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("Missing analysis id after upload"))?
            .to_string();
        intel.uploaded_fresh = true;

        let analysis_attrs = poll_vt_analysis(
            client,
            &base,
            api_key,
            &analysis_id,
            profile.poll_interval_secs.max(10),
            vt_poll_limit,
            status_cb,
        )
        .await;

        // Try fetching the rich /files/{sha256} object after completion
        if let Ok(r_full) = client.get(&file_url).header("x-apikey", api_key).send().await {
            if r_full.status().is_success() {
                if let Ok(bf) = r_full.json::<Value>().await {
                    file_attrs = bf.pointer("/data/attributes").cloned();
                    intel.found_in_db = true;
                }
            }
        }
        // Fallback to raw analysis results if /files/{sha256} isn't ready yet
        if file_attrs.is_none() {
            if let Some(a_attrs) = analysis_attrs {
                intel.found_in_db = true;
                let stats = a_attrs.get("stats").cloned().unwrap_or_else(|| json!({}));
                let results = a_attrs.get("results").cloned().unwrap_or_else(|| json!({}));
                file_attrs = Some(json!({
                    "last_analysis_stats": stats,
                    "last_analysis_results": results,
                }));
            }
        }
    }

    if let Some(attrs) = file_attrs {
        populate_vt_file_attrs(&mut intel, &attrs);
    }
    if intel.uploaded_fresh && intel.stats.total() == 0 {
        // Without this the tab would show 0/0, which reads like a clean result.
        intel.enrichment_notes.push(
            "The file was uploaded, but VirusTotal had not finished analyzing it when the time limit was reached. Scan again in a few minutes for the result.".into(),
        );
    }

    // Enrich with Behaviour Summary, Comments, and MITRE ATT&CK Trees
    let mut rate_limited = false;
    let rate_delay = profile.rate_delay_secs;

    status_cb("Fetching consolidated sandbox behaviour summary...");
    if rate_delay > 0 {
        tokio::time::sleep(Duration::from_secs(rate_delay)).await;
    }
    match vt_get_json(client, &format!("{base}/files/{sha256}/behaviour_summary"), api_key).await {
        Ok(val) => {
            if let Some(d) = val.get("data") {
                intel.behaviour_summary = summarize_vt_behaviour(d);
            }
        }
        Err((code, msg)) => {
            if code != 404 {
                    intel.enrichment_notes.push(format!("behaviour_summary: {msg}"));
                }
            if code == 429 {
                rate_limited = true;
            }
        }
    }

    if !rate_limited {
        status_cb("Fetching VirusTotal community comments...");
        if rate_delay > 0 {
            tokio::time::sleep(Duration::from_secs(rate_delay)).await;
        }
        match vt_get_json(client, &format!("{base}/files/{sha256}/comments?limit=15"), api_key).await {
            Ok(val) => {
                if let Some(arr) = val.get("data").and_then(|v| v.as_array()) {
                    for c in arr {
                        if let Some(ca) = c.get("attributes") {
                            let txt = ca.get("text").and_then(|v| v.as_str()).unwrap_or("").trim();
                            if !txt.is_empty() {
                                intel.community_comments.push(json!({
                                    "date": ts_to_iso(ca.get("date")),
                                    "votes": ca.get("votes").cloned().unwrap_or(json!({})),
                                    "tags": ca.get("tags").cloned().unwrap_or(json!([])),
                                    "text": txt.chars().take(600).collect::<String>(),
                                }));
                            }
                        }
                    }
                }
            }
            Err((code, msg)) => {
                if code != 404 {
                    intel.enrichment_notes.push(format!("comments: {msg}"));
                }
                if code == 429 {
                    rate_limited = true;
                }
            }
        }
    }

    if !rate_limited {
        status_cb("Fetching MITRE ATT&CK sandbox technique trees...");
        if rate_delay > 0 {
            tokio::time::sleep(Duration::from_secs(rate_delay)).await;
        }
        match vt_get_json(
            client,
            &format!("{base}/files/{sha256}/behaviour_mitre_trees"),
            api_key,
        )
        .await
        {
            Ok(val) => {
                if let Some(d) = val.get("data") {
                    intel.mitre_attack = summarize_vt_mitre(d);
                    merge_vt_sandboxes_from_mitre(&mut intel.sandbox_verdicts, d);
                }
            }
            Err((code, msg)) => {
                if code != 404 {
                    intel.enrichment_notes.push(format!("mitre_trees: {msg}"));
                }
                if code == 429 {
                    rate_limited = true;
                }
            }
        }
    }

    // Fetch individual sandbox reports (/behaviours) so ALL sandboxes (CAPA, CAPE Sandbox,
    // VirusTotal Jujubox, Zenbox, etc.) show up under Sandbox Verdicts, not just ones with an explicit verdict.
    if !rate_limited {
        status_cb("Fetching all VirusTotal sandbox reports...");
        if rate_delay > 0 {
            tokio::time::sleep(Duration::from_secs(rate_delay)).await;
        }
        match vt_get_json(client, &format!("{base}/files/{sha256}/behaviours?limit=15"), api_key).await {
            Ok(val) => {
                if let Some(d) = val.get("data") {
                    merge_vt_sandboxes_from_behaviours(&mut intel.sandbox_verdicts, d);
                }
            }
            Err((429, _)) => {
                rate_limited = true;
            }
            Err(_) => {}
        }
    }

    // For brand-new uploads, VT marks /analyses/{id} completed once AV engines finish,
    // while cloud VM sandboxes (CAPE, Zenbox, Jujubox, CAPA) finish asynchronously 1-3 minutes later.
    // Wait briefly so fresh uploads capture sandbox behavior & MITRE data too!
    let has_sandbox_data = !intel.behaviour_summary.as_object().map(|m| m.is_empty()).unwrap_or(true)
        || !intel.mitre_attack.as_object().map(|m| m.is_empty()).unwrap_or(true)
        || !intel.sandbox_verdicts.as_object().map(|m| m.is_empty()).unwrap_or(true);
    if intel.uploaded_fresh && !has_sandbox_data && !rate_limited && is_sandbox_eligible_file(filepath) {
        let sb_wait_limit = match timeout_override {
            Some(SingleScanTimeout::Unlimited) => 180u64,
            Some(SingleScanTimeout::Seconds(s)) => s.min(180),
            None => 90u64,
        };
        let sb_start = Instant::now();
        let mut got_sb = false;
        while sb_start.elapsed().as_secs() + 25 <= sb_wait_limit {
            status_cb(&format!(
                "AV scan done — waiting for VirusTotal cloud sandboxes (CAPE/Zenbox/Jujubox) ({}s/{}s)...",
                sb_start.elapsed().as_secs(),
                sb_wait_limit
            ));
            tokio::time::sleep(Duration::from_secs(25)).await;
            match vt_get_json(client, &format!("{base}/files/{sha256}/behaviour_summary"), api_key).await {
                Ok(val) => {
                    if let Some(d) = val.get("data") {
                        let summarized = summarize_vt_behaviour(d);
                        if !summarized.as_object().map(|m| m.is_empty()).unwrap_or(true) {
                            intel.behaviour_summary = summarized;
                            got_sb = true;
                            break;
                        }
                    }
                }
                Err((429, _)) => {
                    rate_limited = true;
                    break;
                }
                Err(_) => {}
            }
        }
        if got_sb && !rate_limited {
            status_cb("Cloud sandbox behavior ready — refreshing VT verdicts & MITRE ATT&CK...");
            if let Ok(r_full) = client.get(&file_url).header("x-apikey", api_key).send().await {
                if r_full.status().is_success() {
                    if let Ok(bf) = r_full.json::<Value>().await {
                        if let Some(attrs) = bf.pointer("/data/attributes") {
                            populate_vt_file_attrs(&mut intel, attrs);
                        }
                    }
                }
            }
            if let Ok(val) = vt_get_json(
                client,
                &format!("{base}/files/{sha256}/behaviour_mitre_trees"),
                api_key,
            )
            .await
            {
                if let Some(d) = val.get("data") {
                    intel.mitre_attack = summarize_vt_mitre(d);
                    merge_vt_sandboxes_from_mitre(&mut intel.sandbox_verdicts, d);
                }
            }
            if let Ok(val) = vt_get_json(
                client,
                &format!("{base}/files/{sha256}/behaviours?limit=15"),
                api_key,
            )
            .await
            {
                if let Some(d) = val.get("data") {
                    merge_vt_sandboxes_from_behaviours(&mut intel.sandbox_verdicts, d);
                }
            }
        } else if !got_sb {
            intel.enrichment_notes.push(
                "Fresh upload: VirusTotal cloud VM sandboxes (CAPE/Zenbox/Jujubox) are still running in the background — click '↻ SCAN ONLY WITH VIRUSTOTAL' in 1–2 minutes to pull full VM behavior."
                    .into(),
            );
        }
    }

    // Optional deep relationships
    let rels = [
        ("contacted_domains", 12),
        ("contacted_ips", 12),
        ("dropped_files", 10),
        ("execution_parents", 8),
        ("bundled_files", 8),
    ];
    let mut rel_map = Map::new();
    for (rel_name, lim) in rels {
        if rate_limited && !deep_relationships {
            break;
        }
        status_cb(&format!("Checking relationship: {rel_name}..."));
        let url = format!("{base}/files/{sha256}/{rel_name}?limit={lim}");
        let mut res = vt_get_json(client, &url, api_key).await;
        if let Err((429, _)) = res {
            if deep_relationships {
                status_cb("Rate limit reached — pausing 16s for next quota slot (--deep)...");
                tokio::time::sleep(Duration::from_secs(16)).await;
                res = vt_get_json(client, &url, api_key).await;
            }
        }
        match res {
            Ok(val) => {
                if let Some(arr) = val.get("data").and_then(|v| v.as_array()) {
                    if !arr.is_empty() {
                        let compact: Vec<Value> = arr
                            .iter()
                            .map(|item| {
                                let a = item.get("attributes").unwrap_or(&Value::Null);
                                let st = a.get("last_analysis_stats").unwrap_or(&Value::Null);
                                json!({
                                    "id": item.get("id"),
                                    "type": item.get("type"),
                                    "malicious": st.get("malicious").and_then(|v| v.as_u64()).unwrap_or(0),
                                    "suspicious": st.get("suspicious").and_then(|v| v.as_u64()).unwrap_or(0),
                                    "reputation": a.get("reputation"),
                                    "name": a.get("meaningful_name").or_else(|| a.pointer("/names/0")),
                                    "threat_label": a.pointer("/popular_threat_classification/suggested_threat_label"),
                                    "country": a.get("country"),
                                    "as_owner": a.get("as_owner"),
                                })
                            })
                            .collect();
                        rel_map.insert(rel_name.to_string(), Value::Array(compact));
                    }
                }
            }
            Err((429, _)) => {
                rate_limited = true;
                intel.enrichment_notes.push(format!(
                    "Free-tier rate limit reached at '{rel_name}' (pass --deep to wait for all relationships)."
                ));
                if !deep_relationships {
                    break;
                }
            }
            Err((404, _)) => {}
            Err((_, msg)) => intel.enrichment_notes.push(format!("{rel_name}: {msg}")),
        }
    }
    intel.relationships = Value::Object(rel_map);

    Ok(intel)
}

pub(super) async fn vt_get_json(client: &Client, url: &str, api_key: &str) -> std::result::Result<Value, (u16, String)> {
    let resp = client
        .get(url)
        .header("x-apikey", api_key)
        .send()
        .await
        .map_err(|e| (0u16, e.to_string()))?;
    let code = resp.status().as_u16();
    if resp.status().is_success() {
        resp.json::<Value>()
            .await
            .map_err(|e| (code, e.to_string()))
    } else {
        let txt = resp.text().await.unwrap_or_default();
        Err((code, format!("HTTP {code}: {}", txt.chars().take(120).collect::<String>())))
    }
}

pub(super) async fn poll_vt_analysis<F>(
    client: &Client,
    base: &str,
    api_key: &str,
    analysis_id: &str,
    poll_interval_secs: u64,
    max_wait_secs: Option<u64>,
    status_cb: &mut F,
) -> Option<Value>
where
    F: FnMut(&str),
{
    let start = Instant::now();
    let mut delay = poll_interval_secs.max(12);
    loop {
        tokio::time::sleep(Duration::from_secs(delay)).await;
        let elapsed = start.elapsed().as_secs();
        if max_wait_secs.is_some_and(|limit| elapsed > limit) {
            status_cb("Timed out waiting for VirusTotal analysis completion.");
            return None;
        }
        match vt_get_json(client, &format!("{base}/analyses/{analysis_id}"), api_key).await {
            Ok(val) => {
                if let Some(attrs) = val.pointer("/data/attributes") {
                    let st = attrs.get("status").and_then(|v| v.as_str()).unwrap_or("unknown");
                    if st == "queued" {
                        status_cb(&format!(
                            "New file in VirusTotal queue (normally 30–90s on free API) — queued ({elapsed}s elapsed)..."
                        ));
                    } else {
                        status_cb(&format!("VirusTotal scan status: {st} ({elapsed}s elapsed)..."));
                    }
                    if st == "completed" {
                        return Some(attrs.clone());
                    }
                }
            }
            Err((429, _)) => {
                status_cb(&format!(
                    "VirusTotal free-tier rate limit reached — pausing 20s ({elapsed}s elapsed)..."
                ));
                tokio::time::sleep(Duration::from_secs(20)).await;
            }
            Err((_, msg)) => {
                status_cb(&format!("Polling warning: {msg}"));
            }
        }
        delay = (delay + 1).min(18);
    }
}

pub(super) fn populate_vt_file_attrs(intel: &mut ScanIntelligence, attrs: &Value) {
    if let Some(st) = attrs.get("last_analysis_stats") {
        intel.stats = ScanStats {
            malicious: st.get("malicious").and_then(|v| v.as_u64()).unwrap_or(0),
            suspicious: st.get("suspicious").and_then(|v| v.as_u64()).unwrap_or(0),
            undetected: st.get("undetected").and_then(|v| v.as_u64()).unwrap_or(0),
            harmless: st.get("harmless").and_then(|v| v.as_u64()).unwrap_or(0),
        };
    }
    if let Some(res) = attrs.get("last_analysis_results").and_then(|v| v.as_object()) {
        intel.categorized_detections = categorize_vt_results(res);
    }
    intel.popular_threat_label = attrs
        .pointer("/popular_threat_classification/suggested_threat_label")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    intel.reputation = attrs.get("reputation").and_then(|v| v.as_i64());
    intel.total_votes = attrs.get("total_votes").cloned();
    intel.first_seen = ts_to_iso(attrs.get("first_submission_date"));
    intel.last_analysis = ts_to_iso(attrs.get("last_analysis_date"));
    intel.times_submitted = attrs.get("times_submitted").and_then(|v| v.as_u64());

    intel.tags = attrs
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    intel.names_seen = attrs
        .get("names")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .take(20)
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    intel.sandbox_verdicts = attrs.get("sandbox_verdicts").cloned().unwrap_or_else(|| json!({}));
    intel.crowdsourced_yara = attrs
        .get("crowdsourced_yara_results")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().take(25).cloned().collect())
        .unwrap_or_default();
    intel.crowdsourced_ids = attrs
        .get("crowdsourced_ids_results")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().take(20).cloned().collect())
        .unwrap_or_default();
    intel.sigma_results = attrs
        .get("sigma_analysis_results")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().take(20).cloned().collect())
        .unwrap_or_default();

    intel.provider_raw_summary = json!({
        "meaningful_name": attrs.get("meaningful_name"),
        "type_description": attrs.get("type_description"),
        "magic": attrs.get("magic"),
        "creation_date": ts_to_iso(attrs.get("creation_date")),
        "vhash": attrs.get("vhash"),
        "authentihash": attrs.get("authentihash"),
        "imphash": attrs.pointer("/pe_info/imphash"),
        "ssdeep": attrs.get("ssdeep"),
        "tlsh": attrs.get("tlsh"),
        "packers": attrs.get("packers"),
        "trid": attrs.get("trid").map(|v| trim_value_slice(v, 5)),
        "detectiteasy": attrs.get("detectiteasy"),
        "signature_info": attrs.get("signature_info"),
        "popular_threat_classification": attrs.get("popular_threat_classification"),
        "crowdsourced_context": attrs.get("crowdsourced_context").map(|v| trim_value_slice(v, 10)),
        "sigma_analysis_stats": attrs.get("sigma_analysis_stats"),
    });
}
