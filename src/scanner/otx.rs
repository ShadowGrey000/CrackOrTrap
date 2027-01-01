//! AlienVault OTX.

use super::*;

/// AlienVault OTX (Open Threat Exchange) free community threat-pulse lookup.
pub(super) async fn scan_otx<F>(
    client: &Client,
    profile: &ScannerProfile,
    sha256: &str,
    status_cb: &mut F,
) -> Result<ScanIntelligence>
where
    F: FnMut(&str),
{
    let api_key = profile.api_key.trim();
    if api_key.is_empty() {
        return Err(anyhow!("AlienVault OTX API key is empty. Get a free key at otx.alienvault.com."));
    }
    let base = profile.effective_url(ScannerProvider::Otx);
    status_cb("Querying AlienVault OTX threat pulses...");

    let url = format!("{base}/indicators/file/{sha256}/general");
    let mut last_err: Option<String> = None;
    let mut ok_resp = None;

    for attempt in 1..=2 {
        if attempt > 1 {
            status_cb("AlienVault OTX timed out — retrying (attempt 2/2)...");
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        match client
            .get(&url)
            .header("X-OTX-API-KEY", api_key)
            .timeout(Duration::from_secs(25))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                ok_resp = Some(resp);
                break;
            }
            Ok(resp) => {
                let code = resp.status();
                let txt = resp.text().await.unwrap_or_default();
                let is_retryable = matches!(code.as_u16(), 502 | 503 | 504 | 429);
                let clean_msg = if txt.trim_start().starts_with('<') {
                    format!(
                        "AlienVault OTX server busy/timed out (HTTP {}) — click '↻ SCAN ONLY WITH ALIENVAULT OTX' to retry.",
                        code.as_u16()
                    )
                } else {
                    format!(
                        "OTX API error HTTP {}: {}",
                        code.as_u16(),
                        txt.chars().take(120).collect::<String>()
                    )
                };
                last_err = Some(clean_msg);
                if !is_retryable {
                    break;
                }
            }
            Err(e) => {
                last_err = Some(if e.is_timeout() {
                    "AlienVault OTX timed out after 25s — server may be busy; click '↻ SCAN ONLY WITH ALIENVAULT OTX' to retry.".into()
                } else {
                    format!("OTX network error: {e}")
                });
            }
        }
    }

    let resp = match ok_resp {
        Some(r) => r,
        None => return Err(anyhow!("{}", last_err.unwrap_or_else(|| "AlienVault OTX request failed.".into()))),
    };

    let mut raw: Value = resp.json().await?;
    let pulse_count = raw
        .pointer("/pulse_info/count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let pulses = raw
        .pointer("/pulse_info/pulses")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let mut tags = Vec::new();
    let mut pulse_comments = Vec::new();
    let mut vt_like = Map::new();
    let mut families = Vec::new();
    let mut otx_yara: Vec<Value> = Vec::new();
    let mut otx_beh = Map::new();
    let mut notes = Vec::new();
    let mut analysis_hits = 0u64;
    let mut has_analysis = false;

    for p in pulses.iter().take(12) {
        let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("OTX Pulse");
        let created = p.get("created").and_then(|v| v.as_str()).unwrap_or("");
        let desc = p.get("description").and_then(|v| v.as_str()).unwrap_or("");
        pulse_comments.push(json!({
            "date": created,
            "text": format!("OTX Pulse: {name} — {}", desc.chars().take(240).collect::<String>()),
        }));
        if let Some(mfs) = p.get("malware_families").and_then(|v| v.as_array()) {
            for mf in mfs {
                if let Some(s) = mf.get("display_name").or(Some(mf)).and_then(|v| v.as_str()) {
                    if !families.contains(&s.to_string()) {
                        families.push(s.to_string());
                    }
                }
            }
        }
        if let Some(tgs) = p.get("tags").and_then(|v| v.as_array()) {
            for t in tgs.iter().take(6) {
                if let Some(s) = t.as_str() {
                    if !tags.contains(&s.to_string()) && tags.len() < 20 {
                        tags.push(s.to_string());
                    }
                }
            }
        }
    }

    if pulse_count > 0 {
        let lbl = if !families.is_empty() {
            families.join(", ")
        } else {
            format!("Referenced in {pulse_count} OTX threat pulse(s)")
        };
        vt_like.insert("AlienVault OTX".into(), json!({"category": "malicious", "result": lbl}));
    }

    // Also query OTX /indicators/file/{sha256}/analysis for cached static/AV/YARA/Cuckoo sandbox plugins!
    status_cb("Checking AlienVault OTX cached file analysis...");
    if let Ok(an_resp) = client
        .get(format!("{base}/indicators/file/{sha256}/analysis"))
        .header("X-OTX-API-KEY", api_key)
        .timeout(Duration::from_secs(18))
        .send()
        .await
    {
        if an_resp.status().is_success() {
            if let Ok(an_json) = an_resp.json::<Value>().await {
                if let Some(plugins) = an_json.pointer("/analysis/plugins").and_then(|v| v.as_object()) {
                    if !plugins.is_empty() {
                        has_analysis = true;
                        notes.push(format!("OTX /analysis plugins available ({} plugins)", plugins.len()));
                        for (pname, pval) in plugins {
                            let res = pval.get("results").unwrap_or(&Value::Null);
                            // AV plugin alerts (avast, avg, clamav, msdefender, etc.)
                            if let Some(alerts) = res.get("alerts").and_then(|v| v.as_array()) {
                                for a in alerts.iter().take(10) {
                                    if let Some(s) = a.as_str().filter(|s| !s.is_empty()) {
                                        analysis_hits += 1;
                                        vt_like.insert(
                                            format!("OTX:{pname}"),
                                            json!({"category": "malicious", "result": s}),
                                        );
                                    }
                                }
                            } else if let Some(det) = res.get("detection").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                                analysis_hits += 1;
                                vt_like.insert(
                                    format!("OTX:{pname}"),
                                    json!({"category": "malicious", "result": det}),
                                );
                            }
                            // YARA plugin matches
                            if pname.to_lowercase().contains("yara") {
                                if let Some(arr) = res.get("detection").and_then(|v| v.as_array()) {
                                    for item in arr.iter().take(20) {
                                        let rn = item
                                            .get("rule_name")
                                            .or_else(|| item.get("name"))
                                            .and_then(|v| v.as_str())
                                            .or_else(|| item.as_str())
                                            .unwrap_or("");
                                        if !rn.is_empty() {
                                            otx_yara.push(json!({"rule_name": rn, "description": "AlienVault OTX YARA match"}));
                                        }
                                    }
                                }
                            }
                            // Cuckoo sandbox network/signatures
                            if pname.eq_ignore_ascii_case("cuckoo") {
                                if let Some(sigs) = res.get("signatures").and_then(|v| v.as_array()) {
                                    let sig_names: Vec<Value> = sigs
                                        .iter()
                                        .take(25)
                                        .filter_map(|s| s.get("name").or_else(|| s.get("description")).and_then(|v| v.as_str()))
                                        .map(|s| Value::String(s.to_string()))
                                        .collect();
                                    if !sig_names.is_empty() {
                                        otx_beh.insert("calls_highlighted".into(), Value::Array(sig_names));
                                    }
                                }
                                if let Some(doms) = res.pointer("/network/domains").and_then(|v| v.as_array()) {
                                    let dlist: Vec<Value> = doms
                                        .iter()
                                        .take(25)
                                        .filter_map(|d| d.get("domain").and_then(|v| v.as_str()).or_else(|| d.as_str()))
                                        .map(|s| Value::String(s.to_string()))
                                        .collect();
                                    if !dlist.is_empty() {
                                        otx_beh.insert("dns_lookups".into(), Value::Array(dlist));
                                    }
                                }
                                if let Some(hosts) = res.pointer("/network/hosts").and_then(|v| v.as_array()) {
                                    let hlist: Vec<Value> = hosts
                                        .iter()
                                        .take(25)
                                        .filter_map(|h| h.get("ip").and_then(|v| v.as_str()).or_else(|| h.as_str()))
                                        .map(|s| Value::String(s.to_string()))
                                        .collect();
                                    if !hlist.is_empty() {
                                        otx_beh.insert("ip_traffic".into(), Value::Array(hlist));
                                    }
                                }
                            }
                        }
                        if let Some(obj) = raw.as_object_mut() {
                            obj.insert("otx_analysis".into(), an_json);
                        }
                    }
                }
            }
        }
    }

    let total_mal = (if pulse_count > 0 { 1 } else { 0 }) + analysis_hits;

    Ok(ScanIntelligence {
        provider: "AlienVault OTX Threat Intel".into(),
        sha256: sha256.to_string(),
        web_url: format!("https://otx.alienvault.com/indicator/file/{sha256}"),
        found_in_db: pulse_count > 0 || has_analysis,
        uploaded_fresh: false,
        rescanned: false,
        skipped_upload_reason: None,
        stats: ScanStats {
            malicious: total_mal,
            suspicious: 0,
            undetected: if total_mal == 0 { 1 } else { 0 },
            harmless: 0,
        },
        popular_threat_label: if !families.is_empty() {
            Some(families.join(", "))
        } else if pulse_count > 0 {
            Some(format!("{pulse_count} Threat Pulses"))
        } else if analysis_hits > 0 {
            Some(format!("{analysis_hits} OTX Analysis Detections"))
        } else if has_analysis {
            Some("Cached OTX Analysis Available".into())
        } else {
            None
        },
        reputation: Some(pulse_count as i64),
        total_votes: None,
        first_seen: None,
        last_analysis: None,
        times_submitted: None,
        tags,
        names_seen: vec![],
        categorized_detections: categorize_vt_results(&vt_like),
        sandbox_verdicts: json!({}),
        crowdsourced_yara: otx_yara,
        crowdsourced_ids: vec![],
        sigma_results: vec![],
        behaviour_summary: Value::Object(otx_beh),
        mitre_attack: json!({}),
        community_comments: pulse_comments,
        relationships: json!({}),
        provider_raw_summary: raw,
        enrichment_notes: notes,
    })
}
