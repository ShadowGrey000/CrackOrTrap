//! OPSWAT MetaDefender Cloud v4.

use super::*;

/// HTTP headers only carry ASCII, so file names in other scripts have to be percent-encoded.
pub(super) fn percent_encode_header(name: &str) -> String {
    name.bytes()
        .map(|b| match b {
            b'%' | 0..=0x1f | 0x7f..=0xff => format!("%{b:02X}"),
            _ => (b as char).to_string(),
        })
        .collect()
}

/// Sandbox verdicts of a MetaDefender report, and the first one that is not clean.
pub(super) fn metadefender_sandbox(report: &Value) -> (Value, Option<String>) {
    let mut verdicts = Map::new();
    let mut threat = None;
    let details = report
        .pointer("/scan_results/sandbox_scan_details")
        .and_then(|v| v.as_object());
    for (name, info) in details.into_iter().flatten() {
        let Some(verdict) = info.get("verdict").and_then(|v| v.as_str()) else {
            continue;
        };
        let low = verdict.to_lowercase();
        let category = if low.contains("malicious") {
            "malicious"
        } else if low.contains("suspicious") {
            "suspicious"
        } else {
            "undetected"
        };
        if category != "undetected" && threat.is_none() {
            threat = Some(verdict.to_string());
        }
        verdicts.insert(
            name.clone(),
            json!({ "category": category, "malware_classification": [verdict] }),
        );
    }
    (Value::Object(verdicts), threat)
}

/// OPSWAT MetaDefender Cloud v4 scanner implementation.
pub(super) async fn scan_metadefender<F>(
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
        return Err(anyhow!("MetaDefender API key is empty. Set it in [API & Scanners]."));
    }
    let base = profile.effective_url(ScannerProvider::Metadefender);
    status_cb("Querying MetaDefender Cloud by SHA-256 hash...");

    let resp = client
        .get(format!("{base}/hash/{sha256}"))
        .header("apikey", api_key)
        .send()
        .await?;

    let mut uploaded_fresh = false;
    let mut notes: Vec<String> = Vec::new();
    let blocked = upload_blocked_reason("MetaDefender", 140, size_bytes, allow_upload);
    let mut report_json: Option<Value> = if resp.status().is_success() {
        Some(resp.json().await?)
    } else if resp.status() == StatusCode::NOT_FOUND && blocked.is_none() {
        status_cb("Hash not found on MetaDefender. Uploading file...");
        let data = tokio::fs::read(filepath).await?;
        let fname = filepath
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "sample.bin".into());
        let up = client
            .post(format!("{base}/file"))
            .header("apikey", api_key)
            .header("filename", percent_encode_header(&fname))
            .header("content-type", "application/octet-stream")
            .timeout(upload_timeout(size_bytes))
            .body(data)
            .send()
            .await?;
        if !up.status().is_success() {
            return Err(api_failure("MetaDefender upload", up).await);
        }
        uploaded_fresh = true;
        let uj: Value = up.json().await?;
        let data_id = uj
            .get("data_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("Missing data_id from MetaDefender"))?
            .to_string();

        let start = Instant::now();
        let poll_limit = resolve_timeout_secs(timeout_override, Some(300));
        let mut done = None;
        while poll_limit.is_none_or(|limit| start.elapsed().as_secs() < limit) {
            tokio::time::sleep(Duration::from_secs(6)).await;
            status_cb(&format!(
                "Polling MetaDefender scan ({}s elapsed)...",
                start.elapsed().as_secs()
            ));
            // One dropped poll must not throw away the running scan.
            let Ok(pr) = client
                .get(format!("{base}/file/{data_id}"))
                .header("apikey", api_key)
                .send()
                .await
            else {
                continue;
            };
            if pr.status().is_success() {
                let Ok(pj) = pr.json::<Value>().await else {
                    continue;
                };
                let pct = pj
                    .pointer("/scan_results/progress_percentage")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                if pct >= 100 {
                    done = Some(pj);
                    break;
                }
            }
        }
        if done.is_none() {
            notes.push(
                "The file was uploaded, but MetaDefender had not finished when the time limit was reached. Scan again in a few minutes for the result.".into(),
            );
        }
        done
    } else if resp.status() == StatusCode::NOT_FOUND {
        None
    } else {
        return Err(api_failure("MetaDefender", resp).await);
    };

    let mut vt_like_results = Map::new();
    let mut mal = 0u64;
    let mut undet = 0u64;

    if let Some(ref rj) = report_json {
        if let Some(details) = rj.pointer("/scan_results/scan_details").and_then(|v| v.as_object()) {
            for (engine, info) in details {
                let threat = info.get("threat_found").and_then(|v| v.as_str()).unwrap_or("");
                if !threat.is_empty() {
                    mal += 1;
                    vt_like_results.insert(
                        engine.clone(),
                        json!({"category": "malicious", "result": threat}),
                    );
                } else {
                    undet += 1;
                    vt_like_results.insert(
                        engine.clone(),
                        json!({"category": "undetected", "result": null}),
                    );
                }
            }
        }
    }

    let found = report_json.is_some();
    let raw = report_json.take().unwrap_or_else(|| json!({}));
    let overall_lbl = raw
        .pointer("/scan_results/scan_all_result_a")
        .and_then(|v| v.as_str())
        .map(String::from);
    let overall_susp = if mal == 0
        && overall_lbl.as_deref().is_some_and(|l| {
            let low = l.to_lowercase();
            low.contains("infected") || low.contains("suspicious") || low.contains("malicious")
        })
    {
        1
    } else {
        0
    };
    let (sandbox_verdicts, sandbox_threat) = metadefender_sandbox(&raw);
    // "Infected" with zero AV hits comes from the sandbox alone, so say that instead.
    let overall_lbl = match sandbox_threat {
        Some(threat) if overall_susp == 1 => Some(format!("Sandbox only: {threat} (no AV engine agrees)")),
        _ => overall_lbl,
    };

    Ok(ScanIntelligence {
        provider: "OPSWAT MetaDefender Cloud v4".into(),
        sha256: sha256.to_string(),
        web_url: format!("https://metadefender.opswat.com/results/file/{sha256}/hash/overview"),
        found_in_db: found,
        uploaded_fresh,
        rescanned: false,
        skipped_upload_reason: if found { None } else { blocked },
        stats: ScanStats {
            malicious: mal,
            suspicious: overall_susp,
            undetected: undet,
            harmless: 0,
        },
        popular_threat_label: overall_lbl,
        reputation: None,
        total_votes: None,
        first_seen: None,
        last_analysis: raw
            .pointer("/scan_results/start_time")
            .and_then(|v| v.as_str())
            .map(String::from),
        times_submitted: None,
        tags: vec![],
        names_seen: vec![],
        categorized_detections: categorize_vt_results(&vt_like_results),
        sandbox_verdicts,
        crowdsourced_yara: vec![],
        crowdsourced_ids: vec![],
        sigma_results: vec![],
        behaviour_summary: json!({}),
        mitre_attack: json!({}),
        community_comments: vec![],
        relationships: json!({}),
        provider_raw_summary: raw,
        enrichment_notes: notes,
    })
}
