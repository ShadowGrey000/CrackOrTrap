//! Hatching Tria.ge.

use super::*;

/// Hatching Tria.ge Sandbox (hash search + automatic file submission up to 100 MB).
pub(super) async fn scan_triage<F>(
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
        return Err(anyhow!("Hatching Tria.ge API key is empty. Set it in [API & Scanners]."));
    }
    let base = profile.effective_url(ScannerProvider::Triage);
    status_cb("Searching Hatching Tria.ge by SHA-256...");

    let search_resp = client
        .get(format!("{base}/search?query=sha256:{sha256}"))
        .bearer_auth(api_key)
        .send()
        .await?;

    let mut sample_id: Option<String> = None;
    let mut uploaded_fresh = false;
    let mut notes = Vec::new();

    if search_resp.status().is_success() {
        let sj: Value = search_resp.json().await?;
        sample_id = sj
            .pointer("/data/0/id")
            .and_then(|v| v.as_str())
            .map(String::from);
    } else if search_resp.status() != StatusCode::NOT_FOUND {
        return Err(api_failure("Tria.ge", search_resp).await);
    }

    let blocked = upload_blocked_reason("Tria.ge", 100, size_bytes, allow_upload);
    if sample_id.is_none() && blocked.is_none() {
        status_cb(&format!(
            "Not in Tria.ge. Uploading ({:.2} MB) for sandbox detonation...",
            size_bytes as f64 / (1024.0 * 1024.0)
        ));
        let file_bytes = tokio::fs::read(filepath).await?;
        let fname = filepath
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "sample.bin".into());
        let form = multipart::Form::new()
            .text("_json", r#"{"kind":"file"}"#)
            .part("file", multipart::Part::bytes(file_bytes).file_name(fname));

        let up = client
            .post(format!("{base}/samples"))
            .bearer_auth(api_key)
            .multipart(form)
            .timeout(Duration::from_secs(180))
            .send()
            .await?;

        if up.status().is_success() {
            uploaded_fresh = true;
            let uj: Value = up.json().await?;
            if let Some(sid) = uj.get("id").and_then(|v| v.as_str()) {
                sample_id = Some(sid.to_string());
                let start = Instant::now();
                let poll_limit = resolve_timeout_secs(timeout_override, Some(180));
                let mut final_state: Option<String> = None;
                while poll_limit.is_none_or(|limit| start.elapsed().as_secs() < limit) {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    status_cb(&format!(
                        "Tria.ge sandbox analyzing ({}s elapsed)...",
                        start.elapsed().as_secs()
                    ));
                    if let Ok(sr) = client
                        .get(format!("{base}/samples/{sid}"))
                        .bearer_auth(api_key)
                        .send()
                        .await
                    {
                        if sr.status().is_success() {
                            if let Ok(sj) = sr.json::<Value>().await {
                                let st = sj.get("status").and_then(|v| v.as_str()).unwrap_or("");
                                if st == "reported" || st == "failed" {
                                    final_state = Some(st.to_string());
                                    break;
                                }
                            }
                        }
                    }
                }
                match final_state.as_deref() {
                    Some("failed") => notes.push("Tria.ge could not run this file in its sandbox.".into()),
                    None => notes.push(
                        "Tria.ge is still analyzing the uploaded file. Scan again in 1-2 minutes for the result.".into(),
                    ),
                    _ => {}
                }
            }
        } else {
            let code = up.status();
            let txt = up.text().await.unwrap_or_default();
            notes.push(format!(
                "Tria.ge upload HTTP {}: {}",
                code.as_u16(),
                txt.chars().take(120).collect::<String>()
            ));
        }
    }

    let mut overview = json!({});
    let mut found = false;
    if let Some(ref sid) = sample_id {
        if let Ok(ov) = client
            .get(format!("{base}/samples/{sid}/overview.json"))
            .bearer_auth(api_key)
            .send()
            .await
        {
            if ov.status().is_success() {
                if let Ok(ovj) = ov.json::<Value>().await {
                    overview = ovj;
                    found = true;
                }
            }
        }
    }

    let score = overview
        .pointer("/analysis/score")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let families: Vec<String> = overview
        .pointer("/analysis/family")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let tags: Vec<String> = overview
        .pointer("/analysis/tags")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();

    let mut vt_like = Map::new();
    let mut mal = 0u64;
    let mut susp = 0u64;
    if let Some(sigs) = overview.get("signatures").and_then(|v| v.as_array()) {
        for sig in sigs {
            let name = sig.get("name").and_then(|v| v.as_str()).unwrap_or("signature");
            let sc = sig.get("score").and_then(|v| v.as_i64()).unwrap_or(0);
            if sc >= 7 {
                mal += 1;
                vt_like.insert(name.to_string(), json!({"category": "malicious", "result": format!("Tria.ge score {sc}/10: {name}")}));
            } else if sc >= 4 {
                susp += 1;
                vt_like.insert(name.to_string(), json!({"category": "suspicious", "result": format!("Tria.ge score {sc}/10: {name}")}));
            }
        }
    }
    let clean = if found && mal == 0 && susp == 0 { 1 } else { 0 };
    let web_url = match sample_id {
        Some(ref sid) => format!("https://tria.ge/{sid}"),
        None => format!("https://tria.ge/s?q=sha256:{sha256}"),
    };

    Ok(ScanIntelligence {
        provider: "Hatching Tria.ge Sandbox".into(),
        sha256: sha256.to_string(),
        web_url,
        found_in_db: found,
        uploaded_fresh,
        rescanned: false,
        skipped_upload_reason: if found || uploaded_fresh { None } else { blocked },
        stats: ScanStats {
            malicious: if mal > 0 { mal } else if score >= 7 { 1 } else { 0 },
            suspicious: if susp > 0 { susp } else if (4..7).contains(&score) { 1 } else { 0 },
            undetected: clean,
            harmless: 0,
        },
        popular_threat_label: if !families.is_empty() {
            Some(families.join(", "))
        } else if found {
            Some(format!("Sandbox Score: {score}/10"))
        } else {
            None
        },
        reputation: if found { Some(score) } else { None },
        total_votes: None,
        first_seen: overview
            .pointer("/sample/submitted")
            .and_then(|v| v.as_str())
            .map(String::from),
        last_analysis: overview
            .pointer("/sample/completed")
            .and_then(|v| v.as_str())
            .map(String::from),
        times_submitted: None,
        tags,
        names_seen: vec![],
        categorized_detections: categorize_vt_results(&vt_like),
        sandbox_verdicts: overview.get("extracted").cloned().unwrap_or_else(|| json!({})),
        crowdsourced_yara: vec![],
        crowdsourced_ids: vec![],
        sigma_results: vec![],
        behaviour_summary: overview.get("targets").cloned().unwrap_or_else(|| json!({})),
        mitre_attack: json!({}),
        community_comments: vec![],
        relationships: json!({}),
        provider_raw_summary: overview,
        enrichment_notes: notes,
    })
}
