//! abuse.ch MalwareBazaar and ThreatFox.

use super::*;

/// Read an abuse.ch reply. Returns `(found, body)`, or an error for anything that is not a real answer.
pub(super) async fn read_abusech_reply(service: &str, resp: reqwest::Response) -> Result<(bool, Value)> {
    let code = resp.status().as_u16();
    let body = resp.text().await?;
    parse_abusech_reply(service, code, &body)
}

pub(super) fn parse_abusech_reply(service: &str, code: u16, body: &str) -> Result<(bool, Value)> {
    let json = serde_json::from_str::<Value>(body).ok();
    let status = json
        .as_ref()
        .and_then(|v| v.get("query_status"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if !(200..300).contains(&code) {
        if status.is_empty() {
            return Err(api_failure_message(service, code, body));
        }
        return Err(api_failure_message(service, code, &status.replace('_', " ")));
    }
    match status.as_str() {
        "ok" => Ok((true, json.unwrap_or_default())),
        "hash_not_found" | "no_result" | "no_results" => Ok((false, json.unwrap_or_default())),
        "" => Err(anyhow!("{service} returned an unreadable reply")),
        other => Err(anyhow!(
            "{service} rejected the lookup: {}. Check the abuse.ch Auth-Key in API & Scanners (free at auth.abuse.ch).",
            other.replace('_', " ")
        )),
    }
}

/// Abuse.ch MalwareBazaar hash lookup.
pub(super) async fn scan_malwarebazaar<F>(
    client: &Client,
    profile: &ScannerProfile,
    fallback_abusech_key: &str,
    sha256: &str,
    status_cb: &mut F,
) -> Result<ScanIntelligence>
where
    F: FnMut(&str),
{
    let base = profile.effective_url(ScannerProvider::Malwarebazaar);
    status_cb("Querying Abuse.ch MalwareBazaar by SHA-256...");
    let mut req = client
        .post(&base)
        .form(&[("query", "get_info"), ("hash", sha256)]);
    let key = if profile.api_key.trim().is_empty() {
        fallback_abusech_key.trim()
    } else {
        profile.api_key.trim()
    };
    if !key.is_empty() {
        req = req.header("Auth-Key", key);
    }
    let (found, raw) = read_abusech_reply("MalwareBazaar", req.send().await?).await?;
    let first = raw.pointer("/data/0").cloned().unwrap_or_else(|| json!({}));

    let sig = first.get("signature").and_then(|v| v.as_str()).map(String::from);
    let tags = first
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();

    let mut vt_like = Map::new();
    if found {
        let label = sig.as_deref().unwrap_or("Known malware sample");
        vt_like.insert("MalwareBazaar".into(), json!({"category": "malicious", "result": label}));
    }

    Ok(ScanIntelligence {
        provider: "Abuse.ch MalwareBazaar".into(),
        sha256: sha256.to_string(),
        web_url: format!("https://bazaar.abuse.ch/sample/{sha256}/"),
        found_in_db: found,
        uploaded_fresh: false,
        rescanned: false,
        skipped_upload_reason: None,
        stats: ScanStats {
            malicious: if found { 1 } else { 0 },
            suspicious: 0,
            undetected: if found { 0 } else { 1 },
            harmless: 0,
        },
        popular_threat_label: sig,
        reputation: None,
        total_votes: None,
        first_seen: first.get("first_seen").and_then(|v| v.as_str()).map(String::from),
        last_analysis: first.get("last_seen").and_then(|v| v.as_str()).map(String::from),
        times_submitted: None,
        tags,
        names_seen: vec![],
        categorized_detections: categorize_vt_results(&vt_like),
        sandbox_verdicts: first.get("vendor_intel").cloned().unwrap_or_else(|| json!({})),
        crowdsourced_yara: first
            .get("yara_rules")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default(),
        crowdsourced_ids: vec![],
        sigma_results: vec![],
        behaviour_summary: json!({}),
        mitre_attack: json!({}),
        community_comments: first
            .get("comments")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default(),
        relationships: json!({}),
        provider_raw_summary: first,
        enrichment_notes: vec![],
    })
}

/// Abuse.ch ThreatFox IOC hash lookup (reuses MalwareBazaar Auth-Key automatically if blank).
pub(super) async fn scan_threatfox<F>(
    client: &Client,
    profile: &ScannerProfile,
    fallback_abusech_key: &str,
    sha256: &str,
    status_cb: &mut F,
) -> Result<ScanIntelligence>
where
    F: FnMut(&str),
{
    let base = profile.effective_url(ScannerProvider::Threatfox);
    status_cb("Querying Abuse.ch ThreatFox IOC feed...");

    let key = if !profile.api_key.trim().is_empty() {
        profile.api_key.trim()
    } else {
        fallback_abusech_key.trim()
    };

    let mut req = client
        .post(&base)
        .json(&json!({"query": "search_hash", "hash": sha256}));
    if !key.is_empty() {
        req = req.header("Auth-Key", key);
    }

    let (found, raw) = read_abusech_reply("ThreatFox", req.send().await?).await?;
    let first = raw.pointer("/data/0").cloned().unwrap_or_else(|| json!({}));

    let malware = first
        .get("malware_printable")
        .or_else(|| first.get("malware"))
        .and_then(|v| v.as_str())
        .map(String::from);
    let threat_type = first
        .get("threat_type_desc")
        .and_then(|v| v.as_str())
        .map(String::from);
    let tags = first
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();

    let mut vt_like = Map::new();
    if found {
        let lbl = malware
            .clone()
            .or(threat_type.clone())
            .unwrap_or_else(|| "ThreatFox IOC Match".into());
        vt_like.insert("ThreatFox".into(), json!({"category": "malicious", "result": lbl}));
    }

    Ok(ScanIntelligence {
        provider: "Abuse.ch ThreatFox IOCs".into(),
        sha256: sha256.to_string(),
        web_url: format!("https://threatfox.abuse.ch/browse.php?search=ioc%3A{sha256}"),
        found_in_db: found,
        uploaded_fresh: false,
        rescanned: false,
        skipped_upload_reason: None,
        stats: ScanStats {
            malicious: if found { 1 } else { 0 },
            suspicious: 0,
            undetected: if found { 0 } else { 1 },
            harmless: 0,
        },
        popular_threat_label: malware.or(threat_type),
        reputation: first.get("confidence_level").and_then(|v| v.as_i64()),
        total_votes: None,
        first_seen: first.get("first_seen").and_then(|v| v.as_str()).map(String::from),
        last_analysis: first.get("last_seen").and_then(|v| v.as_str()).map(String::from),
        times_submitted: None,
        tags,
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
        provider_raw_summary: first,
        enrichment_notes: vec![],
    })
}
