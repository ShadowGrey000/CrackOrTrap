//! Multi-provider Scanner client (VirusTotal v3, MetaDefender v4, Hybrid Analysis v2, MalwareBazaar).

use crate::config::{AppConfig, OfflineTimeoutMode, ScannerProfile, ScannerProvider};
use crate::scan_control::{ScanControl, ScanOutcome, ScanTarget};
use anyhow::{anyhow, Context, Result};
use chrono::{TimeZone, Utc};
use reqwest::{multipart, Client, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_VT_UPLOAD_BYTES: u64 = 650 * 1024 * 1024;
const VT_DIRECT_UPLOAD_LIMIT: u64 = 32 * 1024 * 1024;

mod abusech;
mod filescan;
mod hybrid_analysis;
mod ioc_pivot;
mod metadefender;
mod offline_tools;
mod otx;
mod process;
mod triage;
mod virustotal;

use abusech::*;
use filescan::*;
use hybrid_analysis::*;
use metadefender::*;
use offline_tools::*;
use otx::*;
use triage::*;
use virustotal::*;
pub use ioc_pivot::pivot_iocs_for_bundle;
pub use process::find_bundled_tool;
pub(crate) use process::ScannerChild;
use process::run_silent_tool;

const TIER1_VENDORS: &[&str] = &[
    "Microsoft", "Kaspersky", "BitDefender", "ESET-NOD32", "Malwarebytes",
    "CrowdStrike", "SentinelOne", "Sophos", "TrendMicro", "Symantec",
    "McAfee", "McAfeeD", "Trellix", "Trellix (ENS)", "Trellix (HX)", "Avast", "AVG", "DrWeb", "GData", "F-Secure", "Fortinet",
    "Paloalto", "CheckPoint", "ClamAV", "Google", "Avira", "WithSecure",
    "Windows Defender", "ESET", "Bitdefender",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionEntry {
    pub engine: String,
    pub category: String,
    pub result: String,
    pub bucket: String,
    pub tier1: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CategorizedDetections {
    pub counts_by_bucket: BTreeMap<String, usize>,
    pub buckets: BTreeMap<String, Vec<DetectionEntry>>,
    pub tier1_detections: Vec<DetectionEntry>,
    pub tier1_clean: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanStats {
    pub malicious: u64,
    pub suspicious: u64,
    pub undetected: u64,
    pub harmless: u64,
}

impl ScanStats {
    pub fn total(&self) -> u64 {
        self.malicious + self.suspicious + self.undetected + self.harmless
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanIntelligence {
    pub provider: String,
    pub sha256: String,
    pub web_url: String,
    pub found_in_db: bool,
    pub uploaded_fresh: bool,
    pub rescanned: bool,
    pub skipped_upload_reason: Option<String>,
    pub stats: ScanStats,
    pub popular_threat_label: Option<String>,
    pub reputation: Option<i64>,
    pub total_votes: Option<Value>,
    pub first_seen: Option<String>,
    pub last_analysis: Option<String>,
    pub times_submitted: Option<u64>,
    pub tags: Vec<String>,
    pub names_seen: Vec<String>,
    pub categorized_detections: CategorizedDetections,
    pub sandbox_verdicts: Value,
    pub crowdsourced_yara: Vec<Value>,
    pub crowdsourced_ids: Vec<Value>,
    pub sigma_results: Vec<Value>,
    pub behaviour_summary: Value,
    pub mitre_attack: Value,
    pub community_comments: Vec<Value>,
    pub relationships: Value,
    pub provider_raw_summary: Value,
    pub enrichment_notes: Vec<String>,
}

pub fn classify_av_label(result_label: &str) -> &'static str {
    let ind = crate::rules_data::load_indicators(None);
    let av = &ind.av_classification;
    let low = result_label.to_lowercase();
    // Kaspersky's "not-a-virus:" prefix marks adware and riskware, whatever the rest of the name says.
    if low.starts_with("not-a-virus") {
        return "crack_hacktool_pua";
    }
    if av.high_severity_keywords.iter().any(|kw| low.contains(kw.as_str())) {
        return "high_severity_malware";
    }
    if av.crack_hacktool_keywords.iter().any(|kw| low.contains(kw.as_str())) {
        return "crack_hacktool_pua";
    }
    if av.packer_keywords.iter().any(|kw| low.contains(kw.as_str())) {
        return "packer_obfuscator";
    }
    if av.generic_ml_keywords.iter().any(|kw| low.contains(kw.as_str())) {
        return "generic_heuristic_ai";
    }
    if av.fallback_generic_keywords.iter().any(|kw| low.contains(kw.as_str())) {
        return "generic_heuristic_ai";
    }
    "other_detection"
}

pub fn categorize_vt_results(results: &Map<String, Value>) -> CategorizedDetections {
    let mut buckets: BTreeMap<String, Vec<DetectionEntry>> = BTreeMap::new();
    for k in [
        "high_severity_malware",
        "crack_hacktool_pua",
        "packer_obfuscator",
        "generic_heuristic_ai",
        "other_detection",
    ] {
        buckets.insert(k.to_string(), Vec::new());
    }

    let mut tier1_detections = Vec::new();
    let mut tier1_clean = Vec::new();

    for (engine, details) in results {
        let cat = details
            .get("category")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let res_str = details.get("result").and_then(|v| v.as_str());
        let is_tier1 = TIER1_VENDORS
            .iter()
            .any(|v| v.eq_ignore_ascii_case(engine));

        if cat == "malicious" || cat == "suspicious" {
            // Some engines flag a file without naming the threat.
            let label = res_str.unwrap_or(cat).to_string();
            let bucket = classify_av_label(&label).to_string();
            let entry = DetectionEntry {
                engine: engine.clone(),
                category: cat.to_string(),
                result: label,
                bucket: bucket.clone(),
                tier1: is_tier1,
            };
            buckets.entry(bucket).or_default().push(entry.clone());
            if is_tier1 {
                tier1_detections.push(entry);
            }
        } else if cat == "undetected" && is_tier1 {
            tier1_clean.push(engine.clone());
        }
    }

    let counts_by_bucket = buckets
        .iter()
        .map(|(k, v)| (k.clone(), v.len()))
        .collect();

    CategorizedDetections {
        counts_by_bucket,
        buckets,
        tier1_detections,
        tier1_clean,
    }
}

/// Findings from capability tools (capa) describe what code can do. They are not AV labels, so words
/// such as "keylog" or "inject" in a rule name must not count as a malware family match.
fn categorize_capabilities(results: &Map<String, Value>) -> CategorizedDetections {
    let mut cat = categorize_vt_results(results);
    let mut all: Vec<DetectionEntry> = Vec::new();
    for entries in cat.buckets.values_mut() {
        all.append(entries);
    }
    for entry in &mut all {
        entry.bucket = "other_detection".into();
    }
    for count in cat.counts_by_bucket.values_mut() {
        *count = 0;
    }
    cat.counts_by_bucket.insert("other_detection".into(), all.len());
    cat.buckets.insert("other_detection".into(), all);
    cat
}

/// Turn a failed API response into a readable error. A failed lookup must never look like a clean result.
async fn api_failure(service: &str, resp: reqwest::Response) -> anyhow::Error {
    let code = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    api_failure_message(service, code, &body)
}

fn api_failure_message(service: &str, code: u16, body: &str) -> anyhow::Error {
    let detail = if body.trim_start().starts_with('<') {
        String::new() // HTML error page: nothing readable in it
    } else {
        format!(": {}", crate::ai_analyst::extract_api_error_message(body))
    };
    let hint = match code {
        401 | 403 => " (check this API key in API & Scanners)",
        429 => " (rate limit or quota reached, try again later)",
        500..=599 => " (the service is having problems, try again later)",
        _ => "",
    };
    anyhow!("{service} returned HTTP {code}{hint}{detail}")
}

/// Upload time budget: 2 minutes plus time for a slow (about 0.5 MB/s) connection.
fn upload_timeout(size_bytes: u64) -> Duration {
    Duration::from_secs(120 + size_bytes / (512 * 1024))
}

fn too_large_reason(service: &str, limit_mb: u64, size_bytes: u64) -> String {
    format!(
        "File exceeds the {service} {limit_mb} MB upload limit ({:.1} MB)",
        size_bytes as f64 / (1024.0 * 1024.0)
    )
}

/// Why a file unknown to the service was not uploaded, or `None` when uploading is fine.
fn upload_blocked_reason(
    service: &str,
    limit_mb: u64,
    size_bytes: u64,
    allow_upload: bool,
) -> Option<String> {
    if !allow_upload {
        Some("Upload disabled (Hash-Only mode)".into())
    } else if size_bytes == 0 {
        Some("Empty 0-byte file cannot be scanned".into())
    } else if size_bytes > limit_mb * 1024 * 1024 {
        Some(too_large_reason(service, limit_mb, size_bytes))
    } else {
        None
    }
}

fn ts_to_iso(ts: Option<&Value>) -> Option<String> {
    let n = ts?.as_i64()?;
    if n <= 0 {
        return None;
    }
    Utc.timestamp_opt(n, 0)
        .single()
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
}

fn trim_value_slice(v: &Value, max_items: usize) -> Value {
    match v {
        Value::Array(arr) => Value::Array(arr.iter().take(max_items).cloned().collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .take(max_items)
                .map(|(k, val)| (k.clone(), val.clone()))
                .collect(),
        ),
        other => other.clone(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerRunResult {
    pub provider: ScannerProvider,
    pub provider_name: String,
    pub short_label: String,
    pub intel: Option<ScanIntelligence>,
    pub error: Option<String>,
    pub elapsed_ms: u64,
}

const SCANNER_SKIPPED: &str = "Skipped by user";
pub const SCANNER_CANCELLED: &str = "Cancelled (not completed)";

impl ScannerRunResult {
    pub fn was_skipped(&self) -> bool {
        self.error.as_deref() == Some(SCANNER_SKIPPED)
    }

    pub fn was_cancelled(&self) -> bool {
        self.error.as_deref() == Some(SCANNER_CANCELLED)
    }

    pub fn analysis_limit(&self) -> Option<&str> {
        self.intel.as_ref()?.provider_raw_summary.get("analysis_limit")?.as_str()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiScanBundle {
    pub sha256: String,
    pub results: Vec<ScannerRunResult>,
}

impl MultiScanBundle {
    pub fn successful_count(&self) -> usize {
        self.results.iter().filter(|r| r.intel.is_some()).count()
    }

    pub fn combined_stats(&self) -> ScanStats {
        let mut s = ScanStats {
            malicious: 0,
            suspicious: 0,
            undetected: 0,
            harmless: 0,
        };
        for r in &self.results {
            if let Some(ref i) = r.intel {
                s.malicious += i.stats.malicious;
                s.suspicious += i.stats.suspicious;
                s.undetected += i.stats.undetected;
                s.harmless += i.stats.harmless;
            }
        }
        s
    }

    pub fn combined_bucket_counts(&self) -> BTreeMap<String, usize> {
        let mut out: BTreeMap<String, usize> = BTreeMap::new();
        for k in [
            "high_severity_malware",
            "crack_hacktool_pua",
            "packer_obfuscator",
            "generic_heuristic_ai",
            "other_detection",
        ] {
            out.insert(k.to_string(), 0);
        }
        for r in &self.results {
            if let Some(ref i) = r.intel {
                for (k, v) in &i.categorized_detections.counts_by_bucket {
                    *out.entry(k.clone()).or_insert(0) += *v;
                }
            }
        }
        out
    }

    pub fn primary_web_url(&self) -> String {
        for r in &self.results {
            if let Some(ref i) = r.intel {
                if !i.web_url.is_empty() {
                    return i.web_url.clone();
                }
            }
        }
        format!("https://www.virustotal.com/gui/file/{}", self.sha256)
    }

    pub fn providers_label(&self) -> String {
        if self.results.is_empty() {
            return "None".into();
        }
        self.results
            .iter()
            .map(|r| r.short_label.as_str())
            .collect::<Vec<_>>()
            .join(" + ")
    }
}

/// MalwareBazaar and ThreatFox share one abuse.ch account, so either key works for both.
pub fn shared_abusech_key(cfg: &AppConfig) -> String {
    [
        &cfg.scanners.malwarebazaar.api_key,
        &cfg.scanners.threatfox.api_key,
    ]
    .into_iter()
    .map(|k| k.trim())
    .find(|k| !k.is_empty())
    .unwrap_or_default()
    .to_string()
}

/// Optional per-run time limit override (used by `SCAN ONLY WITH <SCANNER>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingleScanTimeout {
    /// No time limit — run until finished or until the user clicks Skip / Cancel.
    Unlimited,
    /// Stop after the specified number of seconds.
    Seconds(u64),
}

fn resolve_timeout_secs(
    timeout_override: Option<SingleScanTimeout>,
    default_secs: Option<u64>,
) -> Option<u64> {
    match timeout_override {
        Some(SingleScanTimeout::Unlimited) => None,
        Some(SingleScanTimeout::Seconds(secs)) => Some(secs.max(10)),
        None => default_secs,
    }
}

fn format_timeout_label(timeout_secs: Option<u64>) -> String {
    match timeout_secs {
        Some(secs) => format!("up to {secs}s"),
        None => "unlimited time".to_string(),
    }
}

/// Run ALL enabled scanners concurrently and return every scanner's individual result in a deterministic bundle.
pub async fn collect_multi_scan_intelligence(
    cfg: &AppConfig,
    filepath: &Path,
    sha256: &str,
    size_bytes: u64,
    force_rescan: bool,
    allow_upload: bool,
    deep_relationships: bool,
    status_cb: Arc<dyn Fn(String) + Send + Sync>,
    on_result: Option<Arc<dyn Fn(ScannerRunResult) + Send + Sync>>,
    control: Option<&ScanControl>,
) -> Result<MultiScanBundle> {
    let enabled = cfg.scanners.enabled_providers();
    if enabled.is_empty() {
        return Err(anyhow!(
            "No scanners are enabled. Enable at least one scanner in [API & Scanners] or config.toml."
        ));
    }
    collect_selected_scan_intelligence(
        cfg,
        enabled,
        filepath,
        sha256,
        size_bytes,
        force_rescan,
        allow_upload,
        deep_relationships,
        status_cb,
        on_result,
        control,
    )
    .await
}

/// Run a specific subset of scanners concurrently (used both for full scans and resuming cancelled scans).
pub async fn collect_selected_scan_intelligence(
    cfg: &AppConfig,
    providers: Vec<ScannerProvider>,
    filepath: &Path,
    sha256: &str,
    size_bytes: u64,
    force_rescan: bool,
    allow_upload: bool,
    deep_relationships: bool,
    status_cb: Arc<dyn Fn(String) + Send + Sync>,
    on_result: Option<Arc<dyn Fn(ScannerRunResult) + Send + Sync>>,
    control: Option<&ScanControl>,
) -> Result<MultiScanBundle> {
    if providers.is_empty() {
        return Ok(MultiScanBundle {
            sha256: sha256.to_string(),
            results: vec![],
        });
    }

    let client = Client::builder()
        .timeout(Duration::from_secs(120))
        .user_agent(concat!("CrackOrTrap/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("Failed to initialize HTTP client")?;

    let mut join_set = tokio::task::JoinSet::new();
    let requested = providers.clone();

    for (order_idx, provider) in providers.into_iter().enumerate() {
        let client_c = client.clone();
        let profile = cfg.scanners.get(provider).clone();
        let fallback_abusech_key = shared_abusech_key(cfg);
        let fp: PathBuf = filepath.to_path_buf();
        let sha = sha256.to_string();
        let cb = status_cb.clone();
        let control = control.cloned();

        join_set.spawn(async move {
            let started = Instant::now();
            let short = provider.short_label().to_string();
            let mut local_cb = |msg: &str| {
                cb(format!("[{short}] {msg}"));
            };
            let scan = run_single_provider(
                &client_c,
                provider,
                &profile,
                &fallback_abusech_key,
                &fp,
                &sha,
                size_bytes,
                force_rescan,
                allow_upload,
                deep_relationships,
                None,
                &mut local_cb,
            );
            let res = match &control {
                Some(control) => control.run_scanner(provider, scan).await,
                None => Some(scan.await),
            };

            let elapsed_ms = started.elapsed().as_millis() as u64;
            let was_cancel = control
                .as_ref()
                .is_some_and(|c| c.state() == crate::scan_control::ScanState::Cancelled);
            let (intel, error) = match res {
                Some(Ok(intel)) => (Some(intel), None),
                Some(Err(e)) => (None, Some(format!("{e:#}"))),
                None if was_cancel => (None, Some(SCANNER_CANCELLED.into())),
                None => (None, Some(SCANNER_SKIPPED.into())),
            };
            let run = ScannerRunResult {
                provider,
                provider_name: provider.display_name().to_string(),
                short_label: short,
                intel,
                error,
                elapsed_ms,
            };
            if let Some(control) = control {
                let outcome = if run.was_cancelled() {
                    ScanOutcome::Cancelled
                } else if run.was_skipped() {
                    ScanOutcome::Skipped
                } else if run.error.is_some() {
                    ScanOutcome::Failed
                } else if run.analysis_limit().is_some() {
                    ScanOutcome::Limited
                } else {
                    ScanOutcome::Complete
                };
                control.record_outcome(ScanTarget::Provider(provider), outcome);
            }
            (order_idx, run)
        });
    }

    let mut ordered: Vec<(usize, ScannerRunResult)> = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        if let Ok(pair) = joined {
            if let Some(ref cb) = on_result {
                cb(pair.1.clone());
            }
            ordered.push(pair);
        }
    }
    // A scanner that crashed must still show up as failed instead of silently disappearing.
    for (idx, provider) in requested.into_iter().enumerate() {
        if ordered.iter().any(|(i, _)| *i == idx) {
            continue;
        }
        let run = ScannerRunResult {
            provider,
            provider_name: provider.display_name().to_string(),
            short_label: provider.short_label().to_string(),
            intel: None,
            error: Some("Internal error: this scanner stopped unexpectedly. Retry it from its tab.".into()),
            elapsed_ms: 0,
        };
        if let Some(control) = control {
            control.record_outcome(ScanTarget::Provider(provider), ScanOutcome::Failed);
        }
        if let Some(ref cb) = on_result {
            cb(run.clone());
        }
        ordered.push((idx, run));
    }
    ordered.sort_by_key(|(idx, _)| *idx);
    let results: Vec<ScannerRunResult> = ordered.into_iter().map(|(_, r)| r).collect();

    Ok(MultiScanBundle {
        sha256: sha256.to_string(),
        results,
    })
}

/// Run a SINGLE specific scanner provider (triggered from an individual scanner tab).
pub async fn run_one_scanner(
    cfg: &AppConfig,
    provider: ScannerProvider,
    filepath: &Path,
    sha256: &str,
    size_bytes: u64,
    force_rescan: bool,
    allow_upload: bool,
    deep_relationships: bool,
    timeout_override: Option<SingleScanTimeout>,
    status_cb: Arc<dyn Fn(String) + Send + Sync>,
) -> Result<ScannerRunResult> {
    let client = Client::builder()
        .timeout(Duration::from_secs(120))
        .user_agent(concat!("CrackOrTrap/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("Failed to initialize HTTP client")?;

    let profile = cfg.scanners.get(provider).clone();
    let fallback_abusech_key = shared_abusech_key(cfg);
    let started = Instant::now();
    let short = provider.short_label().to_string();
    let cb = status_cb.clone();
    let mut local_cb = |msg: &str| {
        cb(format!("[{short}] {msg}"));
    };
    let res = run_single_provider(
        &client,
        provider,
        &profile,
        &fallback_abusech_key,
        filepath,
        sha256,
        size_bytes,
        force_rescan,
        allow_upload,
        deep_relationships,
        timeout_override,
        &mut local_cb,
    )
    .await;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(match res {
        Ok(intel) => ScannerRunResult {
            provider,
            provider_name: provider.display_name().to_string(),
            short_label: short,
            intel: Some(intel),
            error: None,
            elapsed_ms,
        },
        Err(e) => ScannerRunResult {
            provider,
            provider_name: provider.display_name().to_string(),
            short_label: short,
            intel: None,
            error: Some(format!("{e:#}")),
            elapsed_ms,
        },
    })
}

#[derive(Debug, Clone)]
pub struct ScannerApiTestResult {
    pub ok: bool,
    pub elapsed_ms: u64,
    pub message: String,
}

/// Lightweight, read-only connectivity & API key test for any scanner (cloud APIs or local offline engines).
pub async fn test_scanner_api(
    provider: ScannerProvider,
    profile: &ScannerProfile,
    fallback_abusech_key: &str,
) -> ScannerApiTestResult {
    const PROBE_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let started = Instant::now();

    // Local offline tools: verify executable availability on disk
    if provider.is_local_only() {
        let found = match provider {
            ScannerProvider::WindowsDefender => find_defender_cli(),
            ScannerProvider::Die => {
                find_bundled_tool("die/diec.exe").or_else(|| find_bundled_tool("diec.exe"))
            }
            ScannerProvider::Capa => find_bundled_tool("capa.exe"),
            ScannerProvider::Floss => find_bundled_tool("floss.exe"),
            _ => None,
        };
        let elapsed_ms = started.elapsed().as_millis() as u64;
        return match found {
            Some(p) => ScannerApiTestResult {
                ok: true,
                elapsed_ms,
                message: format!(
                    "Ready ({})",
                    p.file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| p.display().to_string())
                ),
            },
            None => ScannerApiTestResult {
                ok: false,
                elapsed_ms,
                message: "Local binary not found in tools/ (run build.cmd --with-tools).".into(),
            },
        };
    }

    let api_key = profile.api_key.trim();
    if provider.requires_api_key() && api_key.is_empty() {
        return ScannerApiTestResult {
            ok: false,
            elapsed_ms: 0,
            message: "API key is empty.".into(),
        };
    }

    let client = match Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent(concat!("CrackOrTrap/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return ScannerApiTestResult {
                ok: false,
                elapsed_ms: started.elapsed().as_millis() as u64,
                message: format!("HTTP client error: {e}"),
            };
        }
    };

    let base = profile.effective_url(provider);
    let resp_res = match provider {
        ScannerProvider::Virustotal => {
            client
                .get(format!("{base}/files/{PROBE_SHA256}"))
                .header("x-apikey", api_key)
                .send()
                .await
        }
        ScannerProvider::Metadefender => {
            client
                .get(format!("{base}/hash/{PROBE_SHA256}"))
                .header("apikey", api_key)
                .send()
                .await
        }
        ScannerProvider::HybridAnalysis => {
            client
                .get(format!("{base}/key/current"))
                .header("api-key", api_key)
                .header("accept", "application/json")
                .send()
                .await
        }
        ScannerProvider::Malwarebazaar => {
            let mut req = client
                .post(&base)
                .form(&[("query", "get_info"), ("hash", PROBE_SHA256)]);
            let eff_key = if api_key.is_empty() { fallback_abusech_key.trim() } else { api_key };
            if !eff_key.is_empty() {
                req = req.header("Auth-Key", eff_key);
            }
            req.send().await
        }
        ScannerProvider::Threatfox => {
            let eff_key = if !api_key.is_empty() {
                api_key
            } else {
                fallback_abusech_key.trim()
            };
            let mut req = client
                .post(&base)
                .json(&json!({"query": "search_hash", "hash": PROBE_SHA256}));
            if !eff_key.is_empty() {
                req = req.header("Auth-Key", eff_key);
            }
            req.send().await
        }
        ScannerProvider::Triage => {
            client
                .get(format!("{base}/search?query=sha256:{PROBE_SHA256}"))
                .bearer_auth(api_key)
                .send()
                .await
        }
        ScannerProvider::Filescan => {
            client
                .get(format!("{base}/reputation/hash?sha256={PROBE_SHA256}"))
                .header("X-Api-Key", api_key)
                .header("accept", "application/json")
                .send()
                .await
        }
        ScannerProvider::Otx => {
            client
                .get(format!("{base}/indicators/file/{PROBE_SHA256}/general"))
                .header("X-OTX-API-KEY", api_key)
                .send()
                .await
        }
        _ => unreachable!(),
    };

    let elapsed_ms = started.elapsed().as_millis() as u64;
    match resp_res {
        Ok(resp) => {
            let status = resp.status();
            let code = status.as_u16();
            let body = resp.text().await.unwrap_or_default();
            if status.is_success() {
                // abuse.ch reports a bad Auth-Key inside an HTTP 200 reply.
                if matches!(provider, ScannerProvider::Malwarebazaar | ScannerProvider::Threatfox) {
                    if let Err(e) = parse_abusech_reply(provider.short_label(), code, &body) {
                        return ScannerApiTestResult { ok: false, elapsed_ms, message: format!("{e}") };
                    }
                }
                ScannerApiTestResult {
                    ok: true,
                    elapsed_ms,
                    message: "Connected & API key valid".into(),
                }
            } else if code == 404
                && matches!(
                    provider,
                    ScannerProvider::Metadefender | ScannerProvider::Filescan | ScannerProvider::Otx
                )
            {
                ScannerApiTestResult {
                    ok: true,
                    elapsed_ms,
                    message: "Connected & API key valid".into(),
                }
            } else if code == 401 || code == 403 {
                ScannerApiTestResult {
                    ok: false,
                    elapsed_ms,
                    message: format!(
                        "HTTP {code} Unauthorized — {}",
                        crate::ai_analyst::extract_api_error_message(&body)
                    ),
                }
            } else if code == 429 {
                ScannerApiTestResult {
                    ok: false,
                    elapsed_ms,
                    message: format!(
                        "HTTP 429 Rate Limit / Quota — {}",
                        crate::ai_analyst::extract_api_error_message(&body)
                    ),
                }
            } else {
                ScannerApiTestResult {
                    ok: false,
                    elapsed_ms,
                    message: format!(
                        "HTTP {code}: {}",
                        crate::ai_analyst::extract_api_error_message(&body)
                    ),
                }
            }
        }
        Err(e) => ScannerApiTestResult {
            ok: false,
            elapsed_ms,
            message: format!("Connection failed: {e}"),
        },
    }
}

async fn run_single_provider<F>(
    client: &Client,
    provider: ScannerProvider,
    profile: &ScannerProfile,
    fallback_abusech_key: &str,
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
    match provider {
        ScannerProvider::Virustotal => {
            scan_virustotal(
                client,
                profile,
                filepath,
                sha256,
                size_bytes,
                force_rescan,
                allow_upload,
                deep_relationships,
                timeout_override,
                status_cb,
            )
            .await
        }
        ScannerProvider::Metadefender => {
            scan_metadefender(
                client,
                profile,
                filepath,
                sha256,
                size_bytes,
                allow_upload,
                timeout_override,
                status_cb,
            )
            .await
        }
        ScannerProvider::HybridAnalysis => {
            scan_hybrid_analysis(
                client,
                profile,
                filepath,
                sha256,
                size_bytes,
                allow_upload,
                timeout_override,
                status_cb,
            )
            .await
        }
        ScannerProvider::Malwarebazaar => {
            scan_malwarebazaar(client, profile, fallback_abusech_key, sha256, status_cb).await
        }
        ScannerProvider::Triage => {
            scan_triage(
                client,
                profile,
                filepath,
                sha256,
                size_bytes,
                allow_upload,
                timeout_override,
                status_cb,
            )
            .await
        }
        ScannerProvider::Filescan => {
            scan_filescan(
                client,
                profile,
                filepath,
                sha256,
                size_bytes,
                allow_upload,
                timeout_override,
                status_cb,
            )
            .await
        }
        ScannerProvider::Otx => scan_otx(client, profile, sha256, status_cb).await,
        ScannerProvider::Threatfox => {
            scan_threatfox(client, profile, fallback_abusech_key, sha256, status_cb).await
        }
        ScannerProvider::WindowsDefender => {
            scan_windows_defender(filepath, sha256, profile, timeout_override, status_cb).await
        }
        ScannerProvider::Die => scan_die(filepath, sha256, profile, timeout_override, status_cb).await,
        ScannerProvider::Capa => {
            scan_capa(filepath, sha256, size_bytes, profile, timeout_override, status_cb).await
        }
        ScannerProvider::Floss => {
            scan_floss(filepath, sha256, size_bytes, profile, timeout_override, status_cb).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ioc_pivot::*;
    use super::*;

    #[test]
    fn metadefender_sandbox_verdict_is_named() {
        let report = json!({"scan_results": {"sandbox_scan_details": {
            "MetaDefender Sandbox": {"verdict": "LIKELY_MALICIOUS"}
        }}});
        let (verdicts, threat) = metadefender_sandbox(&report);
        assert_eq!(threat.as_deref(), Some("LIKELY_MALICIOUS"));
        assert_eq!(verdicts["MetaDefender Sandbox"]["category"], "malicious");
        assert_eq!(metadefender_sandbox(&json!({})).1, None);
    }

    #[test]
    fn defender_errors_are_never_reported_as_clean_or_infected() {
        let threat = "Scan starting...\nThreat                  : Trojan:Win32/Wacatac.B!ml\nResources : 1 total";
        assert_eq!(
            parse_defender_output(Some(2), threat, "").unwrap().as_deref(),
            Some("Trojan:Win32/Wacatac.B!ml")
        );
        let clean = "Scan starting...\nScan finished.\nScanning C:\\a.exe found no threats.";
        assert_eq!(parse_defender_output(Some(0), clean, "").unwrap(), None);
        let failed = "Scan starting...\nCmdTool: Failed with hr = 0x800106ba. Check C:\\x\\MpCmdRun.log";
        let err = parse_defender_output(Some(2), failed, "").unwrap_err().to_string();
        assert!(err.contains("0x800106ba"), "{err}");
        assert!(parse_defender_output(Some(1), "", "").is_err());
        assert!(parse_defender_output(None, "", "").is_err());
    }

    #[test]
    fn abusech_auth_problems_are_errors_not_clean_results() {
        assert!(parse_abusech_reply("MB", 200, r#"{"query_status":"ok","data":[{}]}"#).unwrap().0);
        assert!(!parse_abusech_reply("MB", 200, r#"{"query_status":"hash_not_found"}"#).unwrap().0);
        assert!(!parse_abusech_reply("TF", 200, r#"{"query_status":"no_result"}"#).unwrap().0);
        for body in [r#"{"query_status":"unknown_auth_key"}"#, r#"{"query_status":"illegal_hash"}"#, "{}", "<html>"] {
            assert!(parse_abusech_reply("MB", 200, body).is_err(), "{body}");
        }
        let e = parse_abusech_reply("MB", 401, r#"{"query_status":"missing_auth_key"}"#).unwrap_err();
        assert!(e.to_string().contains("401") && e.to_string().contains("missing auth key"), "{e}");
    }

    #[test]
    fn pivot_host_filter_uses_real_host_boundaries() {
        for benign in ["10.0.0.5", "192.168.1.1", "8.8.8.8", "6.0.0.0", "crl.microsoft.com",
                       "http://www.w3.org/2001/XMLSchema", "localhost", "http://127.0.0.1:8080/x"] {
            assert!(is_benign_pivot_host(benign), "{benign}");
        }
        for suspect in ["110.45.10.7", "microsoft.com.evil.ru", "evil-microsoft.com",
                        "http://microsoft.com@evil.ru/payload", "45.10.127.9", "http://evil.ru/?u=microsoft.com"] {
            assert!(!is_benign_pivot_host(suspect), "{suspect}");
        }
        assert_eq!(extract_host_from_url("http://a:b@Evil.ru:81/x").as_deref(), Some("evil.ru"));
        assert!(is_shared_hosting("raw.githubusercontent.com"));
        assert!(!is_shared_hosting("phix.com"), "must not match x.com");
    }

    #[test]
    fn repeated_pivots_do_not_count_hits_twice() {
        let mut intel = ScanIntelligence { stats: ScanStats { undetected: 1, ..Default::default() }, ..Default::default() };
        let lookup = PivotLookup::UrlhausHost("evil.ru".into());
        let hits = parse_pivot_reply(&lookup, &json!({"query_status": "ok", "url_count": "12"}));
        assert!(hit_str(&hits[0], "malware").contains("12 URLs"));
        let label = |h: &Value| ("URLhaus".to_string(), hit_str(h, "malware").to_string());
        assert_eq!(merge_pivot_hits(&mut intel, hits.clone(), "malicious", label).len(), 1);
        assert!(merge_pivot_hits(&mut intel, hits, "malicious", label).is_empty());
        assert_eq!((intel.stats.malicious, intel.stats.undetected), (1, 0));
        assert_eq!(intel.relationships["pivoted_ioc_hits"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn capability_names_are_not_mistaken_for_malware_labels() {
        assert_eq!(classify_av_label("not-a-virus:HEUR:Downloader.Win32.Generic"), "crack_hacktool_pua");
        let mut m = Map::new();
        m.insert("capa: log keystrokes".into(), json!({"category": "suspicious", "result": "[collection/keylog] log keystrokes via polling"}));
        let c = categorize_capabilities(&m);
        assert_eq!(c.counts_by_bucket["high_severity_malware"], 0);
        assert_eq!(c.counts_by_bucket["other_detection"], 1);
    }

    #[test]
    fn filescan_uses_the_report_of_the_scanned_file() {
        let raw = json!({"reports": {
            "aaa": {"file": {"hash": "11"}, "finalVerdict": {"verdict": "MALICIOUS"}},
            "bbb": {"file": {"hash": "FF"}, "finalVerdict": {"verdict": "NO_THREAT"}}}});
        assert_eq!(pick_filescan_report(&raw, "ff").unwrap()["finalVerdict"]["verdict"], "NO_THREAT");
        assert_eq!(pick_filescan_report(&raw, "zz").unwrap()["finalVerdict"]["verdict"], "MALICIOUS");
        assert!(pick_filescan_report(&json!({}), "ff").is_none());
    }

    #[test]
    fn uploads_are_explained_when_blocked() {
        assert!(upload_blocked_reason("X", 100, 5, true).is_none());
        assert!(upload_blocked_reason("X", 100, 5, false).is_some());
        assert!(upload_blocked_reason("X", 100, 0, true).is_some());
        assert!(upload_blocked_reason("X", 100, 101 << 20, true).unwrap().contains("100 MB"));
        assert_eq!(percent_encode_header("a b é.exe"), "a b %C3%A9.exe");
    }

    #[test]
    fn offline_timeout_scales_with_file_size_and_allows_overrides() {
        const MIB: u64 = 1024 * 1024;
        assert_eq!(auto_offline_size_timeout(4 * MIB, 600), 120);
        assert_eq!(auto_offline_size_timeout(13 * MIB, 600), 300);
        assert_eq!(auto_offline_size_timeout(16 * MIB, 600), 300);
        assert_eq!(auto_offline_size_timeout(36 * MIB, 600), 600);
        assert_eq!(auto_offline_size_timeout(64 * MIB, 600), 1200);
        assert_eq!(auto_offline_size_timeout(64 * MIB, 300), 600);

        let mut prof = ScannerProfile::new(true, 5);
        assert_eq!(resolve_offline_timeout_secs(&prof, Some(120), None), Some(120));
        assert_eq!(resolve_offline_timeout_secs(&prof, None, None), None);

        prof.offline_timeout_mode = OfflineTimeoutMode::Unlimited;
        assert_eq!(resolve_offline_timeout_secs(&prof, Some(120), None), None);

        prof.offline_timeout_mode = OfflineTimeoutMode::Custom;
        prof.offline_timeout_secs = 0;
        assert_eq!(resolve_offline_timeout_secs(&prof, Some(120), None), None);
        prof.offline_timeout_secs = 9500;
        assert_eq!(resolve_offline_timeout_secs(&prof, Some(120), None), Some(9500));
        assert_eq!(
            resolve_offline_timeout_secs(&prof, Some(120), Some(SingleScanTimeout::Unlimited)),
            None
        );
    }

    #[test]
    fn single_scan_timeout_overrides_defaults() {
        assert_eq!(resolve_timeout_secs(None, Some(600)), Some(600));
        assert_eq!(resolve_timeout_secs(None, None), None);
        assert_eq!(resolve_timeout_secs(Some(SingleScanTimeout::Unlimited), Some(600)), None);
        assert_eq!(resolve_timeout_secs(Some(SingleScanTimeout::Seconds(900)), Some(600)), Some(900));
        assert_eq!(resolve_timeout_secs(Some(SingleScanTimeout::Seconds(3)), Some(600)), Some(10));
    }

    #[test]
    fn test_av_classification_buckets() {
        // Kept out of the test program: Windows Defender takes some of these names for the malware itself.
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/av_labels.json");
        let labels: BTreeMap<String, String> = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert!(!labels.is_empty());
        for (label, bucket) in labels {
            assert_eq!(classify_av_label(&label), bucket, "{label}");
        }
    }

    #[test]
    fn hybrid_analysis_url_normalization_and_vm_summary_parsing() {
        let mut prof = ScannerProfile::new(true, 10);
        assert_eq!(
            prof.effective_url(ScannerProvider::HybridAnalysis),
            "https://hybrid-analysis.com/api/v2"
        );
        prof.base_url = "https://www.hybrid-analysis.com/api/v2/".into();
        assert_eq!(
            prof.effective_url(ScannerProvider::HybridAnalysis),
            "https://hybrid-analysis.com/api/v2"
        );

        let sample_report = json!({
            "domains": ["evil.example"],
            "hosts": ["1.2.3.4"],
            "processes": [{"name": "cmd.exe", "command_line": "cmd /c whoami"}],
            "extracted_files": [{"name": "drop.dll", "threat_level_readable": "malicious"}],
            "signatures": [{"name": "Injects into process", "category": "Injection", "threat_level": 2, "threat_level_human": "malicious"}],
            "mitre_attcks": [{"tactic": "Privilege Escalation", "attck_id": "T1055", "technique": "Process Injection", "malicious_identifiers_count": 1, "suspicious_identifiers_count": 2}]
        });
        let mitre = summarize_ha_mitre(&sample_report);
        assert!(mitre.get("Privilege Escalation").and_then(|v| v.as_array()).is_some_and(|a| a.len() == 1));
        let beh = summarize_ha_behaviour(&sample_report);
        assert_eq!(beh["dns_lookups"][0], "evil.example");
        assert_eq!(beh["ip_traffic"][0], "1.2.3.4");
        assert!(beh["processes_created"][0].as_str().unwrap().contains("cmd.exe"));
        assert!(beh["files_dropped"][0].as_str().unwrap().contains("drop.dll"));
        assert!(beh["calls_highlighted"][0].as_str().unwrap().contains("Injects into process"));

        // Hybrid Analysis /overview/{sha256} returns `reports` as string IDs or objects
        assert_eq!(
            extract_ha_report_id(&json!({"reports": ["6b12e813789bae3b460ccb71"]})).as_deref(),
            Some("6b12e813789bae3b460ccb71")
        );
        assert_eq!(
            extract_ha_report_id(&json!({"reports": [{"id": "abc123", "state": "SUCCESS"}]})).as_deref(),
            Some("abc123")
        );

        // VirusTotal sandbox merge: preserves official verdicts and adds all sandboxes from /behaviours & mitre_trees
        let mut sb = json!({
            "Zenbox": {"category": "harmless", "confidence": 99, "malware_classification": ["CLEAN"]}
        });
        merge_vt_sandboxes_from_behaviours(
            &mut sb,
            &json!([
                {"attributes": {"sandbox_name": "Zenbox", "verdicts": []}},
                {"attributes": {"sandbox_name": "CAPE Sandbox", "mitre_attack_techniques": [{}, {}], "processes_created": ["a.exe"]}},
                {"attributes": {"sandbox_name": "VirusTotal Jujubox"}}
            ]),
        );
        merge_vt_sandboxes_from_mitre(
            &mut sb,
            &json!({"CAPA": {"tactics": [{"techniques": [{}, {}, {}]}]}}),
        );
        let obj = sb.as_object().unwrap();
        assert_eq!(obj.len(), 4);
        assert_eq!(obj["Zenbox"]["category"], "harmless");
        assert!(obj.contains_key("CAPE Sandbox"));
        assert!(obj.contains_key("VirusTotal Jujubox"));
        assert!(obj.contains_key("CAPA"));

        // FileScan.io latest flow selection + YARA / extracted files / IOCs parsing
        let rep = json!({
            "filescan_reports": [
                {"flow_id": "old_flow", "created_date": "2026-12-04T16:00:00Z"},
                {"flow_id": "new_flow", "created_date": "2026-12-06T10:00:00Z"}
            ]
        });
        assert_eq!(pick_latest_filescan_flow_id(&rep).as_deref(), Some("new_flow"));

        let fs_raw = json!({
            "reports": {
                "root": {
                    "file": {"name": "Programs.exe", "hash": "aaaa"},
                    "yara": [{"ruleName": "anti_dbg", "author": "x0r"}],
                    "resources": [{"name": "payload.zip", "mimeType": "application/zip", "size": 2208025, "hash": "bbbb", "verdict": "high_risk"}],
                    "iocs": {"urls": ["http://example.test/a"], "domains": ["example.test"], "ips": ["150.171.109.106"], "registryPathways": ["Software\\Microsoft\\Windows\\CurrentVersion"]}
                }
            }
        });
        let (yara, extracted, beh, rel) = parse_filescan_enrichment(&fs_raw, "aaaa");
        assert_eq!(yara.len(), 1);
        assert_eq!(yara[0]["rule_name"], "anti_dbg");
        assert_eq!(extracted.len(), 1);
        assert_eq!(extracted[0]["name"], "payload.zip");
        assert!(beh.get("files_dropped").is_some());
        assert_eq!(rel["extracted_ips"][0], "150.171.109.106");
    }

    #[test]
    fn collect_discovered_iocs_filters_benign_and_keeps_external_c2() {
        let mut local = crate::static_types::LocalStaticReport {
            file_name: "Programs.exe".into(),
            file_path: "Programs.exe".into(),
            extension: ".exe".into(),
            size_bytes: 100,
            size_human: "100 B".into(),
            md5: "".into(),
            sha1: "".into(),
            sha256: "aaaa".into(),
            magic_hex: "4d5a".into(),
            detected_format: "PE".into(),
            overall_entropy: 7.5,
            authenticode: json!({}),
            origin: None,
            comparison: None,
            pe_analysis: None,
            lnk_analysis: None,
            archive_analysis: None,
            yarax: crate::static_types::YaraScanReport {
                engine: "yara-x".into(),
                available: true,
                rule_files: vec![],
                loaded_rule_count: 0,
                matches: vec![],
                errors: vec![],
            },
            ioc_strings: crate::static_types::IocStrings {
                scanned_partially: false,
                external_urls: vec![
                    "https://www.microsoft.com/pkiops/certs".into(),
                    "http://evil-c2.example/gate.php".into(),
                ],
                external_ips: vec!["127.0.0.1".into(), "192.168.1.10".into(), "45.67.89.10".into()],
                suspicious_string_hits: vec![],
            },
        };
        let bundle = MultiScanBundle {
            sha256: "aaaa".into(),
            results: vec![],
        };
        let (ips, domains, urls) = collect_discovered_iocs(&local, &bundle);
        assert_eq!(ips, vec!["45.67.89.10".to_string()]);
        assert_eq!(domains, vec!["evil-c2.example".to_string()]);
        assert_eq!(urls, vec!["http://evil-c2.example/gate.php".to_string()]);
        local.ioc_strings.external_ips.clear();
        local.ioc_strings.external_urls.clear();
        let (ips2, domains2, urls2) = collect_discovered_iocs(&local, &bundle);
        assert!(ips2.is_empty() && domains2.is_empty() && urls2.is_empty());
    }
}
