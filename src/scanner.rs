//! Multi-provider Scanner client (VirusTotal v3, MetaDefender v4, Hybrid Analysis v2, MalwareBazaar).

use crate::config::{AppConfig, ScannerProfile, ScannerProvider};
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

const TIER1_VENDORS: &[&str] = &[
    "Microsoft", "Kaspersky", "BitDefender", "ESET-NOD32", "Malwarebytes",
    "CrowdStrike", "SentinelOne", "Sophos", "TrendMicro", "Symantec",
    "McAfee", "Avast", "AVG", "DrWeb", "GData", "F-Secure", "Fortinet",
    "Paloalto", "CheckPoint", "ClamAV", "Google", "Avira", "WithSecure",
    "Windows Defender", "ESET", "Bitdefender",
];

const HIGH_SEVERITY_KEYWORDS: &[&str] = &[
    "stealer", "infostealer", "lumma", "redline", "vidar", "raccoon", "stealc",
    "metastealer", "agenttesla", "formbook", "lokibot", "pony", "azoru",
    "asyncrat", "remcos", "njrat", "dcrat", "xworm", "darkcomet", "quasar",
    "nanocore", "warzone", "rat.", ".rat", "backdoor", "rootkit", "bootkit",
    "ransom", "lockbit", "blackcat", "cryptolocker", "wannacry",
    "xmrig", "coinminer", "cryptominer", "miner", "clipper", "clipbanker",
    "keylog", "spyware", "banker", "botnet", "smokeloader", "amadey",
    "cobalt", "meterpreter", "metasploit", "shellcode", "sliver",
    "pswtrojan", "trojanpsw", "trojanspy", "trojanbanker", "trojan.psw",
    "trojan-psw", "trojan-spy", "trojan-ransom", "trojan-banker",
    "trojan-downloader", "trojan-dropper", "downloader", "dropper",
    "injector", "worm", "exploit", "phish", "credential",
];

const CRACK_HACKTOOL_KEYWORDS: &[&str] = &[
    "crack", "keygen", "patcher", "patch", "hacktool", "gamehack", "trainer",
    "cheat", "activator", "kms", "autokms", "steam", "goldberg", "onlinefix",
    "creamapi", "riskware", "pua", "pup", "not-a-virus", "unwanted", "adware",
    "warez", "bypass", "license", "grayware", "greyware", "potentially unwanted",
    "tool.", "tool/", "hktl", "application.", "misleading", "pirat", "loader",
];

const PACKER_KEYWORDS: &[&str] = &[
    "packed", "packer", "themida", "vmprotect", "vmp", "upx", "enigma",
    "obfuscat", "cryptor", "protector", "pecompact", "aspack", "confuser",
    "mpress", "pyinstaller", "autoit",
];

const GENERIC_ML_KEYWORDS: &[&str] = &[
    "generic", "heur", "suspicious", "ai.", ".ai", "malware.ai", "ml.",
    "machinelearning", "highconfidence", "malicious_confidence", "unsafe",
    "aidetect", "gen:", ".gen", "behaveslike", "trojan.gen", "w32.malware",
    "malicious (score", "static ai", "deepguard", "artemis", "tr/crypt",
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    let low = result_label.to_lowercase();
    if HIGH_SEVERITY_KEYWORDS.iter().any(|kw| low.contains(kw)) {
        return "high_severity_malware";
    }
    if CRACK_HACKTOOL_KEYWORDS.iter().any(|kw| low.contains(kw)) {
        return "crack_hacktool_pua";
    }
    if PACKER_KEYWORDS.iter().any(|kw| low.contains(kw)) {
        return "packer_obfuscator";
    }
    if GENERIC_ML_KEYWORDS.iter().any(|kw| low.contains(kw)) {
        return "generic_heuristic_ai";
    }
    if low.contains("trojan") || low.contains("malware") || low.contains("virus") {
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

        if (cat == "malicious" || cat == "suspicious") && res_str.is_some() {
            let label = res_str.unwrap().to_string();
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

fn summarize_vt_behaviour(raw: &Value) -> Value {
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

    const SENSITIVE_TERMS: &[&str] = &[
        "chrome", "edge", "brave", "opera", "firefox", "mozilla", "discord", "telegram",
        "tdata", "wallet", "exodus", "electrum", "metamask", "steam", "ssfn", "login data",
        "local state", "cookies", "vault", "credentials", "defender", "exclusion",
        "currentversion\\run", "startup", "hosts", "lsass", "powershell", "schtasks", "appdata",
    ];

    for open_key in ["files_opened", "registry_keys_opened"] {
        if let Some(arr) = obj.get(open_key).and_then(|v| v.as_array()) {
            let hits: Vec<Value> = arr
                .iter()
                .filter(|item| {
                    let s = item.to_string().to_lowercase();
                    SENSITIVE_TERMS.iter().any(|t| s.contains(t))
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

fn summarize_vt_mitre(raw: &Value) -> Value {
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

impl ScannerRunResult {
    pub fn was_skipped(&self) -> bool {
        self.error.as_deref() == Some(SCANNER_SKIPPED)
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
    control: Option<&ScanControl>,
) -> Result<MultiScanBundle> {
    let enabled = cfg.scanners.enabled_providers();
    if enabled.is_empty() {
        return Err(anyhow!(
            "No scanners are enabled. Enable at least one scanner in [API & Scanners] or config.toml."
        ));
    }

    let client = Client::builder()
        .timeout(Duration::from_secs(120))
        .user_agent(concat!("CrackOrTrap/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("Failed to initialize HTTP client")?;

    let mut join_set = tokio::task::JoinSet::new();

    for (order_idx, provider) in enabled.into_iter().enumerate() {
        let client_c = client.clone();
        let profile = cfg.scanners.get(provider).clone();
        let fallback_abusech_key = cfg.scanners.malwarebazaar.api_key.clone();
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
            let (intel, error) = match res {
                Some(Ok(intel)) => (Some(intel), None),
                Some(Err(e)) => (None, Some(format!("{e:#}"))),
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
                let outcome = if run.was_skipped() {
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
            ordered.push(pair);
        }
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
    let fallback_abusech_key = cfg.scanners.malwarebazaar.api_key.clone();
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
            scan_malwarebazaar(client, profile, sha256, status_cb).await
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
            scan_windows_defender(filepath, sha256, timeout_override, status_cb).await
        }
        ScannerProvider::Die => scan_die(filepath, sha256, timeout_override, status_cb).await,
        ScannerProvider::Capa => {
            scan_capa(filepath, sha256, size_bytes, profile, timeout_override, status_cb).await
        }
        ScannerProvider::Floss => {
            scan_floss(filepath, sha256, size_bytes, profile, timeout_override, status_cb).await
        }
    }
}

async fn scan_virustotal<F>(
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
        code => {
            let txt = resp.text().await.unwrap_or_default();
            return Err(anyhow!(
                "VirusTotal API error HTTP {}: {}",
                code.as_u16(),
                txt.chars().take(300).collect::<String>()
            ));
        }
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
        if rescan_resp.status().is_success() {
            let rj: Value = rescan_resp.json().await?;
            if let Some(aid) = rj.pointer("/data/id").and_then(|v| v.as_str()) {
                intel.rescanned = true;
                let _ = poll_vt_analysis(
                    client,
                    &base,
                    api_key,
                    aid,
                    profile.poll_interval_secs.max(10),
                    vt_poll_limit,
                    status_cb,
                )
                .await;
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
                return Err(anyhow!(
                    "Failed to get VirusTotal upload_url: HTTP {}",
                    u_resp.status()
                ));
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
            .timeout(Duration::from_secs(300))
            .send()
            .await
            .context("File upload to VirusTotal failed")?;

        if !up_resp.status().is_success() {
            let status = up_resp.status();
            let txt = up_resp.text().await.unwrap_or_default();
            return Err(anyhow!(
                "VirusTotal upload failed HTTP {}: {}",
                status,
                txt.chars().take(250).collect::<String>()
            ));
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
            intel.enrichment_notes.push(format!("behaviour_summary: {msg}"));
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
                intel.enrichment_notes.push(format!("comments: {msg}"));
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
                }
            }
            Err((code, msg)) => {
                intel.enrichment_notes.push(format!("mitre_trees: {msg}"));
                if code == 429 {
                    rate_limited = true;
                }
            }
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

async fn vt_get_json(client: &Client, url: &str, api_key: &str) -> std::result::Result<Value, (u16, String)> {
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

async fn poll_vt_analysis<F>(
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

fn populate_vt_file_attrs(intel: &mut ScanIntelligence, attrs: &Value) {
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
        "packers": attrs.get("packers"),
        "trid": attrs.get("trid").map(|v| trim_value_slice(v, 5)),
        "detectiteasy": attrs.get("detectiteasy"),
        "signature_info": attrs.get("signature_info"),
        "popular_threat_classification": attrs.get("popular_threat_classification"),
        "crowdsourced_context": attrs.get("crowdsourced_context").map(|v| trim_value_slice(v, 10)),
        "sigma_analysis_stats": attrs.get("sigma_analysis_stats"),
    });
}

/// OPSWAT MetaDefender Cloud v4 scanner implementation.
async fn scan_metadefender<F>(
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

    let mut report_json: Option<Value> = if resp.status().is_success() {
        Some(resp.json().await?)
    } else if resp.status() == StatusCode::NOT_FOUND && allow_upload && size_bytes > 0 && size_bytes <= 140 * 1024 * 1024 {
        status_cb("Hash not found on MetaDefender. Uploading file...");
        let data = tokio::fs::read(filepath).await?;
        let fname = filepath
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "sample.bin".into());
        let up = client
            .post(format!("{base}/file"))
            .header("apikey", api_key)
            .header("filename", fname)
            .header("content-type", "application/octet-stream")
            .body(data)
            .send()
            .await?;
        if !up.status().is_success() {
            return Err(anyhow!("MetaDefender upload failed HTTP {}", up.status()));
        }
        let uj: Value = up.json().await?;
        let data_id = uj
            .get("data_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("Missing data_id from MetaDefender"))?
            .to_string();

        let start = Instant::now();
        let poll_limit = resolve_timeout_secs(timeout_override, Some(300));
        let mut done = None;
        while poll_limit.map_or(true, |limit| start.elapsed().as_secs() < limit) {
            tokio::time::sleep(Duration::from_secs(6)).await;
            status_cb(&format!(
                "Polling MetaDefender scan ({}s elapsed)...",
                start.elapsed().as_secs()
            ));
            let pr = client
                .get(format!("{base}/file/{data_id}"))
                .header("apikey", api_key)
                .send()
                .await?;
            if pr.status().is_success() {
                let pj: Value = pr.json().await?;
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
        done
    } else if resp.status() == StatusCode::NOT_FOUND {
        None
    } else {
        return Err(anyhow!("MetaDefender API error HTTP {}", resp.status()));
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

    Ok(ScanIntelligence {
        provider: "OPSWAT MetaDefender Cloud v4".into(),
        sha256: sha256.to_string(),
        web_url: format!("https://metadefender.opswat.com/results/file/{sha256}/hash/overview"),
        found_in_db: found,
        uploaded_fresh: false,
        rescanned: false,
        skipped_upload_reason: if !found && !allow_upload {
            Some("Upload disabled (--no-upload)".into())
        } else {
            None
        },
        stats: ScanStats {
            malicious: mal,
            suspicious: 0,
            undetected: undet,
            harmless: 0,
        },
        popular_threat_label: raw
            .pointer("/scan_results/scan_all_result_a")
            .and_then(|v| v.as_str())
            .map(String::from),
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
        sandbox_verdicts: json!({}),
        crowdsourced_yara: vec![],
        crowdsourced_ids: vec![],
        sigma_results: vec![],
        behaviour_summary: json!({}),
        mitre_attack: json!({}),
        community_comments: vec![],
        relationships: json!({}),
        provider_raw_summary: raw,
        enrichment_notes: vec![],
    })
}

/// Hybrid Analysis (Falcon Sandbox v2) hash lookup + automatic Quick Scan upload.
async fn scan_hybrid_analysis<F>(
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
    let (mut found, mut raw) = if resp.status().is_success() {
        (true, resp.json::<Value>().await?)
    } else if resp.status() == StatusCode::NOT_FOUND {
        (false, json!({}))
    } else {
        let code = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        return Err(anyhow!(
            "Hybrid Analysis error HTTP {}: {}",
            code.as_u16(),
            txt.chars().take(180).collect::<String>()
        ));
    };

    // If hash not in Hybrid Analysis yet, automatically submit via Quick Scan (up to 100 MB)
    if !found {
        if !allow_upload {
            skipped_reason = Some("Upload disabled (Hash-Only mode)".into());
        } else if size_bytes == 0 {
            skipped_reason = Some("Empty 0-byte file cannot be scanned".into());
        } else if size_bytes > 100 * 1024 * 1024 {
            skipped_reason = Some(format!(
                "File exceeds Hybrid Analysis 100 MB Quick Scan limit ({:.1} MB)",
                size_bytes as f64 / (1024.0 * 1024.0)
            ));
        } else {
            status_cb(&format!(
                "Hash not in Hybrid Analysis. Uploading ({:.2} MB) for Quick Scan...",
                size_bytes as f64 / (1024.0 * 1024.0)
            ));
            let file_bytes = tokio::fs::read(filepath).await?;
            let fname = filepath
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "sample.bin".into());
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
                while !finished && !scan_id.is_empty() && poll_limit.map_or(true, |limit| start.elapsed().as_secs() < limit) {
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

    // Parse scanner verdicts from scanners_v2 (object) or scanners (array)
    let mut vt_like_results = Map::new();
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
            if status.eq_ignore_ascii_case("malicious") || positives > 0 {
                mal_engines += 1;
                let lbl = format!("{status} ({positives} positives)");
                vt_like_results.insert(name.to_string(), json!({"category": "malicious", "result": lbl}));
            } else if status.eq_ignore_ascii_case("suspicious") {
                susp_engines += 1;
                vt_like_results.insert(name.to_string(), json!({"category": "suspicious", "result": status}));
            } else if !status.is_empty() && !status.eq_ignore_ascii_case("in-queue") && !status.eq_ignore_ascii_case("no-result") {
                clean_engines += 1;
                vt_like_results.insert(name.to_string(), json!({"category": "undetected", "result": null}));
            }
        }
    } else if let Some(arr) = raw.get("scanners").and_then(|v| v.as_array()) {
        for info in arr {
            let name = info.get("name").and_then(|v| v.as_str()).unwrap_or("scanner");
            let status = info.get("status").and_then(|v| v.as_str()).unwrap_or("");
            let positives = info.get("positives").and_then(|v| v.as_u64()).unwrap_or(0);
            if status.eq_ignore_ascii_case("malicious") || positives > 0 {
                mal_engines += 1;
                vt_like_results.insert(name.to_string(), json!({"category": "malicious", "result": format!("{status} ({positives})") }));
            } else if status.eq_ignore_ascii_case("suspicious") {
                susp_engines += 1;
                vt_like_results.insert(name.to_string(), json!({"category": "suspicious", "result": status}));
            } else if !status.is_empty() && !status.eq_ignore_ascii_case("no-result") {
                clean_engines += 1;
                vt_like_results.insert(name.to_string(), json!({"category": "undetected", "result": null}));
            }
        }
    }

    let multiscan = raw.get("multiscan_result").and_then(|v| v.as_u64()).unwrap_or(0);
    let verdict = raw.get("verdict").and_then(|v| v.as_str()).map(String::from);
    let vx_family = raw.get("vx_family").and_then(|v| v.as_str()).map(String::from);
    let tags = raw
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();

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

    let mut notes = Vec::new();
    if let Some(ref sr) = skipped_reason {
        notes.push(sr.clone());
    }

    Ok(ScanIntelligence {
        provider: "Hybrid Analysis (Falcon Sandbox v2)".into(),
        sha256: sha256.to_string(),
        web_url: format!("https://www.hybrid-analysis.com/sample/{sha256}"),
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
        last_analysis: raw.get("last_file_name").and_then(|v| v.as_str()).map(String::from),
        times_submitted: None,
        tags,
        names_seen: vec![],
        categorized_detections: categorize_vt_results(&vt_like_results),
        sandbox_verdicts: raw
            .get("scanners_v2")
            .or_else(|| raw.get("scanners"))
            .cloned()
            .unwrap_or_else(|| json!({})),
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

/// Abuse.ch MalwareBazaar hash lookup.
async fn scan_malwarebazaar<F>(
    client: &Client,
    profile: &ScannerProfile,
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
    if !profile.api_key.trim().is_empty() {
        req = req.header("Auth-Key", profile.api_key.trim());
    }
    let resp = req.send().await?;
    let raw: Value = resp.json().await?;
    let found = raw.get("query_status").and_then(|v| v.as_str()) == Some("ok");
    let first = raw.pointer("/data/0").cloned().unwrap_or_else(|| json!({}));

    let sig = first.get("signature").and_then(|v| v.as_str()).map(String::from);
    let tags = first
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();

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
        categorized_detections: CategorizedDetections::default(),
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

/// Hatching Tria.ge Sandbox (hash search + automatic file submission up to 100 MB).
async fn scan_triage<F>(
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
    } else if search_resp.status() == StatusCode::UNAUTHORIZED {
        return Err(anyhow!("Tria.ge HTTP 401 Unauthorized — verify your API key."));
    }

    if sample_id.is_none() && allow_upload && size_bytes > 0 && size_bytes <= 100 * 1024 * 1024 {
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
                while poll_limit.map_or(true, |limit| start.elapsed().as_secs() < limit) {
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
                                    break;
                                }
                            }
                        }
                    }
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
        skipped_upload_reason: if !found && !allow_upload {
            Some("Upload disabled (Hash-Only mode)".into())
        } else {
            None
        },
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

/// FileScan.io (OPSWAT Adaptive Sandbox) hash reputation + optional file upload.
async fn scan_filescan<F>(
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
        if let Some(fid) = rj
            .pointer("/filescan_reports/0/flow_id")
            .and_then(|v| v.as_str())
        {
            flow_id = Some(fid.to_string());
        }
        if overall != "unknown" && !overall.is_empty() {
            found = true;
            raw = rj;
            // Enrich with full report (verdictLabel, allSignalGroups, allTags, YARA, MITRE) if we have a flow_id
            if let Some(ref fid) = flow_id {
                if let Ok(rr) = client
                    .get(format!(
                        "{base}/scan/{fid}/report?filter=general&filter=finalVerdict&filter=allSignalGroups&filter=allTags&filter=yara"
                    ))
                    .header("X-Api-Key", api_key)
                    .header("accept", "application/json")
                    .send()
                    .await
                {
                    if rr.status().is_success() {
                        if let Ok(full_rpt) = rr.json::<Value>().await {
                            raw = full_rpt;
                        }
                    }
                }
            }
        }
    } else if rep_resp.status() == StatusCode::UNAUTHORIZED {
        return Err(anyhow!("FileScan.io HTTP 401 Unauthorized — check your API key."));
    }

    if !found && allow_upload && size_bytes > 0 && size_bytes <= 100 * 1024 * 1024 {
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
                while poll_limit.map_or(true, |limit| start.elapsed().as_secs() < limit) {
                    tokio::time::sleep(Duration::from_secs(7)).await;
                    status_cb(&format!(
                        "Polling FileScan.io adaptive scan ({}s elapsed)...",
                        start.elapsed().as_secs()
                    ));
                    if let Ok(pr) = client
                        .get(format!(
                            "{base}/scan/{fid}/report?filter=general&filter=finalVerdict&filter=allSignalGroups&filter=allTags&filter=yara"
                        ))
                        .header("X-Api-Key", api_key)
                        .header("accept", "application/json")
                        .send()
                        .await
                    {
                        if pr.status().is_success() {
                            if let Ok(pj) = pr.json::<Value>().await {
                                let all_fin = pj.get("allFinished").and_then(|v| v.as_bool()).unwrap_or(false)
                                    || pj.get("state").and_then(|v| v.as_str()) == Some("finished");
                                if all_fin {
                                    raw = pj;
                                    found = true;
                                    break;
                                }
                            }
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
    let first_report = raw
        .get("reports")
        .and_then(|v| {
            v.as_object()
                .and_then(|m| m.values().next())
                .or_else(|| v.as_array().and_then(|a| a.first()))
        });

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
        "raw": raw,
    });

    Ok(ScanIntelligence {
        provider: "FileScan.io (OPSWAT Sandbox)".into(),
        sha256: sha256.to_string(),
        web_url,
        found_in_db: found,
        uploaded_fresh,
        rescanned: false,
        skipped_upload_reason: if !found && !allow_upload {
            Some("Upload disabled (Hash-Only mode)".into())
        } else {
            None
        },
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
        crowdsourced_yara: vec![],
        crowdsourced_ids: vec![],
        sigma_results: vec![],
        behaviour_summary: json!({}),
        mitre_attack: Value::Object(mitre_out),
        community_comments: vec![],
        relationships: json!({}),
        provider_raw_summary: structured_summary,
        enrichment_notes: notes,
    })
}

/// AlienVault OTX (Open Threat Exchange) free community threat-pulse lookup.
async fn scan_otx<F>(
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

    let raw: Value = resp.json().await?;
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

    Ok(ScanIntelligence {
        provider: "AlienVault OTX Threat Intel".into(),
        sha256: sha256.to_string(),
        web_url: format!("https://otx.alienvault.com/indicator/file/{sha256}"),
        found_in_db: pulse_count > 0,
        uploaded_fresh: false,
        rescanned: false,
        skipped_upload_reason: None,
        stats: ScanStats {
            malicious: if pulse_count > 0 { 1 } else { 0 },
            suspicious: 0,
            undetected: if pulse_count == 0 { 1 } else { 0 },
            harmless: 0,
        },
        popular_threat_label: if !families.is_empty() {
            Some(families.join(", "))
        } else if pulse_count > 0 {
            Some(format!("{pulse_count} Threat Pulses"))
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
        crowdsourced_yara: vec![],
        crowdsourced_ids: vec![],
        sigma_results: vec![],
        behaviour_summary: json!({}),
        mitre_attack: json!({}),
        community_comments: pulse_comments,
        relationships: json!({}),
        provider_raw_summary: raw,
        enrichment_notes: vec![],
    })
}

/// Abuse.ch ThreatFox IOC hash lookup (reuses MalwareBazaar Auth-Key automatically if blank).
async fn scan_threatfox<F>(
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

    let resp = req.send().await?;
    let raw: Value = resp.json().await?;
    let found = raw.get("query_status").and_then(|v| v.as_str()) == Some("ok");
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

/// Local Windows Defender offline scan via MpCmdRun.exe (zero API key, read-only with -DisableRemediation).
async fn scan_windows_defender<F>(
    filepath: &Path,
    sha256: &str,
    timeout_override: Option<SingleScanTimeout>,
    status_cb: &mut F,
) -> Result<ScanIntelligence>
where
    F: FnMut(&str),
{
    if !cfg!(windows) {
        return Err(anyhow!("Local Windows Defender is only available on Windows."));
    }
    let timeout_secs = resolve_timeout_secs(timeout_override, None);
    status_cb(&format!(
        "Running offline Windows Defender (MpCmdRun.exe) scan ({})...",
        format_timeout_label(timeout_secs),
    ));

    let mp_exe = {
        // Locate latest Defender platform MpCmdRun.exe, fallback to Program Files
        let mut candidate: Option<PathBuf> = None;
        if let Ok(pd) = std::env::var("ProgramData") {
            let plat_dir = PathBuf::from(pd)
                .join("Microsoft")
                .join("Windows Defender")
                .join("Platform");
            if let Ok(rd) = std::fs::read_dir(&plat_dir) {
                let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
                dirs.sort();
                if let Some(latest) = dirs.last() {
                    let exe = latest.join("MpCmdRun.exe");
                    if exe.is_file() {
                        candidate = Some(exe);
                    }
                }
            }
        }
        candidate.unwrap_or_else(|| {
            PathBuf::from(r"C:\Program Files\Windows Defender\MpCmdRun.exe")
        })
    };
    if !mp_exe.is_file() {
        return Err(anyhow!("MpCmdRun.exe not found on this Windows system."));
    }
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
    let exit_code = exit_code.unwrap_or(-1);

    // MpCmdRun exit code: 0 = no threat found, 2 = threat found!
    let mut threat_name: Option<String> = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Threat") {
            if let Some((_, val)) = rest.split_once(':') {
                let v = val.trim();
                if !v.is_empty() {
                    threat_name = Some(v.to_string());
                    break;
                }
            }
        }
    }

    let detected = exit_code == 2 || threat_name.is_some();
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
        web_url: format!("https://www.microsoft.com/en-us/wdsi/threats"),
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

/// Locate a bundled standalone tool (`capa.exe`, `floss.exe`, `die/diec.exe`, `die/die.exe`) in `tools/` next to our binary or in `PATH`.
pub fn find_bundled_tool(tool_name: &str) -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p1 = dir.join("tools").join(tool_name);
            if p1.is_file() {
                return Some(p1);
            }
            let p2 = dir.join(tool_name);
            if p2.is_file() {
                return Some(p2);
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let p3 = cwd.join("tools").join(tool_name);
        if p3.is_file() {
            return Some(p3);
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let cand = dir.join(tool_name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::ptr;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    #[allow(dead_code)]
    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[allow(dead_code)]
    #[repr(C)]
    pub(super) struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[allow(dead_code)]
    #[repr(C)]
    pub(super) struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *const c_void, lp_name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            h_job: *mut c_void,
            job_object_information_class: u32,
            lp_job_object_information: *const c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(h_job: *mut c_void, h_process: *mut c_void) -> i32;
        fn TerminateJobObject(h_job: *mut c_void, u_exit_code: u32) -> i32;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    /// Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    /// Assigning a spawned scanner (including PyInstaller `--onefile` tools like
    /// `capa.exe` and `floss.exe`) ensures every child and grandchild process in
    /// the tree is terminated when the job drops or if CrackOrTrap exits.
    pub(super) struct ProcessJob(*mut c_void);

    unsafe impl Send for ProcessJob {}

    impl ProcessJob {
        pub(super) fn new() -> Option<Self> {
            unsafe {
                let job = CreateJobObjectW(ptr::null(), ptr::null());
                if job.is_null() {
                    return None;
                }
                let mut info: JobObjectExtendedLimitInformation = zeroed();
                info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok_info = SetInformationJobObject(
                    job,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                    size_of::<JobObjectExtendedLimitInformation>() as u32,
                );
                if ok_info == 0 {
                    CloseHandle(job);
                    return None;
                }
                Some(Self(job))
            }
        }

        pub(super) fn assign(&self, child: &Child) -> bool {
            if self.0.is_null() {
                return false;
            }
            unsafe { AssignProcessToJobObject(self.0, child.as_raw_handle()) != 0 }
        }

        pub(super) fn terminate(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = TerminateJobObject(self.0, 1);
                    let _ = CloseHandle(self.0);
                }
                self.0 = ptr::null_mut();
            }
        }
    }

    impl Drop for ProcessJob {
        fn drop(&mut self) {
            self.terminate();
        }
    }

    /// Fallback tree killer if Job Object assignment was unavailable.
    pub(super) fn taskkill_tree(pid: u32) {
        let mut cmd = Command::new("taskkill.exe");
        cmd.args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        let _ = cmd.status();
    }
}

struct ScannerChild {
    child: Child,
    #[cfg(windows)]
    job: Option<win_job::ProcessJob>,
}

impl ScannerChild {
    fn spawn(mut cmd: Command, exe: &Path) -> Result<Self> {
        #[cfg(windows)]
        let job = win_job::ProcessJob::new();

        let child = cmd
            .spawn()
            .with_context(|| format!("Failed launching {}", exe.display()))?;

        #[cfg(windows)]
        let job = job.filter(|j| j.assign(&child));

        Ok(Self {
            child,
            #[cfg(windows)]
            job,
        })
    }
}

impl Drop for ScannerChild {
    fn drop(&mut self) {
        #[cfg(windows)]
        let had_job = if let Some(mut job) = self.job.take() {
            // Always terminate the entire job tree (kills PyInstaller child/grandchild processes too).
            job.terminate();
            true
        } else {
            false
        };

        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            #[cfg(windows)]
            if !had_job {
                win_job::taskkill_tree(self.child.id());
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Keep the child (and its entire Windows process tree) owned by the scanner future
/// so finishing, timing out, skipping, cancelling, or closing the app stops every process cleanly.
async fn run_silent_tool(
    exe: PathBuf,
    args: impl IntoIterator<Item = String>,
    timeout_secs: Option<u64>,
) -> Result<(Option<i32>, String, String, bool)> {
    let mut cmd = Command::new(&exe);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = ScannerChild::spawn(cmd, &exe)?;

    fn read_pipe(mut pipe: impl Read + Send + 'static) -> tokio::task::JoinHandle<Vec<u8>> {
        tokio::task::spawn_blocking(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    }
    let stdout = read_pipe(child.child.stdout.take().context("Missing scanner stdout")?);
    let stderr = read_pipe(child.child.stderr.take().context("Missing scanner stderr")?);

    let started = Instant::now();
    let exit_code = loop {
        if let Some(status) = child.child.try_wait()? {
            break status.code();
        }
        if timeout_secs.is_some_and(|secs| started.elapsed() >= Duration::from_secs(secs)) {
            drop(child);
            return Ok((None, String::new(), String::new(), true));
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    };
    let (out_bytes, err_bytes) = tokio::try_join!(stdout, stderr)?;
    drop(child);
    Ok((
        exit_code,
        String::from_utf8_lossy(&out_bytes).to_string(),
        String::from_utf8_lossy(&err_bytes).to_string(),
        false,
    ))
}

/// Offline Detect It Easy (`diec.exe`) packer, protector, crypter, compiler & installer identifier (zero upload, silent).
async fn scan_die<F>(
    filepath: &Path,
    sha256: &str,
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

    let timeout_secs = resolve_timeout_secs(timeout_override, Some(90));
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
        "Detect It Easy (offline): {} signatures identified ({} packer/protector/crypter hits) — File types: {}",
        detections.len(),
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

fn executable_magic(filepath: &Path) -> [u8; 4] {
    let mut magic = [0u8; 4];
    if let Ok(mut file) = std::fs::File::open(filepath) {
        let _ = file.read(&mut magic);
    }
    magic
}

fn offline_analysis_timeout(size_bytes: u64, configured_secs: u64, large_file_secs: u64) -> u64 {
    const MIB: u64 = 1024 * 1024;
    if configured_secs != 0 {
        return configured_secs.clamp(30, 7200);
    }
    match size_bytes {
        size if size >= 48 * MIB => large_file_secs * 2,
        size if size > 16 * MIB => large_file_secs,
        _ => 120,
    }
}

/// Offline Mandiant FLARE `capa` capability & MITRE ATT&CK analyzer (zero upload, read-only, silent).
async fn scan_capa<F>(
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

    let default_secs = offline_analysis_timeout(size_bytes, profile.offline_timeout_secs, 600);
    let timeout_secs = resolve_timeout_secs(timeout_override, Some(default_secs));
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
                    json!({"category": "malicious", "result": format!("[{ns}] {rule_name}")}),
                );
                "high"
            } else if low_ns.contains("persistence")
                || low_ns.contains("c2")
                || low_ns.contains("anti-analysis")
                || low_ns.contains("defense-evasion")
                || low_ns.contains("communication/http")
            {
                susp_count += 1;
                vt_like.insert(
                    format!("capa: {}", rule_name),
                    json!({"category": "suspicious", "result": format!("[{ns}] {rule_name}")}),
                );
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
        .unwrap_or("unknown");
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
            malicious: high_risk_count,
            suspicious: susp_count,
            undetected: if high_risk_count == 0 && susp_count == 0 {
                1
            } else {
                total_caps.saturating_sub((high_risk_count + susp_count) as usize) as u64
            },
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
        categorized_detections: categorize_vt_results(&vt_like),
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
async fn scan_floss<F>(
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
    let default_secs = offline_analysis_timeout(size_bytes, profile.offline_timeout_secs, 300);
    let timeout_secs = resolve_timeout_secs(timeout_override, Some(default_secs));
    status_cb(&format!(
        "Running offline Mandiant FLOSS deobfuscation ({:.2} MiB, {})…",
        size_bytes as f64 / (1024.0 * 1024.0),
        format_timeout_label(timeout_secs),
    ));

    let mut args = vec!["-q", "-j"];
    if large_file {
        args.push("--large-file");
    }
    let target = filepath.to_string_lossy();
    args.extend(["--only", "static", "stack", "tight", "decoded", "--", &target]);
    let output = run_silent_tool(floss_exe.clone(), args.into_iter().map(str::to_owned), timeout_secs).await?;
    let analysis_limit = if large_file && output.3 {
        Some("Full deobfuscation timed out. FLOSS extracted static strings only.")
    } else if large_file && output.0 != Some(0) {
        Some("Full deobfuscation failed. FLOSS extracted static strings only.")
    } else {
        None
    };
    let static_only = analysis_limit.is_some();
    let fallback_timeout = resolve_timeout_secs(timeout_override, Some(120));
    let (exit_code, stdout, stderr, timed_out) = if static_only {
        status_cb("Running FLOSS static string extraction after full deobfuscation could not finish…");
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

    // Scan all deobfuscated strings for hidden high-signal malware/stealer/C2 IOCs!
    const HIGH_IOC_PATTERNS: &[(&str, &str)] = &[
        ("discord.com/api/webhooks", "Hidden Discord Webhook Exfiltration"),
        ("discordapp.com/api/webhooks", "Hidden Discord Webhook Exfiltration"),
        ("api.telegram.org/bot", "Hidden Telegram Bot C2/Exfiltration"),
        ("add-mppreference", "Hidden Windows Defender Exclusion"),
        ("exclusionpath", "Hidden Windows Defender Exclusion"),
        ("login data", "Hidden Browser Password DB Reference"),
        ("local state", "Hidden Browser Encryption Key Reference"),
        ("key4.db", "Hidden Firefox Credential DB Reference"),
        ("\\tdata", "Hidden Telegram Session Theft Reference"),
        ("exodus.wallet", "Hidden Crypto Wallet Reference"),
        ("metamask", "Hidden Crypto Wallet Reference"),
        ("electrum", "Hidden Crypto Wallet Reference"),
        ("vssadmin", "Hidden Shadow Copy Deletion Reference"),
        ("currentversion\\run", "Hidden Registry Persistence Key"),
        ("schtasks", "Hidden Scheduled Task Persistence"),
        ("powershell -enc", "Hidden Encoded PowerShell Command"),
        ("powershell -e ", "Hidden Encoded PowerShell Command"),
        ("invoke-expression", "Hidden PowerShell Execution"),
        ("downloadstring", "Hidden Remote Payload Download"),
    ];

    let mut ioc_hits: Vec<Value> = Vec::new();
    let mut vt_like = Map::new();
    let mut high_hits = 0u64;
    let mut susp_hits = 0u64;

    for (kind, list) in [
        ("decoded", &decoded_strings),
        ("stack", &stack_strings),
        ("tight", &tight_strings),
    ] {
        for s in list {
            let low = s.to_lowercase();
            let mut matched_high = false;
            for &(pat, desc) in HIGH_IOC_PATTERNS {
                if low.contains(pat) {
                    matched_high = true;
                    high_hits += 1;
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
        .unwrap_or("unknown");

    let label = if static_only {
        format!("{} static strings extracted", static_strings.len())
    } else if high_hits > 0 {
        format!("{high_hits} hidden IOCs ({total_deob} deobfuscated strings)")
    } else if susp_hits > 0 {
        format!("{susp_hits} hidden URLs ({total_deob} deobfuscated strings)")
    } else {
        format!("{total_deob} hidden strings (0 malicious IOCs)")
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
            malicious: high_hits,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_timeout_scales_with_file_size_and_allows_overrides() {
        const MIB: u64 = 1024 * 1024;
        assert_eq!(offline_analysis_timeout(16 * MIB, 0, 600), 120);
        assert_eq!(offline_analysis_timeout(36 * MIB, 0, 600), 600);
        assert_eq!(offline_analysis_timeout(64 * MIB, 0, 600), 1200);
        assert_eq!(offline_analysis_timeout(64 * MIB, 0, 300), 600);
        assert_eq!(offline_analysis_timeout(64 * MIB, 1800, 300), 1800);
    }

    #[test]
    fn single_scan_timeout_overrides_defaults() {
        assert_eq!(resolve_timeout_secs(None, Some(600)), Some(600));
        assert_eq!(resolve_timeout_secs(None, None), None);
        assert_eq!(resolve_timeout_secs(Some(SingleScanTimeout::Unlimited), Some(600)), None);
        assert_eq!(resolve_timeout_secs(Some(SingleScanTimeout::Seconds(900)), Some(600)), Some(900));
        assert_eq!(resolve_timeout_secs(Some(SingleScanTimeout::Seconds(3)), Some(600)), Some(10));
    }

    #[cfg(windows)]
    #[test]
    fn windows_job_object_struct_sizes_match_win32_abi() {
        use std::mem::size_of;
        if cfg!(target_pointer_width = "64") {
            assert_eq!(size_of::<win_job::JobObjectBasicLimitInformation>(), 64);
            assert_eq!(size_of::<win_job::JobObjectExtendedLimitInformation>(), 144);
        } else {
            assert_eq!(size_of::<win_job::JobObjectBasicLimitInformation>(), 48);
            assert_eq!(size_of::<win_job::JobObjectExtendedLimitInformation>(), 112);
        }
    }

    #[test]
    fn test_av_classification_buckets() {
        assert_eq!(classify_av_label("HackTool:Win32/Crack!MTB"), "crack_hacktool_pua");
        assert_eq!(classify_av_label("not-a-virus:RiskTool.Win32.Patcher.gen"), "crack_hacktool_pua");
        assert_eq!(classify_av_label("TrojanSpy:Win32/LummaStealer!MTB"), "high_severity_malware");
        assert_eq!(classify_av_label("Trojan.PWS.RedLine.Gen"), "high_severity_malware");
        assert_eq!(classify_av_label("RiskWare.CoinMiner.XMRig"), "high_severity_malware");
        assert_eq!(classify_av_label("win/malicious_confidence_90% (W)"), "generic_heuristic_ai");
        assert_eq!(classify_av_label("Win32:Themida-packed [Cryp]"), "packer_obfuscator");
    }
}
