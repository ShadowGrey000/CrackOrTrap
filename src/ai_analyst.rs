//! Multi-provider AI Threat & Crack-vs-Non-Crack Analyst (Google Gemini, OpenAI-Compatible, Anthropic Claude).

use crate::config::{AiProvider, AppConfig, ScannerProvider};
use crate::scanner::{MultiScanBundle, ScanIntelligence, ScannerRunResult};
use crate::static_analyzer::LocalStaticReport;
use anyhow::{anyhow, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedFlagFinding {
    pub category: String,
    pub severity: String,
    pub title: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerAiSummary {
    pub scanner_id: String,
    #[serde(default)]
    pub scanner_name: String,
    pub verdict: String,
    #[serde(default)]
    pub risk_score: Option<u8>,
    pub summary: String,
    #[serde(default)]
    pub key_findings: Vec<String>,
    #[serde(default)]
    pub model_used: Option<String>,
}

impl ScannerAiSummary {
    pub fn effective_risk_score(&self) -> u8 {
        if let Some(s) = self.risk_score {
            return s.min(100);
        }
        match self.verdict.as_str() {
            "CLEAN" => 5,
            "BENIGN_CRACK_OR_TOOL" => 25,
            "INCONCLUSIVE" => 0,
            "MALICIOUS_NON_CRACK" => 85,
            _ => 55,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatAnalysisResult {
    pub verdict: String,
    pub risk_score: u8,
    pub confidence: String,
    pub has_non_crack_behavior: bool,
    #[serde(default)]
    pub plain_english_summary: String,
    #[serde(default)]
    pub plain_english_bullets: Vec<String>,
    pub executive_summary: String,
    pub non_crack_assessment: String,
    #[serde(default)]
    pub expected_crack_behaviors: Vec<String>,
    #[serde(default)]
    pub non_crack_red_flags: Vec<RedFlagFinding>,
    pub av_consensus_analysis: String,
    pub behavioral_and_network_findings: String,
    pub static_and_signature_findings: String,
    #[serde(default)]
    pub malware_families_identified: Vec<String>,
    #[serde(default)]
    pub data_coverage_limitations: Vec<String>,
    #[serde(default)]
    pub recommended_actions: Vec<String>,
    #[serde(default)]
    pub scanner_summaries: Vec<ScannerAiSummary>,
}

impl ThreatAnalysisResult {
    pub fn summary_for_provider(&self, provider: ScannerProvider) -> Option<&ScannerAiSummary> {
        let id = provider.as_str();
        let short = provider.short_label().to_lowercase();
        let disp = provider.display_name().to_lowercase();
        self.scanner_summaries.iter().find(|s| {
            let sid = s.scanner_id.trim().to_lowercase();
            let sname = s.scanner_name.trim().to_lowercase();
            sid == id
                || sid.replace('-', "_") == id
                || sid == short
                || sname == short
                || sname == disp
                || (!sname.is_empty() && (sname.contains(&short) || short.contains(&sname)))
        })
    }

    pub fn summary_for_local_static(&self) -> Option<&ScannerAiSummary> {
        self.scanner_summaries.iter().find(|s| {
            let sid = s.scanner_id.trim().to_lowercase();
            let sname = s.scanner_name.trim().to_lowercase();
            sid == "local_static"
                || sid == "local_pe_yarax"
                || sid == "local_pe"
                || sid.contains("yara")
                || sname.contains("local pe")
                || sname.contains("yara-x")
        })
    }
}

const GEMINI_FALLBACK_CHAIN: &[(&str, &str)] = &[
    ("gemini-3-flash-preview", "v1beta"),
    ("gemini-2.5-flash", "v1beta"),
    ("gemini-2.5-pro", "v1beta"),
    ("gemini-2.0-flash", "v1beta"),
    ("gemini-2.5-flash-lite", "v1beta"),
    ("gemini-3.1-flash-lite", "v1"),
    ("gemini-flash-lite-latest", "v1beta"),
];

fn system_instruction() -> String {
    crate::rules_data::load_ai_system_prompt(None)
}

fn gemini_response_schema() -> Value {
    json!({
        "type": "OBJECT",
        "properties": {
            "verdict": {
                "type": "STRING",
                "enum": ["CLEAN", "BENIGN_CRACK_OR_TOOL", "SUSPICIOUS_CAUTION", "MALICIOUS_NON_CRACK"]
            },
            "risk_score": { "type": "INTEGER" },
            "confidence": { "type": "STRING", "enum": ["HIGH", "MEDIUM", "LOW"] },
            "has_non_crack_behavior": { "type": "BOOLEAN" },
            "plain_english_summary": { "type": "STRING" },
            "plain_english_bullets": { "type": "ARRAY", "items": { "type": "STRING" } },
            "executive_summary": { "type": "STRING" },
            "non_crack_assessment": { "type": "STRING" },
            "expected_crack_behaviors": { "type": "ARRAY", "items": { "type": "STRING" } },
            "non_crack_red_flags": {
                "type": "ARRAY",
                "items": {
                    "type": "OBJECT",
                    "properties": {
                        "category": { "type": "STRING" },
                        "severity": { "type": "STRING", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"] },
                        "title": { "type": "STRING" },
                        "evidence": { "type": "STRING" }
                    },
                    "required": ["category", "severity", "title", "evidence"]
                }
            },
            "av_consensus_analysis": { "type": "STRING" },
            "behavioral_and_network_findings": { "type": "STRING" },
            "static_and_signature_findings": { "type": "STRING" },
            "malware_families_identified": { "type": "ARRAY", "items": { "type": "STRING" } },
            "data_coverage_limitations": { "type": "ARRAY", "items": { "type": "STRING" } },
            "recommended_actions": { "type": "ARRAY", "items": { "type": "STRING" } },
            "scanner_summaries": {
                "type": "ARRAY",
                "items": {
                    "type": "OBJECT",
                    "properties": {
                        "scanner_id": { "type": "STRING" },
                        "scanner_name": { "type": "STRING" },
                        "verdict": {
                            "type": "STRING",
                            "enum": ["CLEAN", "BENIGN_CRACK_OR_TOOL", "SUSPICIOUS_CAUTION", "MALICIOUS_NON_CRACK", "INCONCLUSIVE"]
                        },
                        "risk_score": { "type": "INTEGER" },
                        "summary": { "type": "STRING" },
                        "key_findings": { "type": "ARRAY", "items": { "type": "STRING" } }
                    },
                    "required": ["scanner_id", "scanner_name", "verdict", "risk_score", "summary", "key_findings"]
                }
            }
        },
        "required": [
            "verdict", "risk_score", "confidence", "has_non_crack_behavior",
            "plain_english_summary", "plain_english_bullets",
            "executive_summary", "non_crack_assessment", "expected_crack_behaviors",
            "non_crack_red_flags", "av_consensus_analysis",
            "behavioral_and_network_findings", "static_and_signature_findings",
            "malware_families_identified", "data_coverage_limitations", "recommended_actions",
            "scanner_summaries"
        ]
    })
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = s[..end].to_string();
    out.push_str("\n... [truncated]");
    out
}

fn compact_behaviour_summary(beh: &Value) -> Value {
    let Some(obj) = beh.as_object() else {
        return beh.clone();
    };
    let mut out = serde_json::Map::new();
    for (k, v) in obj {
        match k.as_str() {
            "mitre_attack_techniques" => {
                if let Some(arr) = v.as_array() {
                    let compact: Vec<Value> = arr
                        .iter()
                        .take(30)
                        .map(|item| {
                            if let Some(s) = item.as_str() {
                                Value::String(s.to_string())
                            } else {
                                let id = item.get("id").and_then(|x| x.as_str()).unwrap_or("");
                                let sev = item.get("severity").and_then(|x| x.as_str()).unwrap_or("");
                                let desc = item
                                    .get("signature_description")
                                    .or_else(|| item.get("description"))
                                    .or_else(|| item.get("name"))
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("");
                                let short_desc: String = desc.chars().take(120).collect();
                                if sev.is_empty() {
                                    Value::String(format!("{id}: {short_desc}"))
                                } else {
                                    Value::String(format!("[{sev}] {id}: {short_desc}"))
                                }
                            }
                        })
                        .collect();
                    out.insert(k.clone(), Value::Array(compact));
                }
            }
            "mbc" => {
                if let Some(arr) = v.as_array() {
                    let compact: Vec<Value> = arr
                        .iter()
                        .take(25)
                        .map(|item| {
                            if let Some(s) = item.as_str() {
                                Value::String(s.to_string())
                            } else {
                                let id = item.get("id").and_then(|x| x.as_str()).unwrap_or("");
                                let obj_name = item.get("objective").and_then(|x| x.as_str()).unwrap_or("");
                                let beh_name = item.get("behavior").and_then(|x| x.as_str()).unwrap_or("");
                                Value::String(format!("{id}: {obj_name} / {beh_name}"))
                            }
                        })
                        .collect();
                    out.insert(k.clone(), Value::Array(compact));
                }
            }
            "processes_tree" => {
                if let Some(arr) = v.as_array() {
                    fn collect_procs(nodes: &[Value], acc: &mut Vec<Value>) {
                        for n in nodes {
                            if acc.len() >= 20 {
                                return;
                            }
                            if let Some(nm) = n.get("name").and_then(|x| x.as_str()) {
                                acc.push(Value::String(nm.chars().take(120).collect()));
                            }
                            if let Some(ch) = n.get("children").and_then(|x| x.as_array()) {
                                collect_procs(ch, acc);
                            }
                        }
                    }
                    let mut procs = Vec::new();
                    collect_procs(arr, &mut procs);
                    out.insert(k.clone(), Value::Array(procs));
                }
            }
            "modules_loaded" | "files_opened" | "registry_keys_opened" | "registry_keys_set" => {
                if let Some(arr) = v.as_array() {
                    let trimmed: Vec<Value> = arr.iter().take(15).cloned().collect();
                    out.insert(k.clone(), Value::Array(trimmed));
                }
            }
            _ => {
                if let Some(arr) = v.as_array() {
                    let trimmed: Vec<Value> = arr.iter().take(25).cloned().collect();
                    out.insert(k.clone(), Value::Array(trimmed));
                } else {
                    out.insert(k.clone(), v.clone());
                }
            }
        }
    }
    Value::Object(out)
}

fn compact_mitre_attack(mitre: &Value) -> Value {
    let Some(obj) = mitre.as_object() else {
        return mitre.clone();
    };
    let mut out = serde_json::Map::new();
    for (sandbox, val) in obj {
        if let Some(tactics) = val.get("tactics").and_then(|t| t.as_array()) {
            let mut items: Vec<Value> = Vec::new();
            for tac in tactics {
                let tac_name = tac.get("name").and_then(|x| x.as_str()).unwrap_or("");
                if let Some(techs) = tac.get("techniques").and_then(|x| x.as_array()) {
                    for t in techs {
                        if items.len() >= 35 {
                            break;
                        }
                        let tid = t.get("id").and_then(|x| x.as_str()).unwrap_or("");
                        let tname = t.get("name").and_then(|x| x.as_str()).unwrap_or("");
                        let sig = t
                            .get("signatures")
                            .and_then(|x| x.as_array())
                            .and_then(|a| a.first())
                            .map(|s| {
                                let sev = s.get("severity").and_then(|x| x.as_str()).unwrap_or("");
                                let desc = s.get("description").and_then(|x| x.as_str()).unwrap_or("");
                                let short: String = desc.chars().take(100).collect();
                                if sev.is_empty() { short } else { format!("[{sev}] {short}") }
                            })
                            .unwrap_or_default();
                        let line = if sig.is_empty() {
                            format!("{tid} {tname} ({tac_name})")
                        } else {
                            format!("{tid} {tname} ({tac_name}) — {sig}")
                        };
                        items.push(Value::String(line));
                    }
                }
            }
            out.insert(sandbox.clone(), Value::Array(items));
        } else if let Some(arr) = val.as_array() {
            out.insert(sandbox.clone(), Value::Array(arr.iter().take(35).cloned().collect()));
        } else {
            out.insert(sandbox.clone(), val.clone());
        }
    }
    Value::Object(out)
}

fn compact_relationships(rel: &Value) -> Value {
    let Some(obj) = rel.as_object() else {
        return rel.clone();
    };
    let mut out = serde_json::Map::new();
    for (k, v) in obj {
        if let Some(arr) = v.as_array() {
            out.insert(k.clone(), Value::Array(arr.iter().take(20).cloned().collect()));
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    Value::Object(out)
}

fn compact_local_static(local: &LocalStaticReport) -> Value {
    let mut v = serde_json::to_value(local).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        if let Some(ioc) = obj.get_mut("ioc_strings").and_then(|x| x.as_object_mut()) {
            for key in ["external_urls", "external_ips", "suspicious_string_hits"] {
                if let Some(arr) = ioc.get_mut(key).and_then(|x| x.as_array_mut()) {
                    arr.truncate(30);
                }
            }
        }
        if let Some(arc) = obj.get_mut("archive_analysis").and_then(|x| x.as_object_mut()) {
            if let Some(arr) = arc.get_mut("sample_entries").and_then(|x| x.as_array_mut()) {
                arr.truncate(30);
            }
        }
        if let Some(yara) = obj.get_mut("yarax").and_then(|x| x.as_object_mut()) {
            if let Some(arr) = yara.get_mut("matches").and_then(|x| x.as_array_mut()) {
                arr.truncate(40);
            }
        }
        if let Some(pe) = obj.get_mut("pe_analysis").and_then(|x| x.as_object_mut()) {
            if let Some(arr) = pe.get_mut("imported_dlls_sample").and_then(|x| x.as_array_mut()) {
                arr.truncate(25);
            }
        }
    }
    v
}

fn compact_single_scan(scan: &ScanIntelligence) -> Value {
    let high_sev = scan
        .categorized_detections
        .buckets
        .get("high_severity_malware")
        .map(|v| v.iter().take(30).collect::<Vec<_>>())
        .unwrap_or_default();
    let crack_pua = scan
        .categorized_detections
        .buckets
        .get("crack_hacktool_pua")
        .map(|v| v.iter().take(25).collect::<Vec<_>>())
        .unwrap_or_default();
    let packer = scan
        .categorized_detections
        .buckets
        .get("packer_obfuscator")
        .map(|v| v.iter().take(15).collect::<Vec<_>>())
        .unwrap_or_default();
    let generic = scan
        .categorized_detections
        .buckets
        .get("generic_heuristic_ai")
        .map(|v| v.iter().take(20).collect::<Vec<_>>())
        .unwrap_or_default();

    // Trim oversized `raw` payloads from provider_raw_summary before sending to AI while preserving compact threat_indicators
    let compact_provider_summary = if let Some(obj) = scan.provider_raw_summary.as_object() {
        let mut m = serde_json::Map::new();
        for (k, v) in obj {
            if k == "raw" || k == "vm_report_summary" {
                continue;
            }
            if k == "signatures" {
                if let Some(arr) = v.as_array() {
                    let mut sorted: Vec<Value> = arr.clone();
                    sorted.sort_by(|a, b| {
                        let sa = a
                            .get("threat_level")
                            .or_else(|| a.get("score"))
                            .and_then(|x| x.as_i64())
                            .unwrap_or(0);
                        let sb = b
                            .get("threat_level")
                            .or_else(|| b.get("score"))
                            .and_then(|x| x.as_i64())
                            .unwrap_or(0);
                        sb.cmp(&sa)
                    });
                    let trimmed: Vec<Value> = sorted.into_iter().take(25).collect();
                    m.insert(k.clone(), Value::Array(trimmed));
                    continue;
                }
            }
            if k == "extracted_files" {
                if let Some(arr) = v.as_array() {
                    let trimmed: Vec<Value> = arr.iter().take(15).cloned().collect();
                    m.insert(k.clone(), Value::Array(trimmed));
                    continue;
                }
            }
            if k == "threat_indicators" {
                if let Some(arr) = v.as_array() {
                    let trimmed: Vec<Value> = arr
                        .iter()
                        .take(15)
                        .map(|ind| {
                            json!({
                                "id": ind.get("id"),
                                "description": ind.get("description"),
                                "verdict": ind.get("verdict"),
                                "verdict_label": ind.get("verdict_label"),
                                "top_signals": ind.get("signals")
                                    .and_then(|s| s.as_array())
                                    .map(|sa| sa.iter().take(3).filter_map(|x| x.get("text")).cloned().collect::<Vec<_>>())
                                    .unwrap_or_default(),
                            })
                        })
                        .collect();
                    m.insert(k.clone(), Value::Array(trimmed));
                    continue;
                }
            }
            if k == "capa_capabilities" {
                if let Some(arr) = v.as_array() {
                    let trimmed: Vec<Value> = arr.iter().take(35).cloned().collect();
                    m.insert(k.clone(), Value::Array(trimmed));
                    continue;
                }
            }
            if k == "die_detections" {
                if let Some(arr) = v.as_array() {
                    let trimmed: Vec<Value> = arr.iter().take(25).cloned().collect();
                    m.insert(k.clone(), Value::Array(trimmed));
                    continue;
                }
            }
            if k == "floss_results" {
                if let Some(fo) = v.as_object() {
                    let take_strs = |key: &str, max_n: usize| -> Vec<Value> {
                        fo.get(key)
                            .and_then(|x| x.as_array())
                            .map(|a| a.iter().take(max_n).cloned().collect())
                            .unwrap_or_default()
                    };
                    m.insert(
                        k.clone(),
                        json!({
                            "decoded_count": fo.get("decoded_count"),
                            "stack_count": fo.get("stack_count"),
                            "tight_count": fo.get("tight_count"),
                            "ioc_hits": take_strs("ioc_hits", 25),
                            "decoded_sample": take_strs("decoded_strings", 20),
                            "stack_sample": take_strs("stack_strings", 20),
                            "tight_sample": take_strs("tight_strings", 15),
                        }),
                    );
                    continue;
                }
            }
            if k == "otx_analysis" {
                let file_type = v.pointer("/analysis/info/results/file_type").cloned();
                let file_class = v.pointer("/analysis/info/results/file_class").cloned();
                let mut plugin_hits: Vec<Value> = Vec::new();
                if let Some(pmap) = v.pointer("/analysis/plugins").and_then(|x| x.as_object()) {
                    for (pname, pval) in pmap {
                        let Some(res) = pval.get("results") else { continue };
                        if let Some(det) = res.get("detection").and_then(|x| x.as_str()) {
                            if !det.is_empty() {
                                plugin_hits.push(json!({"plugin": pname, "detection": det}));
                            }
                        } else if let Some(alerts) = res.get("alerts").and_then(|x| x.as_array()) {
                            if !alerts.is_empty() {
                                plugin_hits.push(json!({
                                    "plugin": pname,
                                    "alerts": alerts.iter().take(6).cloned().collect::<Vec<_>>(),
                                }));
                            }
                        }
                    }
                }
                m.insert(
                    k.clone(),
                    json!({
                        "file_type": file_type,
                        "file_class": file_class,
                        "plugin_hits": plugin_hits,
                    }),
                );
                continue;
            }
            if k == "pulse_info" {
                let cnt = v.get("count").cloned().unwrap_or(json!(0));
                let pulses: Vec<Value> = v
                    .get("pulses")
                    .and_then(|x| x.as_array())
                    .map(|arr| {
                        arr.iter()
                            .take(10)
                            .map(|p| {
                                let desc: String = p
                                    .get("description")
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("")
                                    .chars()
                                    .take(160)
                                    .collect();
                                json!({
                                    "name": p.get("name"),
                                    "created": p.get("created"),
                                    "tags": p.get("tags").and_then(|x| x.as_array()).map(|a| a.iter().take(8).cloned().collect::<Vec<_>>()),
                                    "description": desc,
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                m.insert(k.clone(), json!({"count": cnt, "pulses": pulses}));
                continue;
            }
            m.insert(k.clone(), v.clone());
        }
        Value::Object(m)
    } else {
        scan.provider_raw_summary.clone()
    };

    json!({
        "provider": scan.provider,
        "found_in_db": scan.found_in_db,
        "uploaded_fresh": scan.uploaded_fresh,
        "skipped_upload_reason": scan.skipped_upload_reason,
        "web_url": scan.web_url,
        "stats": scan.stats,
        "popular_threat_label": scan.popular_threat_label,
        "reputation": scan.reputation,
        "total_votes": scan.total_votes,
        "first_seen": scan.first_seen,
        "last_analysis": scan.last_analysis,
        "times_submitted": scan.times_submitted,
        "tags": scan.tags,
        "names_seen": scan.names_seen,
        "detection_counts_by_bucket": scan.categorized_detections.counts_by_bucket,
        "tier1_av_detections": scan.categorized_detections.tier1_detections,
        "tier1_av_clean_sample": scan.categorized_detections.tier1_clean.iter().take(15).collect::<Vec<_>>(),
        "high_severity_malware_detections": high_sev,
        "crack_hacktool_pua_detections": crack_pua,
        "packer_obfuscator_detections": packer,
        "generic_heuristic_ai_sample": generic,
        "sandbox_verdicts": scan.sandbox_verdicts,
        "crowdsourced_yara": scan.crowdsourced_yara.iter().take(20).cloned().collect::<Vec<_>>(),
        "crowdsourced_ids": scan.crowdsourced_ids.iter().take(15).cloned().collect::<Vec<_>>(),
        "sigma_results": scan.sigma_results.iter().take(15).cloned().collect::<Vec<_>>(),
        "behaviour_summary": compact_behaviour_summary(&scan.behaviour_summary),
        "mitre_attack": compact_mitre_attack(&scan.mitre_attack),
        "community_comments": scan.community_comments.iter().take(12).cloned().collect::<Vec<_>>(),
        "relationships": compact_relationships(&scan.relationships),
        "provider_summary": compact_provider_summary,
        "enrichment_notes": scan.enrichment_notes,
    })
}

pub fn build_compact_telemetry(local: &LocalStaticReport, bundle: &MultiScanBundle) -> Value {
    let scanners_json: Vec<Value> = bundle
        .results
        .iter()
        .map(|r| {
            json!({
                "scanner_id": r.provider.as_str(),
                "provider": r.provider_name,
                "short_label": r.short_label,
                "elapsed_ms": r.elapsed_ms,
                "error": r.error,
                "result": r.intel.as_ref().map(compact_single_scan),
            })
        })
        .collect();

    json!({
        "local_static_triage": compact_local_static(local),
        "scanners_run": bundle.providers_label(),
        "combined_stats": bundle.combined_stats(),
        "combined_detection_buckets": bundle.combined_bucket_counts(),
        "scanner_results": scanners_json,
    })
}

fn gemini_single_scanner_schema() -> Value {
    json!({
        "type": "OBJECT",
        "properties": {
            "scanner_id": { "type": "STRING" },
            "scanner_name": { "type": "STRING" },
            "verdict": {
                "type": "STRING",
                "enum": ["CLEAN", "BENIGN_CRACK_OR_TOOL", "SUSPICIOUS_CAUTION", "MALICIOUS_NON_CRACK", "INCONCLUSIVE"]
            },
            "risk_score": { "type": "INTEGER" },
            "summary": { "type": "STRING" },
            "key_findings": { "type": "ARRAY", "items": { "type": "STRING" } }
        },
        "required": ["scanner_id", "scanner_name", "verdict", "risk_score", "summary", "key_findings"]
    })
}

fn extract_scanner_summary_json(raw: &str) -> Result<ScannerAiSummary> {
    let trimmed = raw.trim();
    if let Ok(parsed) = serde_json::from_str::<ScannerAiSummary>(trimmed) {
        return Ok(parsed);
    }
    if let (Some(start), Some(end)) = (trimmed.find('{'), trimmed.rfind('}')) {
        if end > start {
            if let Ok(parsed) = serde_json::from_str::<ScannerAiSummary>(&trimmed[start..=end]) {
                return Ok(parsed);
            }
        }
    }
    Err(anyhow!(
        "AI returned invalid per-scanner JSON. Preview: {}",
        trimmed.chars().take(180).collect::<String>()
    ))
}

fn extract_json_object(raw: &str) -> Result<ThreatAnalysisResult> {
    let trimmed = raw.trim();
    // 1. Direct parse
    if let Ok(parsed) = serde_json::from_str::<ThreatAnalysisResult>(trimmed) {
        return Ok(parsed);
    }
    // 2. Strip ```json ... ``` fences or locate outermost { ... }
    if let (Some(start), Some(end)) = (trimmed.find('{'), trimmed.rfind('}')) {
        if end > start {
            let slice = &trimmed[start..=end];
            if let Ok(parsed) = serde_json::from_str::<ThreatAnalysisResult>(slice) {
                return Ok(parsed);
            }
        }
    }
    Err(anyhow!(
        "AI returned invalid JSON structure. Preview: {}",
        trimmed.chars().take(240).collect::<String>()
    ))
}

fn reconcile_scanner_summary(sum: &mut ScannerAiSummary, run: &ScannerRunResult) {
    let Some(ref intel) = run.intel else {
        return;
    };
    let high_sev = intel
        .categorized_detections
        .counts_by_bucket
        .get("high_severity_malware")
        .copied()
        .unwrap_or(0);
    let tier1_hits = intel.categorized_detections.tier1_detections.len();
    let lbl_low = intel
        .popular_threat_label
        .as_deref()
        .unwrap_or("")
        .to_lowercase();

    // Check MITRE & behavioral telemetry for explicit high-confidence non-crack red flags
    // (browser cookie theft T1539, credential dumping T1555/T1003, process hollowing/injection)
    let mitre_beh_low = format!(
        "{} {}",
        serde_json::to_string(&intel.mitre_attack).unwrap_or_default(),
        serde_json::to_string(&intel.behaviour_summary).unwrap_or_default()
    )
    .to_lowercase();
    let has_cookie_or_cred_theft = mitre_beh_low.contains("t1539")
        || mitre_beh_low.contains("t1555")
        || mitre_beh_low.contains("steal web session cookie")
        || mitre_beh_low.contains("browser cookie")
        || mitre_beh_low.contains("credentials from password stores");
    let has_pivoted_ioc = intel
        .relationships
        .get("pivoted_ioc_hits")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty());

    let mut min_score: u8 = 0;
    let mut min_verdict: Option<&str> = None;

    if has_cookie_or_cred_theft && (intel.stats.malicious >= 2 || tier1_hits >= 1) {
        min_score = min_score.max(78);
        min_verdict = Some("MALICIOUS_NON_CRACK");
    }
    if high_sev >= 3 {
        min_score = min_score.max(75);
        min_verdict = Some("MALICIOUS_NON_CRACK");
    } else if high_sev >= 1 {
        min_score = min_score.max(60);
        if min_verdict.is_none() {
            min_verdict = Some("SUSPICIOUS_CAUTION");
        }
    }

    match run.provider {
        ScannerProvider::HybridAnalysis => {
            if intel.reputation.is_some_and(|s| s >= 70) {
                min_score = min_score.max(70);
                min_verdict = Some("MALICIOUS_NON_CRACK");
            } else if intel.reputation.is_some_and(|s| s >= 40) {
                min_score = min_score.max(50);
                if min_verdict.is_none() {
                    min_verdict = Some("SUSPICIOUS_CAUTION");
                }
            }
        }
        ScannerProvider::Filescan => {
            if intel.reputation.is_some_and(|s| s >= 75)
                || lbl_low.contains("confirmed_threat")
                || (lbl_low.contains("high risk") && lbl_low.contains("malicious"))
            {
                min_score = min_score.max(75);
                min_verdict = Some("MALICIOUS_NON_CRACK");
            } else if intel.reputation.is_some_and(|s| s >= 50) || lbl_low.contains("likely_malicious") {
                min_score = min_score.max(60);
                if min_verdict.is_none() {
                    min_verdict = Some("SUSPICIOUS_CAUTION");
                }
            }
        }
        ScannerProvider::Triage => {
            if intel.reputation.is_some_and(|s| s >= 7) {
                min_score = min_score.max(75);
                min_verdict = Some("MALICIOUS_NON_CRACK");
            } else if intel.reputation.is_some_and(|s| s >= 4) {
                min_score = min_score.max(50);
                if min_verdict.is_none() {
                    min_verdict = Some("SUSPICIOUS_CAUTION");
                }
            }
        }
        ScannerProvider::Metadefender => {
            if lbl_low.contains("infected") || lbl_low.contains("malicious") {
                min_score = min_score.max(60);
                if min_verdict.is_none() {
                    min_verdict = Some("SUSPICIOUS_CAUTION");
                }
            }
        }
        ScannerProvider::Otx => {
            if has_pivoted_ioc || intel.stats.suspicious > 0 || intel.stats.malicious > 0 {
                min_score = min_score.max(45);
                if min_verdict.is_none() {
                    min_verdict = Some("SUSPICIOUS_CAUTION");
                }
            }
        }
        ScannerProvider::Threatfox => {
            if has_pivoted_ioc || intel.stats.malicious > 0 {
                min_score = min_score.max(75);
                min_verdict = Some("MALICIOUS_NON_CRACK");
            }
        }
        _ => {}
    }

    if min_score > 0 {
        let cur = sum.effective_risk_score();
        if cur < min_score {
            sum.risk_score = Some(min_score);
        }
        if let Some(mv) = min_verdict {
            let should_upgrade = match mv {
                "MALICIOUS_NON_CRACK" => sum.verdict != "MALICIOUS_NON_CRACK",
                "SUSPICIOUS_CAUTION" => matches!(
                    sum.verdict.as_str(),
                    "CLEAN" | "BENIGN_CRACK_OR_TOOL" | "INCONCLUSIVE"
                ),
                _ => false,
            };
            if should_upgrade {
                sum.verdict = mv.to_string();
            }
        }
    }
}

fn reconcile_local_static_summary(sum: &mut ScannerAiSummary, local: &LocalStaticReport) {
    let high_yara = local
        .yarax
        .matches
        .iter()
        .any(|m| m.severity.eq_ignore_ascii_case("critical") || m.severity.eq_ignore_ascii_case("high"));
    if high_yara {
        if sum.effective_risk_score() < 75 {
            sum.risk_score = Some(75);
        }
        sum.verdict = "MALICIOUS_NON_CRACK".into();
        return;
    }
    if let Some(ref arc) = local.archive_analysis {
        if arc.is_password_protected && !arc.risky_nested_files.is_empty() {
            if sum.effective_risk_score() < 55 {
                sum.risk_score = Some(55);
            }
            if matches!(sum.verdict.as_str(), "CLEAN" | "BENIGN_CRACK_OR_TOOL" | "INCONCLUSIVE") {
                sum.verdict = "SUSPICIOUS_CAUTION".into();
            }
        }
    }
}

fn reconcile_analysis_consistency(res: &mut ThreatAnalysisResult) {
    let mal_scanners: Vec<u8> = res
        .scanner_summaries
        .iter()
        .filter(|s| s.verdict == "MALICIOUS_NON_CRACK" && s.effective_risk_score() >= 70)
        .map(|s| s.effective_risk_score())
        .collect();
    let crit_red_flags = res
        .non_crack_red_flags
        .iter()
        .filter(|rf| rf.severity.eq_ignore_ascii_case("CRITICAL") || rf.severity.eq_ignore_ascii_case("HIGH"))
        .count();

    if mal_scanners.len() >= 2 || crit_red_flags >= 1 {
        let max_mal = mal_scanners.iter().copied().max().unwrap_or(75);
        if res.verdict != "MALICIOUS_NON_CRACK" {
            res.verdict = "MALICIOUS_NON_CRACK".into();
        }
        res.has_non_crack_behavior = true;
        if res.risk_score < max_mal.min(85) {
            res.risk_score = max_mal.min(85);
        }
    } else if mal_scanners.len() == 1 {
        let top = mal_scanners[0];
        if top >= 75 && res.risk_score < 50 && matches!(res.verdict.as_str(), "CLEAN" | "BENIGN_CRACK_OR_TOOL") {
            res.verdict = "SUSPICIOUS_CAUTION".into();
            res.risk_score = 55;
        }
    }
}

pub struct AiAnalyst {
    client: Client,
    pub active_model: String,
    pub active_api_version: String,
}

impl AiAnalyst {
    pub fn new(timeout_secs: u64) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(timeout_secs.max(20)))
            .user_agent(concat!("CrackOrTrap/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("Failed to initialize AI HTTP client")?;
        Ok(Self {
            client,
            active_model: String::new(),
            active_api_version: "v1".into(),
        })
    }

    pub async fn analyze<F>(
        &mut self,
        cfg: &AppConfig,
        local: &LocalStaticReport,
        bundle: &MultiScanBundle,
        mut status_cb: F,
    ) -> Result<(ThreatAnalysisResult, String, Value)>
    where
        F: FnMut(&str),
    {
        let compact = build_compact_telemetry(local, bundle);
        let payload_str = truncate_utf8(&serde_json::to_string(&compact)?, 180_000);

        let mut expected_scanner_ids: Vec<String> = bundle
            .results
            .iter()
            .filter(|r| !r.was_skipped())
            .map(|r| format!("{} ({})", r.provider.as_str(), r.short_label))
            .collect();
        if local.yarax.available || local.pe_analysis.is_some() {
            expected_scanner_ids.push("local_static (Local PE & YARA-X)".into());
        }

        let user_prompt = format!(
            "Analyze the combined multi-scanner security telemetry for the file '{}'.\n\
             Scanners executed: {}.\n\
             Synthesize findings across ALL scanners and local static/PE/YARA-X triage. \
             Pay special attention to whether the file exhibits ANY non-crack malicious behavior \
             (infostealer, browser/wallet/Discord/Telegram theft, C2/network exfiltration, persistence, \
             Defender tampering, process injection, cryptominer, RAT/backdoor, malicious dropped payloads) \
             versus expected crack/patcher/loader/packer false-positive artifacts.\n\n\
             PER-SCANNER SUMMARIES REQUIREMENT:\n\
             In `scanner_summaries`, include ONE dedicated summary object for EVERY single scanner listed below \
             (using the exact `scanner_id` before the parentheses):\n  - {}\n\
             Each scanner's summary must focus STRICTLY on what THAT specific scanner found (2-3 plain-English sentences + 2-3 short `key_findings` bullets, \
             an integer `risk_score` 0-100 reflecting ONLY that scanner's evidence — use 0 if INCONCLUSIVE/not in DB/error, 0-15 CLEAN, 16-39 BENIGN_CRACK_OR_TOOL, 40-69 SUSPICIOUS_CAUTION, 70-100 MALICIOUS_NON_CRACK — \
             and its own `verdict` from CLEAN | BENIGN_CRACK_OR_TOOL | SUSPICIOUS_CAUTION | MALICIOUS_NON_CRACK | INCONCLUSIVE).\n\n\
             TELEMETRY JSON:\n{}",
            local.file_name,
            bundle.providers_label(),
            expected_scanner_ids.join("\n  - "),
            payload_str
        );

        let (mut res, model) = match cfg.ai.provider {
            AiProvider::Gemini => {
                self.call_gemini_structured(cfg, &user_prompt, &mut status_cb)
                    .await?
            }
            AiProvider::OpenaiCompatible => {
                self.call_openai_structured(cfg, &user_prompt, &mut status_cb)
                    .await?
            }
            AiProvider::Anthropic => {
                self.call_anthropic_structured(cfg, &user_prompt, &mut status_cb)
                    .await?
            }
        };
        for s in &mut res.scanner_summaries {
            if s.model_used.is_none() {
                s.model_used = Some(model.clone());
            }
            let sid = s.scanner_id.trim().to_lowercase();
            if sid == "local_static" || sid == "local_pe_yarax" || sid == "local_pe" {
                reconcile_local_static_summary(s, local);
            } else if let Some(run) = bundle
                .results
                .iter()
                .find(|r| r.provider.as_str() == sid || r.short_label.eq_ignore_ascii_case(&s.scanner_name))
            {
                reconcile_scanner_summary(s, run);
            }
        }
        reconcile_analysis_consistency(&mut res);
        Ok((res, model, compact))
    }

    async fn call_gemini_structured<F>(
        &mut self,
        cfg: &AppConfig,
        user_prompt: &str,
        status_cb: &mut F,
    ) -> Result<(ThreatAnalysisResult, String)>
    where
        F: FnMut(&str),
    {
        let api_key = cfg.ai.api_key.trim();
        if api_key.is_empty() {
            return Err(anyhow!(
                "Google Gemini API key is empty. Press [S] Settings or run --config to set it."
            ));
        }
        let base = cfg.effective_ai_url();

        let mut candidates: Vec<(String, String)> = Vec::new();
        let pref = cfg.ai.model.trim();
        if !pref.is_empty() {
            let ver = if pref.contains("preview") || pref.contains("latest") {
                "v1beta"
            } else {
                "v1"
            };
            candidates.push((pref.to_string(), ver.to_string()));
        }
        for &(m, v) in GEMINI_FALLBACK_CHAIN {
            if !candidates.iter().any(|(cm, _)| cm == m) {
                candidates.push((m.to_string(), v.to_string()));
            }
        }

        let mut errors = Vec::new();
        for (idx, (model, api_ver)) in candidates.into_iter().enumerate() {
            let max_attempts = if idx == 0 { 3 } else { 1 };
            let url = format!("{base}/{api_ver}/models/{model}:generateContent");
            let body = json!({
                "system_instruction": { "parts": [{ "text": system_instruction() }] },
                "contents": [{ "role": "user", "parts": [{ "text": user_prompt }] }],
                "generationConfig": {
                    "temperature": 0.0,
                    "responseMimeType": "application/json",
                    "responseSchema": gemini_response_schema(),
                }
            });

            for attempt in 1..=max_attempts {
                if attempt == 1 {
                    status_cb(&format!("Querying Google Gemini ({model})..."));
                } else {
                    status_cb(&format!("Retrying {model} (attempt {attempt}/{max_attempts})..."));
                }
                match self
                    .client
                    .post(&url)
                    .header("x-goog-api-key", api_key)
                    .json(&body)
                    .send()
                    .await
                {
                    Ok(resp) => {
                        let status = resp.status();
                        if status.is_success() {
                            let j: Value = resp.json().await?;
                            let text = j
                                .pointer("/candidates/0/content/parts/0/text")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            match extract_json_object(text) {
                                Ok(parsed) => {
                                    self.active_model = model.clone();
                                    self.active_api_version = api_ver;
                                    return Ok((parsed, model));
                                }
                                Err(e) => {
                                    errors.push(format!("{model}: {e}"));
                                    break;
                                }
                            }
                        } else {
                            let code = status.as_u16();
                            let txt = resp.text().await.unwrap_or_default();
                            let short: String = txt.chars().take(130).collect();
                            if (code == 429 || code == 503) && attempt < max_attempts {
                                let wait_secs = attempt as u64 * 2;
                                status_cb(&format!(
                                    "{model} returned HTTP {code}, retrying in {wait_secs}s..."
                                ));
                                tokio::time::sleep(Duration::from_secs(wait_secs)).await;
                                continue;
                            }
                            errors.push(format!("{model} ({api_ver}): HTTP {code} {short}"));
                            status_cb(&format!(
                                "Model {model} returned HTTP {code}, trying fallback..."
                            ));
                            break;
                        }
                    }
                    Err(e) => {
                        errors.push(format!("{model}: {e}"));
                        status_cb(&format!("Model {model} failed, trying fallback..."));
                        break;
                    }
                }
            }
        }

        Err(anyhow!(
            "All Gemini models failed:\n  - {}",
            errors.join("\n  - ")
        ))
    }

    async fn call_openai_structured<F>(
        &mut self,
        cfg: &AppConfig,
        user_prompt: &str,
        status_cb: &mut F,
    ) -> Result<(ThreatAnalysisResult, String)>
    where
        F: FnMut(&str),
    {
        let base = cfg.effective_ai_url();
        let model = if cfg.ai.model.trim().is_empty() {
            "gpt-4o-mini".to_string()
        } else {
            cfg.ai.model.trim().to_string()
        };
        status_cb(&format!("Querying OpenAI-compatible AI ({model} @ {base})..."));

        let url = format!("{base}/chat/completions");
        let body = json!({
            "model": model,
            "temperature": 0.0,
            "response_format": { "type": "json_object" },
            "messages": [
                { "role": "system", "content": system_instruction() },
                { "role": "user", "content": user_prompt }
            ]
        });

        let mut req = self.client.post(&url).json(&body);
        if !cfg.ai.api_key.trim().is_empty() {
            req = req.bearer_auth(cfg.ai.api_key.trim());
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("Failed connecting to {url}"))?;
        let status = resp.status();
        let text_body = resp.text().await.unwrap_or_default();

        if !status.is_success() {
            // Some local servers (older LM Studio / Ollama builds) reject response_format=json_object — retry without it!
            if status.as_u16() == 400 && text_body.to_lowercase().contains("response_format") {
                let fallback_body = json!({
                    "model": model,
                    "temperature": 0.0,
                    "messages": [
                        { "role": "system", "content": system_instruction() },
                        { "role": "user", "content": user_prompt }
                    ]
                });
                let mut r2 = self.client.post(&url).json(&fallback_body);
                if !cfg.ai.api_key.trim().is_empty() {
                    r2 = r2.bearer_auth(cfg.ai.api_key.trim());
                }
                let resp2 = r2.send().await?;
                if !resp2.status().is_success() {
                    let t2 = resp2.text().await.unwrap_or_default();
                    return Err(anyhow!("OpenAI-compatible API error: {}", t2.chars().take(250).collect::<String>()));
                }
                let j2: Value = resp2.json().await?;
                let content = j2
                    .pointer("/choices/0/message/content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                self.active_model = model.clone();
                return Ok((extract_json_object(content)?, model));
            }
            return Err(anyhow!(
                "OpenAI-compatible API error HTTP {}: {}",
                status.as_u16(),
                text_body.chars().take(250).collect::<String>()
            ));
        }

        let j: Value = serde_json::from_str(&text_body)?;
        let content = j
            .pointer("/choices/0/message/content")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        self.active_model = model.clone();
        Ok((extract_json_object(content)?, model))
    }

    async fn call_anthropic_structured<F>(
        &mut self,
        cfg: &AppConfig,
        user_prompt: &str,
        status_cb: &mut F,
    ) -> Result<(ThreatAnalysisResult, String)>
    where
        F: FnMut(&str),
    {
        let api_key = cfg.ai.api_key.trim();
        if api_key.is_empty() {
            return Err(anyhow!("Anthropic API key is empty. Configure via [S] Settings."));
        }
        let base = cfg.effective_ai_url();
        let model = if cfg.ai.model.trim().is_empty() {
            "claude-3-5-sonnet-latest".to_string()
        } else {
            cfg.ai.model.trim().to_string()
        };
        status_cb(&format!("Querying Anthropic Claude ({model})..."));

        let url = format!("{base}/messages");
        let body = json!({
            "model": model,
            "max_tokens": 4096,
            "temperature": 0.0,
            "system": system_instruction(),
            "messages": [
                { "role": "user", "content": user_prompt }
            ]
        });

        let resp = self
            .client
            .post(&url)
            .header("x-api-key", api_key)
            .header("anthropic-version", "2023-06-01")
            .json(&body)
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            return Err(anyhow!(
                "Anthropic API error HTTP {}: {}",
                status.as_u16(),
                txt.chars().take(250).collect::<String>()
            ));
        }

        let j: Value = resp.json().await?;
        let content = j
            .pointer("/content/0/text")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        self.active_model = model.clone();
        Ok((extract_json_object(content)?, model))
    }

    pub async fn ask_followup(
        &mut self,
        cfg: &AppConfig,
        question: &str,
        compact_telemetry: &Value,
        initial_analysis: &ThreatAnalysisResult,
        history: &[(String, String)],
    ) -> Result<String> {
        let mut ctx = serde_json::to_string(&json!({
            "initial_verdict": initial_analysis,
            "telemetry": compact_telemetry,
        }))?;
        if ctx.len() > 85_000 {
            ctx.truncate(85_000);
            ctx.push_str("...[truncated]");
        }

        let mut hist_str = String::new();
        for (q, a) in history.iter().rev().take(6).rev() {
            hist_str.push_str(&format!("\nUser: {q}\nAnalyst: {a}\n"));
        }

        let prompt = format!(
            "Answer the user's follow-up question concisely, clearly, and strictly grounded in the scan telemetry below (plain text/markdown, NOT JSON).\n\n\
             SCAN CONTEXT:\n{ctx}\n{hist_str}\nUSER QUESTION: {question}"
        );

        let followup_system = "You are a concise, technically accurate malware & Windows security analyst answering follow-up questions about a file scan.";

        match cfg.ai.provider {
            AiProvider::Gemini => {
                let base = cfg.effective_ai_url();
                let mut tries = vec![(
                    if self.active_model.is_empty() {
                        "gemini-3-flash-preview".to_string()
                    } else {
                        self.active_model.clone()
                    },
                    self.active_api_version.clone(),
                )];
                for &(m, v) in GEMINI_FALLBACK_CHAIN.iter().take(4) {
                    if !tries.iter().any(|(cm, _)| cm == m) {
                        tries.push((m.to_string(), v.to_string()));
                    }
                }
                let mut last_err = String::new();
                for (model, ver) in tries {
                    let url = format!("{base}/{ver}/models/{model}:generateContent");
                    let body = json!({
                        "system_instruction": { "parts": [{ "text": followup_system }] },
                        "contents": [{ "role": "user", "parts": [{ "text": prompt }] }],
                        "generationConfig": { "temperature": 0.2 }
                    });
                    if let Ok(resp) = self
                        .client
                        .post(&url)
                        .header("x-goog-api-key", cfg.ai.api_key.trim())
                        .json(&body)
                        .send()
                        .await
                    {
                        if resp.status().is_success() {
                            let j: Value = resp.json().await?;
                            if let Some(t) = j.pointer("/candidates/0/content/parts/0/text").and_then(|v| v.as_str()) {
                                self.active_model = model;
                                self.active_api_version = ver;
                                return Ok(t.trim().to_string());
                            }
                        } else {
                            last_err = format!("HTTP {}", resp.status());
                        }
                    }
                }
                Err(anyhow!("Gemini follow-up failed: {last_err}"))
            }
            AiProvider::OpenaiCompatible => {
                let base = cfg.effective_ai_url();
                let model = if !self.active_model.is_empty() {
                    self.active_model.clone()
                } else if !cfg.ai.model.trim().is_empty() {
                    cfg.ai.model.trim().to_string()
                } else {
                    "gpt-4o-mini".to_string()
                };
                let body = json!({
                    "model": model,
                    "temperature": 0.2,
                    "messages": [
                        { "role": "system", "content": followup_system },
                        { "role": "user", "content": prompt }
                    ]
                });
                let mut req = self.client.post(format!("{base}/chat/completions")).json(&body);
                if !cfg.ai.api_key.trim().is_empty() {
                    req = req.bearer_auth(cfg.ai.api_key.trim());
                }
                let resp = req.send().await?;
                if !resp.status().is_success() {
                    return Err(anyhow!("AI follow-up HTTP {}", resp.status()));
                }
                let j: Value = resp.json().await?;
                Ok(j.pointer("/choices/0/message/content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string())
            }
            AiProvider::Anthropic => {
                let base = cfg.effective_ai_url();
                let model = if !self.active_model.is_empty() {
                    self.active_model.clone()
                } else {
                    "claude-3-5-sonnet-latest".to_string()
                };
                let body = json!({
                    "model": model,
                    "max_tokens": 1500,
                    "temperature": 0.2,
                    "system": followup_system,
                    "messages": [{ "role": "user", "content": prompt }]
                });
                let resp = self
                    .client
                    .post(format!("{base}/messages"))
                    .header("x-api-key", cfg.ai.api_key.trim())
                    .header("anthropic-version", "2023-06-01")
                    .json(&body)
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    return Err(anyhow!("Anthropic follow-up HTTP {}", resp.status()));
                }
                let j: Value = resp.json().await?;
                Ok(j.pointer("/content/0/text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string())
            }
        }
    }

    /// Generate a dedicated, isolated AI summary for a SINGLE completed scanner immediately after it finishes.
    pub async fn summarize_single_scanner(
        &mut self,
        cfg: &AppConfig,
        file_name: &str,
        run: &ScannerRunResult,
    ) -> Result<ScannerAiSummary> {
        let scanner_id = run.provider.as_str().to_string();
        let scanner_name = run.short_label.clone();

        // Instant zero-quota fast-path for clean "not in database" hash-only hits with no IOC pivots
        if run.error.is_none() {
            if let Some(ref intel) = run.intel {
                let empty_beh = intel.behaviour_summary.as_object().map(|m| m.is_empty()).unwrap_or(true);
                let empty_mitre = intel.mitre_attack.as_object().map(|m| m.is_empty()).unwrap_or(true);
                let empty_rel = intel.relationships.as_object().map(|m| m.is_empty()).unwrap_or(true);
                if !intel.found_in_db
                    && intel.stats.malicious == 0
                    && intel.stats.suspicious == 0
                    && intel.community_comments.is_empty()
                    && empty_beh
                    && empty_mitre
                    && empty_rel
                {
                    return Ok(ScannerAiSummary {
                        scanner_id,
                        scanner_name: scanner_name.clone(),
                        verdict: "INCONCLUSIVE".into(),
                        risk_score: Some(0),
                        summary: format!(
                            "This file's SHA-256 hash was not found in the {scanner_name} database. That means it has not been indexed there yet (which does not prove it is safe or malicious)."
                        ),
                        key_findings: vec![
                            format!("Not present in {scanner_name} database"),
                            "0 malicious or suspicious matches".into(),
                        ],
                        model_used: Some("instant-local".into()),
                    });
                }
            }
        }

        // Keep highest-signal fields (stats, AV detections, sandbox verdicts, MITRE) in a top block
        // separate from verbose raw/behavior details so critical evidence can NEVER be truncated away!
        let compacted = run.intel.as_ref().map(compact_single_scan);
        let top_block = json!({
            "file_name": file_name,
            "scanner_id": scanner_id,
            "provider": run.provider_name,
            "short_label": run.short_label,
            "elapsed_ms": run.elapsed_ms,
            "error": run.error,
            "found_in_db": compacted.as_ref().and_then(|v| v.get("found_in_db")),
            "stats": compacted.as_ref().and_then(|v| v.get("stats")),
            "popular_threat_label": compacted.as_ref().and_then(|v| v.get("popular_threat_label")),
            "reputation": compacted.as_ref().and_then(|v| v.get("reputation")),
            "tags": compacted.as_ref().and_then(|v| v.get("tags")),
            "detection_counts_by_bucket": compacted.as_ref().and_then(|v| v.get("detection_counts_by_bucket")),
            "tier1_av_detections": compacted.as_ref().and_then(|v| v.get("tier1_av_detections")),
            "high_severity_malware_detections": compacted.as_ref().and_then(|v| v.get("high_severity_malware_detections")),
            "crack_hacktool_pua_detections": compacted.as_ref().and_then(|v| v.get("crack_hacktool_pua_detections")),
            "packer_obfuscator_detections": compacted.as_ref().and_then(|v| v.get("packer_obfuscator_detections")),
            "generic_heuristic_ai_sample": compacted.as_ref().and_then(|v| v.get("generic_heuristic_ai_sample")),
            "sandbox_verdicts": compacted.as_ref().and_then(|v| v.get("sandbox_verdicts")),
            "mitre_attack": compacted.as_ref().and_then(|v| v.get("mitre_attack")),
            "enrichment_notes": compacted.as_ref().and_then(|v| v.get("enrichment_notes")),
        });
        let detail_block = json!({
            "behaviour_summary": compacted.as_ref().and_then(|v| v.get("behaviour_summary")),
            "crowdsourced_yara": compacted.as_ref().and_then(|v| v.get("crowdsourced_yara")),
            "crowdsourced_ids": compacted.as_ref().and_then(|v| v.get("crowdsourced_ids")),
            "sigma_results": compacted.as_ref().and_then(|v| v.get("sigma_results")),
            "relationships": compacted.as_ref().and_then(|v| v.get("relationships")),
            "community_comments": compacted.as_ref().and_then(|v| v.get("community_comments")),
            "provider_summary": compacted.as_ref().and_then(|v| v.get("provider_summary")),
        });
        let top_str = serde_json::to_string(&top_block)?;
        let detail_str = truncate_utf8(&serde_json::to_string(&detail_block)?, 60_000);
        let payload_str = format!(
            "PRIORITY STATS, AV DETECTIONS, SANDBOX VERDICTS & MITRE:\n{top_str}\n\n\
             BEHAVIOR, RELATIONSHIPS & PROVIDER DETAILS:\n{detail_str}"
        );

        let mut sum = self
            .call_single_scanner_ai(cfg, &scanner_id, &scanner_name, file_name, &payload_str)
            .await?;
        reconcile_scanner_summary(&mut sum, run);
        Ok(sum)
    }

    /// Generate a dedicated, isolated AI summary for offline Local PE & YARA-X immediately after it finishes.
    pub async fn summarize_local_static(
        &mut self,
        cfg: &AppConfig,
        local: &LocalStaticReport,
    ) -> Result<ScannerAiSummary> {
        let compact_local = compact_local_static(local);
        let payload_str = truncate_utf8(&serde_json::to_string(&compact_local)?, 60_000);
        let mut sum = self
            .call_single_scanner_ai(
                cfg,
                "local_static",
                "Local PE & YARA-X",
                &local.file_name,
                &payload_str,
            )
            .await?;
        reconcile_local_static_summary(&mut sum, local);
        Ok(sum)
    }

    async fn call_single_scanner_ai(
        &mut self,
        cfg: &AppConfig,
        scanner_id: &str,
        scanner_name: &str,
        file_name: &str,
        payload_str: &str,
    ) -> Result<ScannerAiSummary> {
        let sys = "You are a senior Windows malware analyst. Summarize ONLY the single scanner's telemetry provided below. \
                   Distinguish real non-crack malware (stealers, RATs, C2, persistence, Defender tampering, browser/cookie theft, process injection) \
                   from expected crack/patcher/packer/unsigned-binary artifacts. \
                   Return ONLY a JSON object with: scanner_id, scanner_name, verdict (CLEAN | BENIGN_CRACK_OR_TOOL | SUSPICIOUS_CAUTION | MALICIOUS_NON_CRACK | INCONCLUSIVE), \
                   risk_score (integer 0-100: 0 if INCONCLUSIVE/error/not-in-db, 0-15 CLEAN, 16-39 BENIGN_CRACK_OR_TOOL, 40-69 SUSPICIOUS_CAUTION, 70-100 MALICIOUS_NON_CRACK), \
                   summary (2-3 plain-English sentences), and key_findings (2-3 short bullet strings). Never invent findings not in the JSON.";

        let user_prompt = format!(
            "Analyze ONLY the results from scanner `{scanner_name}` (scanner_id: `{scanner_id}`) for file `{file_name}`.\n\n\
             SINGLE-SCANNER TELEMETRY JSON:\n{payload_str}"
        );

        let mut parsed = match cfg.ai.provider {
            AiProvider::Gemini => {
                let api_key = cfg.ai.api_key.trim();
                if api_key.is_empty() {
                    return Err(anyhow!("Google Gemini API key is empty."));
                }
                let base = cfg.effective_ai_url();
                let mut candidates: Vec<(String, String)> = Vec::new();
                let pref = cfg.ai.model.trim();
                if !pref.is_empty() {
                    let ver = if pref.contains("preview") || pref.contains("latest") { "v1beta" } else { "v1" };
                    candidates.push((pref.to_string(), ver.to_string()));
                }
                for &(m, v) in GEMINI_FALLBACK_CHAIN {
                    if !candidates.iter().any(|(cm, _)| cm == m) {
                        candidates.push((m.to_string(), v.to_string()));
                    }
                }
                let mut last_err = String::new();
                let mut out = None;
                for (model, api_ver) in candidates {
                    let url = format!("{base}/{api_ver}/models/{model}:generateContent");
                    let body = json!({
                        "system_instruction": { "parts": [{ "text": sys }] },
                        "contents": [{ "role": "user", "parts": [{ "text": user_prompt }] }],
                        "generationConfig": {
                            "temperature": 0.0,
                            "responseMimeType": "application/json",
                            "responseSchema": gemini_single_scanner_schema(),
                        }
                    });
                    if let Ok(resp) = self
                        .client
                        .post(&url)
                        .header("x-goog-api-key", api_key)
                        .json(&body)
                        .send()
                        .await
                    {
                        if resp.status().is_success() {
                            if let Ok(j) = resp.json::<Value>().await {
                                let txt = j
                                    .pointer("/candidates/0/content/parts/0/text")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                if let Ok(s) = extract_scanner_summary_json(txt) {
                                    self.active_model = model;
                                    self.active_api_version = api_ver;
                                    out = Some(s);
                                    break;
                                }
                            }
                        } else {
                            let code = resp.status().as_u16();
                            last_err = format!("{model}: HTTP {code}");
                            if code == 429 {
                                tokio::time::sleep(Duration::from_millis(800)).await;
                            }
                        }
                    }
                }
                out.ok_or_else(|| anyhow!("Gemini single-scanner summary failed ({last_err})"))?
            }
            AiProvider::OpenaiCompatible => {
                let base = cfg.effective_ai_url();
                let model = if cfg.ai.model.trim().is_empty() {
                    "gpt-4o-mini".to_string()
                } else {
                    cfg.ai.model.trim().to_string()
                };
                let url = format!("{base}/chat/completions");
                let body = json!({
                    "model": model,
                    "temperature": 0.0,
                    "response_format": { "type": "json_object" },
                    "messages": [
                        { "role": "system", "content": sys },
                        { "role": "user", "content": user_prompt }
                    ]
                });
                let mut req = self.client.post(&url).json(&body);
                if !cfg.ai.api_key.trim().is_empty() {
                    req = req.bearer_auth(cfg.ai.api_key.trim());
                }
                let resp = req.send().await?;
                if !resp.status().is_success() {
                    return Err(anyhow!("OpenAI single-scanner HTTP {}", resp.status()));
                }
                let j: Value = resp.json().await?;
                let content = j
                    .pointer("/choices/0/message/content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                self.active_model = model;
                extract_scanner_summary_json(content)?
            }
            AiProvider::Anthropic => {
                let api_key = cfg.ai.api_key.trim();
                if api_key.is_empty() {
                    return Err(anyhow!("Anthropic API key is empty."));
                }
                let base = cfg.effective_ai_url();
                let model = if cfg.ai.model.trim().is_empty() {
                    "claude-3-5-sonnet-latest".to_string()
                } else {
                    cfg.ai.model.trim().to_string()
                };
                let body = json!({
                    "model": model,
                    "max_tokens": 700,
                    "temperature": 0.0,
                    "system": sys,
                    "messages": [{ "role": "user", "content": user_prompt }]
                });
                let resp = self
                    .client
                    .post(format!("{base}/messages"))
                    .header("x-api-key", api_key)
                    .header("anthropic-version", "2023-06-01")
                    .json(&body)
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    return Err(anyhow!("Anthropic single-scanner HTTP {}", resp.status()));
                }
                let j: Value = resp.json().await?;
                let content = j
                    .pointer("/content/0/text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                self.active_model = model;
                extract_scanner_summary_json(content)?
            }
        };

        // Ensure canonical scanner_id, scanner_name, and model_used
        parsed.scanner_id = scanner_id.to_string();
        if parsed.scanner_name.trim().is_empty() {
            parsed.scanner_name = scanner_name.to_string();
        }
        if !self.active_model.is_empty() {
            parsed.model_used = Some(self.active_model.clone());
        }
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_scanner_summary_lookup_and_backward_compat() {
        let legacy_json = json!({
            "verdict": "CLEAN",
            "risk_score": 5,
            "confidence": "HIGH",
            "has_non_crack_behavior": false,
            "executive_summary": "Clean file.",
            "non_crack_assessment": "No issues.",
            "av_consensus_analysis": "0/68.",
            "behavioral_and_network_findings": "None.",
            "static_and_signature_findings": "Valid."
        })
        .to_string();
        let parsed = extract_json_object(&legacy_json).expect("legacy JSON without scanner_summaries must parse");
        assert!(parsed.scanner_summaries.is_empty());

        let mut with_sums = parsed;
        with_sums.scanner_summaries.push(ScannerAiSummary {
            scanner_id: "virustotal".into(),
            scanner_name: "VirusTotal".into(),
            verdict: "SUSPICIOUS_CAUTION".into(),
            risk_score: Some(58),
            summary: "4/68 AV engines flagged generic heuristics.".into(),
            key_findings: vec!["4 generic detections".into()],
            model_used: None,
        });
        with_sums.scanner_summaries.push(ScannerAiSummary {
            scanner_id: "local_static".into(),
            scanner_name: "Local PE & YARA-X".into(),
            verdict: "CLEAN".into(),
            risk_score: Some(5),
            summary: "0 YARA hits.".into(),
            key_findings: vec![],
            model_used: None,
        });
        assert_eq!(with_sums.summary_for_provider(ScannerProvider::Virustotal).unwrap().effective_risk_score(), 58);
        assert_eq!(with_sums.summary_for_local_static().unwrap().effective_risk_score(), 5);
        assert!(with_sums.summary_for_provider(ScannerProvider::Triage).is_none());
    }

    #[tokio::test]
    async fn summarize_single_scanner_fast_path_for_not_in_db() {
        let mut analyst = AiAnalyst::new(10).expect("analyst init");
        let cfg = AppConfig::default();
        let run = ScannerRunResult {
            provider: ScannerProvider::Malwarebazaar,
            provider_name: "MalwareBazaar".into(),
            short_label: "MalwareBazaar".into(),
            elapsed_ms: 120,
            intel: Some(ScanIntelligence {
                provider: "MalwareBazaar".into(),
                sha256: "aaaa".into(),
                web_url: "https://bazaar.abuse.ch".into(),
                found_in_db: false,
                uploaded_fresh: false,
                rescanned: false,
                skipped_upload_reason: None,
                stats: crate::scanner::ScanStats {
                    malicious: 0,
                    suspicious: 0,
                    undetected: 1,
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
                categorized_detections: Default::default(),
                sandbox_verdicts: json!({}),
                crowdsourced_yara: vec![],
                crowdsourced_ids: vec![],
                sigma_results: vec![],
                behaviour_summary: json!({}),
                mitre_attack: json!({}),
                relationships: json!({}),
                community_comments: vec![],
                provider_raw_summary: json!({}),
                enrichment_notes: vec![],
            }),
            error: None,
        };
        let sum = analyst
            .summarize_single_scanner(&cfg, "Programs.exe", &run)
            .await
            .expect("fast path should succeed without network");
        assert_eq!(sum.verdict, "INCONCLUSIVE");
        assert_eq!(sum.risk_score, Some(0));
        assert_eq!(sum.scanner_id, "malwarebazaar");
    }

    #[test]
    fn compact_single_scan_preserves_critical_vt_signals_without_truncating() {
        let huge_mbc: Vec<Value> = (0..40)
            .map(|i| {
                json!({
                    "id": format!("B00{:02}", i),
                    "objective": "Defense Evasion",
                    "behavior": "Anti-Analysis",
                    "extra_noise": "x".repeat(400),
                })
            })
            .collect();
        let huge_mitre: Vec<Value> = (0..40)
            .map(|i| {
                json!({
                    "id": if i == 0 { "T1539".to_string() } else { format!("T10{:02}", i) },
                    "severity": "IMPACT_SEVERITY_HIGH",
                    "signature_description": if i == 0 { "Steal Web Session Cookie" } else { "Routine call" },
                    "extra_noise": "y".repeat(400),
                })
            })
            .collect();
        let intel = ScanIntelligence {
            provider: "VirusTotal".into(),
            sha256: "aaaa".into(),
            web_url: "https://virustotal.com".into(),
            found_in_db: true,
            uploaded_fresh: false,
            rescanned: false,
            skipped_upload_reason: None,
            stats: crate::scanner::ScanStats {
                malicious: 4,
                suspicious: 0,
                undetected: 63,
                harmless: 0,
            },
            popular_threat_label: None,
            reputation: Some(0),
            total_votes: None,
            first_seen: None,
            last_analysis: None,
            times_submitted: None,
            tags: vec!["overlay".into()],
            names_seen: vec!["Programs.exe".into()],
            categorized_detections: Default::default(),
            sandbox_verdicts: json!({"Zenbox": {"category": "harmless"}, "CAPE Sandbox": {"category": "malicious"}}),
            crowdsourced_yara: vec![],
            crowdsourced_ids: vec![],
            sigma_results: vec![],
            behaviour_summary: json!({
                "mbc": huge_mbc,
                "mitre_attack_techniques": huge_mitre,
            }),
            mitre_attack: json!({
                "CAPE Sandbox": {
                    "tactics": [{
                        "name": "Credential Access",
                        "techniques": [{"id": "T1539", "name": "Steal Web Session Cookie", "signatures": [{"severity": "HIGH", "description": "Touches browser cookie files"}]}]
                    }]
                }
            }),
            relationships: json!({}),
            community_comments: vec![],
            provider_raw_summary: json!({}),
            enrichment_notes: vec![],
        };
        let compacted = compact_single_scan(&intel);
        let compact_str = serde_json::to_string(&compacted).unwrap();
        assert!(compact_str.len() < 12_000, "Compacted VT payload should be concise, got {} bytes", compact_str.len());
        assert!(compact_str.contains("T1539"), "Must preserve T1539 cookie theft");
        assert!(compact_str.contains("CAPE Sandbox"), "Must preserve sandbox verdicts");
        assert_eq!(compacted["stats"]["malicious"], 4);
    }

    #[test]
    fn reconcile_consistency_prevents_benign_summary_when_multiple_scanners_are_malicious() {
        let mut res = ThreatAnalysisResult {
            verdict: "BENIGN_CRACK_OR_TOOL".into(),
            risk_score: 35,
            confidence: "HIGH".into(),
            has_non_crack_behavior: false,
            plain_english_summary: String::new(),
            plain_english_bullets: vec![],
            executive_summary: String::new(),
            non_crack_assessment: String::new(),
            expected_crack_behaviors: vec![],
            non_crack_red_flags: vec![],
            av_consensus_analysis: String::new(),
            behavioral_and_network_findings: String::new(),
            static_and_signature_findings: String::new(),
            malware_families_identified: vec![],
            data_coverage_limitations: vec![],
            recommended_actions: vec![],
            scanner_summaries: vec![
                ScannerAiSummary {
                    scanner_id: "virustotal".into(),
                    scanner_name: "VirusTotal".into(),
                    verdict: "MALICIOUS_NON_CRACK".into(),
                    risk_score: Some(85),
                    summary: "Cookie theft + injection".into(),
                    key_findings: vec![],
                    model_used: None,
                },
                ScannerAiSummary {
                    scanner_id: "hybrid_analysis".into(),
                    scanner_name: "Hybrid Analysis".into(),
                    verdict: "MALICIOUS_NON_CRACK".into(),
                    risk_score: Some(75),
                    summary: "Proxy tampering + ML 70%".into(),
                    key_findings: vec![],
                    model_used: None,
                },
            ],
        };
        reconcile_analysis_consistency(&mut res);
        assert_eq!(res.verdict, "MALICIOUS_NON_CRACK");
        assert!(res.has_non_crack_behavior);
        assert!(res.risk_score >= 85);
    }

    #[test]
    fn reconcile_scanner_summary_guards_against_lite_model_under_scoring_vt_cookie_theft() {
        let vt_run = ScannerRunResult {
            provider: ScannerProvider::Virustotal,
            provider_name: "VirusTotal".into(),
            short_label: "VirusTotal".into(),
            elapsed_ms: 5000,
            intel: Some(ScanIntelligence {
                provider: "VirusTotal".into(),
                sha256: "aaaa".into(),
                web_url: "https://virustotal.com".into(),
                found_in_db: true,
                uploaded_fresh: false,
                rescanned: false,
                skipped_upload_reason: None,
                stats: crate::scanner::ScanStats { malicious: 4, suspicious: 0, undetected: 63, harmless: 0 },
                popular_threat_label: None,
                reputation: Some(0),
                total_votes: None,
                first_seen: None,
                last_analysis: None,
                times_submitted: None,
                tags: vec![],
                names_seen: vec![],
                categorized_detections: Default::default(),
                sandbox_verdicts: json!({}),
                crowdsourced_yara: vec![],
                crowdsourced_ids: vec![],
                sigma_results: vec![],
                behaviour_summary: json!({"mitre_attack_techniques": [{"id": "T1539", "signature_description": "Steal Web Session Cookie"}]}),
                mitre_attack: json!({}),
                relationships: json!({}),
                community_comments: vec![],
                provider_raw_summary: json!({}),
                enrichment_notes: vec![],
            }),
            error: None,
        };
        let mut lite_sum = ScannerAiSummary {
            scanner_id: "virustotal".into(),
            scanner_name: "VirusTotal".into(),
            verdict: "BENIGN_CRACK_OR_TOOL".into(),
            risk_score: Some(15),
            summary: "WinRAR SFX".into(),
            key_findings: vec![],
            model_used: Some("gemini-3.1-flash-lite".into()),
        };
        reconcile_scanner_summary(&mut lite_sum, &vt_run);
        assert_eq!(lite_sum.verdict, "MALICIOUS_NON_CRACK");
        assert!(lite_sum.effective_risk_score() >= 78);
    }
}
