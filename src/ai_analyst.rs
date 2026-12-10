//! Multi-provider AI Threat & Crack-vs-Non-Crack Analyst (Google Gemini, OpenAI-Compatible, Anthropic Claude).

use crate::config::{AiApiProfile, AiProvider, AppConfig, ScannerProvider};
use crate::scanner::{MultiScanBundle, ScanIntelligence, ScannerRunResult};
use crate::static_analyzer::LocalStaticReport;
use anyhow::{anyhow, Context, Result};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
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

const OPENROUTER_FREE_FALLBACK_CHAIN: &[&str] = &[
    "openrouter/free",
    "meta-llama/llama-3.3-70b-instruct:free",
    "google/gemma-3-27b-it:free",
    "qwen/qwen3-32b:free",
    "mistralai/mistral-small-3.1-24b-instruct:free",
    "deepseek/deepseek-r1-0528:free",
];

const OPENROUTER_DEFAULT_FALLBACK_CHAIN: &[&str] = &[
    "openai/gpt-4o-mini",
    "google/gemini-2.5-flash",
    "anthropic/claude-3.5-haiku",
    "deepseek/deepseek-chat",
    "meta-llama/llama-3.3-70b-instruct:free",
    "openrouter/free",
];

const OPENAI_FALLBACK_CHAIN: &[&str] = &[
    "gpt-4o-mini",
    "gpt-4.1-mini",
    "gpt-4o",
    "gpt-4.1-nano",
];

const GROQ_FALLBACK_CHAIN: &[&str] = &[
    "llama-3.3-70b-versatile",
    "llama-3.1-8b-instant",
    "qwen/qwen3-32b",
    "gemma2-9b-it",
];

const DEEPSEEK_FALLBACK_CHAIN: &[&str] = &[
    "deepseek-chat",
    "deepseek-reasoner",
];

const ANTHROPIC_FALLBACK_CHAIN: &[&str] = &[
    "claude-sonnet-4-20250514",
    "claude-3-7-sonnet-latest",
    "claude-3-5-sonnet-latest",
    "claude-3-5-haiku-latest",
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiErrorKind {
    QuotaOrRateLimit,
    AuthOrBilling,
    ModelUnavailable,
    TransientServer,
    BadRequest,
    NetworkOrParse,
}

/// Extract a clean, human-readable error message from a Gemini / OpenAI / Anthropic / plain-text HTTP body
/// without slicing mid-JSON.
pub fn extract_api_error_message(raw_body: &str) -> String {
    let trimmed = raw_body.trim();
    if trimmed.is_empty() {
        return "empty response body".to_string();
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        let msg = v
            .pointer("/error/message")
            .or_else(|| v.get("message"))
            .or_else(|| v.get("detail"))
            .and_then(|x| x.as_str())
            .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
            .unwrap_or_default();
        let code_or_type = v
            .pointer("/error/type")
            .or_else(|| v.pointer("/error/status"))
            .or_else(|| v.pointer("/error/code"))
            .and_then(|x| {
                x.as_str()
                    .map(|s| s.to_string())
                    .or_else(|| x.as_i64().map(|n| n.to_string()))
            })
            .unwrap_or_default();

        let meta_provider = v
            .pointer("/error/metadata/provider_name")
            .and_then(|x| x.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let meta_raw = v
            .pointer("/error/metadata/raw")
            .and_then(|x| x.as_str())
            .map(|raw_str| {
                // OpenRouter often embeds the upstream JSON error inside metadata.raw
                if let Ok(inner) = serde_json::from_str::<Value>(raw_str) {
                    if let Some(im) = inner
                        .pointer("/error/message")
                        .or_else(|| inner.get("message"))
                        .or_else(|| inner.get("detail"))
                        .and_then(|m| m.as_str())
                    {
                        return im.split_whitespace().collect::<Vec<_>>().join(" ");
                    }
                }
                raw_str.split_whitespace().collect::<Vec<_>>().join(" ")
            })
            .filter(|s| !s.is_empty());

        if !msg.is_empty() {
            let mut formatted = if !code_or_type.is_empty()
                && !msg.to_lowercase().contains(&code_or_type.to_lowercase())
            {
                format!("[{code_or_type}] {msg}")
            } else {
                msg
            };
            if let Some(raw) = meta_raw {
                if !formatted.to_lowercase().contains(&raw.to_lowercase()) {
                    if let Some(prov) = meta_provider {
                        formatted.push_str(&format!(" ({prov}: {raw})"));
                    } else {
                        formatted.push_str(&format!(" ({raw})"));
                    }
                }
            } else if let Some(prov) = meta_provider {
                formatted.push_str(&format!(" ({prov})"));
            }
            return trim_error_len(&formatted, 340);
        }
    }
    let flat = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    trim_error_len(&flat, 300)
}

fn trim_error_len(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

pub fn classify_http_error(status: u16, msg: &str) -> ApiErrorKind {
    let low = msg.to_lowercase();
    if status == 429
        || low.contains("insufficient_quota")
        || low.contains("no credits")
        || low.contains("credit balance")
        || low.contains("rate limit")
        || low.contains("rate_limit")
        || low.contains("resource_exhausted")
        || low.contains("quota")
        || low.contains("too many requests")
        || low.contains("free tier is not available")
    {
        return ApiErrorKind::QuotaOrRateLimit;
    }
    if status == 401
        || status == 403
        || low.contains("api key")
        || low.contains("unauthorized")
        || low.contains("forbidden")
        || low.contains("permission_denied")
        || low.contains("billing")
    {
        return ApiErrorKind::AuthOrBilling;
    }
    if status == 404
        || low.contains("model_not_found")
        || low.contains("does not exist")
        || (low.contains("model") && low.contains("not found"))
    {
        return ApiErrorKind::ModelUnavailable;
    }
    if matches!(status, 500 | 502 | 503 | 504 | 529)
        || low.contains("overloaded")
        || low.contains("temporarily unavailable")
    {
        return ApiErrorKind::TransientServer;
    }
    if status == 400 {
        if low.contains("model") {
            return ApiErrorKind::ModelUnavailable;
        }
        return ApiErrorKind::BadRequest;
    }
    ApiErrorKind::NetworkOrParse
}

/// Returns true when the error applies to the whole API key/project/billing account
/// (so retrying other models on the same key would only waste calls and duplicate errors).
pub fn is_account_level_error(status: u16, msg: &str) -> bool {
    let low = msg.to_lowercase();
    if matches!(status, 401 | 403) {
        return true;
    }
    low.contains("free tier is not available")
        || low.contains("insufficient_quota")
        || low.contains("no credits")
        || low.contains("credit balance")
        || low.contains("billing")
        || low.contains("data policy")
        || low.contains("api key not valid")
        || low.contains("invalid_api_key")
        || low.contains("invalid x-api-key")
        || low.contains("permission_denied")
        || low.contains("account is not active")
}

/// Build a deterministic placeholder/fallback ThreatAnalysisResult when a scan is cancelled,
/// incomplete, AI-failed, or failed early so the user can STILL view every scanner tab and retry/resume.
pub fn build_incomplete_analysis(
    local: &LocalStaticReport,
    bundle: &MultiScanBundle,
    status_tag: &str,
    detail: &str,
) -> ThreatAnalysisResult {
    let comb = bundle.combined_stats();
    let high_yara = local
        .yarax
        .matches
        .iter()
        .any(|m| m.severity.eq_ignore_ascii_case("critical") || m.severity.eq_ignore_ascii_case("high"));
    let high_av = bundle
        .combined_bucket_counts()
        .get("high_severity_malware")
        .copied()
        .unwrap_or(0);

    let (verdict, risk_score, has_non_crack) = if high_yara || high_av >= 3 {
        ("SUSPICIOUS_CAUTION".to_string(), 65u8, true)
    } else if comb.malicious > 0 || !local.yarax.matches.is_empty() {
        ("SUSPICIOUS_CAUTION".to_string(), 45u8, false)
    } else {
        ("INCONCLUSIVE".to_string(), 0u8, false)
    };

    let succeeded = bundle.successful_count();
    let total = bundle.results.len();
    let headline = match status_tag {
        "cancelled" => format!(
            "Scan cancelled before completion ({succeeded}/{total} scanners returned telemetry). {detail}"
        ),
        "ai_failed" => format!(
            "All scanner telemetry was captured ({succeeded}/{total} scanners), but AI synthesis failed: {detail}"
        ),
        "failed" => format!("Scan failed before completing: {detail}"),
        _ => format!("Scan did not complete ({succeeded}/{total} scanners finished). {detail}"),
    };

    let mut bullets = vec![
        format!(
            "Completed scanners: {succeeded}/{total} | Combined AV detections: {}/{} malicious",
            comb.malicious,
            comb.total()
        ),
        format!(
            "Local PE & YARA-X: {} YARA hits | Entropy {:.2}/8.0",
            local.yarax.matches.len(),
            local.overall_entropy
        ),
    ];
    if status_tag == "ai_failed" {
        bullets.push(
            "All individual scanner tabs below remain viewable — add/fix an AI API key and click Retry AI Only."
                .into(),
        );
    } else if status_tag == "cancelled" || status_tag == "incomplete" {
        bullets.push(
            "You can inspect all already-finished scanner tabs below or click Resume Scan to continue where it stopped."
                .into(),
        );
    } else {
        bullets.push("Click Retry Scan to run the analysis again.".into());
    }

    ThreatAnalysisResult {
        verdict,
        risk_score,
        confidence: "LOW".into(),
        has_non_crack_behavior: has_non_crack,
        plain_english_summary: headline.clone(),
        plain_english_bullets: bullets,
        executive_summary: headline,
        non_crack_assessment: if status_tag == "ai_failed" {
            "AI synthesis did not complete. Review individual scanner tabs or retry AI analysis once a working AI API is configured.".into()
        } else {
            "Scan is incomplete — resume or retry the scan for a full AI crack-vs-malware assessment.".into()
        },
        expected_crack_behaviors: vec![],
        non_crack_red_flags: vec![],
        av_consensus_analysis: format!(
            "Combined AV detections captured so far: {}/{} malicious, {} suspicious.",
            comb.malicious,
            comb.total(),
            comb.suspicious
        ),
        behavioral_and_network_findings: "Inspect individual scanner tabs for captured sandbox, MITRE, and network telemetry.".into(),
        static_and_signature_findings: format!(
            "File: {} ({}) | Format: {} | Entropy: {:.2}/8.0 | YARA-X hits: {}.",
            local.file_name,
            local.size_human,
            local.detected_format,
            local.overall_entropy,
            local.yarax.matches.len()
        ),
        malware_families_identified: vec![],
        data_coverage_limitations: vec![detail.to_string()],
        recommended_actions: vec![
            if status_tag == "ai_failed" {
                "Configure a working AI API (or backup AI APIs) in API & Scanners, then click Retry AI Only.".into()
            } else {
                "Click Resume Scan or Retry Scan to finish analyzing this file.".into()
            },
            "You can also click Export All for AI to analyze all captured scanner telemetry in an external AI chat.".into(),
        ],
        scanner_summaries: vec![],
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModelListMode {
    /// Only chat/generation-usable available models (excludes embeddings, TTS, whisper, image/video, inactive).
    AvailableOnly,
    /// Only free / $0 models (OpenRouter `:free` & $0 pricing, Gemini free-tier Flash/Lite/Gemma, Groq free tier, local Ollama/LM Studio).
    FreeOnly,
}

#[derive(Debug, Clone)]
pub struct AiApiTestResult {
    pub ok: bool,
    pub elapsed_ms: u64,
    pub model_tested: String,
    pub message: String,
}

fn is_non_chat_model_id(id: &str) -> bool {
    let l = id.to_lowercase();
    l.contains("embed")
        || l.contains("whisper")
        || l.contains("tts")
        || l.contains("transcribe")
        || l.contains("dall-e")
        || l.contains("imagen")
        || l.contains("veo-")
        || l.contains("sora")
        || l.contains("moderation")
        || l.contains("realtime")
        || l.contains("audio-preview")
        || l.contains("aqa")
        || l.contains("babbage")
        || l.contains("davinci")
        || l.contains("rerank")
        || l.contains("stable-diffusion")
        || l.contains("flux-")
        || l.contains("flux/")
        || l.contains("llama-guard")
        || l.contains("prompt-guard")
        || l.contains("shieldgemma")
        || l.contains("image-generation")
        || l.contains("-image")
}

fn is_item_inactive(item: &Value) -> bool {
    if item.get("active").and_then(|v| v.as_bool()) == Some(false) {
        return true;
    }
    if item.get("available").and_then(|v| v.as_bool()) == Some(false) {
        return true;
    }
    if item.get("deprecated").and_then(|v| v.as_bool()) == Some(true) {
        return true;
    }
    false
}

fn parse_price_value(v: &Value) -> Option<f64> {
    if let Some(n) = v.as_f64() {
        return Some(n);
    }
    if let Some(s) = v.as_str() {
        return s.trim().parse::<f64>().ok();
    }
    None
}

fn is_free_model_item(
    provider: &AiProvider,
    base_url: &str,
    is_local: bool,
    id: &str,
    item: &Value,
) -> bool {
    if is_local {
        return true;
    }
    let id_low = id.to_lowercase();
    if id_low.ends_with(":free") || id_low.contains(":free") {
        return true;
    }
    if item.get("is_free").and_then(|v| v.as_bool()) == Some(true)
        || item.get("free").and_then(|v| v.as_bool()) == Some(true)
    {
        return true;
    }
    // If explicit pricing metadata is present (e.g. OpenRouter), trust it strictly!
    if let Some(pricing) = item.get("pricing").and_then(|v| v.as_object()) {
        let p_in = pricing.get("prompt").and_then(parse_price_value);
        let p_out = pricing.get("completion").and_then(parse_price_value);
        if let (Some(a), Some(b)) = (p_in, p_out) {
            return a <= 0.0 && b <= 0.0 && a.is_finite() && b.is_finite();
        }
        if let Some(a) = p_in {
            return a <= 0.0 && a.is_finite();
        }
    }
    match provider {
        AiProvider::Gemini => {
            // Google AI Studio free-tier text models (Flash / Flash-Lite / Gemma, excluding Pro / specialized)
            (id_low.contains("flash") || id_low.contains("lite") || id_low.starts_with("gemma"))
                && !id_low.contains("pro")
                && !id_low.contains("robotics")
                && !id_low.contains("computer-use")
                && !id_low.contains("deep-research")
        }
        AiProvider::OpenaiCompatible => {
            let url_low = base_url.to_lowercase();
            // Groq provides a free developer tier across its active chat models
            url_low.contains("groq.com")
        }
        AiProvider::Anthropic => false,
    }
}

/// Parse provider model-list JSON into a clean, deduplicated, sorted list of model IDs.
#[allow(dead_code)]
pub fn parse_models_response(provider: &AiProvider, body: &Value) -> Vec<String> {
    parse_models_response_filtered(provider, "", false, body, ModelListMode::AvailableOnly)
}

/// Parse and filter provider model-list JSON for either `AvailableOnly` (usable chat models) or `FreeOnly`.
pub fn parse_models_response_filtered(
    provider: &AiProvider,
    base_url: &str,
    is_local: bool,
    body: &Value,
    mode: ModelListMode,
) -> Vec<String> {
    let mut models: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    match provider {
        AiProvider::Gemini => {
            if let Some(arr) = body.get("models").and_then(|v| v.as_array()) {
                for item in arr {
                    if is_item_inactive(item) {
                        continue;
                    }
                    let supports_gen = item
                        .get("supportedGenerationMethods")
                        .and_then(|v| v.as_array())
                        .map(|methods| {
                            methods
                                .iter()
                                .any(|m| m.as_str() == Some("generateContent"))
                        })
                        .unwrap_or(true);
                    if !supports_gen {
                        continue;
                    }
                    if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                        let clean = name.strip_prefix("models/").unwrap_or(name).trim();
                        if clean.is_empty() || is_non_chat_model_id(clean) {
                            continue;
                        }
                        if mode == ModelListMode::FreeOnly
                            && !is_free_model_item(provider, base_url, is_local, clean, item)
                        {
                            continue;
                        }
                        if seen.insert(clean.to_string()) {
                            models.push(clean.to_string());
                        }
                    }
                }
            }
            // Keep newer Gemini generations near the top
            models.sort_by(|a, b| {
                let rank = |m: &str| -> u8 {
                    let l = m.to_lowercase();
                    if l.starts_with("gemini-3") {
                        0
                    } else if l.starts_with("gemini-2.5") {
                        1
                    } else if l.starts_with("gemini-2.0") {
                        2
                    } else if l.starts_with("gemini-") {
                        3
                    } else {
                        4
                    }
                };
                rank(a).cmp(&rank(b)).then_with(|| a.cmp(b))
            });
        }
        AiProvider::OpenaiCompatible => {
            if let Some(arr) = body.get("data").and_then(|v| v.as_array()) {
                for item in arr {
                    if is_item_inactive(item) {
                        continue;
                    }
                    if let Some(id) = item
                        .get("id")
                        .or_else(|| item.get("name"))
                        .and_then(|v| v.as_str())
                    {
                        let clean = id.trim();
                        if clean.is_empty() || is_non_chat_model_id(clean) {
                            continue;
                        }
                        if mode == ModelListMode::FreeOnly
                            && !is_free_model_item(provider, base_url, is_local, clean, item)
                        {
                            continue;
                        }
                        if seen.insert(clean.to_string()) {
                            models.push(clean.to_string());
                        }
                    }
                }
            } else if let Some(arr) = body.get("models").and_then(|v| v.as_array()) {
                // Ollama native /api/tags format (local models are always available & free)
                for item in arr {
                    if let Some(name) = item
                        .get("name")
                        .or_else(|| item.get("model"))
                        .or_else(|| item.get("id"))
                        .and_then(|v| v.as_str())
                    {
                        let clean = name.trim();
                        if !clean.is_empty()
                            && !is_non_chat_model_id(clean)
                            && seen.insert(clean.to_string())
                        {
                            models.push(clean.to_string());
                        }
                    }
                }
            }
            models.sort();
        }
        AiProvider::Anthropic => {
            if let Some(arr) = body.get("data").and_then(|v| v.as_array()) {
                for item in arr {
                    if is_item_inactive(item) {
                        continue;
                    }
                    if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                        let clean = id.trim();
                        if clean.is_empty() || is_non_chat_model_id(clean) {
                            continue;
                        }
                        if mode == ModelListMode::FreeOnly
                            && !is_free_model_item(provider, base_url, is_local, clean, item)
                        {
                            continue;
                        }
                        if seen.insert(clean.to_string()) {
                            models.push(clean.to_string());
                        }
                    }
                }
            }
            models.sort();
        }
    }

    models
}

/// Query the configured AI provider's `/models` endpoint and return available model IDs.
#[allow(dead_code)]
pub async fn fetch_available_models(
    profile: &AiApiProfile,
    timeout_secs: u64,
) -> Result<Vec<String>> {
    fetch_models_filtered(profile, ModelListMode::AvailableOnly, timeout_secs).await
}

/// Query the configured AI provider's `/models` endpoint with `AvailableOnly` or `FreeOnly` filtering.
pub async fn fetch_models_filtered(
    profile: &AiApiProfile,
    mode: ModelListMode,
    timeout_secs: u64,
) -> Result<Vec<String>> {
    let client = Client::builder()
        .timeout(Duration::from_secs(timeout_secs.clamp(10, 45)))
        .user_agent(concat!("CrackOrTrap/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("Failed to initialize HTTP client for model listing")?;

    let base = profile.effective_url();
    let api_key = profile.api_key.trim();
    let is_local = profile.is_local_endpoint();

    match profile.provider {
        AiProvider::Gemini => {
            if api_key.is_empty() {
                return Err(anyhow!("Enter a Google Gemini API key first."));
            }
            let mut all_models: Vec<String> = Vec::new();
            let mut seen: HashSet<String> = HashSet::new();
            let mut page_token: Option<String> = None;

            for _page in 0..3 {
                let mut url = format!("{base}/v1beta/models?pageSize=100");
                if let Some(ref tok) = page_token {
                    url.push_str("&pageToken=");
                    url.push_str(tok);
                }
                let resp = client
                    .get(&url)
                    .header("x-goog-api-key", api_key)
                    .send()
                    .await
                    .with_context(|| format!("Failed connecting to {base}/v1beta/models"))?;
                let status = resp.status();
                let body_txt = resp.text().await.unwrap_or_default();
                if !status.is_success() {
                    return Err(anyhow!(
                        "HTTP {}: {}",
                        status.as_u16(),
                        extract_api_error_message(&body_txt)
                    ));
                }
                let j: Value = serde_json::from_str(&body_txt)
                    .context("Gemini /models returned invalid JSON")?;
                for m in parse_models_response_filtered(&AiProvider::Gemini, &base, is_local, &j, mode) {
                    if seen.insert(m.clone()) {
                        all_models.push(m);
                    }
                }
                page_token = j
                    .get("nextPageToken")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                if page_token.is_none() {
                    break;
                }
            }
            if all_models.is_empty() {
                return Err(anyhow!(
                    "{}",
                    if mode == ModelListMode::FreeOnly {
                        "No free-tier Gemini models were returned for this API key."
                    } else {
                        "API returned 0 available chat Gemini models."
                    }
                ));
            }
            Ok(all_models)
        }
        AiProvider::OpenaiCompatible => {
            if api_key.is_empty() && !is_local {
                return Err(anyhow!("Enter an API key (or use a local localhost/127.0.0.1 URL)."));
            }
            let url = format!("{base}/models");
            let mut req = client.get(&url);
            if !api_key.is_empty() {
                req = req.bearer_auth(api_key);
            }
            let primary_res = req.send().await;
            let mut first_err: Option<String> = None;
            let mut saw_any_models = false;

            if let Ok(resp) = primary_res {
                let status = resp.status();
                let body_txt = resp.text().await.unwrap_or_default();
                if status.is_success() {
                    if let Ok(j) = serde_json::from_str::<Value>(&body_txt) {
                        let any_avail = parse_models_response_filtered(
                            &AiProvider::OpenaiCompatible,
                            &base,
                            is_local,
                            &j,
                            ModelListMode::AvailableOnly,
                        );
                        saw_any_models = !any_avail.is_empty();
                        let parsed = parse_models_response_filtered(
                            &AiProvider::OpenaiCompatible,
                            &base,
                            is_local,
                            &j,
                            mode,
                        );
                        if !parsed.is_empty() {
                            return Ok(parsed);
                        }
                    }
                } else {
                    first_err = Some(format!(
                        "HTTP {}: {}",
                        status.as_u16(),
                        extract_api_error_message(&body_txt)
                    ));
                }
            } else if let Err(e) = primary_res {
                first_err = Some(format!("Connection failed ({url}): {e}"));
            }

            // Fallback for local Ollama native `/api/tags` when `/v1/models` is unavailable or empty
            if is_local && base.contains("11434") {
                let ollama_root = base.strip_suffix("/v1").unwrap_or(&base);
                let tags_url = format!("{ollama_root}/api/tags");
                if let Ok(resp) = client.get(&tags_url).send().await {
                    if resp.status().is_success() {
                        if let Ok(j) = resp.json::<Value>().await {
                            let parsed = parse_models_response_filtered(
                                &AiProvider::OpenaiCompatible,
                                &base,
                                true,
                                &j,
                                mode,
                            );
                            if !parsed.is_empty() {
                                return Ok(parsed);
                            }
                        }
                    }
                }
            }

            if mode == ModelListMode::FreeOnly && saw_any_models && first_err.is_none() {
                return Err(anyhow!(
                    "No free ($0 / :free) models found on this paid API. Use 'Load Available', or try OpenRouter (:free), Groq, Gemini Flash, or local Ollama/LM Studio."
                ));
            }

            Err(anyhow!(
                "{}",
                first_err.unwrap_or_else(|| "API returned 0 available chat models.".into())
            ))
        }
        AiProvider::Anthropic => {
            if api_key.is_empty() {
                return Err(anyhow!("Enter an Anthropic API key first."));
            }
            if mode == ModelListMode::FreeOnly {
                return Err(anyhow!(
                    "Anthropic Claude API is paid-only (no $0 free-tier models). Click 'Available' to load Claude models."
                ));
            }
            let url = format!("{base}/models?limit=100");
            let resp = client
                .get(&url)
                .header("x-api-key", api_key)
                .header("anthropic-version", "2023-06-01")
                .send()
                .await
                .with_context(|| format!("Failed connecting to {url}"))?;
            let status = resp.status();
            let body_txt = resp.text().await.unwrap_or_default();
            if !status.is_success() {
                return Err(anyhow!(
                    "HTTP {}: {}",
                    status.as_u16(),
                    extract_api_error_message(&body_txt)
                ));
            }
            let j: Value = serde_json::from_str(&body_txt)
                .context("Anthropic /models returned invalid JSON")?;
            let parsed = parse_models_response_filtered(&AiProvider::Anthropic, &base, is_local, &j, mode);
            if parsed.is_empty() {
                return Err(anyhow!("Anthropic API returned 0 available models."));
            }
            Ok(parsed)
        }
    }
}

/// Returns true when a specific model ID is allowed to run under `profile.free_only == true`.
pub fn is_model_allowed_in_free_mode(profile: &AiApiProfile, model_id: &str) -> bool {
    let m = model_id.trim();
    if m.is_empty() || is_non_chat_model_id(m) {
        return false;
    }
    if profile.is_local_endpoint() {
        return true;
    }
    if profile
        .cached_free_models
        .iter()
        .any(|c| c.eq_ignore_ascii_case(m))
    {
        return true;
    }
    let low = m.to_lowercase();
    if low.ends_with(":free") || low.contains(":free") || low == "openrouter/free" {
        return true;
    }
    match profile.provider {
        AiProvider::Gemini => {
            (low.contains("flash") || low.contains("lite") || low.starts_with("gemma"))
                && !low.contains("pro")
                && !low.contains("robotics")
                && !low.contains("computer-use")
                && !low.contains("deep-research")
        }
        AiProvider::OpenaiCompatible => profile.effective_url().to_lowercase().contains("groq.com"),
        AiProvider::Anthropic => false,
    }
}

fn openrouter_free_model_rank(id: &str) -> u8 {
    let l = id.to_lowercase();
    if l == "openrouter/free" {
        0
    } else if l.starts_with("google/gemma-") {
        1
    } else if l.starts_with("meta-llama/llama-3") || l.starts_with("meta-llama/llama-4") {
        2
    } else if l.starts_with("qwen/") {
        3
    } else if l.starts_with("mistralai/") {
        4
    } else if l.starts_with("nvidia/") || l.starts_with("deepseek/") {
        5
    } else {
        6
    }
}

fn attach_openai_headers(
    mut req: reqwest::RequestBuilder,
    base_url: &str,
    api_key: &str,
) -> reqwest::RequestBuilder {
    let key = api_key.trim();
    if !key.is_empty() {
        req = req.bearer_auth(key);
    }
    if base_url.to_lowercase().contains("openrouter.ai") {
        req = req
            .header("HTTP-Referer", "https://github.com/CrackOrTrap")
            .header("X-Title", "CrackOrTrap");
    }
    req
}

/// Build the prioritized fallback model list for an OpenAI-compatible profile using its
/// configured model, cached models, optional live-fetched models, and provider defaults.
/// Strictly enforces `profile.free_only` so paid models are NEVER returned when active.
pub fn build_openai_candidates_from_lists(
    profile: &AiApiProfile,
    live_models: &[String],
) -> Result<Vec<String>> {
    let url_low = profile.effective_url().to_lowercase();
    let is_local = profile.is_local_endpoint();
    let is_openrouter = url_low.contains("openrouter.ai");
    let is_groq = url_low.contains("groq.com");
    let is_openai = url_low.contains("api.openai.com");
    let is_deepseek = url_low.contains("deepseek.com");

    if profile.free_only && !is_local {
        if is_openai {
            return Err(anyhow!(
                "OpenAI API has no free ($0) models — skipped because FREE ONLY mode is active."
            ));
        }
        if is_deepseek {
            return Err(anyhow!(
                "DeepSeek API is paid-only (no $0 tier) — skipped because FREE ONLY mode is active."
            ));
        }
    }

    let mut out: Vec<String> = Vec::new();
    let mut push_unique = |cand: &str, enforce_free: bool| {
        let clean = cand.trim();
        if clean.is_empty() || is_non_chat_model_id(clean) {
            return;
        }
        if enforce_free && !is_model_allowed_in_free_mode(profile, clean) {
            return;
        }
        if !out.iter().any(|x| x.eq_ignore_ascii_case(clean)) {
            out.push(clean.to_string());
        }
    };

    // 1. User's explicitly selected model goes first (only if allowed in free_only mode!)
    let pref = profile.model.trim();
    let pref_allowed = !pref.is_empty()
        && !is_non_chat_model_id(pref)
        && (!profile.free_only || is_model_allowed_in_free_mode(profile, pref));
    if pref_allowed {
        push_unique(pref, profile.free_only);
    }

    // For OpenRouter in FREE ONLY auto-fallback mode, always try `openrouter/free` first:
    // OpenRouter's built-in free router automatically avoids offline/overloaded upstream providers.
    if is_openrouter && profile.free_only && !pref_allowed {
        push_unique("openrouter/free", false);
    }

    // 2. Cached models saved from clicking FREE ONLY / AVAILABLE
    let mut cached: Vec<String> = if profile.free_only {
        profile.cached_free_models.clone()
    } else if !profile.cached_available_models.is_empty() {
        profile.cached_available_models.clone()
    } else {
        profile.cached_free_models.clone()
    };
    if is_openrouter && profile.free_only {
        cached.sort_by(|a, b| openrouter_free_model_rank(a).cmp(&openrouter_free_model_rank(b)).then_with(|| a.cmp(b)));
    }
    for m in &cached {
        // Cached free models were already verified as $0 when fetched
        push_unique(m, false);
    }

    // 3. Live-fetched models (already filtered for FreeOnly or AvailableOnly by caller)
    let mut live_sorted = live_models.to_vec();
    if is_openrouter && profile.free_only {
        live_sorted.sort_by(|a, b| openrouter_free_model_rank(a).cmp(&openrouter_free_model_rank(b)).then_with(|| a.cmp(b)));
    }
    for m in &live_sorted {
        push_unique(m, false);
    }

    // 4. Built-in curated fallback chains per provider (like Google Gemini auto-fallback!)
    if is_openrouter {
        let chain = if profile.free_only {
            OPENROUTER_FREE_FALLBACK_CHAIN
        } else {
            OPENROUTER_DEFAULT_FALLBACK_CHAIN
        };
        for &m in chain {
            push_unique(m, profile.free_only);
        }
    } else if is_groq {
        for &m in GROQ_FALLBACK_CHAIN {
            push_unique(m, profile.free_only);
        }
    } else if is_openai {
        for &m in OPENAI_FALLBACK_CHAIN {
            push_unique(m, false);
        }
    } else if is_deepseek {
        for &m in DEEPSEEK_FALLBACK_CHAIN {
            push_unique(m, false);
        }
    }
    drop(push_unique);

    if is_local && out.is_empty() {
        for &m in &["local-model", "llama3.1", "llama3.2", "qwen2.5"] {
            out.push(m.to_string());
        }
    } else if !is_openrouter && !is_groq && !is_openai && !is_deepseek && !is_local && !profile.free_only && out.is_empty() {
        out.push("gpt-4o-mini".to_string());
    }

    if out.is_empty() {
        if profile.free_only {
            return Err(anyhow!(
                "No free ($0 / :free) models available on this API while FREE ONLY mode is active."
            ));
        }
        return Err(anyhow!("No chat models available for this API."));
    }

    out.truncate(8);
    Ok(out)
}

/// Build the prioritized fallback model list for an Anthropic Claude profile.
pub fn build_anthropic_candidates(profile: &AiApiProfile) -> Result<Vec<String>> {
    if profile.free_only {
        return Err(anyhow!(
            "Anthropic Claude API is paid-only (no $0 free tier) — skipped because FREE ONLY mode is active."
        ));
    }
    let mut out: Vec<String> = Vec::new();
    let mut push_unique = |cand: &str| {
        let clean = cand.trim();
        if !clean.is_empty()
            && !is_non_chat_model_id(clean)
            && !out.iter().any(|x| x.eq_ignore_ascii_case(clean))
        {
            out.push(clean.to_string());
        }
    };
    push_unique(&profile.model);
    for m in &profile.cached_available_models {
        push_unique(m);
    }
    for &m in ANTHROPIC_FALLBACK_CHAIN {
        push_unique(m);
    }
    out.truncate(6);
    Ok(out)
}

/// Async helper that resolves OpenAI-compatible fallback models, live-fetching `/models`
/// automatically when no cached/preferred free or local models are present yet.
async fn resolve_openai_candidates(profile: &AiApiProfile, timeout_secs: u64) -> Result<Vec<String>> {
    let url_low = profile.effective_url().to_lowercase();
    let is_local = profile.is_local_endpoint();
    let pref_usable = !profile.model.trim().is_empty()
        && (!profile.free_only || is_model_allowed_in_free_mode(profile, &profile.model));
    let has_cached = if profile.free_only {
        !profile.cached_free_models.is_empty()
    } else {
        !profile.cached_available_models.is_empty()
    };

    // Live-discover models when:
    // - Local server (LM Studio / Ollama) with blank model so we auto-pick whatever is actually loaded
    // - OpenRouter / custom endpoint with blank/non-free model and no cached list yet
    let should_discover = !has_cached
        && (!pref_usable
            || (is_local && profile.model.trim().is_empty())
            || (url_low.contains("openrouter.ai") && profile.free_only));

    let live_models = if should_discover {
        let mode = if profile.free_only {
            ModelListMode::FreeOnly
        } else {
            ModelListMode::AvailableOnly
        };
        fetch_models_filtered(profile, mode, timeout_secs.clamp(5, 12))
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    build_openai_candidates_from_lists(profile, &live_models)
}

/// Live-test an AI API profile by sending a minimal generation probe (`max_tokens: 8`).
/// Respects `profile.free_only` and auto-fallback chains across ALL providers.
/// Catches invalid keys, 403 free-tier/billing blocks, 429 no-credits/quota errors, bad model IDs, and broken URLs.
pub async fn test_ai_api_profile(profile: &AiApiProfile, timeout_secs: u64) -> AiApiTestResult {
    let started = std::time::Instant::now();
    let client = match Client::builder()
        .timeout(Duration::from_secs(timeout_secs.clamp(10, 30)))
        .user_agent(concat!("CrackOrTrap/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return AiApiTestResult {
                ok: false,
                elapsed_ms: started.elapsed().as_millis() as u64,
                model_tested: profile.model.clone(),
                message: format!("HTTP client error: {e}"),
            };
        }
    };

    let base = profile.effective_url();
    let api_key = profile.api_key.trim();
    let free_tag = if profile.free_only { " [FREE ONLY]" } else { "" };

    match profile.provider {
        AiProvider::Gemini => {
            if api_key.is_empty() {
                return AiApiTestResult {
                    ok: false,
                    elapsed_ms: 0,
                    model_tested: String::new(),
                    message: "API key is empty.".into(),
                };
            }
            let candidates = AiAnalyst::gemini_candidates(profile);
            if candidates.is_empty() {
                return AiApiTestResult {
                    ok: false,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    model_tested: String::new(),
                    message: "No free Gemini models available.".into(),
                };
            }
            let mut last_err = String::new();
            let mut last_model = String::new();
            for (model, ver) in candidates.into_iter().take(4) {
                last_model = model.clone();
                let url = format!("{base}/{ver}/models/{model}:generateContent");
                let body = json!({
                    "contents": [{ "role": "user", "parts": [{ "text": "Reply with OK" }] }],
                    "generationConfig": { "temperature": 0.0, "maxOutputTokens": 32 }
                });
                match client
                    .post(&url)
                    .header("x-goog-api-key", api_key)
                    .json(&body)
                    .send()
                    .await
                {
                    Ok(resp) => {
                        let status = resp.status();
                        let txt = resp.text().await.unwrap_or_default();
                        if status.is_success() {
                            return AiApiTestResult {
                                ok: true,
                                elapsed_ms: started.elapsed().as_millis() as u64,
                                model_tested: model.clone(),
                                message: format!("Connected & working ({model}{free_tag})"),
                            };
                        }
                        let code = status.as_u16();
                        let clean = extract_api_error_message(&txt);
                        last_err = format!("HTTP {code}: {clean}");
                        if is_account_level_error(code, &clean) {
                            break;
                        }
                    }
                    Err(e) => {
                        last_err = format!("Connection error: {e}");
                        break;
                    }
                }
            }
            AiApiTestResult {
                ok: false,
                elapsed_ms: started.elapsed().as_millis() as u64,
                model_tested: last_model,
                message: last_err,
            }
        }
        AiProvider::OpenaiCompatible => {
            if api_key.is_empty() && !profile.is_local_endpoint() {
                return AiApiTestResult {
                    ok: false,
                    elapsed_ms: 0,
                    model_tested: profile.model.clone(),
                    message: "API key is empty (required for non-local endpoints).".into(),
                };
            }
            let candidates = match resolve_openai_candidates(profile, timeout_secs).await {
                Ok(c) => c,
                Err(e) => {
                    return AiApiTestResult {
                        ok: false,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        model_tested: profile.model.clone(),
                        message: format!("{e:#}"),
                    };
                }
            };
            let url = format!("{base}/chat/completions");
            let mut last_err = String::new();
            let mut last_model = String::new();
            for model in candidates.into_iter().take(6) {
                last_model = model.clone();
                let body = json!({
                    "model": model,
                    "temperature": 0.0,
                    "max_tokens": 32,
                    "messages": [{ "role": "user", "content": "Reply with OK" }]
                });
                let req = attach_openai_headers(client.post(&url).json(&body), &base, api_key);
                match req.send().await {
                    Ok(resp) => {
                        let status = resp.status();
                        let txt = resp.text().await.unwrap_or_default();
                        if status.is_success() {
                            return AiApiTestResult {
                                ok: true,
                                elapsed_ms: started.elapsed().as_millis() as u64,
                                model_tested: model.clone(),
                                message: format!("Connected & working ({model}{free_tag})"),
                            };
                        }
                        let code = status.as_u16();
                        let clean = extract_api_error_message(&txt);
                        last_err = format!("{model} -> HTTP {code}: {clean}");
                        if is_account_level_error(code, &clean) {
                            break;
                        }
                    }
                    Err(e) => {
                        last_err = format!("Connection failed: {e}");
                        break;
                    }
                }
            }
            AiApiTestResult {
                ok: false,
                elapsed_ms: started.elapsed().as_millis() as u64,
                model_tested: last_model,
                message: last_err,
            }
        }
        AiProvider::Anthropic => {
            if api_key.is_empty() {
                return AiApiTestResult {
                    ok: false,
                    elapsed_ms: 0,
                    model_tested: profile.model.clone(),
                    message: "Anthropic API key is empty.".into(),
                };
            }
            let candidates = match build_anthropic_candidates(profile) {
                Ok(c) => c,
                Err(e) => {
                    return AiApiTestResult {
                        ok: false,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        model_tested: profile.model.clone(),
                        message: format!("{e:#}"),
                    };
                }
            };
            let url = format!("{base}/messages");
            let mut last_err = String::new();
            let mut last_model = String::new();
            for model in candidates.into_iter().take(3) {
                last_model = model.clone();
                let body = json!({
                    "model": model,
                    "max_tokens": 32,
                    "temperature": 0.0,
                    "messages": [{ "role": "user", "content": "Reply with OK" }]
                });
                match client
                    .post(&url)
                    .header("x-api-key", api_key)
                    .header("anthropic-version", "2023-06-01")
                    .json(&body)
                    .send()
                    .await
                {
                    Ok(resp) => {
                        let status = resp.status();
                        let txt = resp.text().await.unwrap_or_default();
                        if status.is_success() {
                            return AiApiTestResult {
                                ok: true,
                                elapsed_ms: started.elapsed().as_millis() as u64,
                                model_tested: model.clone(),
                                message: format!("Connected & working ({model})"),
                            };
                        }
                        let code = status.as_u16();
                        let clean = extract_api_error_message(&txt);
                        last_err = format!("HTTP {code}: {clean}");
                        if is_account_level_error(code, &clean) {
                            break;
                        }
                    }
                    Err(e) => {
                        last_err = format!("Connection failed: {e}");
                        break;
                    }
                }
            }
            AiApiTestResult {
                ok: false,
                elapsed_ms: started.elapsed().as_millis() as u64,
                model_tested: last_model,
                message: last_err,
            }
        }
    }
}

pub struct AiAnalyst {
    client: Client,
    pub active_provider_label: String,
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
            active_provider_label: String::new(),
            active_model: String::new(),
            active_api_version: "v1beta".into(),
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

        let chain = cfg.ai.active_chain();
        if chain.is_empty() {
            return Err(anyhow!(
                "No AI APIs are enabled. Enable or add at least one AI API in [API & Scanners]."
            ));
        }

        let mut profile_errors: Vec<String> = Vec::new();
        let mut success_result: Option<(ThreatAnalysisResult, String)> = None;
        let total_profiles = chain.len();

        for (idx, profile) in chain.iter().enumerate() {
            let label = profile.display_label(idx);
            let has_next = idx + 1 < total_profiles;
            if !profile.has_credentials_or_local() {
                profile_errors.push(format!("{label}: API key is empty (skipped)"));
                continue;
            }

            let attempt = match profile.provider {
                AiProvider::Gemini => {
                    self.call_gemini_structured_profile(
                        profile,
                        &label,
                        has_next,
                        &user_prompt,
                        &mut status_cb,
                    )
                    .await
                }
                AiProvider::OpenaiCompatible => {
                    self.call_openai_structured_profile(
                        profile,
                        &label,
                        has_next,
                        &user_prompt,
                        &mut status_cb,
                    )
                    .await
                }
                AiProvider::Anthropic => {
                    self.call_anthropic_structured_profile(
                        profile,
                        &label,
                        has_next,
                        &user_prompt,
                        &mut status_cb,
                    )
                    .await
                }
            };

            match attempt {
                Ok((res, model)) => {
                    self.active_provider_label = label;
                    self.active_model = model.clone();
                    success_result = Some((res, model));
                    break;
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    profile_errors.push(format!("{label}: {msg}"));
                    if has_next {
                        let next_label = chain[idx + 1].display_label(idx + 1);
                        status_cb(&format!(
                            "{label} hit error/limit — switching to backup API '{next_label}'..."
                        ));
                    }
                }
            }
        }

        let (mut res, model) = match success_result {
            Some(pair) => pair,
            None => {
                if profile_errors.len() == 1 {
                    return Err(anyhow!("{}", profile_errors[0]));
                }
                return Err(anyhow!(
                    "All {} configured AI APIs failed:\n  • {}",
                    profile_errors.len(),
                    profile_errors.join("\n  • ")
                ));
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

    fn gemini_candidates(profile: &AiApiProfile) -> Vec<(String, String)> {
        let mut candidates: Vec<(String, String)> = Vec::new();
        let mut push_unique = |m: &str, ver: &str, enforce_free: bool| {
            let clean = m.trim();
            if clean.is_empty() || is_non_chat_model_id(clean) {
                return;
            }
            if enforce_free && !is_model_allowed_in_free_mode(profile, clean) {
                return;
            }
            if !candidates.iter().any(|(cm, _)| cm.eq_ignore_ascii_case(clean)) {
                candidates.push((clean.to_string(), ver.to_string()));
            }
        };

        let pref = profile.model.trim();
        if !pref.is_empty() {
            // v1beta supports system_instruction + responseSchema across Gemini 1.5/2.0/2.5/3.x
            push_unique(pref, "v1beta", profile.free_only);
        }
        let cached = if profile.free_only {
            &profile.cached_free_models
        } else if !profile.cached_available_models.is_empty() {
            &profile.cached_available_models
        } else {
            &profile.cached_free_models
        };
        for m in cached {
            push_unique(m, "v1beta", profile.free_only);
        }
        for &(m, v) in GEMINI_FALLBACK_CHAIN {
            push_unique(m, v, profile.free_only);
        }
        candidates.truncate(8);
        candidates
    }

    async fn call_gemini_structured_profile<F>(
        &mut self,
        profile: &AiApiProfile,
        label: &str,
        has_next_api: bool,
        user_prompt: &str,
        status_cb: &mut F,
    ) -> Result<(ThreatAnalysisResult, String)>
    where
        F: FnMut(&str),
    {
        let api_key = profile.api_key.trim();
        if api_key.is_empty() {
            return Err(anyhow!(
                "Google Gemini API key is empty. Configure it in [API & Scanners]."
            ));
        }
        let base = profile.effective_url();
        let candidates = Self::gemini_candidates(profile);

        let mut errors = Vec::new();
        for (idx, (model, api_ver)) in candidates.into_iter().enumerate() {
            let max_attempts = if idx == 0 && !has_next_api { 2 } else { 1 };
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
                    status_cb(&format!("Querying {label} ({model})..."));
                } else {
                    status_cb(&format!("Retrying {label} / {model} (attempt {attempt}/{max_attempts})..."));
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
                            let clean_msg = extract_api_error_message(&txt);

                            // Project/key/billing/free-tier errors affect EVERY model on this key — abort immediately!
                            if is_account_level_error(code, &clean_msg) {
                                return Err(anyhow!("HTTP {code}: {clean_msg}"));
                            }

                            if (code == 429 || code == 503) && attempt < max_attempts {
                                let wait_secs = attempt as u64 * 2;
                                status_cb(&format!(
                                    "{label} ({model}) returned HTTP {code}, retrying in {wait_secs}s..."
                                ));
                                tokio::time::sleep(Duration::from_secs(wait_secs)).await;
                                continue;
                            }
                            errors.push(format!("{model}: HTTP {code} — {clean_msg}"));
                            status_cb(&format!(
                                "{label} ({model}) returned HTTP {code}, trying next model..."
                            ));
                            break;
                        }
                    }
                    Err(e) => {
                        errors.push(format!("{model}: {e}"));
                        status_cb(&format!("{label} ({model}) connection error, trying fallback..."));
                        break;
                    }
                }
            }
        }

        Err(anyhow!(
            "All Gemini models failed ({})",
            errors.join(" | ")
        ))
    }

    async fn call_openai_structured_profile<F>(
        &mut self,
        profile: &AiApiProfile,
        label: &str,
        has_next_api: bool,
        user_prompt: &str,
        status_cb: &mut F,
    ) -> Result<(ThreatAnalysisResult, String)>
    where
        F: FnMut(&str),
    {
        let base = profile.effective_url();
        let candidates = resolve_openai_candidates(profile, 12).await?;
        let url = format!("{base}/chat/completions");
        let sys_prompt = system_instruction();
        let mut errors: Vec<String> = Vec::new();

        for (idx, model) in candidates.into_iter().enumerate() {
            let max_attempts = if idx == 0 && !has_next_api { 2 } else { 1 };
            let body = json!({
                "model": model,
                "temperature": 0.0,
                "response_format": { "type": "json_object" },
                "messages": [
                    { "role": "system", "content": sys_prompt },
                    { "role": "user", "content": user_prompt }
                ]
            });

            for attempt in 1..=max_attempts {
                if attempt == 1 {
                    status_cb(&format!("Querying {label} ({model})..."));
                } else {
                    status_cb(&format!("Retrying {label} ({model})..."));
                }

                let req = attach_openai_headers(self.client.post(&url).json(&body), &base, &profile.api_key);

                let resp = match req.send().await {
                    Ok(r) => r,
                    Err(e) => {
                        errors.push(format!("{model}: connection failed ({e})"));
                        status_cb(&format!("{label} ({model}) connection error, trying fallback..."));
                        break;
                    }
                };
                let status = resp.status();
                let text_body = resp.text().await.unwrap_or_default();

                if status.is_success() {
                    if let Ok(j) = serde_json::from_str::<Value>(&text_body) {
                        let content = j
                            .pointer("/choices/0/message/content")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        match extract_json_object(content) {
                            Ok(parsed) => {
                                self.active_model = model.clone();
                                return Ok((parsed, model));
                            }
                            Err(e) => {
                                errors.push(format!("{model}: {e}"));
                                status_cb(&format!("{label} ({model}) returned malformed JSON, trying fallback model..."));
                                break;
                            }
                        }
                    } else {
                        errors.push(format!("{model}: invalid API JSON response"));
                        break;
                    }
                }

                let code = status.as_u16();
                let clean_msg = extract_api_error_message(&text_body);
                let low_body = text_body.to_lowercase();

                // Retry without `response_format` and/or `system` role for OpenRouter free Gemma / older local servers
                if code == 400
                    && (low_body.contains("response_format")
                        || low_body.contains("developer instruction")
                        || (low_body.contains("system") && low_body.contains("not")))
                {
                    let combined_messages = if low_body.contains("developer instruction")
                        || (low_body.contains("system") && low_body.contains("not"))
                    {
                        json!([
                            { "role": "user", "content": format!("{sys_prompt}\n\n{user_prompt}") }
                        ])
                    } else {
                        json!([
                            { "role": "system", "content": sys_prompt },
                            { "role": "user", "content": user_prompt }
                        ])
                    };
                    let fallback_body = json!({
                        "model": model,
                        "temperature": 0.0,
                        "messages": combined_messages
                    });
                    let r2 = attach_openai_headers(
                        self.client.post(&url).json(&fallback_body),
                        &base,
                        &profile.api_key,
                    );
                    if let Ok(resp2) = r2.send().await {
                        if resp2.status().is_success() {
                            if let Ok(j2) = resp2.json::<Value>().await {
                                let content = j2
                                    .pointer("/choices/0/message/content")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                if let Ok(parsed) = extract_json_object(content) {
                                    self.active_model = model.clone();
                                    return Ok((parsed, model));
                                }
                            }
                        }
                    }
                }

                // Account-level errors (401/403, no credits, billing) affect EVERY model on this API — abort immediately!
                if is_account_level_error(code, &clean_msg) {
                    return Err(anyhow!("HTTP {code}: {clean_msg}"));
                }

                let kind = classify_http_error(code, &clean_msg);
                if matches!(kind, ApiErrorKind::QuotaOrRateLimit | ApiErrorKind::TransientServer)
                    && attempt < max_attempts
                {
                    status_cb(&format!("{label} ({model}) returned HTTP {code}, retrying in 2s..."));
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }

                errors.push(format!("{model}: HTTP {code} — {clean_msg}"));
                status_cb(&format!(
                    "{label} ({model}) returned HTTP {code}, trying next model..."
                ));
                break;
            }
        }

        if errors.len() == 1 {
            Err(anyhow!("{}", errors[0]))
        } else {
            Err(anyhow!(
                "All {} fallback models failed ({})",
                errors.len(),
                errors.join(" | ")
            ))
        }
    }

    async fn call_anthropic_structured_profile<F>(
        &mut self,
        profile: &AiApiProfile,
        label: &str,
        has_next_api: bool,
        user_prompt: &str,
        status_cb: &mut F,
    ) -> Result<(ThreatAnalysisResult, String)>
    where
        F: FnMut(&str),
    {
        let api_key = profile.api_key.trim();
        if api_key.is_empty() {
            return Err(anyhow!("Anthropic API key is empty. Configure it in [API & Scanners]."));
        }
        let base = profile.effective_url();
        let candidates = build_anthropic_candidates(profile)?;
        let url = format!("{base}/messages");
        let sys_prompt = system_instruction();
        let mut errors: Vec<String> = Vec::new();

        for (idx, model) in candidates.into_iter().enumerate() {
            let max_attempts = if idx == 0 && !has_next_api { 2 } else { 1 };
            let body = json!({
                "model": model,
                "max_tokens": 4096,
                "temperature": 0.0,
                "system": sys_prompt,
                "messages": [
                    { "role": "user", "content": user_prompt }
                ]
            });

            for attempt in 1..=max_attempts {
                status_cb(&format!("Querying {label} ({model})..."));
                let resp = match self
                    .client
                    .post(&url)
                    .header("x-api-key", api_key)
                    .header("anthropic-version", "2023-06-01")
                    .json(&body)
                    .send()
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        errors.push(format!("{model}: connection failed ({e})"));
                        break;
                    }
                };

                if resp.status().is_success() {
                    let j: Value = resp.json().await?;
                    let content = j
                        .pointer("/content/0/text")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    match extract_json_object(content) {
                        Ok(parsed) => {
                            self.active_model = model.clone();
                            return Ok((parsed, model));
                        }
                        Err(e) => {
                            errors.push(format!("{model}: {e}"));
                            break;
                        }
                    }
                }

                let code = resp.status().as_u16();
                let txt = resp.text().await.unwrap_or_default();
                let clean_msg = extract_api_error_message(&txt);
                if is_account_level_error(code, &clean_msg) {
                    return Err(anyhow!("HTTP {code}: {clean_msg}"));
                }
                let kind = classify_http_error(code, &clean_msg);
                if matches!(kind, ApiErrorKind::QuotaOrRateLimit | ApiErrorKind::TransientServer)
                    && attempt < max_attempts
                {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
                errors.push(format!("{model}: HTTP {code} — {clean_msg}"));
                status_cb(&format!(
                    "{label} ({model}) returned HTTP {code}, trying next Claude model..."
                ));
                break;
            }
        }

        if errors.len() == 1 {
            Err(anyhow!("{}", errors[0]))
        } else {
            Err(anyhow!("All Claude models failed ({})", errors.join(" | ")))
        }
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
            ctx = truncate_utf8(&ctx, 85_000);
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

        let chain = cfg.ai.active_chain();
        if chain.is_empty() {
            return Err(anyhow!("No AI APIs are enabled. Configure at least one AI API in [API & Scanners]."));
        }

        let mut profile_errors: Vec<String> = Vec::new();
        for (idx, profile) in chain.iter().enumerate() {
            let label = profile.display_label(idx);
            if !profile.has_credentials_or_local() {
                profile_errors.push(format!("{label}: API key is empty (skipped)"));
                continue;
            }

            let res = match profile.provider {
                AiProvider::Gemini => {
                    self.followup_gemini_profile(profile, followup_system, &prompt)
                        .await
                }
                AiProvider::OpenaiCompatible => {
                    self.followup_openai_profile(profile, followup_system, &prompt)
                        .await
                }
                AiProvider::Anthropic => {
                    self.followup_anthropic_profile(profile, followup_system, &prompt)
                        .await
                }
            };

            match res {
                Ok((reply, model)) => {
                    self.active_provider_label = label;
                    self.active_model = model;
                    return Ok(reply);
                }
                Err(e) => {
                    profile_errors.push(format!("{label}: {e:#}"));
                }
            }
        }

        if profile_errors.len() == 1 {
            Err(anyhow!("{}", profile_errors[0]))
        } else {
            Err(anyhow!(
                "All {} configured AI APIs failed:\n  • {}",
                profile_errors.len(),
                profile_errors.join("\n  • ")
            ))
        }
    }

    async fn followup_gemini_profile(
        &mut self,
        profile: &AiApiProfile,
        followup_system: &str,
        prompt: &str,
    ) -> Result<(String, String)> {
        let base = profile.effective_url();
        let api_key = profile.api_key.trim();
        let tries = Self::gemini_candidates(profile);
        let mut last_err = String::new();

        for (model, ver) in tries {
            let url = format!("{base}/{ver}/models/{model}:generateContent");
            let body = json!({
                "system_instruction": { "parts": [{ "text": followup_system }] },
                "contents": [{ "role": "user", "parts": [{ "text": prompt }] }],
                "generationConfig": { "temperature": 0.2 }
            });
            match self
                .client
                .post(&url)
                .header("x-goog-api-key", api_key)
                .json(&body)
                .send()
                .await
            {
                Ok(resp) => {
                    if resp.status().is_success() {
                        let j: Value = resp.json().await?;
                        if let Some(t) = j
                            .pointer("/candidates/0/content/parts/0/text")
                            .and_then(|v| v.as_str())
                        {
                            self.active_api_version = ver;
                            return Ok((t.trim().to_string(), model));
                        }
                        last_err = format!("{model}: empty response");
                    } else {
                        let code = resp.status().as_u16();
                        let txt = resp.text().await.unwrap_or_default();
                        let clean_msg = extract_api_error_message(&txt);
                        if is_account_level_error(code, &clean_msg) {
                            return Err(anyhow!("HTTP {code}: {clean_msg}"));
                        }
                        last_err = format!("{model}: HTTP {code} — {clean_msg}");
                    }
                }
                Err(e) => {
                    last_err = format!("{model}: {e}");
                }
            }
        }
        Err(anyhow!("Gemini follow-up failed: {last_err}"))
    }

    async fn followup_openai_profile(
        &mut self,
        profile: &AiApiProfile,
        followup_system: &str,
        prompt: &str,
    ) -> Result<(String, String)> {
        let base = profile.effective_url();
        let candidates = resolve_openai_candidates(profile, 12).await?;
        let url = format!("{base}/chat/completions");
        let mut last_err = String::new();

        for model in candidates {
            let body = json!({
                "model": model,
                "temperature": 0.2,
                "messages": [
                    { "role": "system", "content": followup_system },
                    { "role": "user", "content": prompt }
                ]
            });
            let req = attach_openai_headers(self.client.post(&url).json(&body), &base, &profile.api_key);
            match req.send().await {
                Ok(resp) => {
                    if resp.status().is_success() {
                        if let Ok(j) = resp.json::<Value>().await {
                            let text = j
                                .pointer("/choices/0/message/content")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .trim()
                                .to_string();
                            if !text.is_empty() {
                                return Ok((text, model));
                            }
                        }
                        last_err = format!("{model}: empty response");
                    } else {
                        let code = resp.status().as_u16();
                        let txt = resp.text().await.unwrap_or_default();
                        let clean_msg = extract_api_error_message(&txt);
                        let low = txt.to_lowercase();
                        if code == 400
                            && (low.contains("developer instruction")
                                || (low.contains("system") && low.contains("not")))
                        {
                            let fb = json!({
                                "model": model,
                                "temperature": 0.2,
                                "messages": [{ "role": "user", "content": format!("{followup_system}\n\n{prompt}") }]
                            });
                            let r2 = attach_openai_headers(
                                self.client.post(&url).json(&fb),
                                &base,
                                &profile.api_key,
                            );
                            if let Ok(resp2) = r2.send().await {
                                if resp2.status().is_success() {
                                    if let Ok(j2) = resp2.json::<Value>().await {
                                        let text = j2
                                            .pointer("/choices/0/message/content")
                                            .and_then(|v| v.as_str())
                                            .unwrap_or("")
                                            .trim()
                                            .to_string();
                                        if !text.is_empty() {
                                            return Ok((text, model));
                                        }
                                    }
                                }
                            }
                        }
                        if is_account_level_error(code, &clean_msg) {
                            return Err(anyhow!("HTTP {code}: {clean_msg}"));
                        }
                        last_err = format!("{model}: HTTP {code} — {clean_msg}");
                    }
                }
                Err(e) => {
                    last_err = format!("{model}: {e}");
                }
            }
        }
        Err(anyhow!("OpenAI-compatible follow-up failed: {last_err}"))
    }

    async fn followup_anthropic_profile(
        &mut self,
        profile: &AiApiProfile,
        followup_system: &str,
        prompt: &str,
    ) -> Result<(String, String)> {
        let base = profile.effective_url();
        let candidates = build_anthropic_candidates(profile)?;
        let url = format!("{base}/messages");
        let mut last_err = String::new();

        for model in candidates {
            let body = json!({
                "model": model,
                "max_tokens": 1500,
                "temperature": 0.2,
                "system": followup_system,
                "messages": [{ "role": "user", "content": prompt }]
            });
            match self
                .client
                .post(&url)
                .header("x-api-key", profile.api_key.trim())
                .header("anthropic-version", "2023-06-01")
                .json(&body)
                .send()
                .await
            {
                Ok(resp) => {
                    if resp.status().is_success() {
                        let j: Value = resp.json().await?;
                        let text = j
                            .pointer("/content/0/text")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        if !text.is_empty() {
                            return Ok((text, model));
                        }
                        last_err = format!("{model}: empty response");
                    } else {
                        let code = resp.status().as_u16();
                        let txt = resp.text().await.unwrap_or_default();
                        let clean_msg = extract_api_error_message(&txt);
                        if is_account_level_error(code, &clean_msg) {
                            return Err(anyhow!("HTTP {code}: {clean_msg}"));
                        }
                        last_err = format!("{model}: HTTP {code} — {clean_msg}");
                    }
                }
                Err(e) => {
                    last_err = format!("{model}: {e}");
                }
            }
        }
        Err(anyhow!("Anthropic follow-up failed: {last_err}"))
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

        let chain = cfg.ai.active_chain();
        if chain.is_empty() {
            return Err(anyhow!("No AI APIs are enabled. Configure at least one AI API in [API & Scanners]."));
        }

        let mut profile_errors: Vec<String> = Vec::new();
        let mut parsed_opt: Option<ScannerAiSummary> = None;

        for (idx, profile) in chain.iter().enumerate() {
            let label = profile.display_label(idx);
            if !profile.has_credentials_or_local() {
                profile_errors.push(format!("{label}: API key is empty (skipped)"));
                continue;
            }
            let res = match profile.provider {
                AiProvider::Gemini => {
                    self.single_scanner_gemini_profile(profile, sys, &user_prompt)
                        .await
                }
                AiProvider::OpenaiCompatible => {
                    self.single_scanner_openai_profile(profile, sys, &user_prompt)
                        .await
                }
                AiProvider::Anthropic => {
                    self.single_scanner_anthropic_profile(profile, sys, &user_prompt)
                        .await
                }
            };
            match res {
                Ok((summary, model)) => {
                    self.active_provider_label = label;
                    self.active_model = model;
                    parsed_opt = Some(summary);
                    break;
                }
                Err(e) => {
                    profile_errors.push(format!("{label}: {e:#}"));
                }
            }
        }

        let mut parsed = match parsed_opt {
            Some(p) => p,
            None => {
                if profile_errors.len() == 1 {
                    return Err(anyhow!("{}", profile_errors[0]));
                }
                return Err(anyhow!(
                    "All {} AI APIs failed: {}",
                    profile_errors.len(),
                    profile_errors.join(" | ")
                ));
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

    async fn single_scanner_gemini_profile(
        &mut self,
        profile: &AiApiProfile,
        sys: &str,
        user_prompt: &str,
    ) -> Result<(ScannerAiSummary, String)> {
        let api_key = profile.api_key.trim();
        let base = profile.effective_url();
        let candidates = Self::gemini_candidates(profile);
        let mut last_err = String::new();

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
            match self
                .client
                .post(&url)
                .header("x-goog-api-key", api_key)
                .json(&body)
                .send()
                .await
            {
                Ok(resp) => {
                    if resp.status().is_success() {
                        if let Ok(j) = resp.json::<Value>().await {
                            let txt = j
                                .pointer("/candidates/0/content/parts/0/text")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            if let Ok(s) = extract_scanner_summary_json(txt) {
                                self.active_api_version = api_ver;
                                return Ok((s, model));
                            }
                        }
                        last_err = format!("{model}: invalid JSON");
                    } else {
                        let code = resp.status().as_u16();
                        let txt = resp.text().await.unwrap_or_default();
                        let clean_msg = extract_api_error_message(&txt);
                        if is_account_level_error(code, &clean_msg) {
                            return Err(anyhow!("HTTP {code}: {clean_msg}"));
                        }
                        last_err = format!("{model}: HTTP {code} — {clean_msg}");
                    }
                }
                Err(e) => {
                    last_err = format!("{model}: {e}");
                }
            }
        }
        Err(anyhow!("Gemini single-scanner failed: {last_err}"))
    }

    async fn single_scanner_openai_profile(
        &mut self,
        profile: &AiApiProfile,
        sys: &str,
        user_prompt: &str,
    ) -> Result<(ScannerAiSummary, String)> {
        let base = profile.effective_url();
        let candidates = resolve_openai_candidates(profile, 12).await?;
        let url = format!("{base}/chat/completions");
        let mut last_err = String::new();

        for model in candidates {
            let body = json!({
                "model": model,
                "temperature": 0.0,
                "response_format": { "type": "json_object" },
                "messages": [
                    { "role": "system", "content": sys },
                    { "role": "user", "content": user_prompt }
                ]
            });
            let req = attach_openai_headers(self.client.post(&url).json(&body), &base, &profile.api_key);
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    last_err = format!("{model}: {e}");
                    continue;
                }
            };
            let status = resp.status();
            let text_body = resp.text().await.unwrap_or_default();
            if status.is_success() {
                if let Ok(j) = serde_json::from_str::<Value>(&text_body) {
                    let content = j
                        .pointer("/choices/0/message/content")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if let Ok(s) = extract_scanner_summary_json(content) {
                        return Ok((s, model));
                    }
                }
                last_err = format!("{model}: invalid JSON");
                continue;
            }

            let code = status.as_u16();
            let clean_msg = extract_api_error_message(&text_body);
            let low = text_body.to_lowercase();
            if code == 400
                && (low.contains("response_format")
                    || low.contains("developer instruction")
                    || (low.contains("system") && low.contains("not")))
            {
                let msgs = if low.contains("developer instruction")
                    || (low.contains("system") && low.contains("not"))
                {
                    json!([{ "role": "user", "content": format!("{sys}\n\n{user_prompt}") }])
                } else {
                    json!([
                        { "role": "system", "content": sys },
                        { "role": "user", "content": user_prompt }
                    ])
                };
                let fb = json!({ "model": model, "temperature": 0.0, "messages": msgs });
                let r2 = attach_openai_headers(
                    self.client.post(&url).json(&fb),
                    &base,
                    &profile.api_key,
                );
                if let Ok(resp2) = r2.send().await {
                    if resp2.status().is_success() {
                        if let Ok(j2) = resp2.json::<Value>().await {
                            let content = j2
                                .pointer("/choices/0/message/content")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            if let Ok(s) = extract_scanner_summary_json(content) {
                                return Ok((s, model));
                            }
                        }
                    }
                }
            }
            if is_account_level_error(code, &clean_msg) {
                return Err(anyhow!("HTTP {code}: {clean_msg}"));
            }
            last_err = format!("{model}: HTTP {code} — {clean_msg}");
        }
        Err(anyhow!("OpenAI-compatible single-scanner failed: {last_err}"))
    }

    async fn single_scanner_anthropic_profile(
        &mut self,
        profile: &AiApiProfile,
        sys: &str,
        user_prompt: &str,
    ) -> Result<(ScannerAiSummary, String)> {
        let api_key = profile.api_key.trim();
        let base = profile.effective_url();
        let candidates = build_anthropic_candidates(profile)?;
        let url = format!("{base}/messages");
        let mut last_err = String::new();

        for model in candidates {
            let body = json!({
                "model": model,
                "max_tokens": 700,
                "temperature": 0.0,
                "system": sys,
                "messages": [{ "role": "user", "content": user_prompt }]
            });
            match self
                .client
                .post(&url)
                .header("x-api-key", api_key)
                .header("anthropic-version", "2023-06-01")
                .json(&body)
                .send()
                .await
            {
                Ok(resp) => {
                    if resp.status().is_success() {
                        if let Ok(j) = resp.json::<Value>().await {
                            let content = j
                                .pointer("/content/0/text")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            if let Ok(s) = extract_scanner_summary_json(content) {
                                return Ok((s, model));
                            }
                        }
                        last_err = format!("{model}: invalid JSON");
                    } else {
                        let code = resp.status().as_u16();
                        let txt = resp.text().await.unwrap_or_default();
                        let clean_msg = extract_api_error_message(&txt);
                        if is_account_level_error(code, &clean_msg) {
                            return Err(anyhow!("HTTP {code}: {clean_msg}"));
                        }
                        last_err = format!("{model}: HTTP {code} — {clean_msg}");
                    }
                }
                Err(e) => {
                    last_err = format!("{model}: {e}");
                }
            }
        }
        Err(anyhow!("Anthropic single-scanner failed: {last_err}"))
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

    #[test]
    fn extract_api_error_message_formats_json_errors_cleanly_without_cutting_mid_json() {
        let gemini_403 = r#"{
  "error": {
    "code": 403,
    "message": "The Gemini API free tier is not available for this project. To use the Gemini API, enable billing.",
    "status": "PERMISSION_DENIED"
  }
}"#;
        let msg1 = extract_api_error_message(gemini_403);
        assert!(msg1.contains("The Gemini API free tier is not available for this project."));
        assert!(msg1.contains("enable billing."));
        assert!(!msg1.contains('{'));
        assert!(is_account_level_error(403, &msg1));

        let openai_429 = r#"{
  "error": {
    "message": "You have no credits remaining. Add credits to continue using the API at https://platform.openai.com/settings/organization/billing/.",
    "type": "insufficient_quota",
    "param": null,
    "code": "insufficient_quota"
  }
}"#;
        let msg2 = extract_api_error_message(openai_429);
        assert!(msg2.contains("You have no credits remaining."));
        assert!(msg2.contains("insufficient_quota"));
        assert!(!msg2.contains('{'));
        assert!(is_account_level_error(429, &msg2));
        assert_eq!(classify_http_error(429, &msg2), ApiErrorKind::QuotaOrRateLimit);
    }

    #[test]
    fn parse_models_response_handles_gemini_openai_anthropic_and_ollama() {
        let gemini_json = json!({
            "models": [
                { "name": "models/embedding-001", "supportedGenerationMethods": ["embedContent"] },
                { "name": "models/gemini-2.0-flash", "supportedGenerationMethods": ["generateContent"] },
                { "name": "models/gemini-3-flash-preview", "supportedGenerationMethods": ["generateContent"] },
                { "name": "models/gemini-2.5-flash", "supportedGenerationMethods": ["generateContent"] }
            ]
        });
        let g = parse_models_response(&AiProvider::Gemini, &gemini_json);
        assert_eq!(
            g,
            vec![
                "gemini-3-flash-preview",
                "gemini-2.5-flash",
                "gemini-2.0-flash"
            ]
        );

        let openai_json = json!({
            "data": [
                { "id": "gpt-4o-mini" },
                { "id": "gpt-4.1" },
                { "id": "gpt-4o-mini" }
            ]
        });
        let o = parse_models_response(&AiProvider::OpenaiCompatible, &openai_json);
        assert_eq!(o, vec!["gpt-4.1", "gpt-4o-mini"]);

        let ollama_json = json!({
            "models": [
                { "name": "llama3.1:latest" },
                { "name": "qwen2.5:14b" }
            ]
        });
        let ol = parse_models_response(&AiProvider::OpenaiCompatible, &ollama_json);
        assert_eq!(ol, vec!["llama3.1:latest", "qwen2.5:14b"]);

        let anthropic_json = json!({
            "data": [
                { "id": "claude-sonnet-4-20250514" },
                { "id": "claude-3-5-haiku-latest" }
            ]
        });
        let a = parse_models_response(&AiProvider::Anthropic, &anthropic_json);
        assert_eq!(a, vec!["claude-3-5-haiku-latest", "claude-sonnet-4-20250514"]);
    }

    #[tokio::test]
    async fn multi_api_failover_continues_to_next_api_on_403_and_429_and_loads_models() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        async fn spawn_mock(status_line: &'static str, body: String) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                for _ in 0..4 {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let b = body.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let _ = stream.read(&mut buf).await;
                        let resp = format!(
                            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            b.len(),
                            b
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
            });
            format!("http://{}", addr)
        }

        // Mock #1: Gemini returning 403 free tier unavailable
        let url_gemini_403 = spawn_mock(
            "403 Forbidden",
            json!({
                "error": {
                    "code": 403,
                    "message": "The Gemini API free tier is not available for this project.",
                    "status": "PERMISSION_DENIED"
                }
            })
            .to_string(),
        )
        .await;

        // Mock #2: OpenAI returning 429 insufficient_quota
        let url_openai_429 = spawn_mock(
            "429 Too Many Requests",
            json!({
                "error": {
                    "message": "You have no credits remaining.",
                    "type": "insufficient_quota",
                    "code": "insufficient_quota"
                }
            })
            .to_string(),
        )
        .await;

        // Mock #3: Working backup OpenAI-compatible server for follow-up + models
        let url_backup_chat = spawn_mock(
            "200 OK",
            json!({
                "choices": [{
                    "message": { "content": "Backup API answered cleanly." }
                }]
            })
            .to_string(),
        )
        .await;

        let url_backup_models = spawn_mock(
            "200 OK",
            json!({
                "data": [
                    { "id": "llama-3.3-70b-versatile" },
                    { "id": "mixtral-8x7b" }
                ]
            })
            .to_string(),
        )
        .await;

        let mut cfg = AppConfig::default();
        cfg.ai.profiles = vec![
            AiApiProfile::new("Gemini Primary", AiProvider::Gemini, "fake-gem-key", url_gemini_403, ""),
            AiApiProfile::new("OpenAI Secondary", AiProvider::OpenaiCompatible, "fake-oai-key", format!("{url_openai_429}/v1"), "gpt-4o-mini"),
            AiApiProfile::new("Groq Backup", AiProvider::OpenaiCompatible, "fake-groq-key", format!("{url_backup_chat}/v1"), "llama-3.3-70b-versatile"),
        ];

        let mut analyst = AiAnalyst::new(10).unwrap();
        let dummy_analysis = ThreatAnalysisResult {
            verdict: "CLEAN".into(),
            risk_score: 0,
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
            scanner_summaries: vec![],
        };

        let reply = analyst
            .ask_followup(&cfg, "Is this safe?", &json!({}), &dummy_analysis, &[])
            .await
            .expect("failover across 403 -> 429 -> 200 should succeed");
        assert_eq!(reply, "Backup API answered cleanly.");
        assert_eq!(analyst.active_provider_label, "Groq Backup");
        assert_eq!(analyst.active_model, "llama-3.3-70b-versatile");

        // Also test live model loading against mock server
        let models_prof = AiApiProfile::new(
            "Groq",
            AiProvider::OpenaiCompatible,
            "fake-groq-key",
            format!("{url_backup_models}/v1"),
            "",
        );
        let models = fetch_available_models(&models_prof, 10)
            .await
            .expect("fetch_available_models should succeed");
        assert_eq!(models, vec!["llama-3.3-70b-versatile", "mixtral-8x7b"]);

        // Test live AI API tester against working (200) and failing (429 / 403) mocks
        let ok_res = test_ai_api_profile(&cfg.ai.profiles[2], 10).await;
        assert!(ok_res.ok, "working mock should pass test: {}", ok_res.message);
        assert_eq!(ok_res.model_tested, "llama-3.3-70b-versatile");

        let quota_res = test_ai_api_profile(&cfg.ai.profiles[1], 10).await;
        assert!(!quota_res.ok);
        assert!(quota_res.message.contains("429"));
        assert!(quota_res.message.contains("no credits"));

        let gem_res = test_ai_api_profile(&cfg.ai.profiles[0], 10).await;
        assert!(!gem_res.ok);
        assert!(gem_res.message.contains("403"));
        assert!(gem_res.message.contains("free tier"));
    }

    #[test]
    fn model_list_filtering_separates_available_chat_and_free_only_models() {
        // OpenRouter payload: mixes paid, :free, $0 pricing, inactive, and embedding models
        let openrouter_json = json!({
            "data": [
                { "id": "openai/gpt-4o", "pricing": { "prompt": "0.0000025", "completion": "0.00001" } },
                { "id": "meta-llama/llama-3.3-70b-instruct:free", "pricing": { "prompt": "0", "completion": "0" } },
                { "id": "google/gemma-3-27b-it", "pricing": { "prompt": "0", "completion": "0" } },
                { "id": "openai/text-embedding-3-large", "pricing": { "prompt": "0", "completion": "0" } },
                { "id": "deprecated/old-model:free", "active": false, "pricing": { "prompt": "0", "completion": "0" } }
            ]
        });
        let avail = parse_models_response_filtered(
            &AiProvider::OpenaiCompatible,
            "https://openrouter.ai/api/v1",
            false,
            &openrouter_json,
            ModelListMode::AvailableOnly,
        );
        assert_eq!(
            avail,
            vec![
                "google/gemma-3-27b-it",
                "meta-llama/llama-3.3-70b-instruct:free",
                "openai/gpt-4o",
            ]
        );
        let free = parse_models_response_filtered(
            &AiProvider::OpenaiCompatible,
            "https://openrouter.ai/api/v1",
            false,
            &openrouter_json,
            ModelListMode::FreeOnly,
        );
        assert_eq!(
            free,
            vec![
                "google/gemma-3-27b-it",
                "meta-llama/llama-3.3-70b-instruct:free",
            ]
        );

        // Gemini payload: FreeOnly keeps flash/lite/gemma, excludes pro/imagen/embedding
        let gemini_json = json!({
            "models": [
                { "name": "models/gemini-2.5-pro", "supportedGenerationMethods": ["generateContent"] },
                { "name": "models/gemini-2.5-flash", "supportedGenerationMethods": ["generateContent"] },
                { "name": "models/gemini-2.5-flash-lite", "supportedGenerationMethods": ["generateContent"] },
                { "name": "models/gemma-3-27b-it", "supportedGenerationMethods": ["generateContent"] },
                { "name": "models/imagen-3.0-generate", "supportedGenerationMethods": ["generateContent"] }
            ]
        });
        let gem_avail = parse_models_response_filtered(
            &AiProvider::Gemini,
            "https://generativelanguage.googleapis.com",
            false,
            &gemini_json,
            ModelListMode::AvailableOnly,
        );
        assert!(gem_avail.contains(&"gemini-2.5-pro".to_string()));
        assert!(!gem_avail.iter().any(|m| m.contains("imagen")));

        let gem_free = parse_models_response_filtered(
            &AiProvider::Gemini,
            "https://generativelanguage.googleapis.com",
            false,
            &gemini_json,
            ModelListMode::FreeOnly,
        );
        assert!(!gem_free.contains(&"gemini-2.5-pro".to_string()));
        assert!(gem_free.contains(&"gemini-2.5-flash".to_string()));
        assert!(gem_free.contains(&"gemini-2.5-flash-lite".to_string()));
        assert!(gem_free.contains(&"gemma-3-27b-it".to_string()));
    }

    #[tokio::test]
    async fn all_apis_support_model_fallback_and_strict_free_only_enforcement() {
        // 1. OpenRouter with free_only = true MUST strip paid model and fall back to free models only
        let mut or_free = AiApiProfile::new(
            "OpenRouter",
            AiProvider::OpenaiCompatible,
            "or-key",
            "https://openrouter.ai/api/v1",
            "openai/gpt-4o", // paid model left over by user
        );
        or_free.free_only = true;
        or_free.cached_free_models = vec!["google/gemma-4-26b-a4b-it:free".into()];
        let or_cands = build_openai_candidates_from_lists(&or_free, &[]).unwrap();
        assert!(!or_cands.iter().any(|m| m == "openai/gpt-4o"), "paid model must never run in free_only mode");
        assert_eq!(or_cands[0], "openrouter/free", "OpenRouter free auto-fallback should route through openrouter/free first");
        assert_eq!(or_cands[1], "google/gemma-4-26b-a4b-it:free");
        assert!(or_cands.len() >= 2, "OpenRouter should have multi-model fallback chain");

        // Verify OpenRouter metadata.raw error extraction reveals the real upstream reason
        let or_err = json!({
            "error": {
                "message": "Provider returned error",
                "code": 400,
                "metadata": {
                    "raw": "{\"error\":{\"message\":\"max_tokens must be >= 16\"}}",
                    "provider_name": "Venice"
                }
            }
        })
        .to_string();
        let pretty_or_err = extract_api_error_message(&or_err);
        assert!(pretty_or_err.contains("Venice"));
        assert!(pretty_or_err.contains("max_tokens must be >= 16"));

        // 2. Gemini with free_only = true MUST exclude gemini-2.5-pro
        let mut gem_free = AiApiProfile::new(
            "Gemini",
            AiProvider::Gemini,
            "gem-key",
            "",
            "gemini-2.5-pro",
        );
        gem_free.free_only = true;
        let gem_cands = AiAnalyst::gemini_candidates(&gem_free);
        assert!(!gem_cands.iter().any(|(m, _)| m.contains("pro")));
        assert!(gem_cands.len() >= 4);

        // 3. OpenAI, DeepSeek, Anthropic have multi-model fallbacks normally, and cleanly refuse when free_only = true
        let oai_normal = AiApiProfile::new("OpenAI", AiProvider::OpenaiCompatible, "k", "https://api.openai.com/v1", "");
        let oai_cands = build_openai_candidates_from_lists(&oai_normal, &[]).unwrap();
        assert!(oai_cands.len() >= 3);
        let mut oai_free = oai_normal.clone();
        oai_free.free_only = true;
        assert!(build_openai_candidates_from_lists(&oai_free, &[]).is_err());

        let claude_normal = AiApiProfile::new("Claude", AiProvider::Anthropic, "k", "", "");
        assert!(build_anthropic_candidates(&claude_normal).unwrap().len() >= 3);
        let mut claude_free = claude_normal.clone();
        claude_free.free_only = true;
        assert!(build_anthropic_candidates(&claude_free).is_err());

        // 4. Live mock test: OpenAI-compatible API hits HTTP 429 on model #1 and falls back to model #2 on SAME API
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for _ in 0..4 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = vec![0u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let (status, body) = if req.contains("\"model\":\"model-a:free\"") {
                        (
                            "429 Too Many Requests",
                            json!({ "error": { "message": "model-a:free is temporarily rate-limited" } }).to_string(),
                        )
                    } else {
                        (
                            "200 OK",
                            json!({ "choices": [{ "message": { "content": "Fallback model-b:free succeeded!" } }] }).to_string(),
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                }
            }
        });

        let mut cfg = AppConfig::default();
        let mut p = AiApiProfile::new(
            "Mock OpenRouter",
            AiProvider::OpenaiCompatible,
            "k",
            format!("http://127.0.0.1:{port}/v1"),
            "",
        );
        p.free_only = true;
        p.cached_free_models = vec!["model-a:free".into(), "model-b:free".into()];
        cfg.ai.profiles = vec![p];

        let mut analyst = AiAnalyst::new(10).unwrap();
        let dummy = ThreatAnalysisResult {
            verdict: "CLEAN".into(),
            risk_score: 0,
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
            scanner_summaries: vec![],
        };
        let reply = analyst
            .ask_followup(&cfg, "Check fallback", &json!({}), &dummy, &[])
            .await
            .expect("should auto-fallback from model-a:free to model-b:free");
        assert_eq!(reply, "Fallback model-b:free succeeded!");
        assert_eq!(analyst.active_model, "model-b:free");
    }
}
