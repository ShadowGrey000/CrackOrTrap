//! Multi-provider AI Threat & Crack-vs-Non-Crack Analyst (Google Gemini, OpenAI-Compatible, Anthropic Claude).

use crate::config::{AiApiProfile, AiProvider, AppConfig, ScannerProvider};
use crate::prompt_data::{comment_manipulation_hits, fence, fit_json, fit_telemetry, guarded_system, quoted_name};
use crate::rule_verdict;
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
        // Exact id wins, so a loosely named neighbour can never shadow the right summary.
        self.scanner_summaries
            .iter()
            .find(|s| s.scanner_id.trim().to_lowercase().replace(['-', ' '], "_") == id)
            .or_else(|| {
                self.scanner_summaries.iter().find(|s| {
                    let sid = s.scanner_id.trim().to_lowercase();
                    let sname = s.scanner_name.trim().to_lowercase();
                    sid == short
                        || sname == short
                        || sname == disp
                        || (sname.len() >= 3 && (sname.contains(&short) || short.contains(&sname)))
                })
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

/// Built-in fallback models, best first. Reviewed December 2026 against each provider's model list.
const GEMINI_FALLBACK_CHAIN: &[&str] = &[
    "gemini-3.8-flash",
    "gemini-4-hydrogen",
    "gemini-3.6-flash",
    "gemini-3.5-flash-lite",
    "gemini-3.1-flash-lite",
    "gemini-flash-latest",
];

const OPENROUTER_FREE_FALLBACK_CHAIN: &[&str] = &[
    "openrouter/free",
    "google/gemma-4-31b-it:free",
    "google/gemma-4-26b-a4b-it:free",
    "z-ai/glm-5.3:free",
    "nvidia/nemotron-3-ultra-550b-a55b:free",
    "nvidia/nemotron-3.5-lightning:free",
];

const OPENROUTER_DEFAULT_FALLBACK_CHAIN: &[&str] = &[
    "google/gemini-3.5-flash-lite",
    "openai/gpt-6-luna",
    "anthropic/claude-haiku-5.5",
    "deepseek/deepseek-v4.1-flash",
    "openrouter/free",
];

const OPENAI_FALLBACK_CHAIN: &[&str] = &["gpt-6-luna", "gpt-6.1-terra", "gpt-6.2-sol"];

const GROQ_FALLBACK_CHAIN: &[&str] = &[
    "openai/gpt-oss-120b",
    "llama-3.3-70b-versatile",
    "openai/gpt-oss-20b",
    "qwen/qwen3.8-27b",
    "llama-3.1-8b-instant",
];

const DEEPSEEK_FALLBACK_CHAIN: &[&str] = &["deepseek-flash", "deepseek-v4-pro"];

const ANTHROPIC_FALLBACK_CHAIN: &[&str] = &[
    "claude-sonnet-5-6",
    "claude-haiku-5-5",
    "claude-opus-5-6",
    "claude-sonnet-4-6",
    "claude-haiku-4-5",
];

/// Most models tried on one API before moving on to the next API.
const MAX_MODELS_PER_API: usize = 8;

fn system_instruction() -> String {
    guarded_system(&crate::rules_data::load_ai_system_prompt(None))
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
        // Where the user downloads from is private and does not change the verdict.
        obj.remove("origin");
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

/// Pull the first JSON object out of a model reply, tolerating code fences and surrounding prose.
fn parse_reply_object(raw: &str) -> Option<serde_json::Map<String, Value>> {
    let text = raw.trim();
    text.match_indices('{').take(8).find_map(|(start, _)| {
        let mut stream = serde_json::Deserializer::from_str(&text[start..]).into_iter::<Value>();
        match stream.next() {
            Some(Ok(Value::Object(map))) if !map.is_empty() => Some(map),
            _ => None,
        }
    })
}

/// Flatten whatever the model produced for a text field into readable text.
fn json_text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|i| json_text(Some(i)))
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" "),
        Some(Value::Object(map)) => map
            .iter()
            .map(|(k, v)| (k, json_text(Some(v))))
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| format!("{}: {v}", k.replace('_', " ")))
            .collect::<Vec<_>>()
            .join("; "),
        Some(Value::Null) | None => String::new(),
    }
}

fn json_text_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(items)) => items
            .iter()
            .map(|i| json_text(Some(i)))
            .filter(|s| !s.is_empty())
            .collect(),
        other => Some(json_text(other)).filter(|s| !s.is_empty()).into_iter().collect(),
    }
}

/// Accepts `72`, `72.5`, `"72"`, `"72/100"`, and out-of-range values (clamped to 0-100).
fn json_score(v: Option<&Value>) -> Option<u8> {
    let n = match v? {
        Value::Number(n) => n.as_f64()?,
        Value::String(s) => {
            let digits: String = s
                .trim()
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            digits.parse::<f64>().ok()?
        }
        _ => return None,
    };
    Some(n.round().clamp(0.0, 100.0) as u8)
}

fn json_bool(v: Option<&Value>) -> Option<bool> {
    match v? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_lowercase().as_str() {
            "true" | "yes" => Some(true),
            "false" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// Map a free-form verdict onto the fixed set the app understands.
fn normalize_verdict(raw: &str) -> Option<&'static str> {
    let v = raw.trim().to_uppercase().replace([' ', '-'], "_");
    if v.is_empty() {
        return None;
    }
    if v.contains("INCONCLUSIVE") || v.contains("UNKNOWN") {
        Some("INCONCLUSIVE")
    } else if v.contains("NOT_MALICIOUS") || v.contains("CLEAN") || v == "SAFE" {
        Some("CLEAN")
    } else if v.contains("SUSPICIOUS") || v.contains("CAUTION") {
        Some("SUSPICIOUS_CAUTION")
    } else if v.contains("BENIGN") || v.contains("CRACK_OR_TOOL") {
        Some("BENIGN_CRACK_OR_TOOL")
    } else if v.contains("MALICIOUS") || v.contains("MALWARE") {
        Some("MALICIOUS_NON_CRACK")
    } else {
        None
    }
}

/// Score band `(min, max)` that the prompt documents for each verdict.
fn verdict_band(verdict: &str) -> Option<(u8, u8)> {
    match verdict {
        "CLEAN" => Some((0, 15)),
        "BENIGN_CRACK_OR_TOOL" => Some((16, 39)),
        "SUSPICIOUS_CAUTION" => Some((40, 69)),
        "MALICIOUS_NON_CRACK" => Some((70, 100)),
        _ => None,
    }
}

fn verdict_for_score(score: u8) -> &'static str {
    match score {
        0..=15 => "CLEAN",
        16..=39 => "BENIGN_CRACK_OR_TOOL",
        40..=69 => "SUSPICIOUS_CAUTION",
        _ => "MALICIOUS_NON_CRACK",
    }
}

/// When a model returns a verdict and a score from different bands, keep the more cautious of the two.
fn align_verdict_and_score(verdict: &str, score: u8) -> (String, u8) {
    match verdict_band(verdict) {
        Some((min, _)) if score < min => (verdict.to_string(), min),
        Some((_, max)) if score > max => (verdict_for_score(score).to_string(), score),
        _ => (verdict.to_string(), score),
    }
}

fn scanner_summary_from_json(map: &serde_json::Map<String, Value>) -> Option<ScannerAiSummary> {
    let summary = json_text(map.get("summary"));
    let score = json_score(map.get("risk_score"));
    let verdict = normalize_verdict(&json_text(map.get("verdict")))
        .or_else(|| score.map(verdict_for_score))?;
    if summary.is_empty() {
        return None;
    }
    Some(ScannerAiSummary {
        scanner_id: json_text(map.get("scanner_id")),
        scanner_name: json_text(map.get("scanner_name")),
        verdict: verdict.into(),
        risk_score: score,
        summary,
        key_findings: json_text_list(map.get("key_findings")),
        model_used: None,
    })
}

fn extract_scanner_summary_json(raw: &str) -> Result<ScannerAiSummary> {
    parse_reply_object(raw)
        .and_then(|map| scanner_summary_from_json(&map))
        .ok_or_else(|| {
            anyhow!(
                "AI returned invalid per-scanner JSON. Preview: {}",
                raw.trim().chars().take(180).collect::<String>()
            )
        })
}

/// Read the full analysis, repairing the small schema slips that non-strict models make
/// (missing fields, string scores, lists instead of text) rather than discarding the reply.
fn extract_json_object(raw: &str) -> Result<ThreatAnalysisResult> {
    let invalid = || {
        anyhow!(
            "AI returned invalid JSON structure. Preview: {}",
            raw.trim().chars().take(240).collect::<String>()
        )
    };
    let mut map = parse_reply_object(raw).ok_or_else(invalid)?;
    if !map.contains_key("verdict") {
        // Some models wrap the answer: {"analysis": { ... }}
        let inner = map.values().find_map(|v| {
            v.as_object().filter(|o| o.contains_key("verdict")).cloned()
        });
        if let Some(inner) = inner {
            map = inner;
        }
    }

    let score = json_score(map.get("risk_score"));
    let verdict = normalize_verdict(&json_text(map.get("verdict")))
        .or_else(|| score.map(verdict_for_score))
        .ok_or_else(invalid)?;
    let score = score.unwrap_or_else(|| verdict_band(verdict).map_or(0, |(min, max)| (min + max) / 2));

    let plain = json_text(map.get("plain_english_summary"));
    let executive = json_text(map.get("executive_summary"));
    if plain.is_empty() && executive.is_empty() {
        return Err(invalid());
    }

    let non_crack_red_flags: Vec<RedFlagFinding> = map
        .get("non_crack_red_flags")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let Some(o) = item.as_object() else {
                        let title = json_text(Some(item));
                        return (!title.is_empty()).then(|| RedFlagFinding {
                            category: "Other".into(),
                            severity: "MEDIUM".into(),
                            title,
                            evidence: String::new(),
                        });
                    };
                    let title = json_text(o.get("title").or_else(|| o.get("category")));
                    let severity = json_text(o.get("severity")).to_uppercase();
                    (!title.is_empty()).then(|| RedFlagFinding {
                        category: json_text(o.get("category")),
                        severity: match severity.as_str() {
                            "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" => severity,
                            _ => "MEDIUM".into(),
                        },
                        title,
                        evidence: json_text(o.get("evidence")),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let confidence = json_text(map.get("confidence")).to_uppercase();
    Ok(ThreatAnalysisResult {
        verdict: verdict.into(),
        risk_score: score,
        confidence: match confidence.as_str() {
            "HIGH" | "MEDIUM" | "LOW" => confidence,
            _ => "MEDIUM".into(),
        },
        has_non_crack_behavior: json_bool(map.get("has_non_crack_behavior"))
            .unwrap_or(verdict == "MALICIOUS_NON_CRACK"),
        // Models often turn the prompt's questions into "What should you do?: Nothing".
        plain_english_bullets: json_text_list(map.get("plain_english_bullets"))
            .into_iter()
            .map(|b| b.replacen("?:", "?", 1))
            .collect(),
        non_crack_assessment: json_text(map.get("non_crack_assessment")),
        expected_crack_behaviors: json_text_list(map.get("expected_crack_behaviors")),
        non_crack_red_flags,
        av_consensus_analysis: json_text(map.get("av_consensus_analysis")),
        behavioral_and_network_findings: json_text(map.get("behavioral_and_network_findings")),
        static_and_signature_findings: json_text(map.get("static_and_signature_findings")),
        malware_families_identified: json_text_list(map.get("malware_families_identified")),
        data_coverage_limitations: json_text_list(map.get("data_coverage_limitations")),
        recommended_actions: json_text_list(map.get("recommended_actions")),
        scanner_summaries: map
            .get("scanner_summaries")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|i| i.as_object().and_then(scanner_summary_from_json))
                    .collect()
            })
            .unwrap_or_default(),
        plain_english_summary: if plain.is_empty() { executive.clone() } else { plain },
        executive_summary: if executive.is_empty() {
            json_text(map.get("plain_english_summary"))
        } else {
            executive
        },
    })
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
        .to_lowercase()
        .replace('_', " ");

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
            // FileScan.io labels every PE with a broken signature "CONFIRMED THREAT", which is normal
            // for a patched binary. Only treat its verdict as malware when something backs it up.
            let strong = intel.reputation.is_some_and(|s| s >= 75)
                || lbl_low.contains("confirmed threat")
                || (lbl_low.contains("malicious") && !lbl_low.contains("likely"));
            let moderate = intel.reputation.is_some_and(|s| s >= 50)
                || lbl_low.contains("likely malicious");
            let corroborated = high_sev >= 1 || has_pivoted_ioc || has_cookie_or_cred_theft;
            if strong && corroborated {
                min_score = min_score.max(75);
                min_verdict = Some("MALICIOUS_NON_CRACK");
            } else if strong || moderate {
                min_score = min_score.max(45);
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
        ScannerProvider::Metadefender
            if lbl_low.contains("infected") || lbl_low.contains("malicious") =>
        {
            min_score = min_score.max(60);
            if min_verdict.is_none() {
                min_verdict = Some("SUSPICIOUS_CAUTION");
            }
        }
        ScannerProvider::Otx
            if has_pivoted_ioc || intel.stats.suspicious > 0 || intel.stats.malicious > 0 =>
        {
            min_score = min_score.max(45);
            if min_verdict.is_none() {
                min_verdict = Some("SUSPICIOUS_CAUTION");
            }
        }
        ScannerProvider::Threatfox if has_pivoted_ioc || intel.stats.malicious > 0 => {
            min_score = min_score.max(75);
            min_verdict = Some("MALICIOUS_NON_CRACK");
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

/// The Authenticode result as plain statements for the top of a prompt. Windows checked it on this
/// PC, but in the telemetry it is one field among thousands and small models overlook it.
fn verified_signature_facts(authenticode: &Value) -> String {
    let signer: String = authenticode["SignerSubject"]
        .as_str()
        .unwrap_or("unknown signer")
        .chars()
        .filter(|c| !c.is_control())
        .take(160)
        .collect();
    let fact = match authenticode["Status"].as_str().unwrap_or("") {
        "Valid" => {
            let os_file = if authenticode["IsOSBinary"] == true {
                " It is an original Windows system file."
            } else {
                ""
            };
            format!(
                "The Authenticode signature is VALID (signer: {signer}).{os_file} The file has not been changed since it was signed. \
                 Never call it unsigned, modified or patched, even if a sandbox or its rules suggest that."
            )
        }
        "NotSigned" => "The file has no Authenticode signature.".to_string(),
        "HashMismatch" => {
            format!("The file was CHANGED after it was signed; the signature (signer: {signer}) no longer matches.")
        }
        _ => return String::new(),
    };
    format!("VERIFIED FACT (checked by Windows on this PC, overrides every other source): {fact}\n\n")
}

/// A file that Windows verifies as its own cannot be a crack or a patched copy, so that verdict is
/// always a model mistake, and so is the text that explains it.
fn correct_verdict_for_windows_file(res: &mut ThreatAnalysisResult, local: &LocalStaticReport) {
    let is_windows_file =
        local.authenticode["Status"] == "Valid" && local.authenticode["IsOSBinary"] == true;
    if !is_windows_file || res.verdict != "BENIGN_CRACK_OR_TOOL" || res.has_non_crack_behavior {
        return;
    }
    let name = &local.file_name;
    res.verdict = "CLEAN".into();
    res.risk_score = res.risk_score.min(10);
    res.expected_crack_behaviors.clear();
    res.plain_english_summary = format!(
        "{name} is an original Windows file. Windows confirmed Microsoft's digital signature, so nobody has changed it, and no scanner found real malware behavior."
    );
    res.plain_english_bullets = vec![
        "Harmful malware or crack? Neither, it is a genuine Windows component.".into(),
        "Single sandbox or heuristic warnings are false alarms on normal Windows functions.".into(),
        "What should you do? Nothing, the file is safe to keep.".into(),
    ];
    res.executive_summary = format!(
        "{name} carries a valid Microsoft Authenticode signature and is a Windows system file, which rules out a patched or cracked copy. No stealer, C2, persistence or tampering evidence was found."
    );
    res.non_crack_assessment =
        "No non-crack malicious behavior was found. The valid Windows signature also rules out crack or patch modifications.".into();
    res.static_and_signature_findings =
        "Windows verified the Authenticode signature as valid; the file is unmodified since Microsoft signed it.".into();
}

fn reconcile_analysis_consistency(res: &mut ThreatAnalysisResult) {
    let mal_scanners: Vec<u8> = res
        .scanner_summaries
        .iter()
        .filter(|s| s.verdict == "MALICIOUS_NON_CRACK" && s.effective_risk_score() >= 70)
        .map(|s| s.effective_risk_score())
        .collect();
    let count_flags = |sev: &str| {
        res.non_crack_red_flags
            .iter()
            .filter(|rf| rf.severity.eq_ignore_ascii_case(sev))
            .count()
    };
    let critical_flags = count_flags("CRITICAL");
    let high_flags = count_flags("HIGH");

    // One HIGH finding alone is a lead, not proof: it needs a second finding or a malicious scanner.
    let malicious = mal_scanners.len() >= 2
        || critical_flags >= 1
        || high_flags >= 2
        || (high_flags == 1 && !mal_scanners.is_empty());

    if malicious {
        let max_mal = mal_scanners.iter().copied().max().unwrap_or(75).min(85);
        res.verdict = "MALICIOUS_NON_CRACK".into();
        res.has_non_crack_behavior = true;
        res.risk_score = res.risk_score.max(max_mal);
    } else if high_flags == 1 {
        res.has_non_crack_behavior = true;
        if matches!(res.verdict.as_str(), "CLEAN" | "BENIGN_CRACK_OR_TOOL") {
            res.verdict = "SUSPICIOUS_CAUTION".into();
        }
        res.risk_score = res.risk_score.max(50);
    } else if mal_scanners.len() == 1 {
        let top = mal_scanners[0];
        if top >= 75 && res.risk_score < 50 && matches!(res.verdict.as_str(), "CLEAN" | "BENIGN_CRACK_OR_TOOL") {
            res.verdict = "SUSPICIOUS_CAUTION".into();
            res.risk_score = 55;
        }
    }
    let (verdict, score) = align_verdict_and_score(&res.verdict, res.risk_score);
    res.verdict = verdict;
    res.risk_score = score;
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

/// The request exceeded a model's context window or the key's per-request token allowance.
fn is_too_large_error(status: u16, msg: &str) -> bool {
    let low = msg.to_lowercase();
    status == 413
        || (matches!(status, 400 | 422 | 429)
            && (low.contains("too large")
                || low.contains("context length")
                || low.contains("context_length")
                || low.contains("context window")
                || low.contains("maximum context")
                || low.contains("prompt is too long")
                || low.contains("input token count")))
}

/// Returns true when the error applies to the whole API key/project/billing account
/// (so retrying other models on the same key would only waste calls and duplicate errors).
pub fn is_account_level_error(status: u16, msg: &str) -> bool {
    let low = msg.to_lowercase();
    if status == 401 {
        return true;
    }
    if status == 403 {
        // "Project does not have access to model X" only rules out that one model.
        return !(low.contains("model") && low.contains("access"));
    }
    // Gemini's per-model rate limit also says "check your plan and billing details".
    let mentions_billing = low.contains("billing") && status != 429;
    low.contains("free tier is not available")
        || low.contains("insufficient_quota")
        || low.contains("no credits")
        || low.contains("credit balance")
        || mentions_billing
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
    if status_tag == "ai_failed" {
        let mut result = rule_verdict::assess(local, bundle).into_analysis(local, bundle, "The AI did not answer.");
        result.data_coverage_limitations.push(detail.to_string());
        result.recommended_actions.push("Add or fix an AI API in API & Scanners, then click Retry AI Only.".into());
        return result;
    }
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
    if status_tag == "cancelled" || status_tag == "incomplete" {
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
        non_crack_assessment:
            "Scan is incomplete — resume or retry the scan for a full AI crack-vs-malware assessment.".into(),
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
            "Click Resume Scan or Retry Scan to finish analyzing this file.".into(),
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
        || l.contains("-image")
        || l.contains("nano-banana")
        || l.contains("lyria")
        || l.contains("genie-")
        || l.contains("gemini-omni")
        || l.contains("gemini-decision")
        || (l.starts_with("gemini") && l.contains("live"))
        || l.contains("robotics")
        || l.contains("computer-use")
        || l.contains("deep-research")
        || l.contains("antigravity")
        || l.ends_with(":batch")
}

/// Google AI Studio models with a free tier: Flash / Flash-Lite / Gemma plus the small Gemini 4 models.
fn is_gemini_free_tier_id(id: &str) -> bool {
    let l = id.to_lowercase();
    (l.contains("flash")
        || l.contains("lite")
        || l.starts_with("gemma")
        || l == "gemini-4-hydrogen"
        || l == "gemini-helium")
        && !l.contains("-pro")
        && !is_non_chat_model_id(&l)
}

/// `gemini-3.8-flash` -> 3.8, used to list newer generations first.
fn gemini_generation(id: &str) -> f32 {
    id.to_lowercase()
        .strip_prefix("gemini-")
        .and_then(|rest| rest.split('-').next())
        .and_then(|v| v.parse::<f32>().ok())
        .unwrap_or(0.0)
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
            is_gemini_free_tier_id(&id_low)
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
                gemini_generation(b)
                    .total_cmp(&gemini_generation(a))
                    .then_with(|| b.starts_with("gemini").cmp(&a.starts_with("gemini")))
                    .then_with(|| a.cmp(b))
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
            // Kept in API order: newest models first.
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
            is_gemini_free_tier_id(&low)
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

/// Order the models to try: the user's pick, then curated models the account is known to offer,
/// then whatever else it offers, then the remaining curated models. `available` may be empty.
fn order_candidates(
    preferred: Option<&str>,
    curated: &[&str],
    available: &[String],
    allowed: impl Fn(&str) -> bool,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push = |m: &str| {
        let m = m.trim();
        if !m.is_empty()
            && !is_non_chat_model_id(m)
            && allowed(m)
            && !out.iter().any(|x| x.eq_ignore_ascii_case(m))
        {
            out.push(m.to_string());
        }
    };
    if let Some(p) = preferred {
        push(p);
    }
    for m in curated {
        if available.iter().any(|a| a.eq_ignore_ascii_case(m)) {
            push(m);
        }
    }
    // Leave room for the curated chain when a provider lists hundreds of models alphabetically.
    for m in available.iter().take(if curated.is_empty() { MAX_MODELS_PER_API } else { 3 }) {
        push(m);
    }
    for m in curated {
        push(m);
    }
    for m in available {
        push(m);
    }
    out.truncate(MAX_MODELS_PER_API);
    out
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

    let curated: &[&str] = if is_openrouter && profile.free_only {
        OPENROUTER_FREE_FALLBACK_CHAIN
    } else if is_openrouter {
        OPENROUTER_DEFAULT_FALLBACK_CHAIN
    } else if url_low.contains("groq.com") {
        GROQ_FALLBACK_CHAIN
    } else if is_openai {
        OPENAI_FALLBACK_CHAIN
    } else if is_deepseek {
        DEEPSEEK_FALLBACK_CHAIN
    } else {
        &[]
    };

    let mut available: Vec<String> = if profile.free_only {
        profile.cached_free_models.clone()
    } else if !profile.cached_available_models.is_empty() {
        profile.cached_available_models.clone()
    } else {
        profile.cached_free_models.clone()
    };
    available.extend(live_models.iter().cloned());
    if is_openrouter && profile.free_only {
        available.sort_by(|a, b| {
            openrouter_free_model_rank(a)
                .cmp(&openrouter_free_model_rank(b))
                .then_with(|| a.cmp(b))
        });
        // OpenRouter's free router skips offline and overloaded upstream providers by itself.
        available.insert(0, "openrouter/free".into());
    }

    let mut out = order_candidates(Some(&profile.model), curated, &available, |m| {
        // Free lists were already verified as $0 when they were fetched.
        !profile.free_only
            || is_model_allowed_in_free_mode(profile, m)
            || live_models.iter().any(|l| l.eq_ignore_ascii_case(m))
    });

    if out.is_empty() && is_local {
        out = ["local-model", "llama3.2", "qwen3"].map(String::from).to_vec();
    }
    if out.is_empty() {
        return Err(if profile.free_only {
            anyhow!("No free ($0 / :free) models available on this API while FREE ONLY mode is active.")
        } else {
            anyhow!("No chat models found on this API. Enter a Model ID or click Available to load its models.")
        });
    }
    Ok(out)
}

/// Build the prioritized fallback model list for an Anthropic Claude profile.
pub fn build_anthropic_candidates(profile: &AiApiProfile) -> Result<Vec<String>> {
    if profile.free_only {
        return Err(anyhow!(
            "Anthropic Claude API is paid-only (no $0 free tier) — skipped because FREE ONLY mode is active."
        ));
    }
    Ok(order_candidates(
        Some(&profile.model),
        ANTHROPIC_FALLBACK_CHAIN,
        &profile.cached_available_models,
        |_| true,
    ))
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

/// What the caller expects back from a chat request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplyFormat {
    /// Free-form text / markdown (follow-up chat, connection probe).
    Text,
    /// Full multi-scanner analysis JSON.
    AnalysisJson,
    /// Single-scanner summary JSON.
    ScannerJson,
}

struct ChatRequest<'a> {
    system: &'a str,
    user: &'a str,
    format: ReplyFormat,
    /// Upper bound on generated tokens, including any hidden reasoning tokens.
    max_tokens: u32,
    temperature: f32,
    /// Build the user message again in at most about this many bytes, for models with small limits.
    shorten: &'a (dyn Fn(usize) -> String + Sync),
}

#[derive(Debug)]
enum ChatError {
    Http { code: u16, message: String },
    /// The host could not be reached: no other model on this endpoint can work either.
    Unreachable(String),
    Timeout(String),
    /// HTTP 200 but nothing usable came back (empty, refused, cut off, invalid JSON).
    BadReply(String),
}

impl std::fmt::Display for ChatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChatError::Http { code, message } => write!(f, "HTTP {code}: {message}"),
            ChatError::Unreachable(e) => write!(f, "Connection failed: {e}"),
            ChatError::Timeout(e) => write!(f, "Timed out: {e}"),
            ChatError::BadReply(e) => write!(f, "{e}"),
        }
    }
}

impl From<reqwest::Error> for ChatError {
    fn from(e: reqwest::Error) -> Self {
        // `without_url` keeps endpoint details (and anything pasted into a custom URL) out of messages.
        let is_timeout = e.is_timeout();
        let is_connect = e.is_connect();
        let text = e.without_url().to_string();
        if is_timeout {
            ChatError::Timeout(text)
        } else if is_connect {
            ChatError::Unreachable(text)
        } else {
            ChatError::BadReply(text)
        }
    }
}

/// Models that were just overloaded or timed out. They move to the back of the queue for a while, so
/// a folder audit does not wait for the same busy model once per file.
mod busy_models {
    use crate::config::AiApiProfile;
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};
    use std::time::{Duration, Instant};

    const COOLDOWN: Duration = Duration::from_secs(180);
    static BUSY: LazyLock<Mutex<HashMap<String, Instant>>> = LazyLock::new(Default::default);

    fn key(profile: &AiApiProfile, model: &str) -> String {
        format!("{}|{}|{model}", profile.provider.as_str(), profile.base_url.trim())
    }

    fn with<T>(f: impl FnOnce(&mut HashMap<String, Instant>) -> T) -> T {
        f(&mut BUSY.lock().unwrap_or_else(|e| e.into_inner()))
    }

    pub fn mark(profile: &AiApiProfile, model: &str) {
        with(|m| m.insert(key(profile, model), Instant::now()));
    }

    pub fn clear(profile: &AiApiProfile, model: &str) {
        with(|m| m.remove(&key(profile, model)));
    }

    /// Stable: the configured order is kept within the ready and the busy models.
    pub fn move_to_back<V>(profile: &AiApiProfile, candidates: &mut [(String, V)]) {
        with(|m| {
            m.retain(|_, since| since.elapsed() < COOLDOWN);
            candidates.sort_by_key(|(model, _)| m.contains_key(&key(profile, model)));
        });
    }
}

/// Request options that some models or servers reject. Each is dropped after a matching HTTP 400.
#[derive(Debug, Clone, Copy)]
struct ChatQuirks {
    temperature: bool,
    json_mode: bool,
    system_role: bool,
    max_completion_tokens: bool,
}

impl ChatQuirks {
    fn initial(provider: &AiProvider, base: &str, model: &str) -> Self {
        let is_openai = base.to_lowercase().contains("api.openai.com");
        let model_low = model.to_lowercase();
        let temperature = match provider {
            // Current Claude models reject sampling parameters with HTTP 400.
            AiProvider::Anthropic => false,
            // Google advises leaving temperature at its default from Gemini 3 onwards.
            AiProvider::Gemini => {
                model_low.starts_with("gemini-1") || model_low.starts_with("gemini-2")
            }
            AiProvider::OpenaiCompatible => {
                // OpenAI reasoning models only accept the default temperature.
                !is_openai || model_low.starts_with("gpt-4") || model_low.starts_with("gpt-3")
            }
        };
        Self {
            temperature,
            json_mode: true,
            system_role: true,
            max_completion_tokens: is_openai,
        }
    }

    /// Adjust to a "parameter not supported" 400. Returns false when nothing is left to change.
    fn relax(&mut self, body: &str) -> bool {
        let low = body.to_lowercase();
        if self.temperature && low.contains("temperature") {
            self.temperature = false;
            return true;
        }
        if !self.max_completion_tokens
            && low.contains("max_completion_tokens")
            && low.contains("max_tokens")
        {
            self.max_completion_tokens = true;
            return true;
        }
        if self.json_mode
            && (low.contains("response_format")
                || low.contains("responseschema")
                || low.contains("response_schema")
                || low.contains("response_mime_type")
                || low.contains("json mode"))
        {
            self.json_mode = false;
            return true;
        }
        if self.system_role
            && (low.contains("developer instruction")
                || (low.contains("system") && low.contains("not")))
        {
            self.system_role = false;
            return true;
        }
        false
    }
}

fn chat_body(
    provider: &AiProvider,
    model: &str,
    req: &ChatRequest<'_>,
    quirks: ChatQuirks,
) -> Value {
    let merged_user = if quirks.system_role || req.system.is_empty() {
        req.user.to_string()
    } else {
        format!("{}\n\n{}", req.system, req.user)
    };
    let send_system = quirks.system_role && !req.system.is_empty();
    let wants_json = req.format != ReplyFormat::Text && quirks.json_mode;

    match provider {
        AiProvider::Gemini => {
            let mut gen_cfg = json!({ "maxOutputTokens": req.max_tokens });
            if quirks.temperature {
                gen_cfg["temperature"] = json!(req.temperature);
            }
            if wants_json {
                gen_cfg["responseMimeType"] = json!("application/json");
                gen_cfg["responseSchema"] = match req.format {
                    ReplyFormat::ScannerJson => gemini_single_scanner_schema(),
                    _ => gemini_response_schema(),
                };
            }
            let mut body = json!({
                "contents": [{ "role": "user", "parts": [{ "text": merged_user }] }],
                "generationConfig": gen_cfg,
            });
            if send_system {
                body["system_instruction"] = json!({ "parts": [{ "text": req.system }] });
            }
            body
        }
        AiProvider::OpenaiCompatible => {
            let mut messages = Vec::new();
            if send_system {
                messages.push(json!({ "role": "system", "content": req.system }));
            }
            messages.push(json!({ "role": "user", "content": merged_user }));
            let mut body = json!({ "model": model, "messages": messages });
            if quirks.max_completion_tokens {
                body["max_completion_tokens"] = json!(req.max_tokens);
            } else if req.format == ReplyFormat::Text && req.max_tokens <= 1024 {
                // Only cap the tiny connection probe. Servers with small context windows reject
                // requests whose prompt + max_tokens exceed the window, so real calls use the default.
                body["max_tokens"] = json!(req.max_tokens);
            }
            if quirks.temperature {
                body["temperature"] = json!(req.temperature);
            }
            if wants_json {
                body["response_format"] = json!({ "type": "json_object" });
            }
            body
        }
        AiProvider::Anthropic => {
            let mut body = json!({
                "model": model,
                "max_tokens": req.max_tokens,
                "messages": [{ "role": "user", "content": merged_user }],
            });
            if send_system {
                body["system"] = json!(req.system);
            }
            body
        }
    }
}

/// Join every visible text part of a reply. Reasoning models return "thinking" parts before the
/// answer, so reading only the first part would yield an empty string.
fn chat_reply_text(provider: &AiProvider, reply: &Value) -> Result<String, ChatError> {
    fn join_parts(parts: Option<&Value>, keep: impl Fn(&Value) -> bool) -> String {
        parts
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter(|p| keep(p))
                    .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
                    .collect::<String>()
            })
            .unwrap_or_default()
    }

    let (text, stop) = match provider {
        AiProvider::Gemini => {
            let text = join_parts(reply.pointer("/candidates/0/content/parts"), |p| {
                p.get("thought").and_then(|t| t.as_bool()) != Some(true)
            });
            let stop = reply
                .pointer("/candidates/0/finishReason")
                .or_else(|| reply.pointer("/promptFeedback/blockReason"));
            (text, stop)
        }
        AiProvider::OpenaiCompatible => {
            let content = reply.pointer("/choices/0/message/content");
            let text = match content.and_then(|c| c.as_str()) {
                Some(s) => s.to_string(),
                None => join_parts(content, |_| true),
            };
            (text, reply.pointer("/choices/0/finish_reason"))
        }
        AiProvider::Anthropic => {
            let text = join_parts(reply.get("content"), |p| {
                p.get("type").and_then(|t| t.as_str()) == Some("text")
            });
            (text, reply.get("stop_reason"))
        }
    };

    let stop = stop.and_then(|s| s.as_str()).unwrap_or("").to_string();
    let stop_low = stop.to_lowercase();
    if matches!(
        stop_low.as_str(),
        "refusal" | "safety" | "content_filter" | "prohibited_content" | "blocklist"
    ) {
        return Err(ChatError::BadReply(format!("the model declined to answer ({stop})")));
    }
    let text = strip_reasoning_tags(&text).trim().to_string();
    if text.is_empty() {
        // Some OpenAI-compatible routers report upstream failures inside an HTTP 200 body.
        if reply.get("error").is_some_and(|e| !e.is_null()) {
            return Err(ChatError::BadReply(extract_api_error_message(&reply.to_string())));
        }
        return Err(ChatError::BadReply(if stop.is_empty() {
            "empty response".into()
        } else {
            format!("empty response (stopped: {stop})")
        }));
    }
    Ok(text)
}

/// Remove a leading `<think>…</think>` block that local reasoning models print inline.
fn strip_reasoning_tags(text: &str) -> &str {
    let t = text.trim_start();
    if t.starts_with("<think>") {
        if let Some(end) = t.find("</think>") {
            return &t[end + "</think>".len()..];
        }
    }
    text
}

/// Send one chat request, transparently dropping options the model reports as unsupported.
async fn send_chat(
    client: &Client,
    profile: &AiApiProfile,
    model: &str,
    api_version: &str,
    req: &ChatRequest<'_>,
) -> Result<String, ChatError> {
    let base = profile.effective_url();
    let key = profile.api_key.trim();
    let mut quirks = ChatQuirks::initial(&profile.provider, &base, model);

    loop {
        let body = chat_body(&profile.provider, model, req, quirks);
        let builder = match profile.provider {
            AiProvider::Gemini => client
                .post(format!("{base}/{api_version}/models/{model}:generateContent"))
                .header("x-goog-api-key", key),
            AiProvider::OpenaiCompatible => {
                attach_openai_headers(client.post(format!("{base}/chat/completions")), &base, key)
            }
            AiProvider::Anthropic => client
                .post(format!("{base}/messages"))
                .header("x-api-key", key)
                .header("anthropic-version", "2023-06-01"),
        };
        let resp = builder.json(&body).send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if status.is_success() {
            let reply: Value = serde_json::from_str(&text)
                .map_err(|_| ChatError::BadReply("the API returned a non-JSON response".into()))?;
            return chat_reply_text(&profile.provider, &reply);
        }
        let code = status.as_u16();
        if matches!(code, 400 | 422) && quirks.relax(&text) {
            continue;
        }
        return Err(ChatError::Http {
            code,
            message: extract_api_error_message(&text),
        });
    }
}

/// Ordered `(model, api_version)` list to try for a profile.
async fn resolve_candidates(
    profile: &AiApiProfile,
    timeout_secs: u64,
) -> Result<Vec<(String, String)>> {
    let plain = |models: Vec<String>| models.into_iter().map(|m| (m, String::new())).collect();
    match profile.provider {
        AiProvider::Gemini => {
            let c = AiAnalyst::gemini_candidates(profile);
            if c.is_empty() {
                return Err(anyhow!("No free Gemini models are available."));
            }
            Ok(c)
        }
        AiProvider::OpenaiCompatible => {
            Ok(plain(resolve_openai_candidates(profile, timeout_secs).await?))
        }
        AiProvider::Anthropic => Ok(plain(build_anthropic_candidates(profile)?)),
    }
}

/// Live-test an AI API profile with a minimal generation probe.
/// Respects `profile.free_only` and the auto-fallback chain of every provider.
pub async fn test_ai_api_profile(profile: &AiApiProfile, timeout_secs: u64) -> AiApiTestResult {
    let started = std::time::Instant::now();
    let finish = |ok: bool, model: String, message: String| AiApiTestResult {
        ok,
        elapsed_ms: started.elapsed().as_millis() as u64,
        model_tested: model,
        message,
    };
    if !profile.has_credentials_or_local() {
        return finish(false, profile.model.clone(), "API key is empty.".into());
    }
    let client = match Client::builder()
        .timeout(Duration::from_secs(timeout_secs.clamp(10, 30)))
        .user_agent(concat!("CrackOrTrap/", env!("CARGO_PKG_VERSION")))
        .build()
    {
        Ok(c) => c,
        Err(e) => return finish(false, profile.model.clone(), format!("HTTP client error: {e}")),
    };
    let candidates = match resolve_candidates(profile, timeout_secs).await {
        Ok(c) => c,
        Err(e) => return finish(false, profile.model.clone(), format!("{e:#}")),
    };

    let req = ChatRequest {
        system: "",
        user: "Reply with OK",
        format: ReplyFormat::Text,
        // Leaves room for the hidden reasoning tokens of thinking models.
        max_tokens: 512,
        temperature: 0.0,
        shorten: &|_| "Reply with OK".into(),
    };
    let free_tag = if profile.free_only { " [FREE ONLY]" } else { "" };
    let preferred = profile.model.trim().to_string();
    let mut first_err: Option<String> = None;
    let mut last_model = String::new();
    let mut last_err = String::new();
    for (model, ver) in candidates.into_iter().take(5) {
        last_model = model.clone();
        match send_chat(&client, profile, &model, &ver, &req).await {
            Ok(_) => {
                let mut message = format!("Connected & working ({model}{free_tag})");
                if let (Some(err), false) = (first_err, preferred.is_empty()) {
                    message.push_str(&format!(" — fallback, because {err}"));
                }
                return finish(true, model, message);
            }
            Err(e) => {
                last_err = format!("{model}: {e}");
                let fatal = match &e {
                    ChatError::Http { code, message } => is_account_level_error(*code, message),
                    ChatError::Unreachable(_) => true,
                    _ => false,
                };
                first_err.get_or_insert_with(|| last_err.clone());
                if fatal {
                    break;
                }
            }
        }
    }
    finish(false, last_model, last_err)
}

pub struct AiAnalyst {
    client: Client,
    pub active_provider_label: String,
    pub active_model: String,
}

impl AiAnalyst {
    pub fn new(timeout_secs: u64) -> Result<Self> {
        let client = Client::builder()
            .timeout(Duration::from_secs(timeout_secs.max(20)))
            .connect_timeout(Duration::from_secs(15))
            .user_agent(concat!("CrackOrTrap/", env!("CARGO_PKG_VERSION")))
            .build()
            .context("Failed to initialize AI HTTP client")?;
        Ok(Self {
            client,
            active_provider_label: String::new(),
            active_model: String::new(),
        })
    }

    /// Run a request through every enabled AI API in order, and through every fallback model of
    /// each API, until one produces a reply that `parse` accepts.
    async fn run_failover<T>(
        &mut self,
        cfg: &AppConfig,
        req: &ChatRequest<'_>,
        parse: impl Fn(&str) -> Result<T> + Sync,
        status_cb: &mut (dyn FnMut(&str) + Send),
    ) -> Result<(T, String)> {
        let chain = cfg.ai.active_chain();
        if chain.is_empty() {
            return Err(anyhow!(
                "No AI APIs are enabled. Enable or add at least one AI API in [API & Scanners]."
            ));
        }

        let mut profile_errors: Vec<String> = Vec::new();
        for (idx, profile) in chain.iter().enumerate() {
            let label = profile.display_label(idx);
            if !profile.has_credentials_or_local() {
                profile_errors.push(format!("{label}: API key is empty (skipped)"));
                continue;
            }
            let has_next = idx + 1 < chain.len();
            match self
                .run_profile(profile, &label, has_next, req, &parse, status_cb)
                .await
            {
                Ok((value, model)) => {
                    self.active_provider_label = label;
                    self.active_model = model.clone();
                    return Ok((value, model));
                }
                Err(e) => {
                    profile_errors.push(format!("{label}: {e:#}"));
                    if has_next {
                        status_cb(&format!(
                            "{label} hit error/limit — switching to backup API '{}'...",
                            chain[idx + 1].display_label(idx + 1)
                        ));
                    }
                }
            }
        }

        if profile_errors.len() == 1 {
            return Err(anyhow!("{}", profile_errors[0]));
        }
        Err(anyhow!(
            "All {} configured AI APIs failed:\n  • {}",
            profile_errors.len(),
            profile_errors.join("\n  • ")
        ))
    }

    async fn run_profile<T>(
        &self,
        profile: &AiApiProfile,
        label: &str,
        has_next_api: bool,
        req: &ChatRequest<'_>,
        parse: &(impl Fn(&str) -> Result<T> + Sync),
        status_cb: &mut (dyn FnMut(&str) + Send),
    ) -> Result<(T, String)> {
        /// A slow endpoint must not burn the full timeout once per fallback model.
        const MAX_TIMEOUTS: usize = 2;
        /// Enough for the instructions plus the headline evidence at the start of the telemetry.
        const MIN_SHORTENED_PROMPT: usize = 9_000;

        let mut candidates = resolve_candidates(profile, 12).await?;
        busy_models::move_to_back(profile, &mut candidates);
        let mut errors: Vec<String> = Vec::new();
        let mut timeouts = 0usize;
        // Shortened when a model reports that the telemetry does not fit its limits.
        let mut user = req.user.to_string();

        for (idx, (model, ver)) in candidates.into_iter().enumerate() {
            // The preferred model gets one retry when there is no backup API to move on to.
            let max_attempts = if idx == 0 && !has_next_api { 2 } else { 1 };
            let mut attempt = 1;
            loop {
                status_cb(&if attempt == 1 {
                    format!("Querying {label} ({model})...")
                } else {
                    format!("Retrying {label} ({model})...")
                });
                let sized_req = ChatRequest { user: &user, ..*req };
                let outcome = send_chat(&self.client, profile, &model, &ver, &sized_req)
                    .await
                    .and_then(|text| {
                        parse(&text).map_err(|e| ChatError::BadReply(format!("{e:#}")))
                    });
                let err = match outcome {
                    Ok(value) => {
                        busy_models::clear(profile, &model);
                        return Ok((value, model));
                    }
                    Err(e) => e,
                };
                match &err {
                    ChatError::Http { code, message } => {
                        // Bad key, billing, or no credits: every model on this key would fail.
                        if is_account_level_error(*code, message) {
                            return Err(anyhow!("{err}"));
                        }
                        if is_too_large_error(*code, message) && user.len() > MIN_SHORTENED_PROMPT {
                            let target = (user.len() / 3).max(MIN_SHORTENED_PROMPT);
                            let shorter = (req.shorten)(target);
                            // Instructions alone may not get any smaller; then only cutting is left.
                            user = if shorter.len() < user.len() { shorter } else { truncate_utf8(&user, target) };
                            status_cb(&format!(
                                "{label} ({model}) has a smaller limit, sending shortened telemetry..."
                            ));
                            continue;
                        }
                        let retryable = matches!(
                            classify_http_error(*code, message),
                            ApiErrorKind::QuotaOrRateLimit | ApiErrorKind::TransientServer
                        );
                        if retryable && attempt < max_attempts {
                            status_cb(&format!(
                                "{label} ({model}) returned HTTP {code}, retrying in 2s..."
                            ));
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            attempt += 1;
                            continue;
                        }
                        if retryable {
                            busy_models::mark(profile, &model);
                        }
                    }
                    ChatError::Unreachable(_) => return Err(anyhow!("{err}")),
                    ChatError::Timeout(_) => {
                        busy_models::mark(profile, &model);
                        timeouts += 1;
                        if timeouts >= MAX_TIMEOUTS {
                            errors.push(format!("{model}: {err}"));
                            return Err(anyhow!("{}", errors.join(" | ")));
                        }
                    }
                    ChatError::BadReply(_) => {}
                }
                errors.push(format!("{model}: {err}"));
                let reason: String = err.to_string().chars().take(140).collect();
                status_cb(&format!("{label} ({model}) failed [{reason}], trying next model..."));
                break;
            }
        }

        if errors.len() == 1 {
            Err(anyhow!("{}", errors[0]))
        } else {
            Err(anyhow!("All {} models failed ({})", errors.len(), errors.join(" | ")))
        }
    }

    pub async fn analyze<F>(
        &mut self,
        cfg: &AppConfig,
        local: &LocalStaticReport,
        bundle: &MultiScanBundle,
        mut status_cb: F,
    ) -> Result<(ThreatAnalysisResult, String, Value)>
    where
        F: FnMut(&str) + Send,
    {
        let compact = build_compact_telemetry(local, bundle);
        let rules = rule_verdict::assess(local, bundle);
        if !cfg.ai.active_chain().iter().any(|p| p.has_credentials_or_local()) {
            self.active_provider_label = rule_verdict::RULES_PROVIDER_LABEL.into();
            let result = rules.into_analysis(local, bundle, "No AI is set up.");
            return Ok((result, rule_verdict::RULES_MODEL_LABEL.into(), compact));
        }

        let mut expected_scanner_ids: Vec<String> = bundle
            .results
            .iter()
            .filter(|r| !r.was_skipped())
            .map(|r| format!("{} ({})", r.provider.as_str(), r.short_label))
            .collect();
        if local.yarax.available || local.pe_analysis.is_some() {
            expected_scanner_ids.push("local_static (Local PE & YARA-X)".into());
        }

        let instructions = format!(
            "Analyze the combined multi-scanner security telemetry for the file {}.\n\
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
             {}TELEMETRY JSON:\n",
            quoted_name(&local.file_name),
            bundle.providers_label(),
            expected_scanner_ids.join("\n  - "),
            verified_signature_facts(&local.authenticode),
        );
        let prompt_within = |max: usize| {
            let room = max.saturating_sub(instructions.len() + 100).max(3_000);
            format!("{instructions}{}", fence(&fit_telemetry(&compact, room)))
        };
        let user_prompt = prompt_within(180_000);

        let system = system_instruction();
        let req = ChatRequest {
            system: &system,
            user: &user_prompt,
            format: ReplyFormat::AnalysisJson,
            max_tokens: 16_000,
            temperature: 0.0,
            shorten: &prompt_within,
        };
        let (mut res, model) = self
            .run_failover(cfg, &req, extract_json_object, &mut status_cb)
            .await?;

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
        correct_verdict_for_windows_file(&mut res, local);
        if rules.enforce_floor(&mut res) {
            status_cb("Raised the AI verdict: the built-in checks found strong evidence.");
        }
        if !comment_manipulation_hits(bundle).is_empty() {
            res.data_coverage_limitations
                .push("Some online comments about this file try to influence AI scanners. They were treated as untrusted.".into());
        }
        Ok((res, model, compact))
    }

    fn gemini_candidates(profile: &AiApiProfile) -> Vec<(String, String)> {
        let cached = if !profile.free_only && !profile.cached_available_models.is_empty() {
            &profile.cached_available_models
        } else {
            &profile.cached_free_models
        };
        order_candidates(Some(&profile.model), GEMINI_FALLBACK_CHAIN, cached, |m| {
            !profile.free_only || is_model_allowed_in_free_mode(profile, m)
        })
        .into_iter()
        .map(|m| (m, "v1beta".to_string()))
        .collect()
    }

    pub async fn ask_followup(
        &mut self,
        cfg: &AppConfig,
        question: &str,
        compact_telemetry: &Value,
        initial_analysis: &ThreatAnalysisResult,
        history: &[(String, String)],
        status_cb: &mut (dyn FnMut(&str) + Send),
    ) -> Result<String> {
        let verdict = fit_json(&serde_json::to_value(initial_analysis)?, 25_000);

        let mut hist_str = String::new();
        for (q, a) in history.iter().rev().take(6).rev() {
            hist_str.push_str(&format!("\nUser: {q}\nAnalyst: {a}\n"));
        }

        let facts = verified_signature_facts(&compact_telemetry["local_static_triage"]["authenticode"]);
        let intro = format!(
            "Answer the user's follow-up question concisely, clearly, and strictly grounded in the scan telemetry below (plain text/markdown, NOT JSON).\n\n\
             USER QUESTION: {question}\n\n{facts}EARLIER CONVERSATION:\n{hist_str}\nSCAN CONTEXT:\n"
        );
        let prompt_within = |max: usize| {
            let room = max.saturating_sub(intro.len() + verdict.len() + 150).max(3_000);
            let telemetry = fit_telemetry(compact_telemetry, room);
            format!("{intro}{}", fence(&format!("INITIAL VERDICT: {verdict}\nTELEMETRY: {telemetry}")))
        };
        let prompt = prompt_within(85_000);

        let followup_system = guarded_system(
            "You are a concise, technically accurate malware & Windows security analyst answering follow-up questions about a file scan.",
        );

        let req = ChatRequest {
            system: &followup_system,
            user: &prompt,
            format: ReplyFormat::Text,
            max_tokens: 8_000,
            temperature: 0.2,
            shorten: &prompt_within,
        };
        let (reply, _) = self
            .run_failover(cfg, &req, |text| Ok(text.to_string()), status_cb)
            .await?;
        Ok(reply)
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
        let detail_str = fit_json(&detail_block, 60_000);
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
        let payload_str = format!(
            "{}{}",
            verified_signature_facts(&local.authenticode),
            fit_json(&compact_local, 60_000)
        );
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
        let sys = guarded_system("You are a senior Windows malware analyst. Summarize ONLY the single scanner's telemetry provided below. \
                   Distinguish real non-crack malware (stealers, RATs, C2, persistence, Defender tampering, browser/cookie theft, process injection) \
                   from expected crack/patcher/packer/unsigned-binary artifacts. \
                   Return ONLY a JSON object with: scanner_id, scanner_name, verdict (CLEAN | BENIGN_CRACK_OR_TOOL | SUSPICIOUS_CAUTION | MALICIOUS_NON_CRACK | INCONCLUSIVE), \
                   risk_score (integer 0-100: 0 if INCONCLUSIVE/error/not-in-db, 0-15 CLEAN, 16-39 BENIGN_CRACK_OR_TOOL, 40-69 SUSPICIOUS_CAUTION, 70-100 MALICIOUS_NON_CRACK), \
                   summary (2-3 plain-English sentences), and key_findings (2-3 short bullet strings). Never invent findings not in the JSON.");

        let intro = format!(
            "Analyze ONLY the results from scanner `{scanner_name}` (scanner_id: `{scanner_id}`) for file {}.\n\n\
             SINGLE-SCANNER TELEMETRY JSON:\n",
            quoted_name(file_name)
        );
        let prompt_within = |max: usize| {
            let room = max.saturating_sub(intro.len() + 100).max(2_000);
            let data = if payload_str.len() > room { truncate_utf8(payload_str, room) } else { payload_str.to_string() };
            format!("{intro}{}", fence(&data))
        };
        let user_prompt = prompt_within(usize::MAX);

        let req = ChatRequest {
            system: &sys,
            user: &user_prompt,
            format: ReplyFormat::ScannerJson,
            max_tokens: 6_000,
            temperature: 0.0,
            shorten: &prompt_within,
        };
        let (mut parsed, _) = self
            .run_failover(cfg, &req, extract_scanner_summary_json, &mut |_| {})
            .await?;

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
    fn overloaded_models_are_tried_last_for_a_while() {
        let profile = AiApiProfile::new("busy", AiProvider::OpenaiCompatible, "k", "http://busy.test", "");
        let order = || {
            let mut c = vec![("a".to_string(), ()), ("b".to_string(), ()), ("c".to_string(), ())];
            busy_models::move_to_back(&profile, &mut c);
            c.into_iter().map(|(m, _)| m).collect::<String>()
        };
        assert_eq!(order(), "abc");
        busy_models::mark(&profile, "a");
        assert_eq!(order(), "bca");
        busy_models::clear(&profile, "a");
        assert_eq!(order(), "abc");
    }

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
    fn a_verified_windows_file_is_never_reported_as_a_crack() {
        let reply = r#"{"verdict":"BENIGN_CRACK_OR_TOOL","risk_score":35,"confidence":"HIGH","has_non_crack_behavior":false,
            "plain_english_summary":"This is a modified copy without a signature.","executive_summary":"Patched binary."}"#;
        let metrics = crate::static_types::BasicFileMetrics {
            file_name: "notepad.exe".into(),
            abs_path: "C:/Windows/notepad.exe".into(),
            ext: ".exe".into(),
            sha256: String::new(),
            sha1: String::new(),
            md5: String::new(),
            total_size: 1,
            magic_bytes: vec![],
            magic_hex: String::new(),
            detected_format: String::new(),
            overall_entropy: 0.0,
        };
        let mut local = crate::static_types::build_hash_only_report(metrics, "Valid", "", None);
        let analyze = |local: &LocalStaticReport| {
            let mut res = extract_json_object(reply).unwrap();
            correct_verdict_for_windows_file(&mut res, local);
            res
        };

        // Signed by another vendor: cracks and tools can be signed, so the verdict stays.
        assert_eq!(analyze(&local).verdict, "BENIGN_CRACK_OR_TOOL");

        local.authenticode["IsOSBinary"] = json!(true);
        local.authenticode["SignerSubject"] = json!("CN=Microsoft Windows");
        let res = analyze(&local);
        assert_eq!(res.verdict, "CLEAN");
        assert!(res.risk_score <= 10);
        assert!(!res.plain_english_summary.contains("modified copy"));

        let facts = verified_signature_facts(&local.authenticode);
        assert!(facts.contains("VALID (signer: CN=Microsoft Windows)"));
        assert!(verified_signature_facts(&json!({"Status": "HashMismatch"})).contains("CHANGED"));
        assert_eq!(verified_signature_facts(&json!({"Status": "Skipped by user"})), "");
        assert_eq!(verified_signature_facts(&Value::Null), "");

        // Real malware evidence is never overruled by the signature.
        let mut malicious = extract_json_object(reply).unwrap();
        malicious.verdict = "MALICIOUS_NON_CRACK".into();
        correct_verdict_for_windows_file(&mut malicious, &local);
        assert_eq!(malicious.verdict, "MALICIOUS_NON_CRACK");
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
    fn lenient_parser_repairs_common_model_mistakes() {
        let raw = r#"Sure! Here is the result:
```json
{"analysis": {"verdict": "malicious non-crack", "risk_score": "88/100", "confidence": "high",
 "plain_english_summary": ["Steals cookies.", "Do not run it."],
 "non_crack_red_flags": [{"title": "Cookie theft", "severity": "critical"}, "Adds a run key"],
 "recommended_actions": "Delete it",
 "scanner_summaries": [{"scanner_id": "virustotal", "verdict": "SUSPICIOUS", "risk_score": 54.6, "summary": "4 hits"}, {"scanner_id": "broken"}]}}
```
Stay safe {really}!"#;
        let r = extract_json_object(raw).unwrap();
        assert_eq!((r.verdict.as_str(), r.risk_score), ("MALICIOUS_NON_CRACK", 88));
        assert_eq!(r.confidence, "HIGH");
        assert_eq!(r.plain_english_summary, "Steals cookies. Do not run it.");
        assert_eq!(r.executive_summary, r.plain_english_summary);
        assert_eq!(r.non_crack_red_flags.len(), 2);
        assert_eq!(r.non_crack_red_flags[0].severity, "CRITICAL");
        assert_eq!(r.recommended_actions, vec!["Delete it"]);
        assert_eq!(r.scanner_summaries.len(), 1);
        assert_eq!(r.scanner_summaries[0].risk_score, Some(55));
        assert_eq!(r.scanner_summaries[0].verdict, "SUSPICIOUS_CAUTION");

        assert!(extract_json_object("I cannot help with that.").is_err());
        assert!(extract_json_object("{\"verdict\": \"CLEAN\"}").is_err(), "needs a summary");
        assert_eq!(json_score(Some(&json!(400))), Some(100));
        assert_eq!(normalize_verdict("Not malicious"), Some("CLEAN"));
    }

    #[test]
    fn verdict_and_score_are_kept_consistent() {
        assert_eq!(align_verdict_and_score("CLEAN", 60), ("SUSPICIOUS_CAUTION".into(), 60));
        assert_eq!(align_verdict_and_score("MALICIOUS_NON_CRACK", 20), ("MALICIOUS_NON_CRACK".into(), 70));
        assert_eq!(align_verdict_and_score("INCONCLUSIVE", 0), ("INCONCLUSIVE".into(), 0));
        assert_eq!(align_verdict_and_score("BENIGN_CRACK_OR_TOOL", 25), ("BENIGN_CRACK_OR_TOOL".into(), 25));
    }

    #[test]
    fn requests_only_carry_parameters_the_model_accepts() {
        let req = ChatRequest { system: "sys", user: "hi", format: ReplyFormat::AnalysisJson, max_tokens: 99, temperature: 0.0, shorten: &|_| "hi".into() };
        let build = |p: AiProvider, base: &str, model: &str| {
            chat_body(&p, model, &req, ChatQuirks::initial(&p, base, model))
        };
        let claude = build(AiProvider::Anthropic, "https://api.anthropic.com/v1", "claude-sonnet-5-6");
        assert!(claude.get("temperature").is_none(), "current Claude models reject temperature");
        assert_eq!(claude["system"], "sys");
        let openai = build(AiProvider::OpenaiCompatible, "https://api.openai.com/v1", "gpt-6-luna");
        assert!(openai.get("temperature").is_none() && openai.get("max_tokens").is_none());
        assert_eq!(openai["max_completion_tokens"], 99);
        let groq = build(AiProvider::OpenaiCompatible, "https://api.groq.com/openai/v1", "openai/gpt-oss-120b");
        assert_eq!(groq["temperature"], 0.0);

        let mut q = ChatQuirks::initial(&AiProvider::OpenaiCompatible, "http://x/v1", "m");
        assert!(q.relax("Unsupported value: 'temperature' does not support 0"));
        assert!(q.relax("'response_format' is not supported"));
        assert!(q.relax("system role is not supported"));
        assert!(!q.relax("system role is not supported"), "must not loop forever");
        let merged = chat_body(&AiProvider::OpenaiCompatible, "m", &req, q);
        assert_eq!(merged["messages"].as_array().unwrap().len(), 1);
        assert_eq!(merged["messages"][0]["content"], "sys\n\nhi");
    }

    #[test]
    fn reply_text_skips_reasoning_and_reports_refusals() {
        let claude = json!({"stop_reason": "end_turn", "content": [
            {"type": "thinking", "thinking": "", "signature": "x"},
            {"type": "text", "text": "Hello "}, {"type": "text", "text": "there"}]});
        assert_eq!(chat_reply_text(&AiProvider::Anthropic, &claude).unwrap(), "Hello there");
        let refused = json!({"stop_reason": "refusal", "content": []});
        assert!(chat_reply_text(&AiProvider::Anthropic, &refused).is_err());
        let gemini = json!({"candidates": [{"content": {"parts": [
            {"text": "pondering", "thought": true}, {"text": "Answer"}]}}]});
        assert_eq!(chat_reply_text(&AiProvider::Gemini, &gemini).unwrap(), "Answer");
        let local = json!({"choices": [{"message": {"content": "<think>hmm</think>\nDone"}}]});
        assert_eq!(chat_reply_text(&AiProvider::OpenaiCompatible, &local).unwrap(), "Done");
        let router_err = json!({"error": {"message": "upstream down", "code": 502}});
        let e = chat_reply_text(&AiProvider::OpenaiCompatible, &router_err).unwrap_err();
        assert!(e.to_string().contains("upstream down"));
    }

    #[test]
    fn model_level_errors_do_not_abort_the_whole_api() {
        assert!(!is_account_level_error(429, "You exceeded your current quota, please check your plan and billing details."));
        assert!(!is_account_level_error(403, "Project does not have access to model gpt-6-luna"));
        assert!(is_account_level_error(403, "Your API key was reported as leaked"));
        assert!(is_account_level_error(400, "API key not valid. Please pass a valid API key."));
        assert!(is_too_large_error(413, "Request too large for model"));
        assert!(!is_too_large_error(429, "Rate limit reached"));
    }

    #[test]
    fn curated_models_beat_alphabetical_model_lists() {
        let mut p = AiApiProfile::new("OpenAI", AiProvider::OpenaiCompatible, "k", "https://api.openai.com/v1", "");
        p.cached_available_models = ["ada-old", "chatgpt-old", "gpt-3.5-turbo", "gpt-4", "gpt-6-luna", "gpt-6.1-terra"]
            .map(String::from)
            .to_vec();
        let c = build_openai_candidates_from_lists(&p, &[]).unwrap();
        assert_eq!(&c[..2], ["gpt-6-luna", "gpt-6.1-terra"]);
        p.model = "gpt-4".into();
        assert_eq!(build_openai_candidates_from_lists(&p, &[]).unwrap()[0], "gpt-4");
    }

    #[test]
    fn filescan_signature_verdict_alone_is_not_treated_as_malware() {
        let intel = ScanIntelligence {
            provider: "FileScan.io".into(),
            popular_threat_label: Some("CONFIRMED_THREAT".into()),
            found_in_db: true,
            ..Default::default()
        };
        let mut run = ScannerRunResult {
            provider: ScannerProvider::Filescan,
            provider_name: "FileScan.io".into(),
            short_label: "FileScan.io".into(),
            elapsed_ms: 1,
            intel: Some(intel),
            error: None,
        };
        let base = ScannerAiSummary {
            scanner_id: "filescan".into(),
            scanner_name: "FileScan.io".into(),
            verdict: "BENIGN_CRACK_OR_TOOL".into(),
            risk_score: Some(25),
            summary: "Patched binary".into(),
            key_findings: vec![],
            model_used: None,
        };
        let mut only_signature = base.clone();
        reconcile_scanner_summary(&mut only_signature, &run);
        assert_eq!(only_signature.verdict, "SUSPICIOUS_CAUTION");

        if let Some(i) = run.intel.as_mut() {
            i.categorized_detections.counts_by_bucket.insert("high_severity_malware".into(), 1);
        }
        let mut backed_up = base;
        reconcile_scanner_summary(&mut backed_up, &run);
        assert_eq!(backed_up.verdict, "MALICIOUS_NON_CRACK");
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
        // Anthropic lists newest models first, so its order is kept.
        assert_eq!(a, vec!["claude-sonnet-4-20250514", "claude-3-5-haiku-latest"]);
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
            .ask_followup(&cfg, "Is this safe?", &json!({}), &dummy_analysis, &[], &mut |_| {})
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
            .ask_followup(&cfg, "Check fallback", &json!({}), &dummy, &[], &mut |_| {})
            .await
            .expect("should auto-fallback from model-a:free to model-b:free");
        assert_eq!(reply, "Fallback model-b:free succeeded!");
        assert_eq!(analyst.active_model, "model-b:free");
    }
}
