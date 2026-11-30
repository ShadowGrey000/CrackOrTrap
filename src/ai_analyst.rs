//! Multi-provider AI Threat & Crack-vs-Non-Crack Analyst (Google Gemini, OpenAI-Compatible, Anthropic Claude).

use crate::config::{AiProvider, AppConfig};
use crate::scanner::{MultiScanBundle, ScanIntelligence};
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
}

const GEMINI_FALLBACK_CHAIN: &[(&str, &str)] = &[
    ("gemini-3-flash-preview", "v1beta"),
    ("gemini-3.8-flash", "v1"),
    ("gemini-3.5-flash-lite", "v1"),
    ("gemini-3.1-flash-lite", "v1"),
    ("gemini-flash-lite-latest", "v1beta"),
    ("gemini-3.7-flash", "v1"),
    ("gemini-3.6-flash", "v1"),
];

const SYSTEM_INSTRUCTION: &str = r#"You are a senior malware reverse-engineer, threat intelligence analyst, and Windows security specialist.

Analyze combined local static/PE/YARA-X triage data AND cloud scanner telemetry (AV detections, sandbox behaviour_summary, MITRE ATT&CK techniques, YARA/Sigma/IDS rules, contacted infrastructure, dropped files, digital signatures, and community comments).

The user frequently checks Windows binaries, game cracks, patchers, trainers, DLC unlockers, and activators. You MUST clearly separate:

1. EXPECTED CRACK / PATCHER / HACKTOOL / PACKER ARTIFACTS (often benign false-positives):
   - AV detections strictly labeled HackTool, Crack, Keygen, Patcher, GameHack, Trainer, RiskWare, PUA/PUP, Not-a-Virus, SteamEmu, Goldberg, OnlineFix, CreamAPI, Koalageddon, Activator, KMS, or generic AI/ML flags caused solely by packing.
   - Commercial packers/protectors (UPX, VMProtect, Themida, Enigma, SteamStub) WITHOUT stealer/C2/persistence behavior.
   - Unsigned binaries or broken/modified Authenticode signatures (`HashMismatch`, FileScan.io `PE003` "invalid certificate signature / modified after being signed") on a patched game or application binary — FileScan.io automatically labels any modified signed PE as `CONFIRMED THREAT`, which alone is an EXPECTED crack artifact, NOT proof of malware!
   - Generic static PE API import heuristics (e.g. FileScan.io flagging `GetAsyncKeyState` as "keylogger", `VirtualAlloc`/`QueueUserAPC`/`ResumeThread` as "code injection", or VM/privilege discovery APIs on normal game engines or launchers) WITHOUT actual stealer, C2, persistence, or real malware AV detections.
   - Standard Windows OS sandbox noise (CRL/OCSP certificate validation, normal OS/game telemetry).

2. NON-CRACK MALICIOUS BEHAVIORS (TRUE RED FLAGS — trojanized crack / harmful virus / malware / stealer):
   - Infostealers / Credential Theft: Browser profiles (Login Data, Local State, Cookies, key4.db), Discord tokens/leveldb, Telegram tdata, Steam ssfn theft, DPAPI/Vault, crypto wallets (Exodus, Electrum, MetaMask, Phantom, Atomic), clipboard crypto hijacking.
   - Suspicious Network / C2 / Exfiltration: Malicious IPs/domains, Discord webhooks, Telegram Bot API, raw IP C2, paste sites, downloading second-stage payloads.
   - Persistence & System Tampering: Run/RunOnce registry keys, Scheduled Tasks (schtasks), Startup folder drops, WMI persistence, Windows Services, Windows Defender disabling/exclusions (Add-MpPreference), UAC bypass, shadow copy deletion (vssadmin).
   - Real Malware Families & Post-Exploitation: Tier-1 AV consensus or YARA/Sigma/IDS/sandbox hits identifying real malware families (Lumma, RedLine, Vidar, Stealc, Raccoon, AsyncRAT, Remcos, XWorm, AgentTesla, XMRig, SmokeLoader, Amadey, Cobalt Strike), process injection into system processes, obfuscated PowerShell/LOLBins, malicious dropped executables.
   - Community Intelligence: Comments confirming a clean scene release OR warning of a trojanized stealer.

RULES OF EVIDENCE:
- PRIMARY MISSION OF THE SUMMARY: Answer clearly and directly whether this file ACTUALLY ACTS AS HARMFUL MALWARE (virus, infostealer, RAT, cryptominer, persistence/C2) OR ONLY ACTS AS A CRACK / PATCHED BINARY / SAFE TOOL.
- Base EVERY claim strictly on the supplied JSON telemetry. Never invent hashes, IPs, AV names, or events.
- Do NOT falsely mark a clean crack or patched game binary as MALICIOUS_NON_CRACK solely because AV engines label it HackTool/Crack/Generic OR solely because FileScan.io gave `CONFIRMED THREAT` due to a broken digital signature (`PE003`) or generic static API imports.
- NEVER declare a heavily packed, brand-new binary with zero sandbox execution as CLEAN — use SUSPICIOUS_CAUTION and explain blind spots in data_coverage_limitations.
- If there IS clear evidence of stealer/C2/persistence/Defender tampering/real malware family, set has_non_crack_behavior = true and verdict = "MALICIOUS_NON_CRACK".
- IMPORTANT FOR NON-ADVANCED USERS: Populate `plain_english_summary` (2-3 short, friendly, everyday sentences with ZERO technical jargon — state clearly whether this file acts like harmful malware/virus/password-stealer OR just a normal crack/safe file) AND `plain_english_bullets` (3-4 short, easy-to-read bullet points answering: Harmful Malware or Crack?, Did antivirus scanners find a virus/stealer?, Any password-stealing or sneaky background behavior?, What should you do?).

Return ONLY a valid JSON object matching this exact schema (no markdown wrapping if possible):
{
  "verdict": "CLEAN" | "BENIGN_CRACK_OR_TOOL" | "SUSPICIOUS_CAUTION" | "MALICIOUS_NON_CRACK",
  "risk_score": 0-100,
  "confidence": "HIGH" | "MEDIUM" | "LOW",
  "has_non_crack_behavior": true | false,
  "plain_english_summary": "Simple everyday explanation for a non-technical user (no jargon)",
  "plain_english_bullets": ["Simple point 1", "Simple point 2", "Simple point 3"],
  "executive_summary": "2-4 sentence technical executive verdict",
  "non_crack_assessment": "Detailed separation of expected crack behavior vs non-crack malicious behavior",
  "expected_crack_behaviors": ["..."],
  "non_crack_red_flags": [{"category": "...", "severity": "CRITICAL|HIGH|MEDIUM|LOW", "title": "...", "evidence": "..."}],
  "av_consensus_analysis": "...",
  "behavioral_and_network_findings": "...",
  "static_and_signature_findings": "...",
  "malware_families_identified": ["..."],
  "data_coverage_limitations": ["..."],
  "recommended_actions": ["..."]
}"#;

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
            "recommended_actions": { "type": "ARRAY", "items": { "type": "STRING" } }
        },
        "required": [
            "verdict", "risk_score", "confidence", "has_non_crack_behavior",
            "plain_english_summary", "plain_english_bullets",
            "executive_summary", "non_crack_assessment", "expected_crack_behaviors",
            "non_crack_red_flags", "av_consensus_analysis",
            "behavioral_and_network_findings", "static_and_signature_findings",
            "malware_families_identified", "data_coverage_limitations", "recommended_actions"
        ]
    })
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
            if k == "raw" {
                continue;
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
        "crowdsourced_yara": scan.crowdsourced_yara,
        "crowdsourced_ids": scan.crowdsourced_ids,
        "sigma_results": scan.sigma_results,
        "behaviour_summary": scan.behaviour_summary,
        "mitre_attack": scan.mitre_attack,
        "community_comments": scan.community_comments,
        "relationships": scan.relationships,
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
                "provider": r.provider_name,
                "elapsed_ms": r.elapsed_ms,
                "error": r.error,
                "result": r.intel.as_ref().map(compact_single_scan),
            })
        })
        .collect();

    json!({
        "local_static_triage": local,
        "scanners_run": bundle.providers_label(),
        "combined_stats": bundle.combined_stats(),
        "combined_detection_buckets": bundle.combined_bucket_counts(),
        "scanner_results": scanners_json,
    })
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
        let mut payload_str = serde_json::to_string_pretty(&compact)?;
        if payload_str.len() > 115_000 {
            payload_str.truncate(115_000);
            payload_str.push_str("\n... [truncated]");
        }

        let user_prompt = format!(
            "Analyze the combined multi-scanner security telemetry for the file '{}'.\n\
             Scanners executed: {}.\n\
             Synthesize findings across ALL scanners and local static/PE/YARA-X triage. \
             Pay special attention to whether the file exhibits ANY non-crack malicious behavior \
             (infostealer, browser/wallet/Discord/Telegram theft, C2/network exfiltration, persistence, \
             Defender tampering, process injection, cryptominer, RAT/backdoor, malicious dropped payloads) \
             versus expected crack/patcher/loader/packer false-positive artifacts.\n\n\
             TELEMETRY JSON:\n{}",
            local.file_name,
            bundle.providers_label(),
            payload_str
        );

        match cfg.ai.provider {
            AiProvider::Gemini => {
                let (res, model) = self
                    .call_gemini_structured(cfg, &user_prompt, &mut status_cb)
                    .await?;
                Ok((res, model, compact))
            }
            AiProvider::OpenaiCompatible => {
                let (res, model) = self
                    .call_openai_structured(cfg, &user_prompt, &mut status_cb)
                    .await?;
                Ok((res, model, compact))
            }
            AiProvider::Anthropic => {
                let (res, model) = self
                    .call_anthropic_structured(cfg, &user_prompt, &mut status_cb)
                    .await?;
                Ok((res, model, compact))
            }
        }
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
        for (model, api_ver) in candidates {
            status_cb(&format!("Querying Google Gemini ({model})..."));
            let url = format!("{base}/{api_ver}/models/{model}:generateContent");
            let body = json!({
                "system_instruction": { "parts": [{ "text": SYSTEM_INSTRUCTION }] },
                "contents": [{ "role": "user", "parts": [{ "text": user_prompt }] }],
                "generationConfig": {
                    "temperature": 0.15,
                    "responseMimeType": "application/json",
                    "responseSchema": gemini_response_schema(),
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
                            Err(e) => errors.push(format!("{model}: {e}")),
                        }
                    } else {
                        let txt = resp.text().await.unwrap_or_default();
                        let short: String = txt.chars().take(130).collect();
                        errors.push(format!("{model} ({api_ver}): HTTP {} {short}", status.as_u16()));
                        status_cb(&format!(
                            "Model {model} returned HTTP {}, trying fallback...",
                            status.as_u16()
                        ));
                    }
                }
                Err(e) => {
                    errors.push(format!("{model}: {e}"));
                    status_cb(&format!("Model {model} failed, trying fallback..."));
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
            "temperature": 0.15,
            "response_format": { "type": "json_object" },
            "messages": [
                { "role": "system", "content": SYSTEM_INSTRUCTION },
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
                    "temperature": 0.15,
                    "messages": [
                        { "role": "system", "content": SYSTEM_INSTRUCTION },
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
            "max_tokens": 2048,
            "temperature": 0.15,
            "system": SYSTEM_INSTRUCTION,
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
}
