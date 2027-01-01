//! Runtime loader for external detection indicators (`rules/indicators.toml`)
//! and AI analyst instructions (`rules/ai_system_prompt.txt`).
//!
//! Keeping these datasets external keeps the compiled executables lean and
//! avoids embedding malware/IOC keywords inside the application binaries.

#![allow(dead_code)]

use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Debug, Clone, Default, Deserialize)]
pub struct IndicatorsConfig {
    #[serde(default)]
    pub av_classification: AvClassificationRules,
    #[serde(default)]
    pub behavior: BehaviorRules,
    #[serde(default)]
    pub floss: FlossRules,
    #[serde(default)]
    pub pe: PeRules,
    #[serde(default)]
    pub lnk: LnkRules,
    #[serde(default)]
    pub ioc: IocRules,
    #[serde(default)]
    pub prompt_injection: PromptInjectionRules,
}

/// Lowercase phrases that try to steer an AI instead of describing something.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PromptInjectionRules {
    #[serde(default)]
    pub phrases: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AvClassificationRules {
    #[serde(default)]
    pub high_severity_keywords: Vec<String>,
    #[serde(default)]
    pub crack_hacktool_keywords: Vec<String>,
    #[serde(default)]
    pub packer_keywords: Vec<String>,
    #[serde(default)]
    pub generic_ml_keywords: Vec<String>,
    #[serde(default)]
    pub fallback_generic_keywords: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct BehaviorRules {
    #[serde(default)]
    pub sensitive_terms: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PatternDescription {
    pub pattern: String,
    pub description: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FlossRules {
    #[serde(default)]
    pub high_ioc_patterns: Vec<PatternDescription>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PeRules {
    #[serde(default)]
    pub suspicious_apis: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub packer_sections: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct LnkRules {
    #[serde(default)]
    pub lolbins: Vec<PatternDescription>,
    #[serde(default)]
    pub flags: Vec<PatternDescription>,
    #[serde(default)]
    pub script_hosts: Vec<String>,
    #[serde(default)]
    pub masquerade_icons: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IocPatternRule {
    pub name: String,
    pub severity: String,
    pub regex: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct IocRules {
    #[serde(default)]
    pub suspicious_patterns: Vec<IocPatternRule>,
}

fn candidate_rules_dirs(explicit: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(dir) = explicit {
        if !dir.as_os_str().is_empty() {
            dirs.push(dir.to_path_buf());
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.join("rules"));
            if let Some(gp) = parent.parent() {
                dirs.push(gp.join("rules"));
                if let Some(ggp) = gp.parent() {
                    dirs.push(ggp.join("rules"));
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("rules"));
    }
    #[cfg(test)]
    {
        dirs.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules"));
    }
    dirs
}

fn resolve_rule_file(explicit_dir: Option<&Path>, filename: &str) -> Option<PathBuf> {
    for dir in candidate_rules_dirs(explicit_dir) {
        let p = dir.join(filename);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

static INDICATORS_CACHE: OnceLock<Mutex<HashMap<PathBuf, Arc<IndicatorsConfig>>>> = OnceLock::new();

pub fn load_indicators(rules_dir: Option<&Path>) -> Arc<IndicatorsConfig> {
    let Some(path) = resolve_rule_file(rules_dir, "indicators.toml") else {
        return Arc::new(IndicatorsConfig::default());
    };
    let cache = INDICATORS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(existing) = guard.get(&path) {
            return existing.clone();
        }
    }
    let parsed = fs::read_to_string(&path)
        .ok()
        .and_then(|raw| toml::from_str::<IndicatorsConfig>(&raw).ok())
        .unwrap_or_default();
    let arc = Arc::new(parsed);
    if let Ok(mut guard) = cache.lock() {
        guard.insert(path, arc.clone());
    }
    arc
}

/// Minimal fallback instruction used only if `rules/ai_system_prompt.txt` is missing.
const FALLBACK_AI_PROMPT: &str = r#"You are a Windows software security analyst reviewing file telemetry.
Base every statement strictly on the supplied JSON telemetry and separate benign tool/packer false positives from genuine threats.
Return ONLY a valid JSON object matching this schema:
{
  "verdict": "CLEAN" | "BENIGN_CRACK_OR_TOOL" | "SUSPICIOUS_CAUTION" | "MALICIOUS_NON_CRACK",
  "risk_score": 0-100,
  "confidence": "HIGH" | "MEDIUM" | "LOW",
  "has_non_crack_behavior": true | false,
  "plain_english_summary": "Simple everyday explanation for a non-technical user",
  "plain_english_bullets": ["Point 1", "Point 2", "Point 3"],
  "executive_summary": "2-4 sentence technical verdict",
  "non_crack_assessment": "Separation of benign tool markers vs genuine threats",
  "expected_crack_behaviors": ["..."],
  "non_crack_red_flags": [{"category": "...", "severity": "CRITICAL|HIGH|MEDIUM|LOW", "title": "...", "evidence": "..."}],
  "av_consensus_analysis": "...",
  "behavioral_and_network_findings": "...",
  "static_and_signature_findings": "...",
  "malware_families_identified": ["..."],
  "data_coverage_limitations": ["..."],
  "recommended_actions": ["..."]
}"#;

#[allow(dead_code)]
pub fn load_ai_system_prompt(rules_dir: Option<&Path>) -> String {
    if let Some(path) = resolve_rule_file(rules_dir, "ai_system_prompt.txt") {
        if let Ok(text) = fs::read_to_string(path) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    FALLBACK_AI_PROMPT.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_rules_data_loads_cleanly() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("rules");
        let ind = load_indicators(Some(&dir));
        assert!(!ind.av_classification.high_severity_keywords.is_empty());
        assert!(!ind.av_classification.crack_hacktool_keywords.is_empty());
        assert!(!ind.behavior.sensitive_terms.is_empty());
        assert!(!ind.floss.high_ioc_patterns.is_empty());
        assert!(!ind.pe.suspicious_apis.is_empty());
        assert!(!ind.pe.packer_sections.is_empty());
        assert!(!ind.lnk.lolbins.is_empty());
        assert!(!ind.lnk.flags.is_empty());
        assert!(!ind.ioc.suspicious_patterns.is_empty());
        assert!(!ind.prompt_injection.phrases.is_empty());

        let prompt = load_ai_system_prompt(Some(&dir));
        assert!(prompt.contains("RULES OF EVIDENCE"));
    }
}
