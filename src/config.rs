//! Configuration management (multi-scanner profiles + AI + Display/DPI/Font settings).

use anyhow::{anyhow, Context, Result};
use colored::Colorize;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ScannerProvider {
    Virustotal,
    Metadefender,
    HybridAnalysis,
    Malwarebazaar,
    Triage,
    Filescan,
    Otx,
    Threatfox,
    WindowsDefender,
    Die,
    Capa,
    Floss,
}

impl ScannerProvider {
    pub const ALL: [ScannerProvider; 12] = [
        Self::Virustotal,
        Self::HybridAnalysis,
        Self::Malwarebazaar,
        Self::Threatfox,
        Self::Triage,
        Self::Filescan,
        Self::Otx,
        Self::Metadefender,
        Self::WindowsDefender,
        Self::Die,
        Self::Capa,
        Self::Floss,
    ];

    #[allow(dead_code)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Virustotal => "virustotal",
            Self::Metadefender => "metadefender",
            Self::HybridAnalysis => "hybrid_analysis",
            Self::Malwarebazaar => "malwarebazaar",
            Self::Triage => "triage",
            Self::Filescan => "filescan",
            Self::Otx => "otx",
            Self::Threatfox => "threatfox",
            Self::WindowsDefender => "windows_defender",
            Self::Die => "die",
            Self::Capa => "capa",
            Self::Floss => "floss",
        }
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            Self::Virustotal => "VirusTotal",
            Self::Metadefender => "MetaDefender",
            Self::HybridAnalysis => "Hybrid Analysis",
            Self::Malwarebazaar => "MalwareBazaar",
            Self::Triage => "Hatching Tria.ge",
            Self::Filescan => "FileScan.io",
            Self::Otx => "AlienVault OTX",
            Self::Threatfox => "ThreatFox",
            Self::WindowsDefender => "Win Defender",
            Self::Die => "Detect It Easy",
            Self::Capa => "Mandiant capa",
            Self::Floss => "Mandiant FLOSS",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Virustotal => "VirusTotal API v3",
            Self::Metadefender => "OPSWAT MetaDefender Cloud v4",
            Self::HybridAnalysis => "Hybrid Analysis (Falcon Sandbox v2)",
            Self::Malwarebazaar => "Abuse.ch MalwareBazaar",
            Self::Triage => "Hatching Tria.ge Sandbox",
            Self::Filescan => "FileScan.io (OPSWAT Sandbox)",
            Self::Otx => "AlienVault OTX Threat Intel",
            Self::Threatfox => "Abuse.ch ThreatFox IOCs",
            Self::WindowsDefender => "Local Windows Defender (Offline)",
            Self::Die => "Detect It Easy — Packer/Compiler ID (Offline)",
            Self::Capa => "Mandiant FLARE capa (Offline)",
            Self::Floss => "Mandiant FLARE FLOSS (Offline)",
        }
    }

    pub fn default_base_url(&self) -> &'static str {
        match self {
            Self::Virustotal => "https://www.virustotal.com/api/v3",
            Self::Metadefender => "https://api.metadefender.com/v4",
            Self::HybridAnalysis => "https://hybrid-analysis.com/api/v2",
            Self::Malwarebazaar => "https://mb-api.abuse.ch/api/v1/",
            Self::Triage => "https://tria.ge/api/v0",
            Self::Filescan => "https://www.filescan.io/api",
            Self::Otx => "https://otx.alienvault.com/api/v1",
            Self::Threatfox => "https://threatfox-api.abuse.ch/api/v1/",
            Self::WindowsDefender => "(local MpCmdRun.exe — no URL needed)",
            Self::Die => "(local tools/die/diec.exe — no URL needed)",
            Self::Capa => "(local tools/capa.exe — no URL needed)",
            Self::Floss => "(local tools/floss.exe — no URL needed)",
        }
    }

    pub fn requires_api_key(&self) -> bool {
        !matches!(
            self,
            Self::Malwarebazaar
                | Self::Threatfox
                | Self::WindowsDefender
                | Self::Die
                | Self::Capa
                | Self::Floss
        )
    }

    pub fn is_local_only(&self) -> bool {
        matches!(
            self,
            Self::WindowsDefender | Self::Die | Self::Capa | Self::Floss
        )
    }

    /// True when the service can receive the file itself, not only its hash.
    pub fn can_upload(&self) -> bool {
        matches!(
            self,
            Self::Virustotal | Self::Metadefender | Self::HybridAnalysis | Self::Triage | Self::Filescan
        )
    }

    pub fn default_offline_timeout_label(&self) -> &'static str {
        match self {
            Self::WindowsDefender => "Default (Unlimited)",
            Self::Die => "Default (90s)",
            Self::Capa => "Default (120s–1200s auto)",
            Self::Floss => "Default (120s–600s auto)",
            _ => "Default",
        }
    }

    pub fn default_custom_timeout_secs(&self) -> u64 {
        match self {
            Self::Die => 90,
            _ => 300,
        }
    }

    /// Official website page where the user can create or view their free API key.
    pub fn api_portal_url(&self) -> Option<&'static str> {
        match self {
            Self::Virustotal => Some("https://www.virustotal.com/gui/my-apikey"),
            Self::HybridAnalysis => Some("https://hybrid-analysis.com/profile#api-key"),
            Self::Malwarebazaar => Some("https://auth.abuse.ch/"),
            Self::Threatfox => Some("https://auth.abuse.ch/"),
            Self::Triage => Some("https://tria.ge/account"),
            Self::Filescan => Some("https://www.filescan.io/user/profile"),
            Self::Otx => Some("https://otx.alienvault.com/settings"),
            Self::Metadefender => Some("https://metadefender.opswat.com/account"),
            Self::WindowsDefender => None,
            Self::Die => Some("https://github.com/horsicq/Detect-It-Easy"),
            Self::Capa => Some("https://github.com/mandiant/capa"),
            Self::Floss => Some("https://github.com/mandiant/flare-floss"),
        }
    }

    /// Returns `(mode_badge, supports_virtual_sandbox, plain_english_description)`.
    pub fn scan_mode_info(&self) -> (&'static str, bool, &'static str) {
        match self {
            Self::Virustotal => (
                "HASH + UPLOAD + CLOUD SANDBOX",
                true,
                "Checks 60–70 antivirus engines by SHA-256 hash, uploads unknown files (up to 650 MB), and pulls cloud sandbox behavior & MITRE ATT&CK telemetry.",
            ),
            Self::HybridAnalysis => (
                "HASH + VIRTUAL SANDBOX (VM)",
                true,
                "Checks Falcon Sandbox DB by hash, pulls full VM behavioral/MITRE reports when available, and submits unknown files (up to 100 MB) to Falcon Sandbox VM with Quick Scan fallback.",
            ),
            Self::Malwarebazaar => (
                "HASH LOOKUP ONLY (NO UPLOAD)",
                false,
                "Instant SHA-256 lookup in Abuse.ch's real-world malware database. Never uploads or executes your file.",
            ),
            Self::Threatfox => (
                "HASH LOOKUP ONLY (NO UPLOAD)",
                false,
                "Instant SHA-256 IOC lookup for active stealer/RAT/botnet campaigns. Never uploads your file; reuses MalwareBazaar Auth-Key if blank.",
            ),
            Self::Triage => (
                "HASH + VIRTUAL SANDBOX (VM)",
                true,
                "Checks Tria.ge by hash, and uploads unknown files (up to 100 MB) into a real cloud Virtual Machine sandbox to watch live behavior & extract MITRE TTPs.",
            ),
            Self::Filescan => (
                "HASH + EMULATED SANDBOX",
                true,
                "Checks FileScan.io reputation by hash, and uploads unknown files for rapid static + emulated behavioral sandbox analysis & IOC extraction.",
            ),
            Self::Otx => (
                "HASH LOOKUP ONLY (NO UPLOAD)",
                false,
                "Instant SHA-256 lookup across AlienVault's global threat-intel pulses. Never uploads or executes your file.",
            ),
            Self::Metadefender => (
                "HASH + MULTI-AV UPLOAD",
                false,
                "Checks 30+ antivirus engines by hash and uploads unknown files for multi-AV cloud scanning (static/AV engines, no VM sandbox).",
            ),
            Self::WindowsDefender => (
                "OFFLINE LOCAL ENGINE (NO UPLOAD)",
                false,
                "Runs Microsoft Windows Defender (MpCmdRun.exe) offline on your PC with -DisableRemediation (read-only: never uploads, executes, or deletes your file).",
            ),
            Self::Die => (
                "OFFLINE PACKER / COMPILER ID (<1s)",
                false,
                "Detect It Easy (diec.exe, 100% offline, <1s): identifies packers, protectors, crypters, installers, and compilers.",
            ),
            Self::Capa => (
                "OFFLINE CAPABILITY ENGINE (NO UPLOAD)",
                false,
                "Mandiant FLARE capa (100% offline, read-only): analyzes binary instructions to identify exact capabilities and map them to MITRE ATT&CK & MBC without executing the file.",
            ),
            Self::Floss => (
                "OFFLINE DEOBFUSCATION ENGINE (NO UPLOAD)",
                false,
                "Mandiant FLARE FLOSS (100% offline, read-only): safely emulates functions to extract hidden stack, tight, and decoded strings (hidden URLs and obfuscated indicators) that normal string scanners miss.",
            ),
        }
    }

    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "virustotal" | "vt" | "1" => Some(Self::Virustotal),
            "metadefender" | "opswat" | "md" | "2" => Some(Self::Metadefender),
            "hybrid_analysis" | "hybrid-analysis" | "hybrid" | "ha" | "3" => {
                Some(Self::HybridAnalysis)
            }
            "malwarebazaar" | "mb" | "abusech" | "4" => Some(Self::Malwarebazaar),
            "triage" | "tria.ge" | "hatching" | "5" => Some(Self::Triage),
            "filescan" | "filescan.io" | "fs" | "6" => Some(Self::Filescan),
            "otx" | "alienvault" | "alienvault_otx" | "7" => Some(Self::Otx),
            "threatfox" | "tf" | "8" => Some(Self::Threatfox),
            "windows_defender" | "defender" | "mpcmdrun" | "9" => Some(Self::WindowsDefender),
            "die" | "diec" | "detect_it_easy" | "detect-it-easy" | "10" => Some(Self::Die),
            "capa" | "flare_capa" | "mandiant_capa" | "11" => Some(Self::Capa),
            "floss" | "flare_floss" | "mandiant_floss" | "12" => Some(Self::Floss),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AiProvider {
    Gemini,
    OpenaiCompatible,
    Anthropic,
}

impl AiProvider {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Gemini => "gemini",
            Self::OpenaiCompatible => "openai_compatible",
            Self::Anthropic => "anthropic",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Gemini => "Google Gemini API",
            Self::OpenaiCompatible => {
                "OpenAI-Compatible (OpenAI / OpenRouter / Groq / LM Studio / Ollama)"
            }
            Self::Anthropic => "Anthropic Claude API",
        }
    }

    pub fn default_base_url(&self) -> &'static str {
        match self {
            Self::Gemini => "https://generativelanguage.googleapis.com",
            Self::OpenaiCompatible => "https://api.openai.com/v1",
            Self::Anthropic => "https://api.anthropic.com/v1",
        }
    }

    pub fn default_model(&self) -> &'static str {
        match self {
            Self::Gemini => "(auto fallback: gemini-3.8-flash)",
            Self::OpenaiCompatible => "(auto fallback: provider models)",
            Self::Anthropic => "(auto fallback: claude-sonnet-5-6)",
        }
    }

    /// Base URL implied by a friendly provider name such as `groq` or `ollama` (empty = official default).
    pub fn preset_base_url(name: &str) -> &'static str {
        match name.trim().to_lowercase().as_str() {
            "openai" => "https://api.openai.com/v1",
            "openrouter" => "https://openrouter.ai/api/v1",
            "groq" => "https://api.groq.com/openai/v1",
            "deepseek" => "https://api.deepseek.com/v1",
            "lmstudio" => "http://127.0.0.1:1234/v1",
            "ollama" => "http://127.0.0.1:11434/v1",
            _ => "",
        }
    }

    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "gemini" | "google" | "1" => Some(Self::Gemini),
            "openai_compatible" | "openai-compatible" | "openai" | "openrouter" | "lmstudio"
            | "ollama" | "groq" | "deepseek" | "2" => Some(Self::OpenaiCompatible),
            "anthropic" | "claude" | "3" => Some(Self::Anthropic),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum OfflineTimeoutMode {
    #[default]
    Default,
    Unlimited,
    Custom,
}

#[derive(Debug, Clone, Deserialize)]
struct RawScannerProfile {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    api_key: String,
    #[serde(default)]
    base_url: String,
    #[serde(default = "default_poll_interval")]
    poll_interval_secs: u64,
    #[serde(default)]
    rate_delay_secs: u64,
    #[serde(default)]
    offline_timeout_mode: Option<OfflineTimeoutMode>,
    #[serde(default)]
    offline_timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "RawScannerProfile")]
pub struct ScannerProfile {
    pub enabled: bool,
    pub api_key: String,
    pub base_url: String,
    pub poll_interval_secs: u64,
    pub rate_delay_secs: u64,
    pub offline_timeout_mode: OfflineTimeoutMode,
    pub offline_timeout_secs: u64,
}

impl From<RawScannerProfile> for ScannerProfile {
    fn from(raw: RawScannerProfile) -> Self {
        let mode = match raw.offline_timeout_mode {
            Some(m) => m,
            None if raw.offline_timeout_secs > 0 => OfflineTimeoutMode::Custom,
            None => OfflineTimeoutMode::Default,
        };
        Self {
            enabled: raw.enabled,
            api_key: raw.api_key,
            base_url: raw.base_url,
            poll_interval_secs: raw.poll_interval_secs,
            rate_delay_secs: raw.rate_delay_secs,
            offline_timeout_mode: mode,
            offline_timeout_secs: raw.offline_timeout_secs,
        }
    }
}

impl ScannerProfile {
    pub fn new(enabled: bool, poll: u64) -> Self {
        Self {
            enabled,
            api_key: String::new(),
            base_url: String::new(),
            poll_interval_secs: poll,
            rate_delay_secs: 0,
            offline_timeout_mode: OfflineTimeoutMode::Default,
            offline_timeout_secs: 0,
        }
    }

    pub fn effective_url(&self, provider: ScannerProvider) -> String {
        let u = self.base_url.trim();
        let raw = if u.is_empty() {
            provider.default_base_url().to_string()
        } else {
            u.trim_end_matches('/').to_string()
        };
        if provider == ScannerProvider::HybridAnalysis {
            // Hybrid Analysis redirects www.hybrid-analysis.com -> hybrid-analysis.com (301),
            // which turns POST /quick-scan/file or /submit/file into GET /quick-scan/file (HTTP 400).
            if let Some(rest) = raw.strip_prefix("https://www.hybrid-analysis.com") {
                return format!("https://hybrid-analysis.com{rest}");
            }
            if let Some(rest) = raw.strip_prefix("http://www.hybrid-analysis.com") {
                return format!("https://hybrid-analysis.com{rest}");
            }
        }
        raw
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiScannerSettings {
    #[serde(default = "default_vt_profile")]
    pub virustotal: ScannerProfile,
    #[serde(default = "default_md_profile")]
    pub metadefender: ScannerProfile,
    #[serde(default = "default_ha_profile")]
    pub hybrid_analysis: ScannerProfile,
    #[serde(default = "default_mb_profile")]
    pub malwarebazaar: ScannerProfile,
    #[serde(default = "default_off_profile")]
    pub triage: ScannerProfile,
    #[serde(default = "default_off_profile")]
    pub filescan: ScannerProfile,
    #[serde(default = "default_off_profile")]
    pub otx: ScannerProfile,
    #[serde(default = "default_off_profile")]
    pub threatfox: ScannerProfile,
    #[serde(default = "default_defender_profile")]
    pub windows_defender: ScannerProfile,
    #[serde(default = "default_local_on_profile")]
    pub die: ScannerProfile,
    #[serde(default = "default_local_on_profile")]
    pub capa: ScannerProfile,
    #[serde(default = "default_local_on_profile")]
    pub floss: ScannerProfile,
}

fn default_vt_profile() -> ScannerProfile {
    ScannerProfile::new(true, 15)
}
fn default_md_profile() -> ScannerProfile {
    ScannerProfile::new(false, 8)
}
fn default_ha_profile() -> ScannerProfile {
    ScannerProfile::new(false, 10)
}
fn default_mb_profile() -> ScannerProfile {
    ScannerProfile::new(false, 10)
}
fn default_off_profile() -> ScannerProfile {
    ScannerProfile::new(false, 10)
}
fn default_defender_profile() -> ScannerProfile {
    ScannerProfile::new(true, 5)
}
fn default_local_on_profile() -> ScannerProfile {
    ScannerProfile::new(true, 5)
}

impl Default for MultiScannerSettings {
    fn default() -> Self {
        Self {
            virustotal: default_vt_profile(),
            metadefender: default_md_profile(),
            hybrid_analysis: default_ha_profile(),
            malwarebazaar: default_mb_profile(),
            triage: default_off_profile(),
            filescan: default_off_profile(),
            otx: default_off_profile(),
            threatfox: default_off_profile(),
            windows_defender: default_defender_profile(),
            die: default_local_on_profile(),
            capa: default_local_on_profile(),
            floss: default_local_on_profile(),
        }
    }
}

impl MultiScannerSettings {
    pub fn get(&self, p: ScannerProvider) -> &ScannerProfile {
        match p {
            ScannerProvider::Virustotal => &self.virustotal,
            ScannerProvider::Metadefender => &self.metadefender,
            ScannerProvider::HybridAnalysis => &self.hybrid_analysis,
            ScannerProvider::Malwarebazaar => &self.malwarebazaar,
            ScannerProvider::Triage => &self.triage,
            ScannerProvider::Filescan => &self.filescan,
            ScannerProvider::Otx => &self.otx,
            ScannerProvider::Threatfox => &self.threatfox,
            ScannerProvider::WindowsDefender => &self.windows_defender,
            ScannerProvider::Die => &self.die,
            ScannerProvider::Capa => &self.capa,
            ScannerProvider::Floss => &self.floss,
        }
    }

    pub fn get_mut(&mut self, p: ScannerProvider) -> &mut ScannerProfile {
        match p {
            ScannerProvider::Virustotal => &mut self.virustotal,
            ScannerProvider::Metadefender => &mut self.metadefender,
            ScannerProvider::HybridAnalysis => &mut self.hybrid_analysis,
            ScannerProvider::Malwarebazaar => &mut self.malwarebazaar,
            ScannerProvider::Triage => &mut self.triage,
            ScannerProvider::Filescan => &mut self.filescan,
            ScannerProvider::Otx => &mut self.otx,
            ScannerProvider::Threatfox => &mut self.threatfox,
            ScannerProvider::WindowsDefender => &mut self.windows_defender,
            ScannerProvider::Die => &mut self.die,
            ScannerProvider::Capa => &mut self.capa,
            ScannerProvider::Floss => &mut self.floss,
        }
    }

    pub fn enabled_providers(&self) -> Vec<ScannerProvider> {
        ScannerProvider::ALL
            .into_iter()
            .filter(|&p| self.get(p).enabled)
            .collect()
    }
}

#[derive(Debug, Clone, Deserialize)]
struct LegacyScannerSettings {
    provider: ScannerProvider,
    #[serde(default)]
    api_key: String,
    #[serde(default)]
    base_url: String,
    #[serde(default = "default_poll_interval")]
    poll_interval_secs: u64,
    #[serde(default)]
    rate_delay_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AiApiProfile {
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub provider: AiProvider,
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub model: String,
    /// When enabled, all scans, retries, per-scanner summaries, and AI chats on this API
    /// strictly use free ($0) models only and auto-fallback across free models.
    #[serde(default)]
    pub free_only: bool,
    /// Cached free models loaded from this API (used for instant auto-fallback without extra network calls).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cached_free_models: Vec<String>,
    /// Cached usable available chat models loaded from this API (used for auto-fallback).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cached_available_models: Vec<String>,
}

impl AiApiProfile {
    pub fn new(
        name: impl Into<String>,
        provider: AiProvider,
        api_key: impl Into<String>,
        base_url: impl Into<String>,
        model: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            enabled: true,
            provider,
            api_key: api_key.into(),
            base_url: base_url.into(),
            model: model.into(),
            free_only: false,
            cached_free_models: Vec::new(),
            cached_available_models: Vec::new(),
        }
    }

    /// Context-aware placeholder/hint describing what happens when `model` is left blank (auto fallback).
    pub fn default_fallback_hint(&self) -> &'static str {
        let url = self.effective_url().to_lowercase();
        if self.free_only {
            match self.provider {
                AiProvider::Gemini => "(auto fallback: free Gemini Flash/Lite)",
                AiProvider::Anthropic => "(FREE ONLY: Claude has no free tier)",
                AiProvider::OpenaiCompatible => {
                    if self.is_local_endpoint() {
                        "(auto fallback: free local models)"
                    } else if url.contains("openrouter.ai") {
                        "(auto fallback: free OpenRouter :free models)"
                    } else if url.contains("groq.com") {
                        "(auto fallback: free Groq models)"
                    } else if url.contains("openai.com") || url.contains("deepseek.com") {
                        "(FREE ONLY: paid-only API — will skip)"
                    } else {
                        "(auto fallback: free API models only)"
                    }
                }
            }
        } else {
            match self.provider {
                AiProvider::Gemini => "(auto fallback: gemini-3.8-flash)",
                AiProvider::Anthropic => "(auto fallback: claude-sonnet-5-6)",
                AiProvider::OpenaiCompatible => {
                    if self.is_local_endpoint() {
                        "(auto fallback: local models)"
                    } else if url.contains("openrouter.ai") {
                        "(auto fallback: OpenRouter models)"
                    } else if url.contains("groq.com") {
                        "(auto fallback: openai/gpt-oss-120b)"
                    } else if url.contains("deepseek.com") {
                        "(auto fallback: deepseek-flash)"
                    } else if url.contains("openai.com") {
                        "(auto fallback: gpt-6-luna)"
                    } else {
                        "(auto fallback: provider models)"
                    }
                }
            }
        }
    }

    pub fn effective_url(&self) -> String {
        let u = self.base_url.trim().trim_end_matches('/');
        if u.is_empty() {
            return self.provider.default_base_url().to_string();
        }
        match self.provider {
            AiProvider::Gemini => {
                let s = u
                    .strip_suffix("/v1beta")
                    .or_else(|| u.strip_suffix("/v1"))
                    .unwrap_or(u);
                s.trim_end_matches('/').to_string()
            }
            AiProvider::OpenaiCompatible => {
                let s = u
                    .strip_suffix("/chat/completions")
                    .or_else(|| u.strip_suffix("/models"))
                    .unwrap_or(u);
                s.trim_end_matches('/').to_string()
            }
            AiProvider::Anthropic => {
                let s = u
                    .strip_suffix("/messages")
                    .or_else(|| u.strip_suffix("/models"))
                    .unwrap_or(u);
                s.trim_end_matches('/').to_string()
            }
        }
    }

    pub fn is_local_endpoint(&self) -> bool {
        if self.provider != AiProvider::OpenaiCompatible {
            return false;
        }
        let u = self.effective_url().to_lowercase();
        u.contains("127.0.0.1") || u.contains("localhost") || u.contains("0.0.0.0") || u.contains("[::1]")
    }

    pub fn has_credentials_or_local(&self) -> bool {
        !self.api_key.trim().is_empty() || self.is_local_endpoint()
    }

    pub fn display_label(&self, idx: usize) -> String {
        let n = self.name.trim();
        if !n.is_empty() {
            return n.to_string();
        }
        match self.provider {
            AiProvider::Gemini => format!("Gemini API #{}", idx + 1),
            AiProvider::OpenaiCompatible => {
                let url = self.effective_url().to_lowercase();
                if url.contains("openrouter.ai") {
                    format!("OpenRouter #{}", idx + 1)
                } else if url.contains("groq.com") {
                    format!("Groq #{}", idx + 1)
                } else if url.contains("deepseek.com") {
                    format!("DeepSeek #{}", idx + 1)
                } else if url.contains("127.0.0.1:1234") {
                    format!("LM Studio #{}", idx + 1)
                } else if url.contains("11434") {
                    format!("Ollama #{}", idx + 1)
                } else if url.contains("openai.com") {
                    format!("OpenAI #{}", idx + 1)
                } else {
                    format!("OpenAI-Compat #{}", idx + 1)
                }
            }
            AiProvider::Anthropic => format!("Anthropic Claude #{}", idx + 1),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiSettings {
    pub provider: AiProvider,
    pub api_key: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub model: String,
    #[serde(default = "default_ai_timeout")]
    pub timeout_secs: u64,
    /// Ordered list of AI API profiles for automatic failover when a provider hits rate/quota/auth limits.
    #[serde(default)]
    pub profiles: Vec<AiApiProfile>,
}

impl AiSettings {
    /// Ensure `profiles` has at least one entry, migrating legacy single-provider fields if needed.
    pub fn ensure_profiles(&mut self) {
        if self.profiles.is_empty() {
            let mut first = AiApiProfile::new(
                "",
                self.provider.clone(),
                self.api_key.clone(),
                self.base_url.clone(),
                self.model.clone(),
            );
            first.name = first.display_label(0);
            self.profiles.push(first);
        } else {
            if self.profiles.len() == 1
                && self.profiles[0].api_key.trim().is_empty()
                && !self.api_key.trim().is_empty()
            {
                self.profiles[0].provider = self.provider.clone();
                self.profiles[0].api_key = self.api_key.clone();
                self.profiles[0].base_url = self.base_url.clone();
                self.profiles[0].model = self.model.clone();
            }
            self.sync_legacy_from_profiles();
        }
    }

    /// Apply a provider / key / URL / model change to the AI API that is tried first.
    ///
    /// A different provider never inherits the current profile's key: an existing profile of that
    /// provider is promoted to the front, otherwise a new one is added and the old one stays as backup.
    pub fn override_primary(
        &mut self,
        provider: Option<&str>,
        api_key: Option<&str>,
        base_url: Option<&str>,
        model: Option<&str>,
    ) -> Result<()> {
        self.ensure_profiles();
        let mut idx = self.profiles.iter().position(|p| p.enabled).unwrap_or(0);
        if let Some(token) = provider {
            let wanted = AiProvider::from_str_loose(token)
                .ok_or_else(|| anyhow!("Unknown AI provider '{}'", token.trim()))?;
            let preset_url = AiProvider::preset_base_url(token);
            let matches = |p: &AiApiProfile| {
                p.provider == wanted
                    && (preset_url.is_empty()
                        || p.effective_url().trim_end_matches("/v1")
                            == preset_url.trim_end_matches("/v1"))
            };
            if !matches(&self.profiles[idx]) {
                let mut chosen = match self.profiles.iter().position(matches) {
                    Some(existing) => self.profiles.remove(existing),
                    None => {
                        let mut fresh = AiApiProfile::new("", wanted, "", preset_url, "");
                        fresh.name = fresh.display_label(0);
                        fresh
                    }
                };
                chosen.enabled = true;
                self.profiles.insert(0, chosen);
                idx = 0;
            }
        }
        let profile = &mut self.profiles[idx];
        profile.enabled = true;
        if let Some(key) = api_key {
            profile.api_key = key.trim().to_string();
        }
        if let Some(url) = base_url {
            profile.base_url = url.trim().to_string();
            profile.cached_free_models.clear();
            profile.cached_available_models.clear();
        }
        if let Some(model) = model {
            profile.model = model.trim().to_string();
        }
        self.sync_legacy_from_profiles();
        Ok(())
    }

    /// Mirror the first enabled profile (or profile #0) back into the legacy top-level fields.
    pub fn sync_legacy_from_profiles(&mut self) {
        let primary = self
            .profiles
            .iter()
            .find(|p| p.enabled)
            .or_else(|| self.profiles.first())
            .cloned();
        if let Some(p) = primary {
            self.provider = p.provider;
            self.api_key = p.api_key;
            self.base_url = p.base_url;
            self.model = p.model;
        }
    }

    /// Enabled AI profiles in priority order (falls back to legacy fields if `profiles` is empty).
    pub fn active_chain(&self) -> Vec<AiApiProfile> {
        if self.profiles.is_empty() {
            let mut p = AiApiProfile::new(
                "",
                self.provider.clone(),
                self.api_key.clone(),
                self.base_url.clone(),
                self.model.clone(),
            );
            p.name = p.display_label(0);
            return vec![p];
        }
        self.profiles.iter().filter(|p| p.enabled).cloned().collect()
    }

    /// Primary active profile (for display summaries).
    pub fn primary_profile(&self) -> AiApiProfile {
        self.active_chain().into_iter().next().unwrap_or_else(|| {
            AiApiProfile::new(
                "",
                self.provider.clone(),
                self.api_key.clone(),
                self.base_url.clone(),
                self.model.clone(),
            )
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SingleScanLimitChoice {
    #[default]
    Unlimited,
    Min2,
    Min5,
    Min10,
    Min30,
    Min60,
    Custom,
}

impl SingleScanLimitChoice {
    pub const ALL: [Self; 7] = [
        Self::Unlimited,
        Self::Min2,
        Self::Min5,
        Self::Min10,
        Self::Min30,
        Self::Min60,
        Self::Custom,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Unlimited => "∞ Unlimited",
            Self::Min2 => "2 min",
            Self::Min5 => "5 min",
            Self::Min10 => "10 min",
            Self::Min30 => "30 min",
            Self::Min60 => "60 min",
            Self::Custom => "Custom",
        }
    }

    pub fn minutes(self) -> Option<u64> {
        match self {
            Self::Min2 => Some(2),
            Self::Min5 => Some(5),
            Self::Min10 => Some(10),
            Self::Min30 => Some(30),
            Self::Min60 => Some(60),
            Self::Unlimited | Self::Custom => None,
        }
    }

    pub fn summary(self, custom_secs: u64) -> String {
        match self {
            Self::Unlimited => "Unlimited".to_string(),
            Self::Custom => format!("{}s", custom_secs.max(10)),
            other => format!("{} min", other.minutes().unwrap_or(5)),
        }
    }

    pub fn short_badge(self, custom_secs: u64) -> String {
        match self {
            Self::Unlimited => "∞".to_string(),
            Self::Custom => format!("{}s", custom_secs.max(10)),
            other => format!("{}m", other.minutes().unwrap_or(5)),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Preferences {
    #[serde(default)]
    pub auto_open_html: bool,
    #[serde(default)]
    pub save_to_desktop: bool,
    #[serde(default = "default_true")]
    pub allow_upload_by_default: bool,
    #[serde(default)]
    pub deep_vt_relationships: bool,
    #[serde(default = "default_true")]
    pub enable_local_pe_yarax: bool,
    #[serde(default)]
    pub single_scan_limit: SingleScanLimitChoice,
    #[serde(default = "default_single_scan_custom_secs")]
    pub single_scan_custom_secs: u64,
    /// The user agreed that files may be uploaded. Until then the app asks before the first upload.
    #[serde(default)]
    pub upload_consent: bool,
    /// Flash the taskbar button and play a sound when a scan ends in the background.
    #[serde(default = "default_true")]
    pub notify_when_done: bool,
    /// Look for a new app version and new YARA-Forge rules once a day.
    #[serde(default = "default_true")]
    pub check_updates: bool,
    /// Unix time of the last successful update check.
    #[serde(default)]
    pub last_update_check: i64,
    /// Check new files in the Downloads folder (hash lookups and local analysis, never an upload).
    #[serde(default)]
    pub watch_downloads: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiSettings {
    /// Display DPI / UI zoom factor (0.75 to 1.75; 1.0 = native OS scale)
    #[serde(default = "default_ui_scale")]
    pub ui_scale: f32,
    /// Base body font size in points (10.0 to 18.0; 13.0 = default)
    #[serde(default = "default_font_size")]
    pub font_size: f32,
    /// Selected visual style, including the Signal layout and classic HUD accent variants.
    #[serde(default = "default_accent_theme")]
    pub accent_theme: String,
    /// Show holographic background grid lines
    #[serde(default = "default_true")]
    pub show_cyber_grid: bool,
    /// Compact card margins & spacing
    #[serde(default)]
    pub compact_mode: bool,
    /// Expand the Deep Technical Synthesis section by default
    #[serde(default)]
    pub expand_technical_by_default: bool,
    /// Resizable left sidebar width in logical pixels (190.0 to 420.0; 240.0 = default)
    #[serde(default = "default_sidebar_width")]
    pub sidebar_width: f32,
    /// Saved window width in logical pixels
    #[serde(default = "default_window_width")]
    pub window_width: f32,
    /// Saved window height in logical pixels
    #[serde(default = "default_window_height")]
    pub window_height: f32,
    /// Whether the main window was maximized
    #[serde(default)]
    pub window_maximized: bool,
}

fn default_poll_interval() -> u64 {
    15
}
fn default_ai_timeout() -> u64 {
    60
}
fn default_true() -> bool {
    true
}
fn default_single_scan_custom_secs() -> u64 {
    600
}
fn default_ui_scale() -> f32 {
    1.0
}
fn default_font_size() -> f32 {
    13.0
}
fn default_accent_theme() -> String {
    "cyber_cyan".into()
}
fn default_sidebar_width() -> f32 {
    240.0
}
fn default_window_width() -> f32 {
    1300.0
}
fn default_window_height() -> f32 {
    840.0
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            auto_open_html: false,
            save_to_desktop: false,
            allow_upload_by_default: true,
            deep_vt_relationships: false,
            enable_local_pe_yarax: true,
            single_scan_limit: SingleScanLimitChoice::Unlimited,
            single_scan_custom_secs: 600,
            upload_consent: false,
            notify_when_done: true,
            check_updates: true,
            last_update_check: 0,
            watch_downloads: false,
        }
    }
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            ui_scale: 1.0,
            font_size: 13.0,
            accent_theme: "cyber_cyan".into(),
            show_cyber_grid: true,
            compact_mode: false,
            expand_technical_by_default: false,
            sidebar_width: 240.0,
            window_width: 1300.0,
            window_height: 840.0,
            window_maximized: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub scanners: MultiScannerSettings,
    #[serde(default, skip_serializing)]
    scanner: Option<LegacyScannerSettings>,
    pub ai: AiSettings,
    #[serde(default)]
    pub preferences: Preferences,
    #[serde(default)]
    pub ui: UiSettings,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            scanners: MultiScannerSettings::default(),
            scanner: None,
            ai: AiSettings {
                provider: AiProvider::Gemini,
                api_key: String::new(),
                base_url: String::new(),
                model: String::new(),
                timeout_secs: 60,
                profiles: Vec::new(),
            },
            preferences: Preferences::default(),
            ui: UiSettings::default(),
        }
    }
}

impl AppConfig {
    #[allow(dead_code)]
    pub fn effective_ai_url(&self) -> String {
        self.ai.primary_profile().effective_url()
    }

    pub fn enabled_scanner_summary(&self) -> String {
        let mut names: Vec<&str> = self
            .scanners
            .enabled_providers()
            .iter()
            .map(|p| p.short_label())
            .collect();
        if self.preferences.enable_local_pe_yarax {
            names.push("Local PE & YARA-X");
        }
        if names.is_empty() {
            return "NONE".into();
        }
        names.join(" + ")
    }
}

// Keep the original file signatures so existing settings and backups can be opened.
const LOCAL_ENC_MAGIC: &[u8; 8] = b"VTCFG1\x00\x01";
const BACKUP_ENC_MAGIC: &[u8; 8] = b"VTBAK1\x00\x01";
const BACKUP_PBKDF2_ITERS: u32 = 200_000;

#[cfg(windows)]
mod win_crypto {
    use anyhow::{anyhow, Result};
    use std::ptr;

    #[repr(C)]
    struct DataBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CryptProtectData(
            p_data_in: *const DataBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut std::ffi::c_void,
            p_prompt_struct: *mut std::ffi::c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const DataBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const DataBlob,
            pv_reserved: *mut std::ffi::c_void,
            p_prompt_struct: *mut std::ffi::c_void,
            dw_flags: u32,
            p_data_out: *mut DataBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
    }

    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            h_algorithm: *mut std::ffi::c_void,
            pb_buffer: *mut u8,
            cb_buffer: u32,
            dw_flags: u32,
        ) -> i32;
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x01;
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    const APP_ENTROPY: &[u8] = b"VT-Cyber-Sentinel-DPAPI-v1";

    pub fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>> {
        let mut in_buf = plain.to_vec();
        let in_blob = DataBlob {
            cb_data: in_buf.len() as u32,
            pb_data: in_buf.as_mut_ptr(),
        };
        let mut ent_buf = APP_ENTROPY.to_vec();
        let ent_blob = DataBlob {
            cb_data: ent_buf.len() as u32,
            pb_data: ent_buf.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                &ent_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err(anyhow!("Windows DPAPI CryptProtectData failed"));
        }
        let result = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize);
            let v = slice.to_vec();
            LocalFree(out_blob.pb_data as *mut std::ffi::c_void);
            v
        };
        Ok(result)
    }

    pub fn dpapi_unprotect(cipher: &[u8]) -> Result<Vec<u8>> {
        let mut in_buf = cipher.to_vec();
        let in_blob = DataBlob {
            cb_data: in_buf.len() as u32,
            pb_data: in_buf.as_mut_ptr(),
        };
        let mut ent_buf = APP_ENTROPY.to_vec();
        let ent_blob = DataBlob {
            cb_data: ent_buf.len() as u32,
            pb_data: ent_buf.as_mut_ptr(),
        };
        let mut out_blob = DataBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                &ent_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err(anyhow!("Windows DPAPI CryptUnprotectData failed (wrong Windows account or corrupted config.enc)"));
        }
        let result = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize);
            let v = slice.to_vec();
            LocalFree(out_blob.pb_data as *mut std::ffi::c_void);
            v
        };
        Ok(result)
    }

    pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
        let status = unsafe {
            BCryptGenRandom(
                ptr::null_mut(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status != 0 {
            return Err(anyhow!("Windows BCryptGenRandom failed (status 0x{status:X})"));
        }
        Ok(())
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let mut dk = Vec::with_capacity(dk_len);
    let blocks = dk_len.div_ceil(32);
    for block_idx in 1..=(blocks as u32) {
        let mut salt_blk = Vec::with_capacity(salt.len() + 4);
        salt_blk.extend_from_slice(salt);
        salt_blk.extend_from_slice(&block_idx.to_be_bytes());
        let mut u = hmac_sha256(password, &salt_blk);
        let mut t = u;
        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for i in 0..32 {
                t[i] ^= u[i];
            }
        }
        dk.extend_from_slice(&t);
    }
    dk.truncate(dk_len);
    dk
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn xor_keystream(enc_key: &[u8; 32], nonce: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (idx, chunk) in data.chunks(32).enumerate() {
        let mut ctr_in = [0u8; 20];
        ctr_in[..16].copy_from_slice(nonce);
        ctr_in[16..20].copy_from_slice(&(idx as u32).to_be_bytes());
        let ks = hmac_sha256(enc_key, &ctr_in);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
    }
    out
}

/// Encrypt bytes into a portable password-protected `.cotbackup` blob (PBKDF2-HMAC-SHA256 + Encrypt-then-MAC).
pub fn encrypt_portable_backup(plain: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    if passphrase.chars().count() < MIN_BACKUP_PASSPHRASE {
        return Err(anyhow!("Backup passphrase must be at least {MIN_BACKUP_PASSPHRASE} characters."));
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 16];
    #[cfg(windows)]
    {
        win_crypto::random_bytes(&mut salt)?;
        win_crypto::random_bytes(&mut nonce)?;
    }
    #[cfg(not(windows))]
    {
        let seed = format!("{:?}", std::time::SystemTime::now());
        let h1 = Sha256::digest(seed.as_bytes());
        salt.copy_from_slice(&h1[..16]);
        nonce.copy_from_slice(&h1[16..32]);
    }

    let dk = pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, BACKUP_PBKDF2_ITERS, 64);
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    enc_key.copy_from_slice(&dk[..32]);
    mac_key.copy_from_slice(&dk[32..64]);

    let ciphertext = xor_keystream(&enc_key, &nonce, plain);

    let mut blob = Vec::with_capacity(8 + 4 + 16 + 16 + ciphertext.len() + 32);
    blob.extend_from_slice(BACKUP_ENC_MAGIC);
    blob.extend_from_slice(&BACKUP_PBKDF2_ITERS.to_be_bytes());
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    let tag = hmac_sha256(&mac_key, &blob);
    blob.extend_from_slice(&tag);
    Ok(blob)
}

/// Decrypt a portable password-protected `.cotbackup` blob (verifies HMAC-SHA256 tag before decrypting).
pub fn decrypt_portable_backup(blob: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    // Min size: 8 magic + 4 iters + 16 salt + 16 nonce + 32 tag = 76 bytes
    if blob.len() < 76 || &blob[..8] != BACKUP_ENC_MAGIC {
        return Err(anyhow!("Not a valid encrypted CrackOrTrap backup file (.cotbackup or .vtbackup)."));
    }
    let iters = u32::from_be_bytes([blob[8], blob[9], blob[10], blob[11]]);
    if !(10_000..=5_000_000).contains(&iters) {
        return Err(anyhow!("Invalid PBKDF2 iteration count in backup header."));
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 16];
    salt.copy_from_slice(&blob[12..28]);
    nonce.copy_from_slice(&blob[28..44]);
    let tag_start = blob.len() - 32;
    let payload_without_tag = &blob[..tag_start];
    let expected_tag = &blob[tag_start..];
    let ciphertext = &blob[44..tag_start];

    let dk = pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, iters, 64);
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    enc_key.copy_from_slice(&dk[..32]);
    mac_key.copy_from_slice(&dk[32..64]);

    let actual_tag = hmac_sha256(&mac_key, payload_without_tag);
    if !ct_eq(&actual_tag, expected_tag) {
        return Err(anyhow!("Wrong passphrase or corrupted/tampered backup file."));
    }
    Ok(xor_keystream(&enc_key, &nonce, ciphertext))
}

/// The backup holds every API key and leaves this PC, so very short passphrases are refused.
pub const MIN_BACKUP_PASSPHRASE: usize = 8;

/// Export ALL settings (including all Scanner API keys, AI key, preferences & UI settings) into an encrypted `.vtbackup` file.
pub fn export_encrypted_config(dest_path: &Path, cfg: &AppConfig, passphrase: &str) -> Result<()> {
    let toml_text = toml::to_string_pretty(cfg).context("Failed to serialize settings for export")?;
    let encrypted = encrypt_portable_backup(toml_text.as_bytes(), passphrase)?;
    fs::write(dest_path, &encrypted)
        .with_context(|| format!("Failed to write encrypted backup to {}", dest_path.display()))?;
    Ok(())
}

/// Import ALL settings from an encrypted `.vtbackup` file (or legacy plaintext `.toml` if selected).
pub fn import_encrypted_config(src_path: &Path, passphrase: &str) -> Result<AppConfig> {
    let raw = fs::read(src_path)
        .with_context(|| format!("Failed to read backup file {}", src_path.display()))?;
    let toml_str = if raw.starts_with(BACKUP_ENC_MAGIC) {
        let plain = decrypt_portable_backup(&raw, passphrase)?;
        String::from_utf8(plain).context("Decrypted backup is not valid UTF-8")?
    } else if raw.starts_with(LOCAL_ENC_MAGIC) {
        #[cfg(windows)]
        {
            let plain = win_crypto::dpapi_unprotect(&raw[8..])?;
            String::from_utf8(plain).context("Decrypted config.enc is not valid UTF-8")?
        }
        #[cfg(not(windows))]
        {
            return Err(anyhow!("DPAPI config.enc can only be decrypted on Windows."));
        }
    } else {
        String::from_utf8(raw).context("File is neither an encrypted settings backup nor valid UTF-8 TOML")?
    };

    let mut cfg = toml::from_str::<AppConfig>(&toml_str)
        .context("Decrypted settings data is not valid CrackOrTrap configuration")?;
    normalize_config(&mut cfg);
    Ok(cfg)
}

/// Returns true if the given file is a password-protected `.cotbackup` or legacy `.vtbackup` archive.
pub fn is_encrypted_backup_file(path: &Path) -> bool {
    fs::read(path)
        .map(|b| b.starts_with(BACKUP_ENC_MAGIC))
        .unwrap_or(false)
}

pub struct AppPaths {
    pub root_dir: PathBuf,
    pub config_path: PathBuf,
    pub rules_dir: PathBuf,
    pub reports_dir: PathBuf,
}

impl AppPaths {
    /// Outside `reports`, so clearing old reports never touches quarantined files.
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir.join("quarantine")
    }

    pub fn resolve() -> Self {
        let exe_dir = env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()));

        let root_dir = if let Some(ref d) = exe_dir {
            if d.join("config.enc").is_file() || d.join("config.toml").is_file() || d.join("rules").is_dir() {
                d.clone()
            } else if let Some(grandparent) = d.parent().and_then(|p| p.parent()) {
                if grandparent.join("config.enc").is_file()
                    || grandparent.join("config.toml").is_file()
                    || grandparent.join("rules").is_dir()
                {
                    grandparent.to_path_buf()
                } else {
                    d.clone()
                }
            } else {
                d.clone()
            }
        } else {
            env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
        };

        let config_path = root_dir.join("config.enc");
        let rules_dir = root_dir.join("rules");
        let reports_dir = root_dir.join("reports");
        let _ = fs::create_dir_all(&reports_dir);

        Self {
            root_dir,
            config_path,
            rules_dir,
            reports_dir,
        }
    }
}

/// Migrate legacy fields and clamp every user-editable number into its supported range.
fn normalize_config(cfg: &mut AppConfig) {
    if let Some(leg) = cfg.scanner.take() {
        let prof = cfg.scanners.get_mut(leg.provider);
        if prof.api_key.is_empty() && !leg.api_key.is_empty() {
            prof.enabled = true;
            prof.api_key = leg.api_key;
            prof.base_url = leg.base_url;
            prof.poll_interval_secs = leg.poll_interval_secs;
            prof.rate_delay_secs = leg.rate_delay_secs;
        }
    }
    let ui = &mut cfg.ui;
    ui.ui_scale = ui.ui_scale.clamp(0.75, 1.75);
    ui.font_size = ui.font_size.clamp(10.0, 18.0);
    ui.sidebar_width = ui.sidebar_width.clamp(190.0, 420.0);
    ui.window_width = ui.window_width.clamp(960.0, 7680.0);
    ui.window_height = ui.window_height.clamp(620.0, 4320.0);
    cfg.preferences.single_scan_custom_secs =
        cfg.preferences.single_scan_custom_secs.clamp(10, 86400);
    cfg.ai.timeout_secs = cfg.ai.timeout_secs.clamp(20, 180);
    cfg.ai.ensure_profiles();
}

/// Fill empty AI keys from the environment. Google keys only ever go to an official Gemini profile.
fn apply_ai_env_keys(ai: &mut AiSettings) {
    let read = |name: &str| {
        env::var(name)
            .ok()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
    };
    if let Some(key) = read("GOOGLE_API_KEY").or_else(|| read("GEMINI_API_KEY")) {
        if let Some(profile) = ai.profiles.iter_mut().find(|p| {
            p.provider == AiProvider::Gemini
                && p.api_key.trim().is_empty()
                && p.effective_url() == AiProvider::Gemini.default_base_url()
        }) {
            profile.api_key = key;
        }
    }
    if let Some(key) = read("AI_API_KEY") {
        if let Some(first) = ai.profiles.first_mut() {
            if first.api_key.trim().is_empty() && !first.is_local_endpoint() {
                first.api_key = key;
            }
        }
    }
    ai.sync_legacy_from_profiles();
}

/// Load settings, or fall back to defaults when the file cannot be read.
///
/// An unreadable `config.enc` (for example copied from another Windows account) is backed up first,
/// so the next save can never destroy the user's stored API keys. Returns a message to show them.
pub fn load_config_or_default(paths: &AppPaths) -> (AppConfig, Option<String>) {
    let err = match load_config(paths) {
        Ok(cfg) => return (cfg, None),
        Err(e) => e,
    };
    let mut cfg = AppConfig::default();
    normalize_config(&mut cfg);
    let mut notice = format!("Saved settings could not be read, using defaults: {err:#}");
    if let Ok(raw) = fs::read(&paths.config_path) {
        let backup = (0..100)
            .map(|n| match n {
                0 => paths.root_dir.join("config.enc.bak"),
                n => paths.root_dir.join(format!("config.enc.bak{n}")),
            })
            .find(|p| fs::read(p).map(|old| old == raw).unwrap_or(!p.exists()));
        match backup {
            Some(p) if p.exists() || fs::write(&p, &raw).is_ok() => {
                notice.push_str(&format!(" The original file was kept as {}.", p.display()));
            }
            _ => notice.push_str(" The original file could NOT be backed up; saving will replace it."),
        }
    }
    (cfg, Some(notice))
}

pub fn load_config(paths: &AppPaths) -> Result<AppConfig> {
    let legacy_toml = paths.root_dir.join("config.toml");
    let mut migrated_from_plaintext = false;

    let mut cfg = if paths.config_path.is_file() {
        let raw = fs::read(&paths.config_path)
            .with_context(|| format!("Failed to read {}", paths.config_path.display()))?;
        let content = if raw.starts_with(LOCAL_ENC_MAGIC) {
            #[cfg(windows)]
            {
                let plain = win_crypto::dpapi_unprotect(&raw[8..])?;
                String::from_utf8(plain).context("Decrypted config.enc is not valid UTF-8")?
            }
            #[cfg(not(windows))]
            {
                String::from_utf8(raw[8..].to_vec()).context("config.enc is not valid UTF-8")?
            }
        } else {
            String::from_utf8(raw).context("config file is not valid UTF-8")?
        };
        toml::from_str::<AppConfig>(&content)
            .with_context(|| format!("Invalid config in {}", paths.config_path.display()))?
    } else if legacy_toml.is_file() {
        let content = fs::read_to_string(&legacy_toml)
            .with_context(|| format!("Failed to read {}", legacy_toml.display()))?;
        migrated_from_plaintext = true;
        toml::from_str::<AppConfig>(&content)
            .with_context(|| format!("Invalid TOML in {}", legacy_toml.display()))?
    } else {
        AppConfig::default()
    };

    normalize_config(&mut cfg);

    if let Ok(k) = env::var("VT_API_KEY") {
        if !k.trim().is_empty() && cfg.scanners.virustotal.api_key.trim().is_empty() {
            cfg.scanners.virustotal.api_key = k.trim().to_string();
        }
    }
    apply_ai_env_keys(&mut cfg.ai);

    // Seamlessly migrate legacy plaintext config.toml -> encrypted config.enc and remove plaintext file!
    if migrated_from_plaintext && save_config(&paths.config_path, &cfg).is_ok() {
        // Verify the encrypted file decrypts cleanly before removing plaintext config.toml
        if let Ok(verify_bytes) = fs::read(&paths.config_path) {
            if verify_bytes.starts_with(LOCAL_ENC_MAGIC) {
                #[cfg(windows)]
                let verified = win_crypto::dpapi_unprotect(&verify_bytes[8..]).is_ok();
                #[cfg(not(windows))]
                let verified = true;
                if verified {
                    let _ = fs::remove_file(&legacy_toml);
                }
            }
        }
    }

    Ok(cfg)
}

pub fn save_config(path: &Path, cfg: &AppConfig) -> Result<()> {
    let body = toml::to_string_pretty(cfg).context("Failed to serialize configuration")?;
    let header = "# CrackOrTrap — Encrypted Configuration\n";
    let plain = format!("{header}{body}");

    let mut out = Vec::new();
    out.extend_from_slice(LOCAL_ENC_MAGIC);
    #[cfg(windows)]
    {
        let protected = win_crypto::dpapi_protect(plain.as_bytes())?;
        out.extend_from_slice(&protected);
    }
    #[cfg(not(windows))]
    {
        out.extend_from_slice(plain.as_bytes());
    }

    // Atomic write via temp file so a crash can never corrupt config.enc
    let tmp_path = path.with_extension("enc.tmp");
    fs::write(&tmp_path, &out)
        .with_context(|| format!("Failed to write {}", tmp_path.display()))?;
    if fs::rename(&tmp_path, path).is_err() {
        fs::write(path, &out)
            .with_context(|| format!("Failed to write {}", path.display()))?;
        let _ = fs::remove_file(&tmp_path);
    }
    Ok(())
}

pub fn mask_secret(secret: &str) -> String {
    let s = secret.trim();
    if s.is_empty() {
        return "(not set)".red().to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 10 {
        return "*".repeat(chars.len());
    }
    let head: String = chars[..5].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}••••••••{tail}")
}

fn prompt_line(prompt: &str) -> String {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut buf = String::new();
    let _ = io::stdin().read_line(&mut buf);
    buf.trim().to_string()
}

pub fn run_settings_menu(cfg: &mut AppConfig, config_path: &Path) -> Result<bool> {
    let mut modified = false;
    loop {
        println!("\n{}", "══ MULTI-SCANNER & AI SETTINGS ══".bright_cyan().bold());
        for (i, p) in ScannerProvider::ALL.iter().enumerate() {
            let prof = cfg.scanners.get(*p);
            println!(
                "  [{}] {:<18} {} | Key: {}",
                i + 1,
                p.short_label(),
                if prof.enabled { "ENABLED ".green().bold() } else { "DISABLED".dimmed() },
                if p.is_local_only() { "(local)".dimmed().to_string() } else { mask_secret(&prof.api_key) }
            );
        }
        println!(
            "  [A] AI Provider        : {} | Model: {} | Key: {}",
            cfg.ai.provider.as_str().cyan(),
            if cfg.ai.model.is_empty() { cfg.ai.provider.default_model() } else { &cfg.ai.model },
            mask_secret(&cfg.ai.api_key)
        );
        println!("  [0] Save & Exit");
        let ch = prompt_line("  Select (1-12, A, 0) > ");
        if ch.eq_ignore_ascii_case("a") {
            let ask = |prompt: &str| Some(prompt_line(prompt)).filter(|s| !s.is_empty());
            let provider = ask("  AI provider (gemini / openai / openrouter / groq / deepseek / lmstudio / ollama / anthropic, blank to keep) > ");
            let key = ask("  New AI API key (blank to keep) > ");
            let model = ask("  Model ID (blank to keep, 'auto' for automatic) > ")
                .map(|m| if m.eq_ignore_ascii_case("auto") { String::new() } else { m });
            if provider.is_some() || key.is_some() || model.is_some() {
                match cfg.ai.override_primary(
                    provider.as_deref(),
                    key.as_deref(),
                    None,
                    model.as_deref(),
                ) {
                    Ok(()) => modified = true,
                    Err(e) => println!("  {} {e}", "[!]".red().bold()),
                }
            }
        } else if ch == "0" || ch.is_empty() || ch.eq_ignore_ascii_case("q") {
            if modified {
                save_config(config_path, cfg)?;
                println!("  {} Saved to {}", "[+]".green().bold(), config_path.display());
            }
            break;
        } else if let Ok(num) = ch.parse::<usize>() {
            if (1..=ScannerProvider::ALL.len()).contains(&num) {
                let p = ScannerProvider::ALL[num - 1];
                let prof = cfg.scanners.get_mut(p);
                let toggle = prompt_line(&format!("  Toggle {} enabled? (y/n/blank) > ", p.short_label()));
                if toggle.eq_ignore_ascii_case("y") {
                    prof.enabled = !prof.enabled;
                    modified = true;
                }
                if !p.is_local_only() {
                    let k = prompt_line("  New API key (blank to keep) > ");
                    if !k.is_empty() {
                        prof.api_key = k;
                        modified = true;
                    }
                }
            }
        }
    }
    Ok(modified)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overriding_the_provider_never_reuses_another_providers_key() {
        let mut ai = AppConfig::default().ai;
        ai.override_primary(Some("gemini"), Some("google-key"), None, None).unwrap();
        ai.override_primary(Some("groq"), None, None, Some("some-model")).unwrap();
        assert_eq!(ai.profiles[0].provider, AiProvider::OpenaiCompatible);
        assert_eq!(ai.profiles[0].base_url, "https://api.groq.com/openai/v1");
        assert!(ai.profiles[0].api_key.is_empty());
        assert_eq!(ai.model, "some-model");
        assert!(ai.profiles.iter().any(|p| p.api_key == "google-key"));

        // Switching back promotes the stored Gemini profile instead of adding a duplicate.
        let count = ai.profiles.len();
        ai.override_primary(Some("gemini"), None, None, None).unwrap();
        assert_eq!(ai.profiles.len(), count);
        assert_eq!(ai.api_key, "google-key");
        assert!(ai.override_primary(Some("nonsense"), None, None, None).is_err());
    }

    #[test]
    fn unreadable_config_is_backed_up_before_defaults_are_used() {
        let root = env::temp_dir().join(format!("cot_cfg_backup_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let paths = AppPaths {
            config_path: root.join("config.enc"),
            rules_dir: root.join("rules"),
            reports_dir: root.join("reports"),
            root_dir: root.clone(),
        };
        fs::write(&paths.config_path, b"not = [valid").unwrap();
        let (_, notice) = load_config_or_default(&paths);
        let (_, again) = load_config_or_default(&paths);
        let backup = fs::read(root.join("config.enc.bak")).unwrap();
        let duplicated = root.join("config.enc.bak1").exists();
        let _ = fs::remove_dir_all(&root);
        assert!(notice.unwrap().contains("config.enc.bak"));
        assert!(again.is_some());
        assert_eq!(backup, b"not = [valid");
        assert!(!duplicated);
    }

    #[test]
    fn test_local_dpapi_encrypted_config_roundtrip() {
        let mut cfg = AppConfig::default();
        cfg.scanners.virustotal.api_key = "SUPER_SECRET_VT_KEY_987654321".into();
        cfg.ai.api_key = "SUPER_SECRET_GEMINI_KEY_123456".into();
        cfg.ui.accent_theme = "matrix_green".into();

        let dir = std::env::temp_dir().join("vt_test_enc_cfg");
        let _ = fs::create_dir_all(&dir);
        let paths = AppPaths {
            root_dir: dir.clone(),
            config_path: dir.join("config.enc"),
            rules_dir: dir.join("rules"),
            reports_dir: dir.join("reports"),
        };
        let _ = fs::remove_file(&paths.config_path);

        save_config(&paths.config_path, &cfg).expect("save_config should encrypt");
        let raw = fs::read(&paths.config_path).unwrap();
        assert!(raw.starts_with(LOCAL_ENC_MAGIC));
        // Plaintext API key must NOT appear in encrypted file on Windows!
        #[cfg(windows)]
        {
            let raw_str = String::from_utf8_lossy(&raw);
            assert!(!raw_str.contains("SUPER_SECRET_VT_KEY_987654321"));
            assert!(!raw_str.contains("SUPER_SECRET_GEMINI_KEY_123456"));
        }

        let loaded = load_config(&paths).expect("load_config should decrypt");
        assert_eq!(loaded.scanners.virustotal.api_key, "SUPER_SECRET_VT_KEY_987654321");
        assert_eq!(loaded.ai.api_key, "SUPER_SECRET_GEMINI_KEY_123456");
        assert_eq!(loaded.ui.accent_theme, "matrix_green");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_portable_encrypted_backup_export_import() {
        let mut cfg = AppConfig::default();
        cfg.scanners.virustotal.api_key = "EXPORT_VT_KEY_ABCDEF".into();
        cfg.scanners.hybrid_analysis.api_key = "EXPORT_HA_KEY_XYZ".into();
        cfg.ai.api_key = "EXPORT_AI_KEY_555".into();
        cfg.ui.font_size = 15.0;

        let backup_path = std::env::temp_dir().join("cot_test_portable.cotbackup");
        let _ = fs::remove_file(&backup_path);

        export_encrypted_config(&backup_path, &cfg, "MyStrongBackupPass!99")
            .expect("export should succeed");
        let raw = fs::read(&backup_path).unwrap();
        assert!(raw.starts_with(BACKUP_ENC_MAGIC));
        assert!(!String::from_utf8_lossy(&raw).contains("EXPORT_VT_KEY_ABCDEF"));

        // Wrong passphrase must fail cleanly
        assert!(import_encrypted_config(&backup_path, "WrongPassword").is_err());

        // Right passphrase must restore all keys and UI settings identically
        let restored = import_encrypted_config(&backup_path, "MyStrongBackupPass!99")
            .expect("import should decrypt cleanly");
        assert_eq!(restored.scanners.virustotal.api_key, "EXPORT_VT_KEY_ABCDEF");
        assert_eq!(restored.scanners.hybrid_analysis.api_key, "EXPORT_HA_KEY_XYZ");
        assert_eq!(restored.ai.api_key, "EXPORT_AI_KEY_555");
        assert_eq!(restored.ui.font_size, 15.0);

        let _ = fs::remove_file(&backup_path);
    }

    #[test]
    fn test_offline_timeout_mode_legacy_migration_and_roundtrip() {
        let legacy_zero: ScannerProfile = toml::from_str("enabled = true\noffline_timeout_secs = 0\n").unwrap();
        assert_eq!(legacy_zero.offline_timeout_mode, OfflineTimeoutMode::Default);

        let legacy_custom: ScannerProfile = toml::from_str("enabled = true\noffline_timeout_secs = 480\n").unwrap();
        assert_eq!(legacy_custom.offline_timeout_mode, OfflineTimeoutMode::Custom);
        assert_eq!(legacy_custom.offline_timeout_secs, 480);

        let mut unlimited = ScannerProfile::new(true, 5);
        unlimited.offline_timeout_mode = OfflineTimeoutMode::Unlimited;
        let encoded = toml::to_string(&unlimited).unwrap();
        let decoded: ScannerProfile = toml::from_str(&encoded).unwrap();
        assert_eq!(decoded.offline_timeout_mode, OfflineTimeoutMode::Unlimited);
    }

    #[test]
    fn test_all_preferences_and_window_state_persist() {
        let mut cfg = AppConfig::default();
        cfg.preferences.deep_vt_relationships = true;
        cfg.preferences.allow_upload_by_default = false;
        cfg.preferences.single_scan_limit = SingleScanLimitChoice::Min10;
        cfg.preferences.single_scan_custom_secs = 900;
        cfg.ui.window_width = 1600.0;
        cfg.ui.window_height = 980.0;
        cfg.ui.window_maximized = true;

        let encoded = toml::to_string_pretty(&cfg).unwrap();
        let decoded: AppConfig = toml::from_str(&encoded).unwrap();
        assert!(decoded.preferences.deep_vt_relationships);
        assert!(!decoded.preferences.allow_upload_by_default);
        assert_eq!(decoded.preferences.single_scan_limit, SingleScanLimitChoice::Min10);
        assert_eq!(decoded.preferences.single_scan_custom_secs, 900);
        assert_eq!(decoded.ui.window_width, 1600.0);
        assert_eq!(decoded.ui.window_height, 980.0);
        assert!(decoded.ui.window_maximized);
    }

    #[test]
    fn test_multi_ai_profiles_migration_and_roundtrip() {
        // Legacy config without `profiles` migrates cleanly into profiles[0]
        let legacy_toml = r#"
[ai]
provider = "gemini"
api_key = "KEY_ONE"
base_url = "https://generativelanguage.googleapis.com/v1beta/"
model = "gemini-2.5-flash"
"#;
        let mut cfg: AppConfig = toml::from_str(legacy_toml).unwrap();
        assert!(cfg.ai.profiles.is_empty());
        cfg.ai.ensure_profiles();
        assert_eq!(cfg.ai.profiles.len(), 1);
        assert_eq!(cfg.ai.profiles[0].api_key, "KEY_ONE");
        assert_eq!(
            cfg.ai.profiles[0].effective_url(),
            "https://generativelanguage.googleapis.com"
        );

        // Add backup OpenRouter + Groq profiles and verify roundtrip
        let mut or_prof = AiApiProfile::new(
            "OpenRouter Backup",
            AiProvider::OpenaiCompatible,
            "OR_KEY_2",
            "https://openrouter.ai/api/v1/chat/completions",
            "",
        );
        or_prof.free_only = true;
        or_prof.cached_free_models = vec![
            "meta-llama/llama-3.3-70b-instruct:free".into(),
            "google/gemma-3-27b-it:free".into(),
        ];
        cfg.ai.profiles.push(or_prof);
        cfg.ai.profiles.push(AiApiProfile::new(
            "Local Ollama",
            AiProvider::OpenaiCompatible,
            "",
            "http://127.0.0.1:11434/v1",
            "llama3.1",
        ));
        assert_eq!(
            cfg.ai.profiles[1].effective_url(),
            "https://openrouter.ai/api/v1"
        );
        assert!(cfg.ai.profiles[1].free_only);
        assert!(cfg.ai.profiles[1].default_fallback_hint().contains("free"));
        assert!(cfg.ai.profiles[2].is_local_endpoint());
        assert!(cfg.ai.profiles[2].has_credentials_or_local());

        let encoded = toml::to_string_pretty(&cfg).unwrap();
        let decoded: AppConfig = toml::from_str(&encoded).unwrap();
        assert_eq!(decoded.ai.profiles.len(), 3);
        assert_eq!(decoded.ai.profiles[1].name, "OpenRouter Backup");
        assert!(decoded.ai.profiles[1].free_only);
        assert_eq!(decoded.ai.profiles[1].cached_free_models.len(), 2);
        assert_eq!(decoded.ai.profiles[2].model, "llama3.1");
        assert_eq!(decoded.ai.active_chain().len(), 3);
    }
}
