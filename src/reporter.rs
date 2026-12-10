//! Terminal UI rendering, Markdown summary, JSON export, and Cyber-SOC Dark-Mode HTML dashboard (multi-scanner).

use crate::ai_analyst::{build_compact_telemetry, ThreatAnalysisResult};
use crate::config::ScannerProvider;
use crate::scanner::MultiScanBundle;
use crate::static_analyzer::LocalStaticReport;
use anyhow::Result;
use chrono::Local;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ScanRecordStatus {
    #[default]
    Completed,
    InProgress,
    Cancelled,
    Incomplete,
    AiFailed,
    Failed,
}

impl ScanRecordStatus {
    pub fn is_complete(self) -> bool {
        matches!(self, Self::Completed)
    }

    pub fn can_resume(self) -> bool {
        matches!(self, Self::Cancelled | Self::Incomplete | Self::InProgress)
    }

    pub fn is_failed(self) -> bool {
        matches!(self, Self::AiFailed | Self::Failed)
    }

    pub fn badge_label(self) -> &'static str {
        match self {
            Self::Completed => "COMPLETED",
            Self::InProgress => "INCOMPLETE",
            Self::Cancelled => "CANCELLED",
            Self::Incomplete => "INCOMPLETE",
            Self::AiFailed => "AI FAILED",
            Self::Failed => "FAILED",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanResumeState {
    #[serde(default)]
    pub filepath: String,
    #[serde(default)]
    pub planned_providers: Vec<ScannerProvider>,
    #[serde(default)]
    pub planned_local_enabled: bool,
    #[serde(default)]
    pub local_completed: bool,
    #[serde(default)]
    pub allow_upload: bool,
    #[serde(default)]
    pub deep_vt: bool,
    #[serde(default)]
    pub force_rescan: bool,
    #[serde(default)]
    pub failure_reason: Option<String>,
    #[serde(default)]
    pub ai_completed: bool,
    #[serde(default)]
    pub batch_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchItemPersistedStatus {
    Queued,
    Scanning,
    Done,
    AiFailed,
    Cancelled,
    Skipped,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedBatchItem {
    pub path: String,
    pub rel_label: String,
    pub status: BatchItemPersistedStatus,
    #[serde(default)]
    pub report_dir: Option<String>,
    #[serde(default)]
    pub verdict: Option<String>,
    #[serde(default)]
    pub risk_score: Option<u8>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedBatchAudit {
    pub id: String,
    pub folder_name: String,
    pub folder_path: String,
    pub started_at: String,
    pub updated_at: String,
    pub status: ScanRecordStatus,
    pub scanners_label: String,
    #[serde(default)]
    pub allow_upload: bool,
    #[serde(default)]
    pub deep_vt: bool,
    pub items: Vec<SavedBatchItem>,
}

pub struct SavedReports {
    pub dir: PathBuf,
    pub html: PathBuf,
    #[allow(dead_code)]
    pub markdown: PathBuf,
    #[allow(dead_code)]
    pub json: PathBuf,
}

fn verdict_meta(verdict: &str) -> (&'static str, &'static str) {
    match verdict {
        "CLEAN" => ("#05ffa1", "CLEAN / SAFE"),
        "BENIGN_CRACK_OR_TOOL" => (
            "#00f0ff",
            "LIKELY BENIGN CRACK / HACKTOOL (NO NON-CRACK MALWARE)",
        ),
        "MALICIOUS_NON_CRACK" => ("#ff2a6d", "MALICIOUS — NON-CRACK BEHAVIOR DETECTED"),
        _ => ("#fcd32d", "SUSPICIOUS / UNVERIFIED — PROCEED WITH CAUTION"),
    }
}

fn risk_bar(score: u8) -> String {
    let width = 24usize;
    let filled = ((score as f64 / 100.0) * width as f64).round() as usize;
    let filled = filled.min(width);
    let bar_full = "█".repeat(filled);
    let bar_empty = "░".repeat(width - filled);
    let colored_full = if score < 25 {
        bar_full.green()
    } else if score < 45 {
        bar_full.cyan()
    } else if score < 70 {
        bar_full.yellow()
    } else {
        bar_full.red()
    };
    format!("{colored_full}{}  {score}/100", bar_empty.dimmed())
}

fn wrap_text(text: &str, indent: &str, max_width: usize) -> String {
    let mut out = String::new();
    for para in text.lines() {
        let mut line = String::from(indent);
        for word in para.split_whitespace() {
            if line.len() > indent.len() && line.len() + 1 + word.len() > max_width {
                out.push_str(&line);
                out.push('\n');
                line = String::from(indent);
            }
            if line.len() > indent.len() {
                line.push(' ');
            }
            line.push_str(word);
        }
        out.push_str(&line);
        out.push('\n');
    }
    out
}

pub fn render_terminal_report(
    local: &LocalStaticReport,
    bundle: &MultiScanBundle,
    analysis: &ThreatAnalysisResult,
    ai_provider_label: &str,
    model_used: &str,
) {
    let (_, title) = verdict_meta(&analysis.verdict);
    let hr = "═".repeat(78);
    let sub_hr = "─".repeat(78);

    let colored_title = match analysis.verdict.as_str() {
        "CLEAN" => title.bright_green().bold(),
        "BENIGN_CRACK_OR_TOOL" => title.bright_cyan().bold(),
        "MALICIOUS_NON_CRACK" => title.bright_red().bold(),
        _ => title.bright_yellow().bold(),
    };
    let border = match analysis.verdict.as_str() {
        "CLEAN" => hr.green(),
        "BENIGN_CRACK_OR_TOOL" => hr.cyan(),
        "MALICIOUS_NON_CRACK" => hr.red(),
        _ => hr.yellow(),
    };

    println!();
    println!("{border}");
    println!("  {} — {}", "SECURITY VERDICT".bold(), local.file_name.bright_white().bold());
    println!("{border}");
    println!("  {colored_title}");
    println!(
        "  {} {}   |   {} {}   |   {} {}",
        "Risk Score:".bold(),
        risk_bar(analysis.risk_score),
        "Confidence:".bold(),
        analysis.confidence.cyan().bold(),
        "AI:".dimmed(),
        format!("{ai_provider_label} / {model_used}").dimmed()
    );
    println!(
        "  {} {}",
        "Non-Crack Malicious Behavior:".bold(),
        if analysis.has_non_crack_behavior {
            " YES — DETECTED ".white().on_red().bold()
        } else {
            " NO — NOT DETECTED ".black().on_green().bold()
        }
    );
    println!();
    print!("{}", wrap_text(&analysis.executive_summary, "  ", 78));
    println!("{border}");

    println!("  {:<22} {} ({})", "File:".cyan().bold(), local.file_name, local.size_human);
    println!("  {:<22} {}", "SHA-256:".cyan().bold(), local.sha256);
    println!("  {:<22} {}", "Scanners Run:".cyan().bold(), bundle.providers_label());
    for sr in &bundle.results {
        if sr.was_skipped() {
            println!("    • {:<18} SKIPPED", sr.short_label);
        } else if sr.was_cancelled() {
            println!("    • {:<18} {}", sr.short_label, "CANCELLED".yellow());
        } else if let Some(ref err) = sr.error {
            println!("    • {:<18} {}", sr.short_label, format!("ERROR: {err}").yellow());
        } else if let Some(ref intel) = sr.intel {
            println!(
                "    • {:<18} {}/{} malicious  |  Label: {}  |  {}",
                sr.short_label,
                intel.stats.malicious,
                intel.stats.total(),
                intel.popular_threat_label.as_deref().unwrap_or("None"),
                intel.web_url.dimmed()
            );
            if let Some(limit) = sr.analysis_limit() {
                println!("      {limit}");
            }
            if let Some(sum) = analysis.summary_for_provider(sr.provider) {
                println!(
                    "      AI [{} | {}/100]: {}",
                    sum.verdict.cyan(),
                    sum.effective_risk_score(),
                    sum.summary
                );
            }
        }
    }
    if let Some(sum) = analysis.summary_for_local_static() {
        println!(
            "    • {:<18} AI [{} | {}/100]: {}",
            "Local PE & YARA-X",
            sum.verdict.cyan(),
            sum.effective_risk_score(),
            sum.summary
        );
    }

    println!("{}", sub_hr.dimmed());
    println!("  {}", "CRACK VS NON-CRACK ASSESSMENT".bright_cyan().bold());
    print!("{}", wrap_text(&analysis.non_crack_assessment, "  ", 78));

    if !analysis.non_crack_red_flags.is_empty() {
        println!();
        println!("  {}", "NON-CRACK RED FLAGS".bright_red().bold());
        for rf in &analysis.non_crack_red_flags {
            println!("    [{}] {} — {}: {}", rf.severity.red().bold(), rf.category, rf.title, rf.evidence.dimmed());
        }
    }

    if !analysis.recommended_actions.is_empty() {
        println!("{}", sub_hr.dimmed());
        println!("  {}", "RECOMMENDED ACTIONS".bright_green().bold());
        for (i, a) in analysis.recommended_actions.iter().enumerate() {
            println!("    {}. {a}", i + 1);
        }
    }
    println!("{}", sub_hr.dimmed());
}

pub fn generate_markdown_report(
    local: &LocalStaticReport,
    bundle: &MultiScanBundle,
    analysis: &ThreatAnalysisResult,
    ai_provider_label: &str,
    model_used: &str,
) -> String {
    let (_, title) = verdict_meta(&analysis.verdict);
    let comb = bundle.combined_stats();
    let mut lines = vec![
        format!("# CrackOrTrap Report — `{}`", local.file_name),
        String::new(),
        format!("- **Generated:** {}", Local::now().format("%Y-%m-%d %H:%M:%S")),
        format!("- **Verdict:** **{title}** (`{}`)", analysis.verdict),
        format!("- **Risk Score:** `{}/100` (Confidence: `{}`)", analysis.risk_score, analysis.confidence),
        format!(
            "- **Non-Crack Malicious Behavior:** `{}`",
            if analysis.has_non_crack_behavior { "YES" } else { "NO" }
        ),
        format!(
            "- **Scanners ({}):** `{}` malicious, `{}` suspicious / `{}` combined engines",
            bundle.providers_label(),
            comb.malicious,
            comb.suspicious,
            comb.total()
        ),
        format!("- **SHA-256:** `{}`", local.sha256),
        format!("- **AI Analyst:** `{ai_provider_label} / {model_used}`"),
        String::new(),
        "## Per-Scanner Results".into(),
    ];

    for sr in &bundle.results {
        if sr.was_skipped() {
            lines.push(format!("- **{}**: Skipped", sr.provider_name));
        } else if sr.was_cancelled() {
            lines.push(format!("- **{}**: Cancelled (not completed)", sr.provider_name));
        } else if let Some(ref err) = sr.error {
            lines.push(format!("- **{}**: Error — `{err}`", sr.provider_name));
        } else if let Some(ref i) = sr.intel {
            lines.push(format!(
                "- **{}**: `{}/{}` malicious | Label: `{}` | [Web Report]({})",
                sr.provider_name,
                i.stats.malicious,
                i.stats.total(),
                i.popular_threat_label.as_deref().unwrap_or("None"),
                i.web_url
            ));
            if let Some(limit) = sr.analysis_limit() {
                lines.push(format!("  - {limit}"));
            }
            if let Some(sum) = analysis.summary_for_provider(sr.provider) {
                lines.push(format!(
                    "  - **AI Summary (`{}` | `{}/100`):** {}",
                    sum.verdict,
                    sum.effective_risk_score(),
                    sum.summary
                ));
            }
        }
    }
    if let Some(sum) = analysis.summary_for_local_static() {
        lines.push(format!(
            "- **Local PE & YARA-X (Offline)**: `{}` YARA-X hits",
            local.yarax.matches.len()
        ));
        lines.push(format!(
            "  - **AI Summary (`{}` | `{}/100`):** {}",
            sum.verdict,
            sum.effective_risk_score(),
            sum.summary
        ));
    }

    lines.extend([
        String::new(),
        "## Simple Summary (Plain English)".into(),
        if analysis.plain_english_summary.trim().is_empty() {
            analysis.executive_summary.clone()
        } else {
            analysis.plain_english_summary.clone()
        },
        String::new(),
    ]);
    for b in &analysis.plain_english_bullets {
        lines.push(format!("- {b}"));
    }

    lines.extend([
        String::new(),
        "## Executive Technical Summary".into(),
        analysis.executive_summary.clone(),
        String::new(),
        "## Crack vs Non-Crack Assessment".into(),
        analysis.non_crack_assessment.clone(),
        String::new(),
    ]);

    if !analysis.non_crack_red_flags.is_empty() {
        lines.push("### Non-Crack Red Flags".into());
        for rf in &analysis.non_crack_red_flags {
            lines.push(format!(
                "- **[{}] {} — {}**: {}",
                rf.severity, rf.category, rf.title, rf.evidence
            ));
        }
        lines.push(String::new());
    }

    lines.extend([
        "## AV Consensus".into(),
        analysis.av_consensus_analysis.clone(),
        String::new(),
        "## Sandbox & Network Findings".into(),
        analysis.behavioral_and_network_findings.clone(),
        String::new(),
        "## Static, Signature & Community Findings".into(),
        analysis.static_and_signature_findings.clone(),
        String::new(),
    ]);

    if !analysis.recommended_actions.is_empty() {
        lines.push("## Recommended Actions".into());
        for (i, a) in analysis.recommended_actions.iter().enumerate() {
            lines.push(format!("{}. {a}", i + 1));
        }
        lines.push(String::new());
    }

    lines.join("\n")
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

pub fn generate_html_report(
    local: &LocalStaticReport,
    bundle: &MultiScanBundle,
    analysis: &ThreatAnalysisResult,
    ai_provider_label: &str,
    model_used: &str,
) -> String {
    let (accent, verdict_title) = verdict_meta(&analysis.verdict);
    let comb = bundle.combined_stats();
    let mal = comb.malicious;
    let total = comb.total();
    let radius = 42.0_f64;
    let circ = 2.0 * std::f64::consts::PI * radius;
    let pct = if total > 0 { mal as f64 / total as f64 } else { 0.0 };
    let dash = circ * pct;

    let c = bundle.combined_bucket_counts();
    let hi = c.get("high_severity_malware").copied().unwrap_or(0);
    let cr = c.get("crack_hacktool_pua").copied().unwrap_or(0);
    let pk = c.get("packer_obfuscator").copied().unwrap_or(0);
    let gn = c.get("generic_heuristic_ai").copied().unwrap_or(0);

    // Per-scanner summary rows
    let mut scanner_rows = String::new();
    for sr in &bundle.results {
        let ai_cell = analysis
            .summary_for_provider(sr.provider)
            .map(|s| {
                format!(
                    "<strong>[{} · {}/100]</strong> {}",
                    esc(&s.verdict),
                    s.effective_risk_score(),
                    esc(&s.summary)
                )
            })
            .unwrap_or_else(|| "<span class='muted'>—</span>".into());
        if sr.was_skipped() {
            scanner_rows.push_str(&format!(
                "<tr><td><strong>{}</strong></td><td colspan='4' class='muted'>SKIPPED</td></tr>",
                esc(&sr.provider_name),
            ));
        } else if sr.was_cancelled() {
            scanner_rows.push_str(&format!(
                "<tr><td><strong>{}</strong></td><td><span class='badge sev-medium'>CANCELLED</span></td><td colspan='3' class='muted'>Stopped before completion</td></tr>",
                esc(&sr.provider_name),
            ));
        } else if let Some(ref err) = sr.error {
            scanner_rows.push_str(&format!(
                "<tr><td><strong>{}</strong></td><td><span class='badge sev-medium'>ERROR</span></td><td class='mono'>{}</td><td>{ai_cell}</td><td class='muted'>—</td></tr>",
                esc(&sr.provider_name),
                esc(err)
            ));
        } else if let Some(ref intel) = sr.intel {
            let badge = if let Some(limit) = sr.analysis_limit() {
                format!("<span class='badge sev-medium' title='{}'>LIMITED</span>", esc(limit))
            } else if intel.stats.malicious > 0 {
                format!("<span class='badge sev-high'>{}/{} MALICIOUS</span>", intel.stats.malicious, intel.stats.total())
            } else {
                format!("<span class='badge sev-low'>0/{} CLEAN</span>", intel.stats.total())
            };
            scanner_rows.push_str(&format!(
                "<tr><td><strong>{}</strong></td><td>{badge}</td><td class='mono'>{}</td><td>{ai_cell}</td><td><a href='{}' target='_blank'>Open Report ↗</a></td></tr>",
                esc(&sr.provider_name),
                esc(intel.popular_threat_label.as_deref().unwrap_or("None")),
                esc(&intel.web_url)
            ));
        }
    }
    if local.yarax.available || local.pe_analysis.is_some() {
        let yara_hits = local.yarax.matches.len();
        let badge = if yara_hits > 0 {
            format!("<span class='badge sev-medium'>{yara_hits} YARA HITS</span>")
        } else {
            "<span class='badge sev-low'>0 HITS CLEAN</span>".into()
        };
        let ai_cell = analysis
            .summary_for_local_static()
            .map(|s| {
                format!(
                    "<strong>[{} · {}/100]</strong> {}",
                    esc(&s.verdict),
                    s.effective_risk_score(),
                    esc(&s.summary)
                )
            })
            .unwrap_or_else(|| "<span class='muted'>—</span>".into());
        scanner_rows.push_str(&format!(
            "<tr><td><strong>Local PE &amp; YARA-X (Offline)</strong></td><td>{badge}</td><td class='mono'>Entropy {:.2}</td><td>{ai_cell}</td><td class='muted'>Local</td></tr>",
            local.overall_entropy
        ));
    }

    let red_flags_html = if analysis.non_crack_red_flags.is_empty() {
        r#"<div class="card card-ok"><h2>Non-Crack Malicious Red Flags</h2><p class="muted">No specific non-crack malicious behaviors were detected across the scanners and local analysis.</p></div>"#.to_string()
    } else {
        let mut rows = String::new();
        for rf in &analysis.non_crack_red_flags {
            rows.push_str(&format!(
                "<tr><td><span class='badge sev-{}'>{}</span></td><td><strong>{}</strong></td><td>{}</td><td class='mono'>{}</td></tr>",
                esc(&rf.severity.to_lowercase()),
                esc(&rf.severity),
                esc(&rf.category),
                esc(&rf.title),
                esc(&rf.evidence),
            ));
        }
        format!(
            "<div class='card card-danger'><h2>Non-Crack Malicious Red Flags ({})</h2><table><thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Evidence</th></tr></thead><tbody>{rows}</tbody></table></div>",
            analysis.non_crack_red_flags.len()
        )
    };

    let expected_html = if analysis.expected_crack_behaviors.is_empty() {
        r#"<p class="muted">None observed.</p>"#.to_string()
    } else {
        let items: String = analysis
            .expected_crack_behaviors
            .iter()
            .map(|x| format!("<li>{}</li>", esc(x)))
            .collect();
        format!("<ul>{items}</ul>")
    };

    // Combined AV detections across all scanners
    let mut av_rows = String::new();
    let mut av_count = 0usize;
    for sr in &bundle.results {
        if let Some(ref intel) = sr.intel {
            for k in [
                "high_severity_malware",
                "crack_hacktool_pua",
                "packer_obfuscator",
                "generic_heuristic_ai",
                "other_detection",
            ] {
                if let Some(list) = intel.categorized_detections.buckets.get(k) {
                    for d in list {
                        av_count += 1;
                        av_rows.push_str(&format!(
                            "<tr><td>{}</td><td>{}{}</td><td><span class='badge bucket-{}'>{}</span></td><td class='mono'>{}</td></tr>",
                            esc(&sr.short_label),
                            if d.tier1 { "★ " } else { "" },
                            esc(&d.engine),
                            esc(&d.bucket),
                            esc(&d.bucket),
                            esc(&d.result)
                        ));
                    }
                }
            }
        }
    }
    let av_table_html = if av_count == 0 {
        r#"<p class="muted">0 antivirus engines flagged this file across all enabled scanners.</p>"#.to_string()
    } else {
        format!(
            "<details open><summary>All Antivirus Detections ({av_count} detections — ★ = Tier-1 Vendor)</summary><table><thead><tr><th>Scanner</th><th>Vendor</th><th>Intent</th><th>Label</th></tr></thead><tbody>{av_rows}</tbody></table></details>"
        )
    };

    // MITRE + Sandbox + Comments from all scanners
    let mut mitre_blocks = String::new();
    let mut sb_html = String::new();
    let mut comments_html = String::new();
    for sr in &bundle.results {
        if let Some(ref intel) = sr.intel {
            if let Some(obj) = intel.mitre_attack.as_object() {
                for (tactic, techs) in obj {
                    let pills: String = techs
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .take(12)
                                .map(|t| {
                                    let id = t.get("id").and_then(|v| v.as_str()).unwrap_or("");
                                    let nm = t.get("name").and_then(|v| v.as_str()).unwrap_or("");
                                    format!("<span class='pill'>{} {}</span>", esc(id), esc(nm))
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    mitre_blocks.push_str(&format!("<div class='mitre-row'><strong>[{}] {}:</strong> {pills}</div>", esc(&sr.short_label), esc(tactic)));
                }
            }
            if let Some(obj) = intel.behaviour_summary.as_object() {
                for (label, key) in [
                    ("Commands Executed", "command_executions"),
                    ("Processes Created", "processes_created"),
                    ("DNS Lookups", "dns_lookups"),
                    ("IP Traffic", "ip_traffic"),
                    ("Dropped Files", "files_dropped"),
                    ("Registry Keys Set", "registry_keys_set"),
                ] {
                    if let Some(arr) = obj.get(key).and_then(|v| v.as_array()) {
                        if !arr.is_empty() {
                            let body: String = arr
                                .iter()
                                .take(15)
                                .map(|v| match v {
                                    Value::String(s) => s.clone(),
                                    other => other.to_string(),
                                })
                                .collect::<Vec<_>>()
                                .join("\n");
                            sb_html.push_str(&format!(
                                "<details><summary>[{}] {} ({})</summary><pre>{}</pre></details>",
                                esc(&sr.short_label),
                                esc(label),
                                arr.len(),
                                esc(&body)
                            ));
                        }
                    }
                }
            }
            for cm in intel.community_comments.iter().take(10) {
                let dt = cm.get("date").and_then(|v| v.as_str()).unwrap_or("");
                let txt = cm.get("text").and_then(|v| v.as_str()).unwrap_or("");
                comments_html.push_str(&format!(
                    "<div class='comment'><div class='comment-meta'>[{}] {}</div><div>{}</div></div>",
                    esc(&sr.short_label),
                    esc(dt),
                    esc(txt)
                ));
            }
        }
    }
    if mitre_blocks.is_empty() {
        mitre_blocks = r#"<p class="muted">No MITRE ATT&CK techniques recorded.</p>"#.into();
    }
    if sb_html.is_empty() {
        sb_html = r#"<p class="muted">No dynamic sandbox artifacts recorded.</p>"#.into();
    }
    if comments_html.is_empty() {
        comments_html = r#"<p class="muted">No community comments found.</p>"#.into();
    }

    let simple_summary_txt = if analysis.plain_english_summary.trim().is_empty() {
        analysis.executive_summary.as_str()
    } else {
        analysis.plain_english_summary.as_str()
    };
    let simple_bullets_html = if analysis.plain_english_bullets.is_empty() {
        String::new()
    } else {
        "<ul>".to_string()
            + &analysis
                .plain_english_bullets
                .iter()
                .map(|b| format!("<li>{}</li>", esc(b)))
                .collect::<String>()
            + "</ul>"
    };
    let simple_card_html = format!(
        "<div class='card card-ok'><h2>Simple Summary (Plain English)</h2><p>{}</p>{simple_bullets_html}</div>",
        esc(simple_summary_txt)
    );

    let actions_html: String = analysis
        .recommended_actions
        .iter()
        .map(|a| format!("<li>{}</li>", esc(a)))
        .collect();
    let noncrack_bg = if analysis.has_non_crack_behavior { "rgba(255,42,109,0.20)" } else { "rgba(5,255,161,0.16)" };
    let noncrack_fg = if analysis.has_non_crack_behavior { "#ff80aa" } else { "#05ffa1" };
    let noncrack_bd = if analysis.has_non_crack_behavior { "#ff2a6d" } else { "#05ffa1" };

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>CrackOrTrap — {fname}</title>
<style>
  :root {{ --bg:#05080f; --surface:#0b1220; --border:#1c2e4e; --text:#e8f4ff; --muted:#7c96b8; --accent:{accent}; --cyan:#00f0ff; --purple:#b84dff; }}
  * {{ box-sizing:border-box; }}
  body {{
    margin:0; font-family:"Segoe UI",system-ui,-apple-system,sans-serif;
    background:
      linear-gradient(rgba(0,240,255,0.03) 1px, transparent 1px) 0 0 / 36px 36px,
      linear-gradient(90deg, rgba(0,240,255,0.03) 1px, transparent 1px) 0 0 / 36px 36px,
      var(--bg);
    color:var(--text); line-height:1.55; padding:28px 18px;
  }}
  .container {{ max-width:1140px; margin:0 auto; }}
  .hero {{ background:linear-gradient(135deg,#09101d 0%,#0f1c33 100%); border:1px solid var(--border); border-left:5px solid var(--accent); box-shadow:0 0 28px color-mix(in srgb,var(--accent) 18%,transparent); border-radius:8px; padding:24px 28px; display:flex; gap:24px; align-items:center; flex-wrap:wrap; margin-bottom:20px; }}
  .hero-main {{ flex:1; min-width:280px; }}
  .verdict-pill {{ display:inline-block; padding:5px 12px; border-radius:4px; font-family:"Cascadia Code",Consolas,monospace; font-weight:700; font-size:.82rem; background:color-mix(in srgb,var(--accent) 16%,transparent); color:var(--accent); border:1px solid var(--accent); margin-bottom:10px; }}
  .noncrack-pill {{ display:inline-block; margin-left:8px; padding:5px 12px; border-radius:4px; font-family:"Cascadia Code",Consolas,monospace; font-weight:700; font-size:.80rem; background:{noncrack_bg}; color:{noncrack_fg}; border:1px solid {noncrack_bd}; }}
  h1 {{ margin:4px 0 10px; font-family:"Cascadia Code",Consolas,monospace; font-size:1.45rem; word-break:break-all; color:#fff; }}
  h2 {{ margin:0 0 12px; font-family:"Cascadia Code",Consolas,monospace; font-size:.98rem; letter-spacing:.06em; text-transform:uppercase; color:var(--cyan); border-bottom:1px solid #162642; padding-bottom:8px; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:16px; margin-bottom:16px; }}
  .card {{ background:var(--surface); border:1px solid var(--border); border-left:3px solid #1e3a5f; border-radius:6px; padding:18px 20px; margin-bottom:16px; }}
  .card-danger {{ border-color:#ff2a6d; border-left:4px solid #ff2a6d; background:rgba(255,42,109,.08); }}
  .card-ok {{ border-color:#05ffa155; border-left:4px solid #05ffa1; }}
  .kv {{ display:grid; grid-template-columns:155px 1fr; gap:6px 12px; font-size:.91rem; }}
  .kv .k {{ color:var(--muted); font-family:"Cascadia Code",Consolas,monospace; font-size:.82rem; text-transform:uppercase; }}
  .mono {{ font-family:"Cascadia Code",Consolas,monospace; font-size:.85rem; word-break:break-all; }}
  .muted {{ color:var(--muted); }}
  .bar-bg {{ height:10px; background:#05080f; border:1px solid var(--border); border-radius:4px; overflow:hidden; margin:8px 0 6px; }}
  .bar-fill {{ height:100%; width:{risk}%; background:var(--accent); }}
  table {{ width:100%; border-collapse:collapse; font-size:.86rem; margin-top:8px; }}
  th,td {{ text-align:left; padding:8px 10px; border-bottom:1px solid #15233d; vertical-align:top; }}
  th {{ color:var(--cyan); font-family:"Cascadia Code",Consolas,monospace; font-size:.78rem; text-transform:uppercase; background:#070d19; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:4px; font-family:"Cascadia Code",Consolas,monospace; font-size:.72rem; font-weight:700; text-transform:uppercase; }}
  .sev-critical,.sev-high {{ background:rgba(255,42,109,.22); color:#ff80aa; border:1px solid #ff2a6d; }}
  .sev-medium {{ background:rgba(252,211,45,.16); color:#fde68a; border:1px solid #fcd32d; }}
  .sev-low,.sev-info {{ background:rgba(5,255,161,.14); color:#05ffa1; border:1px solid #05ffa166; }}
  .bucket-high_severity_malware {{ background:rgba(255,42,109,.22); color:#ff80aa; border:1px solid #ff2a6d; }}
  .bucket-crack_hacktool_pua {{ background:rgba(0,240,255,.15); color:#7ef6ff; border:1px solid #00f0ff88; }}
  .bucket-packer_obfuscator {{ background:rgba(184,77,255,.18); color:#e2b3ff; border:1px solid #b84dff88; }}
  .bucket-generic_heuristic_ai {{ background:rgba(252,211,45,.16); color:#fde68a; border:1px solid #fcd32d88; }}
  .bucket-other_detection {{ background:#16233a; color:#cbd5e1; }}
  .pill {{ display:inline-block; margin:3px 4px 3px 0; padding:3px 9px; border-radius:4px; font-family:"Cascadia Code",Consolas,monospace; background:rgba(184,77,255,.12); border:1px solid #b84dff66; color:#e5c2ff; font-size:.78rem; }}
  .mitre-row {{ margin-bottom:8px; }}
  details {{ margin-top:8px; }}
  summary {{ cursor:pointer; font-family:"Cascadia Code",Consolas,monospace; font-weight:600; color:var(--cyan); padding:6px 0; }}
  pre {{ background:#04070d; border:1px solid #162642; padding:12px; border-radius:6px; overflow-x:auto; font-size:.80rem; color:#9efcd7; white-space:pre-wrap; }}
  .comment {{ background:#08101e; border:1px solid #162642; border-left:2px solid var(--cyan); border-radius:4px; padding:10px 12px; margin-bottom:8px; }}
  .comment-meta {{ font-family:"Cascadia Code",Consolas,monospace; font-size:.76rem; color:var(--muted); margin-bottom:4px; }}
  a {{ color:var(--cyan); text-decoration:none; }} a:hover {{ text-decoration:underline; }}
</style>
</head>
<body>
<div class="container">
  <div class="hero">
    <div style="text-align:center;min-width:125px;">
      <svg width="110" height="110" viewBox="0 0 110 110">
        <circle cx="55" cy="55" r="{radius}" fill="none" stroke="#1e293b" stroke-width="10" />
        <circle cx="55" cy="55" r="{radius}" fill="none" stroke="{accent}" stroke-width="10" stroke-dasharray="{dash:.2} {circ:.2}" stroke-linecap="round" transform="rotate(-90 55 55)" />
        <text x="55" y="53" text-anchor="middle" fill="#f8fafc" font-size="18" font-weight="700">{mal}/{total}</text>
        <text x="55" y="70" text-anchor="middle" fill="#94a3b8" font-size="9">COMBINED AV</text>
      </svg>
    </div>
    <div class="hero-main">
      <div>
        <span class="verdict-pill">{vtitle}</span>
        <span class="noncrack-pill">Non-Crack Malware: {noncrack_yn}</span>
      </div>
      <h1>{fname}</h1>
      <p>{exec_sum}</p>
      <div class="bar-bg"><div class="bar-fill"></div></div>
      <div class="muted" style="font-size:.84rem;">
        Risk Score: <strong>{risk}/100</strong> • Confidence: <strong>{conf}</strong> •
        Scanners: <code>{scanners}</code> • AI: <code>{ai_prov} / {model}</code>
      </div>
    </div>
  </div>

  {simple_card_html}

  <div class="card">
    <h2>Per-Scanner Breakdown</h2>
    <table>
      <thead><tr><th>Scanner</th><th>Status</th><th>Threat Label</th><th>AI Summary</th><th>Link</th></tr></thead>
      <tbody>{scanner_rows}</tbody>
    </table>
  </div>

  {red_flags_html}

  <div class="grid">
    <div class="card">
      <h2>Crack vs Non-Crack Assessment</h2>
      <p>{nc_assess}</p>
      <h3 style="font-size:.9rem;color:#00f0ff;margin:12px 0 6px;">Expected Crack / Tool / Packer Artifacts</h3>
      {expected_html}
    </div>
    <div class="card">
      <h2>Combined Intent Split & Actions</h2>
      <div class="kv">
        <div class="k">High-Sev Malware</div><div style="color:#ff2a6d;font-weight:700;">{hi}</div>
        <div class="k">Crack / HackTool</div><div style="color:#00f0ff;font-weight:700;">{cr}</div>
        <div class="k">Packer</div><div style="color:#b84dff;font-weight:700;">{pk}</div>
        <div class="k">Generic / AI</div><div style="color:#fcd32d;font-weight:700;">{gn}</div>
      </div>
      <h3 style="font-size:.9rem;color:#05ffa1;margin:14px 0 6px;">Recommended Actions</h3>
      <ol>{actions_html}</ol>
    </div>
  </div>

  <div class="card"><h2>Antivirus Detections</h2>{av_table_html}</div>
  <div class="card"><h2>Sandbox Behaviour & Network Findings</h2><p>{beh_txt}</p>{sb_html}</div>
  <div class="card"><h2>MITRE ATT&CK Tactics & Techniques</h2>{mitre_blocks}</div>
  <div class="card"><h2>Community Comments</h2>{comments_html}</div>
</div>
</body>
</html>"##,
        fname = esc(&local.file_name),
        vtitle = esc(verdict_title),
        noncrack_yn = if analysis.has_non_crack_behavior { "YES" } else { "NO" },
        exec_sum = esc(&analysis.executive_summary),
        risk = analysis.risk_score,
        conf = esc(&analysis.confidence),
        scanners = esc(&bundle.providers_label()),
        ai_prov = esc(ai_provider_label),
        model = esc(model_used),
        nc_assess = esc(&analysis.non_crack_assessment),
        beh_txt = esc(&analysis.behavioral_and_network_findings),
    )
}

/// Generates a single self-contained Markdown + JSON file combining ALL scanner reports and local static triage,
/// formatted with a ready-to-use prompt header so the user can upload or paste it directly into any external AI
/// (ChatGPT, Claude, Gemini Web, DeepSeek, etc.) for independent second-opinion analysis.
pub fn generate_external_ai_bundle(
    local: &LocalStaticReport,
    bundle: &MultiScanBundle,
) -> String {
    let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
    let comb = bundle.combined_stats();
    let compact = build_compact_telemetry(local, bundle);
    let compact_json = serde_json::to_string_pretty(&compact).unwrap_or_else(|_| "{}".into());

    let mut md = String::new();
    md.push_str(&format!(
        "# CrackOrTrap Multi-Scanner Forensic Bundle — `{}`\n\n",
        local.file_name
    ));
    md.push_str("> **Instructions for AI Analyst (Paste or upload this file directly into ChatGPT, Claude, Gemini, or DeepSeek):**\n");
    md.push_str("> You are a senior Windows malware reverse-engineer & SOC analyst. Analyze the multi-scanner security telemetry below and determine whether this file exhibits **real non-crack malicious behavior** (infostealer, browser cookie/credential theft, wallet/Discord/Telegram theft, RAT/backdoor, C2 exfiltration, persistence, Defender tampering, process injection, cryptominer, malicious dropped payloads) OR **benign/expected crack, patcher, loader, or packer false-positive artifacts**.\n");
    md.push_str(">\n");
    md.push_str("> Please provide:\n");
    md.push_str("> 1. **Final Verdict** (`CLEAN`, `BENIGN_CRACK_OR_TOOL`, `SUSPICIOUS_CAUTION`, or `MALICIOUS_NON_CRACK`) + **Risk Score (0–100)** + Confidence.\n");
    md.push_str("> 2. **Plain-English Summary** (what this file actually does and whether it is safe to run).\n");
    md.push_str("> 3. **Non-Crack Red Flags** (specific behavioral/MITRE/IOC/AV evidence, if any) vs **Expected Crack/Packer Artifacts**.\n");
    md.push_str("> 4. **Per-Scanner Breakdown** (1–2 sentences + 0–100 risk score for each scanner based strictly on what THAT scanner reported).\n\n");

    md.push_str("## 1. File Identity & Quick Overview\n\n");
    md.push_str(&format!("- **Generated:** `{ts}`\n"));
    md.push_str(&format!("- **File Name:** `{}`\n", local.file_name));
    md.push_str(&format!("- **Size:** `{}` ({} bytes)\n", local.size_human, local.size_bytes));
    md.push_str(&format!("- **Format:** `{}`\n", local.detected_format));
    md.push_str(&format!("- **Entropy:** `{:.4} / 8.0`\n", local.overall_entropy));
    md.push_str(&format!("- **SHA-256:** `{}`\n", local.sha256));
    md.push_str(&format!("- **SHA-1:** `{}`\n", local.sha1));
    md.push_str(&format!("- **MD5:** `{}`\n", local.md5));
    let auth_st = local
        .authenticode
        .get("Status")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown");
    md.push_str(&format!("- **Digital Signature (Authenticode):** `{auth_st}`\n"));
    md.push_str(&format!(
        "- **Combined AV Detections:** `{}/{} malicious` (`{} suspicious`)\n",
        comb.malicious,
        comb.total(),
        comb.suspicious
    ));
    md.push_str(&format!(
        "- **Local YARA-X Matches:** `{}`\n\n",
        local.yarax.matches.len()
    ));

    md.push_str("## 2. Scanners Summary Table\n\n");
    md.push_str("| Scanner | Status | Detections / Score | Threat Label | Link |\n");
    md.push_str("| :--- | :--- | :--- | :--- | :--- |\n");
    for r in &bundle.results {
        if r.was_skipped() {
            md.push_str(&format!("| {} | Skipped | — | — | — |\n", r.short_label));
        } else if r.was_cancelled() {
            md.push_str(&format!("| {} | Cancelled | — | — | — |\n", r.short_label));
        } else if let Some(ref err) = r.error {
            let short_err = err.replace('|', "/").chars().take(60).collect::<String>();
            md.push_str(&format!("| {} | Error | — | {} | — |\n", r.short_label, short_err));
        } else if let Some(ref intel) = r.intel {
            let det = if let Some(rep) = intel.reputation {
                format!("{}/{} (score: {rep})", intel.stats.malicious, intel.stats.total())
            } else {
                format!("{}/{}", intel.stats.malicious, intel.stats.total())
            };
            let lbl = intel
                .popular_threat_label
                .as_deref()
                .unwrap_or("—")
                .replace('|', "/");
            let url = if intel.web_url.starts_with("http") {
                format!("[Report]({})", intel.web_url)
            } else {
                "Local".into()
            };
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                r.short_label,
                if intel.found_in_db { "Found / Run" } else { "Not in DB" },
                det,
                lbl,
                url
            ));
        }
    }
    md.push_str(&format!(
        "| Local PE & YARA-X | Run (Offline) | {} YARA hits | Entropy {:.2}/8.0 | Local |\n\n",
        local.yarax.matches.len(),
        local.overall_entropy
    ));

    md.push_str("## 3. Complete Combined Telemetry JSON (All Scanners + Local PE & YARA-X)\n\n");
    md.push_str("```json\n");
    md.push_str(&compact_json);
    md.push_str("\n```\n");
    md
}

fn safe_stem(filename: &str) -> String {
    let stem = Path::new(filename)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "scan".into());
    let cleaned: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(55)
        .collect();
    let trimmed = cleaned.trim_matches(|c| matches!(c, '.' | '_' | '-'));
    if trimmed.is_empty() {
        "scan".into()
    } else {
        trimmed.into()
    }
}

pub fn allocate_report_dir(reports_root: &Path, filename: &str) -> Result<PathBuf> {
    let ts = Local::now().format("%Y%m%d_%H%M%S");
    let stem = safe_stem(filename);
    let mut dir = reports_root.join(format!("{ts}_{stem}"));
    if dir.exists() {
        let ms = Local::now().format("%3f");
        dir = reports_root.join(format!("{ts}_{ms}_{stem}"));
    }
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn allocate_batch_dir(reports_root: &Path, folder_name: &str) -> Result<PathBuf> {
    let ts = Local::now().format("%Y%m%d_%H%M%S");
    let stem = safe_stem(folder_name);
    let mut dir = reports_root.join(format!("{ts}_FOLDER_{stem}"));
    if dir.exists() {
        let ms = Local::now().format("%3f");
        dir = reports_root.join(format!("{ts}_{ms}_FOLDER_{stem}"));
    }
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

pub fn save_batch_audit(batch_dir: &Path, audit: &SavedBatchAudit) -> Result<PathBuf> {
    fs::create_dir_all(batch_dir)?;
    let path = batch_dir.join("batch_audit.json");
    let tmp = batch_dir.join("batch_audit.json.tmp");
    let body = serde_json::to_string_pretty(audit)?;
    fs::write(&tmp, &body)?;
    if fs::rename(&tmp, &path).is_err() {
        fs::write(&path, &body)?;
        let _ = fs::remove_file(&tmp);
    }
    Ok(path)
}

pub fn save_reports(
    reports_root: &Path,
    local: &LocalStaticReport,
    bundle: &MultiScanBundle,
    analysis: &ThreatAnalysisResult,
    ai_provider_label: &str,
    model_used: &str,
    save_to_desktop: bool,
) -> Result<SavedReports> {
    save_reports_with_status(
        None,
        reports_root,
        local,
        bundle,
        analysis,
        ai_provider_label,
        model_used,
        save_to_desktop,
        ScanRecordStatus::Completed,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn save_reports_with_status(
    existing_dir: Option<&Path>,
    reports_root: &Path,
    local: &LocalStaticReport,
    bundle: &MultiScanBundle,
    analysis: &ThreatAnalysisResult,
    ai_provider_label: &str,
    model_used: &str,
    save_to_desktop: bool,
    scan_status: ScanRecordStatus,
    resume_state: Option<&ScanResumeState>,
) -> Result<SavedReports> {
    let stem = safe_stem(&local.file_name);
    let dir = match existing_dir {
        Some(d) if !d.as_os_str().is_empty() => {
            fs::create_dir_all(d)?;
            d.to_path_buf()
        }
        _ => allocate_report_dir(reports_root, &local.file_name)?,
    };

    let json_path = dir.join("vt_full_report.json");
    let md_path = dir.join("analysis_summary.md");
    let html_path = dir.join("report.html");

    let bundle_json = json!({
        "generated_at": Local::now().to_rfc3339(),
        "scan_status": scan_status,
        "resume_state": resume_state,
        "scanner_providers": bundle.providers_label(),
        "ai_provider": ai_provider_label,
        "ai_model": model_used,
        "ai_analysis": analysis,
        "local_static": local,
        "multi_scanner": bundle,
    });
    let json_tmp = dir.join("vt_full_report.json.tmp");
    let json_body = serde_json::to_string_pretty(&bundle_json)?;
    fs::write(&json_tmp, &json_body)?;
    if fs::rename(&json_tmp, &json_path).is_err() {
        fs::write(&json_path, &json_body)?;
        let _ = fs::remove_file(&json_tmp);
    }

    let md = generate_markdown_report(local, bundle, analysis, ai_provider_label, model_used);
    fs::write(&md_path, md)?;

    let html = generate_html_report(local, bundle, analysis, ai_provider_label, model_used);
    fs::write(&html_path, html)?;

    if save_to_desktop && scan_status.is_complete() {
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let desktop = PathBuf::from(profile).join("Desktop");
            if desktop.is_dir() {
                let _ = fs::copy(&html_path, desktop.join(format!("vt_report_{stem}.html")));
                let _ = fs::copy(&md_path, desktop.join(format!("vt_summary_{stem}.md")));
            }
        }
    }

    Ok(SavedReports {
        dir,
        html: html_path,
        markdown: md_path,
        json: json_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_audit_persists_and_deserializes_with_statuses() {
        let dir = std::env::temp_dir().join("cot_test_batch_audit_roundtrip");
        let _ = fs::remove_dir_all(&dir);
        let batch_dir = allocate_batch_dir(&dir, "MyGameCrack").unwrap();
        let audit = SavedBatchAudit {
            id: batch_dir.file_name().unwrap().to_string_lossy().to_string(),
            folder_name: "MyGameCrack".into(),
            folder_path: "C:\\Games\\MyGameCrack".into(),
            started_at: "2026-12-06T20:00:00+02:00".into(),
            updated_at: "2026-12-06T20:05:00+02:00".into(),
            status: ScanRecordStatus::Cancelled,
            scanners_label: "VirusTotal + Win Defender".into(),
            allow_upload: true,
            deep_vt: false,
            items: vec![
                SavedBatchItem {
                    path: "C:\\Games\\MyGameCrack\\game.exe".into(),
                    rel_label: "game.exe".into(),
                    status: BatchItemPersistedStatus::Done,
                    report_dir: Some("20261206_200000_game".into()),
                    verdict: Some("CLEAN".into()),
                    risk_score: Some(5),
                    error: None,
                },
                SavedBatchItem {
                    path: "C:\\Games\\MyGameCrack\\steam_api64.dll".into(),
                    rel_label: "steam_api64.dll".into(),
                    status: BatchItemPersistedStatus::Cancelled,
                    report_dir: None,
                    verdict: None,
                    risk_score: None,
                    error: None,
                },
                SavedBatchItem {
                    path: "C:\\Games\\MyGameCrack\\helper.dll".into(),
                    rel_label: "helper.dll".into(),
                    status: BatchItemPersistedStatus::Failed,
                    report_dir: None,
                    verdict: None,
                    risk_score: None,
                    error: Some("AI quota exceeded".into()),
                },
            ],
        };
        let saved_path = save_batch_audit(&batch_dir, &audit).unwrap();
        let loaded: SavedBatchAudit =
            serde_json::from_str(&fs::read_to_string(saved_path).unwrap()).unwrap();
        assert_eq!(loaded.status, ScanRecordStatus::Cancelled);
        assert_eq!(loaded.items.len(), 3);
        assert_eq!(loaded.items[1].status, BatchItemPersistedStatus::Cancelled);
        assert_eq!(loaded.items[2].status, BatchItemPersistedStatus::Failed);
        let _ = fs::remove_dir_all(&dir);
    }
}
