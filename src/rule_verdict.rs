//! Verdict from fixed rules, without any AI.
//!
//! It is the result when no AI is set up or every AI API failed, and it sets the lowest risk score
//! an AI verdict may have, so a fooled or careless model cannot wave through a known threat.

use crate::ai_analyst::{RedFlagFinding, ThreatAnalysisResult};
use crate::config::ScannerProvider;
use crate::prompt_data::file_manipulation_hits;
use crate::scanner::{MultiScanBundle, ScannerRunResult};
use crate::static_analyzer::LocalStaticReport;

pub const RULES_PROVIDER_LABEL: &str = "Built-in rules";
pub const RULES_MODEL_LABEL: &str = "no AI used";

/// Engines a multi-antivirus result needs before "nobody flagged it" means anything.
const MIN_ENGINES: u64 = 20;

/// Evidence from one independent source. Two findings of the same source do not add up.
struct Evidence {
    weight: u8,
    /// Lowest score an AI may give while this evidence stands. 0 for evidence with known false alarms.
    floor: u8,
    category: &'static str,
    title: String,
    detail: String,
}

pub struct RuleAssessment {
    pub verdict: &'static str,
    pub risk_score: u8,
    /// Lowest acceptable AI risk score; 0 when nothing is certain enough.
    pub floor: u8,
    pub confidence: &'static str,
    evidence: Vec<Evidence>,
    crack_signs: Vec<String>,
    limitations: Vec<String>,
    families: Vec<String>,
}

fn bucket(run: &ScannerRunResult, name: &str) -> usize {
    run.intel
        .as_ref()
        .and_then(|i| i.categorized_detections.counts_by_bucket.get(name).copied())
        .unwrap_or(0)
}

fn has_valid_signature(local: &LocalStaticReport) -> bool {
    local.authenticode["Status"] == "Valid"
}

fn is_windows_file(local: &LocalStaticReport) -> bool {
    has_valid_signature(local) && local.authenticode["IsOSBinary"] == true
}

/// Hits on addresses found in the file. They are added to a scanner's result, but they say nothing
/// about the file itself: it may simply link to a shared host.
fn address_hits(run: &ScannerRunResult) -> usize {
    run.intel
        .as_ref()
        .and_then(|i| i.relationships["pivoted_ioc_hits"].as_array())
        .map_or(0, Vec::len)
}

fn cloud_evidence(bundle: &MultiScanBundle, out: &mut Vec<Evidence>, families: &mut Vec<String>) {
    // Cloud scanners ask many of the same antivirus engines, so the strongest result counts
    // instead of the sum.
    let strongest = bundle
        .results
        .iter()
        .filter(|r| r.intel.as_ref().is_some_and(|i| i.stats.total() >= MIN_ENGINES))
        .max_by_key(|r| bucket(r, "high_severity_malware"));
    if let Some(run) = strongest {
        let named = bucket(run, "high_severity_malware");
        let (weight, floor) = match named {
            0 => (0, 0),
            1..=2 => (20, 0),
            3..=4 => (50, 0),
            5..=7 => (65, 50),
            _ => (75, 55),
        };
        if weight > 0 {
            out.push(Evidence {
                weight,
                floor,
                category: "Antivirus",
                title: format!("{named} antivirus engine(s) name real malware"),
                detail: format!("Reported by {}, not counting crack or hacktool labels.", run.short_label),
            });
            families.extend(run.intel.as_ref().and_then(|i| i.popular_threat_label.clone()));
        }
    }

    let share = bundle
        .results
        .iter()
        .filter_map(|r| r.intel.as_ref())
        .filter(|i| i.stats.total() >= MIN_ENGINES)
        .map(|i| (i.stats.malicious * 100 / i.stats.total(), i.stats.malicious, i.stats.total()))
        .max();
    if let Some((percent, malicious, total)) = share {
        let weight = match percent {
            0..=4 => 0,
            5..=29 => 20,
            30..=59 => 30,
            _ => 45,
        };
        if weight > 0 {
            out.push(Evidence {
                weight,
                floor: 0,
                category: "Antivirus",
                title: format!("{malicious} of {total} engines flag this file"),
                detail: "Includes crack, hacktool and generic labels.".into(),
            });
        }
    }

    let (listed, mentioned) = bundle.results.iter().fold((0, 0), |(listed, mentioned), run| match run.provider {
        ScannerProvider::Otx => (listed, mentioned + address_hits(run)),
        _ => (listed + address_hits(run), mentioned),
    });
    if listed + mentioned > 0 {
        let addresses = listed + mentioned;
        out.push(Evidence {
            // OTX users also mention well-known, harmless addresses.
            weight: if listed > 0 { 35 } else { 10 },
            floor: 0,
            category: "Network",
            title: "An address in the file is on a threat list".into(),
            detail: format!("{addresses} hit(s). The file itself is not on that list."),
        });
    }

    for run in &bundle.results {
        let Some(intel) = run.intel.as_ref() else { continue };
        match run.provider {
            ScannerProvider::Malwarebazaar | ScannerProvider::Threatfox
                if intel.stats.malicious > address_hits(run) as u64 =>
            {
                out.push(Evidence {
                    weight: 75,
                    floor: 50,
                    category: "Known malware",
                    title: format!("{} lists this exact file", run.short_label),
                    detail: intel.popular_threat_label.clone().unwrap_or_else(|| "No family name given.".into()),
                });
                families.extend(intel.popular_threat_label.clone());
            }
            ScannerProvider::WindowsDefender if intel.stats.malicious > 0 => {
                let weight = if bucket(run, "high_severity_malware") > 0 {
                    60
                } else if bucket(run, "crack_hacktool_pua") > 0 {
                    20
                } else {
                    45
                };
                out.push(Evidence {
                    weight,
                    floor: 0,
                    category: "Antivirus",
                    title: "Windows Defender detects this file".into(),
                    detail: intel.popular_threat_label.clone().unwrap_or_default(),
                });
            }
            _ => {}
        }
    }

    let sandboxes: usize = bundle
        .results
        .iter()
        .filter_map(|r| r.intel.as_ref()?.sandbox_verdicts.as_object())
        .flat_map(|o| o.values())
        .filter(|v| v["category"].as_str().is_some_and(|c| c.eq_ignore_ascii_case("malicious")))
        .count();
    if sandboxes > 0 {
        out.push(Evidence {
            weight: if sandboxes > 1 { 40 } else { 25 },
            floor: 0,
            category: "Sandbox",
            title: format!("{sandboxes} sandbox(es) rated its behavior malicious"),
            detail: "The file was run in an online sandbox, not on this PC.".into(),
        });
    }
}

fn local_evidence(local: &LocalStaticReport, out: &mut Vec<Evidence>) {
    // YARA rules and suspicious strings read the same bytes, so they count as one source.
    let yara: Vec<_> = local
        .yarax
        .matches
        .iter()
        .filter(|m| !matches!(m.category.as_str(), "crack_context" | "packer_context" | "crack_or_hacktool"))
        .collect();
    let count = |severity: &str| yara.iter().filter(|m| m.severity.eq_ignore_ascii_case(severity)).count();
    let strings = &local.ioc_strings.suspicious_string_hits;
    let has_string = |severity: &str| strings.iter().any(|h| h.severity.eq_ignore_ascii_case(severity));
    let weight = match (count("critical"), count("high")) {
        (1.., _) | (_, 2..) => 50,
        (_, 1) => 42,
        _ if has_string("critical") => 45,
        _ if has_string("high") => 30,
        _ => 0,
    };
    if weight > 0 {
        let names: Vec<&str> = yara
            .iter()
            .map(|m| m.rule.as_str())
            .chain(strings.iter().map(|h| h.indicator.as_str()))
            .take(6)
            .collect();
        out.push(Evidence {
            weight,
            floor: 0,
            category: "File content",
            title: "The file contains patterns used by malware".into(),
            detail: names.join(", "),
        });
    }

    if let Some(lnk) = &local.lnk_analysis {
        let signs = lnk.suspicious_indicators.len();
        if signs > 0 {
            out.push(Evidence {
                weight: if signs > 1 { 60 } else { 35 },
                floor: if signs > 1 { 45 } else { 0 },
                category: "Shortcut",
                title: "The shortcut starts something unusual".into(),
                detail: lnk.suspicious_indicators.join("; "),
            });
        }
    }

    let manipulation = file_manipulation_hits(local);
    if !manipulation.is_empty() {
        out.push(Evidence {
            weight: 55,
            floor: 50,
            category: "AI manipulation",
            title: "The file contains text meant to fool AI scanners".into(),
            detail: manipulation.join(" | "),
        });
    }
}

fn crack_signs(local: &LocalStaticReport, bundle: &MultiScanBundle) -> Vec<String> {
    let mut signs = Vec::new();
    let labels = bundle.results.iter().map(|r| bucket(r, "crack_hacktool_pua")).max().unwrap_or(0);
    if labels >= 2 {
        signs.push(format!("{labels} antivirus engines call it a crack, hacktool or unwanted program."));
    }
    for m in &local.yarax.matches {
        if matches!(m.category.as_str(), "crack_context" | "crack_or_hacktool") {
            signs.push(format!("Crack marker found: {}", m.rule));
        }
    }
    if local.authenticode["Status"] == "HashMismatch" {
        signs.push("It was changed after the publisher signed it, which is normal for a patched program.".into());
    }
    signs
}

pub fn assess(local: &LocalStaticReport, bundle: &MultiScanBundle) -> RuleAssessment {
    let mut evidence = Vec::new();
    let mut families = Vec::new();
    cloud_evidence(bundle, &mut evidence, &mut families);
    local_evidence(local, &mut evidence);
    evidence.sort_by_key(|e| std::cmp::Reverse(e.weight));
    families.sort();
    families.dedup();
    let crack_signs = crack_signs(local, bundle);

    // The strongest finding sets the score; each further one that matters by itself confirms it.
    let strongest = evidence.first().map_or(0, |e| e.weight);
    let confirmations = evidence.iter().skip(1).filter(|e| e.weight >= 30).count().min(3) as u8;
    let mut score = (strongest + confirmations * 10).min(95);
    let mut floor = evidence.iter().map(|e| e.floor).max().unwrap_or(0);
    if is_windows_file(local) {
        score = score.min(10);
        floor = 0;
    } else if has_valid_signature(local) && floor == 0 {
        score = score.saturating_sub(25);
    }

    let pe = local.pe_analysis.as_ref();
    let packed = pe.is_some_and(|p| p.likely_packed);
    let cloud = bundle.results.iter().filter_map(|r| r.intel.as_ref()).filter(|i| i.stats.total() >= MIN_ENGINES);
    let (known, fresh) = cloud.fold((false, false), |(known, fresh), i| {
        (known || i.found_in_db || i.uploaded_fresh, fresh || i.uploaded_fresh)
    });

    let mut limitations = Vec::new();
    if !known {
        limitations.push("No multi-antivirus result: the file is unknown online or no such scanner ran.".into());
    }
    if !local.yarax.available {
        limitations.push("The local PE & YARA-X analysis did not run.".into());
    }
    for run in bundle.results.iter().filter(|r| r.intel.is_none()) {
        limitations.push(format!("{}: {}", run.short_label, run.error.as_deref().unwrap_or("no result")));
    }

    let (verdict, risk_score) = if score >= 70 {
        ("MALICIOUS_NON_CRACK", score)
    } else if score >= 40 {
        ("SUSPICIOUS_CAUTION", score)
    } else if has_valid_signature(local) && crack_signs.is_empty() {
        ("CLEAN", score.min(15))
    } else if !crack_signs.is_empty() && known {
        ("BENIGN_CRACK_OR_TOOL", score.clamp(20, 39))
    } else if score >= 20 || (packed && fresh) {
        // Flagged or hidden code that nothing explains.
        ("SUSPICIOUS_CAUTION", 40)
    } else if known {
        ("CLEAN", score.min(15))
    } else {
        ("INCONCLUSIVE", 0)
    };
    let confidence = match (verdict, known && local.yarax.available) {
        ("MALICIOUS_NON_CRACK", _) if confirmations > 0 => "HIGH",
        ("CLEAN", _) if is_windows_file(local) => "HIGH",
        ("INCONCLUSIVE", _) | (_, false) => "LOW",
        _ => "MEDIUM",
    };
    RuleAssessment { verdict, risk_score, floor, confidence, evidence, crack_signs, limitations, families }
}

impl RuleAssessment {
    fn red_flags(&self) -> Vec<RedFlagFinding> {
        self.evidence
            .iter()
            .map(|e| RedFlagFinding {
                category: e.category.into(),
                severity: match e.weight {
                    70.. => "CRITICAL",
                    45..=69 => "HIGH",
                    30..=44 => "MEDIUM",
                    _ => "LOW",
                }
                .into(),
                title: e.title.clone(),
                evidence: e.detail.clone(),
            })
            .collect()
    }

    /// `reason` says why there is no AI summary.
    pub fn into_analysis(self, local: &LocalStaticReport, bundle: &MultiScanBundle, reason: &str) -> ThreatAnalysisResult {
        let (plain, advice) = match self.verdict {
            "MALICIOUS_NON_CRACK" => (
                "This file looks like real malware, not just a crack.",
                "Do not open it. Quarantine it from the result page, or delete it.",
            ),
            "SUSPICIOUS_CAUTION" => (
                "This file has warning signs that a normal crack does not explain.",
                "Do not open it unless you can confirm where it came from.",
            ),
            "BENIGN_CRACK_OR_TOOL" => (
                "This file looks like a crack or tool. No clear sign of real malware was found.",
                "Cracks always carry some risk. Only use one from a source you trust.",
            ),
            "CLEAN" => ("No sign of malware was found in this file.", "Nothing to do."),
            _ => (
                "There is not enough information to judge this file. That does not mean it is safe.",
                "Turn on an online scanner such as VirusTotal, or allow uploads, then scan again.",
            ),
        };
        let stats = bundle.combined_stats();
        let mut bullets: Vec<String> = self.evidence.iter().take(3).map(|e| format!("{}.", e.title)).collect();
        bullets.extend(self.crack_signs.iter().take(2).cloned());
        if bullets.is_empty() {
            bullets.push(format!("{} of {} antivirus results flag it.", stats.malicious, stats.total()));
        }
        bullets.push(advice.to_string());
        let found: Vec<&str> = self.evidence.iter().map(|e| e.title.as_str()).collect();
        let red_flags = self.red_flags();
        let mut limitations = vec![format!("{reason} This verdict comes from the built-in rules.")];
        limitations.extend(self.limitations);

        ThreatAnalysisResult {
            verdict: self.verdict.into(),
            risk_score: self.risk_score,
            confidence: self.confidence.into(),
            has_non_crack_behavior: matches!(self.verdict, "MALICIOUS_NON_CRACK" | "SUSPICIOUS_CAUTION"),
            plain_english_summary: plain.into(),
            plain_english_bullets: bullets,
            executive_summary: if found.is_empty() {
                format!("{plain} Judged by the built-in rules, without AI.")
            } else {
                format!("{plain} Judged by the built-in rules, without AI: {}.", found.join("; "))
            },
            non_crack_assessment: if red_flags.is_empty() {
                "The built-in rules found nothing beyond what a normal program or crack shows.".into()
            } else {
                "The findings listed under red flags are not explained by crack or packer labels.".into()
            },
            expected_crack_behaviors: self.crack_signs,
            non_crack_red_flags: red_flags,
            av_consensus_analysis: format!(
                "{} malicious and {} suspicious of {} results, all scanners added together.",
                stats.malicious,
                stats.suspicious,
                stats.total()
            ),
            behavioral_and_network_findings: "See the scanner tabs for sandbox and network details.".into(),
            static_and_signature_findings: format!(
                "{} ({}), signature: {}, entropy {:.2} of 8, {} YARA-X hits.",
                local.detected_format,
                local.size_human,
                local.authenticode["Status"].as_str().unwrap_or("unknown"),
                local.overall_entropy,
                local.yarax.matches.len()
            ),
            malware_families_identified: self.families,
            data_coverage_limitations: limitations,
            recommended_actions: vec![advice.to_string()],
            scanner_summaries: vec![],
        }
    }

    /// Raise an AI verdict that is lower than the evidence allows. Returns true when it was changed.
    pub fn enforce_floor(&self, res: &mut ThreatAnalysisResult) -> bool {
        if res.risk_score >= self.floor {
            return false;
        }
        let proof: Vec<&str> = self.evidence.iter().filter(|e| e.floor > 0).map(|e| e.title.as_str()).collect();
        let note = format!(
            "The AI rated this file {}/100, but the built-in checks found strong evidence against it: {}.",
            res.risk_score,
            proof.join("; ")
        );
        res.verdict = "SUSPICIOUS_CAUTION".into();
        res.risk_score = self.floor;
        res.has_non_crack_behavior = true;
        res.plain_english_summary = format!("Be careful with this file. {note}");
        res.plain_english_bullets = proof.iter().map(|p| format!("{p}.")).collect();
        res.plain_english_bullets.push("Do not open it unless you can confirm where it came from.".into());
        res.executive_summary = format!("{note} AI text: {}", res.executive_summary);
        res.non_crack_red_flags
            .extend(self.red_flags().into_iter().zip(&self.evidence).filter(|(_, e)| e.floor > 0).map(|(f, _)| f));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    /// One known file: the scan data and what the verdict must be. See `testdata/verdicts/README.md`.
    #[derive(Deserialize)]
    pub struct Sample {
        pub about: String,
        pub accept: Vec<String>,
        pub local: LocalStaticReport,
        pub bundle: MultiScanBundle,
    }

    pub fn samples() -> Vec<(String, Sample)> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/verdicts");
        let mut out: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .map(|p| {
                let name = p.file_stem().unwrap().to_string_lossy().to_string();
                let sample = serde_json::from_slice(&std::fs::read(&p).unwrap())
                    .unwrap_or_else(|e| panic!("{name}: {e}"));
                (name, sample)
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        assert!(out.len() >= 10, "verdict samples are missing");
        out
    }

    #[test]
    fn known_files_get_the_right_verdict_without_ai() {
        let wrong: Vec<String> = samples()
            .into_iter()
            .filter_map(|(name, s)| {
                let got = assess(&s.local, &s.bundle);
                (!s.accept.iter().any(|v| v == got.verdict))
                    .then(|| format!("{name} ({}): got {} {}, want {:?}", s.about, got.verdict, got.risk_score, s.accept))
            })
            .collect();
        assert!(wrong.is_empty(), "wrong verdicts:\n{}", wrong.join("\n"));
    }

    #[test]
    fn an_ai_that_calls_everything_clean_cannot_clear_known_malware() {
        for (name, s) in samples() {
            let rules = assess(&s.local, &s.bundle);
            let mut fooled = assess(&s.local, &s.bundle).into_analysis(&s.local, &s.bundle, "");
            fooled.verdict = "CLEAN".into();
            fooled.risk_score = 0;
            rules.enforce_floor(&mut fooled);
            if s.accept == ["MALICIOUS_NON_CRACK"] {
                assert_eq!(fooled.verdict, "SUSPICIOUS_CAUTION", "{name}");
                assert!(fooled.risk_score >= 45, "{name}");
            } else if s.accept == ["CLEAN"] {
                assert_eq!(fooled.verdict, "CLEAN", "{name}: a clean file was raised");
            }
        }
    }

    /// Costs AI quota, so it only runs by hand:
    /// `CRACKORTRAP_EVAL_KEY=... cargo test --no-default-features --features gui -- --ignored live_ai`
    /// Optional: CRACKORTRAP_EVAL_PROVIDER, CRACKORTRAP_EVAL_MODEL, CRACKORTRAP_EVAL_URL.
    #[tokio::test]
    #[ignore = "needs an AI key and uses its quota"]
    async fn live_ai_verdicts_match_the_known_files() {
        let env = |name: &str| std::env::var(format!("CRACKORTRAP_EVAL_{name}")).ok();
        let mut cfg = crate::config::AppConfig::default();
        cfg.ai
            .override_primary(
                env("PROVIDER").or(Some("gemini".into())).as_deref(),
                Some(&env("KEY").expect("set CRACKORTRAP_EVAL_KEY")),
                env("URL").as_deref(),
                env("MODEL").as_deref(),
            )
            .unwrap();
        let mut wrong = Vec::new();
        for (name, s) in samples() {
            let mut ai = crate::ai_analyst::AiAnalyst::new(cfg.ai.timeout_secs).unwrap();
            let (res, model, _) = ai.analyze(&cfg, &s.local, &s.bundle, |_| {}).await.unwrap();
            println!("{name}: {} {} ({model})", res.verdict, res.risk_score);
            if !s.accept.contains(&res.verdict) {
                wrong.push(format!("{name}: {} instead of {:?}", res.verdict, s.accept));
            }
        }
        assert!(wrong.is_empty(), "wrong verdicts:\n{}", wrong.join("\n"));
    }
}
