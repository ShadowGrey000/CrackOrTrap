//! Small drawing helpers shared by all pages.

use super::*;

pub(super) fn summary_tab_color(analysis: &ThreatAnalysisResult) -> Color32 {
    if analysis.verdict == "MALICIOUS_NON_CRACK" || analysis.risk_score >= 70 {
        tone::danger()
    } else if analysis.verdict == "SUSPICIOUS_CAUTION" || analysis.risk_score >= 40 {
        tone::warn()
    } else if analysis.verdict == "BENIGN_CRACK_OR_TOOL" {
        tone::info()
    } else if analysis.verdict == "CLEAN" {
        tone::good()
    } else {
        tone::muted()
    }
}

pub(super) fn scanner_ai_tab_color(sum: &ScannerAiSummary) -> Color32 {
    let score = sum.effective_risk_score();
    if sum.verdict == "MALICIOUS_NON_CRACK" || score >= 70 {
        tone::danger()
    } else if sum.verdict == "SUSPICIOUS_CAUTION" || score >= 40 {
        tone::warn()
    } else if sum.verdict == "BENIGN_CRACK_OR_TOOL" {
        tone::info()
    } else if sum.verdict == "CLEAN" {
        tone::good()
    } else {
        tone::muted()
    }
}

pub(super) fn local_static_tab_color(
    local: &LocalStaticReport,
    ai_sum: Option<&ScannerAiSummary>,
) -> Color32 {
    if let Some(sum) = ai_sum {
        if !(sum.verdict == "INCONCLUSIVE" && sum.effective_risk_score() == 0) {
            return scanner_ai_tab_color(sum);
        }
    }
    if local
        .yarax
        .matches
        .iter()
        .any(|m| m.severity == "critical" || m.severity == "high")
    {
        tone::danger()
    } else if !local.yarax.matches.is_empty() || !local.yarax.errors.is_empty() {
        tone::warn()
    } else if !local.yarax.available {
        tone::muted()
    } else {
        tone::good()
    }
}

pub(super) fn summary_matches_provider(s: &ScannerAiSummary, provider: ScannerProvider) -> bool {
    let id = provider.as_str();
    let short = provider.short_label().to_lowercase();
    let disp = provider.display_name().to_lowercase();
    let sid = s.scanner_id.trim().to_lowercase();
    let sname = s.scanner_name.trim().to_lowercase();
    sid == id
        || sid.replace('-', "_") == id
        || sid == short
        || sname == short
        || sname == disp
        || (!sname.is_empty() && (sname.contains(&short) || short.contains(&sname)))
}

pub(super) fn summary_matches_local_static(s: &ScannerAiSummary) -> bool {
    let sid = s.scanner_id.trim().to_lowercase();
    let sname = s.scanner_name.trim().to_lowercase();
    sid == "local_static"
        || sid == "local_pe_yarax"
        || sid == "local_pe"
        || sid.contains("yara")
        || sname.contains("local pe")
        || sname.contains("yara-x")
}

pub(super) fn scanner_tab_badge(
    sr: &ScannerRunResult,
    ai_sum: Option<&ScannerAiSummary>,
) -> (String, Color32) {
    if sr.was_skipped() {
        return (format!("{} · SKIPPED", sr.short_label.to_uppercase()), tone::muted());
    }
    if sr.was_cancelled() {
        return (format!("{} · CANCELLED", sr.short_label.to_uppercase()), tone::warn());
    }
    if sr.error.is_some() {
        return (format!("{} · ERR", sr.short_label.to_uppercase()), tone::warn());
    }
    if sr.analysis_limit().is_some() {
        return (format!("{} · LIMITED", sr.short_label.to_uppercase()), tone::warn());
    }
    if let Some(ref intel) = sr.intel {
        let (label, raw_col) = if sr.provider == ScannerProvider::Die {
            if intel.stats.suspicious > 0 {
                (
                    format!("{} · {} PACKER", sr.short_label.to_uppercase(), intel.stats.suspicious),
                    tone::purple(),
                )
            } else {
                let total_d = intel
                    .provider_raw_summary
                    .get("total_detections")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                (
                    format!("{} · {total_d} SIG{}", sr.short_label.to_uppercase(), if total_d == 1 { "" } else { "S" }),
                    tone::info(),
                )
            }
        } else if sr.provider == ScannerProvider::Capa {
            if !intel.found_in_db {
                (format!("{} · N/A", sr.short_label.to_uppercase()), tone::muted())
            } else {
                let total_c = intel
                    .provider_raw_summary
                    .get("total_capabilities")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let col = if intel.stats.malicious > 0 {
                    tone::danger()
                } else if intel.stats.suspicious > 0 {
                    tone::warn()
                } else {
                    tone::good()
                };
                (format!("{} · {total_c} CAP{}", sr.short_label.to_uppercase(), if total_c == 1 { "" } else { "S" }), col)
            }
        } else if sr.provider == ScannerProvider::Floss {
            if !intel.found_in_db {
                (format!("{} · N/A", sr.short_label.to_uppercase()), tone::muted())
            } else {
                let fl = intel.provider_raw_summary.get("floss_results");
                let dec = fl.and_then(|f| f.get("decoded_count")).and_then(|v| v.as_u64()).unwrap_or(0);
                let stk = fl.and_then(|f| f.get("stack_count")).and_then(|v| v.as_u64()).unwrap_or(0);
                let tgt = fl.and_then(|f| f.get("tight_count")).and_then(|v| v.as_u64()).unwrap_or(0);
                let stc = fl.and_then(|f| f.get("static_count")).and_then(|v| v.as_u64()).unwrap_or(0);
                let total_s = dec + stk + tgt + stc;
                if intel.stats.malicious > 0 {
                    (
                        format!("{} · {} IOCs", sr.short_label.to_uppercase(), intel.stats.malicious),
                        tone::danger(),
                    )
                } else {
                    (
                        format!("{} · {} STR", sr.short_label.to_uppercase(), total_s),
                        if intel.stats.suspicious > 0 { tone::warn() } else { tone::good() },
                    )
                }
            }
        } else if intel.stats.total() == 0 {
            let state = if intel.found_in_db { "NO VERDICT" } else { "N/A" };
            (format!("{} · {state}", sr.short_label.to_uppercase()), tone::muted())
        } else {
            let high_sev = intel
                .categorized_detections
                .counts_by_bucket
                .get("high_severity_malware")
                .copied()
                .unwrap_or(0);
            let crack_cnt = intel
                .categorized_detections
                .counts_by_bucket
                .get("crack_hacktool_pua")
                .copied()
                .unwrap_or(0);
            let gen_cnt = intel
                .categorized_detections
                .counts_by_bucket
                .get("generic_heuristic_ai")
                .copied()
                .unwrap_or(0);
            let lbl_upper = intel
                .popular_threat_label
                .as_deref()
                .unwrap_or("")
                .to_uppercase();
            let native_red = matches!(
                sr.provider,
                ScannerProvider::HybridAnalysis | ScannerProvider::Filescan
            ) && intel.reputation.is_some_and(|s| s >= 70)
                || (sr.provider == ScannerProvider::Triage
                    && intel.reputation.is_some_and(|s| s >= 7))
                || (sr.provider == ScannerProvider::Filescan
                    && (lbl_upper.contains("MALICIOUS") || lbl_upper.contains("HIGH RISK")));
            let native_amber = matches!(
                sr.provider,
                ScannerProvider::HybridAnalysis | ScannerProvider::Filescan
            ) && intel.reputation.is_some_and(|s| s >= 35)
                || (sr.provider == ScannerProvider::Triage
                    && intel.reputation.is_some_and(|s| s >= 4));

            let col = if high_sev > 0 || native_red {
                tone::danger()
            } else if native_amber {
                tone::warn()
            } else if intel.stats.malicious == 0 && intel.stats.suspicious == 0 {
                tone::good()
            } else if crack_cnt > 0 && gen_cnt == 0 {
                tone::info()
            } else {
                tone::warn()
            };
            (
                format!(
                    "{} · {}/{}",
                    sr.short_label.to_uppercase(),
                    // Same number as the CLI and reports: suspicious hits when nothing is malicious.
                    if intel.stats.malicious > 0 { intel.stats.malicious } else { intel.stats.suspicious },
                    intel.stats.total()
                ),
                col,
            )
        };

        // Once the scanner's AI Risk Score & Verdict is ready, align tab/card color with AI verdict & score!
        let final_col = if let Some(sum) = ai_sum {
            let sc = sum.effective_risk_score();
            if sum.verdict == "INCONCLUSIVE" && sc == 0 {
                if !intel.found_in_db && intel.stats.malicious == 0 {
                    raw_col
                } else {
                    tone::muted()
                }
            } else {
                scanner_ai_tab_color(sum)
            }
        } else {
            raw_col
        };
        return (label, final_col);
    }
    (sr.short_label.to_uppercase(), tone::muted())
}

pub(super) fn styled_tab_btn(
    ui: &mut egui::Ui,
    label: &str,
    accent: Color32,
    is_active: bool,
    tooltip: &str,
) -> bool {
    let pal = styles::current(ui);
    let eff = accent;
    let active_ink = tone::ink();
    let btn = egui::Button::new(
        RichText::new(format!(" {label} "))
            .font(FontId::monospace(11.5))
            .color(if is_active { active_ink } else { eff })
            .strong(),
    )
    .fill(if is_active { eff } else { pal.card_alt })
    .stroke(Stroke::new(1.0_f32, if is_active { eff } else { pal.border }))
    .corner_radius(CornerRadius::same(pal.control_radius));
    ui.add(btn).on_hover_text(tooltip).clicked()
}

pub(super) fn result_tab_btn(
    ui: &mut egui::Ui,
    label: &str,
    accent: Color32,
    is_active: bool,
    tooltip: &str,
    active: &mut ResultTab,
    target: ResultTab,
) {
    if styled_tab_btn(ui, label, accent, is_active, tooltip) {
        *active = target;
    }
}

pub(super) fn scan_controls(ui: &mut egui::Ui, control: &ScanControl, active: &ActiveScanners, signal: bool) {
    let pal = styles::current(ui);
    let is_term = pal.style == styles::UiStyle::Terminal;
    ui.horizontal_wrapped(|ui| {
        let state = control.state();
        if state == ScanState::Cancelled {
            if !signal {
                ui.label(RichText::new("Cancelling…").color(pal.warn));
            }
            return;
        }
        let paused = state == ScanState::Paused;
        let pause_label = match (paused, is_term) {
            (true, true) => "[RESUME]",
            (false, true) => "[PAUSE]",
            (true, false) => "Resume scan",
            (false, false) => "Pause scan",
        };
        let pause = egui::Button::new(RichText::new(pause_label).strong().color(pal.accent_ink))
            .fill(pal.accent);
        if ui
            .add(pause)
            .on_hover_text("Pause progress in CrackOrTrap. Work already started by a scanner may keep running.")
            .clicked()
        {
            control.toggle_pause();
        }
        let cancel_label = if is_term { "[CANCEL]" } else { "Cancel scan" };
        if ui
            .button(RichText::new(cancel_label).color(pal.danger))
            .on_hover_text("Stop this scan and any queued files. Submitted cloud scans may continue remotely.")
            .clicked()
        {
            control.cancel();
            return;
        }
        if paused && !signal {
            ui.label(RichText::new("Paused").color(pal.warn));
        }
        for (target, skip) in active {
            let label = match target {
                ScanTarget::Provider(ScannerProvider::Capa) => "capa",
                ScanTarget::Provider(ScannerProvider::Floss) => "FLOSS",
                _ => target.label(),
            };
            if ui
                .button(format!("Skip {label}"))
                .on_hover_text("Skip this scanner for the current file.")
                .clicked()
            {
                skip.send_replace(true);
            }
        }
    });
}

pub(super) fn paint_cyber_grid(ui: &egui::Ui, _signal: bool) {
    styles::paint_background(ui, styles::current(ui));
}

pub(super) fn cyber_card(ui: &mut egui::Ui, accent: Color32, add_contents: impl FnOnce(&mut egui::Ui)) {
    cyber_card_sized(ui, accent, None, add_contents);
}

pub(super) fn cyber_card_sized(
    ui: &mut egui::Ui,
    accent: Color32,
    min_height: Option<f32>,
    add_contents: impl FnOnce(&mut egui::Ui),
) -> f32 {
    styles::render_card_sized(ui, accent, min_height, add_contents)
}

pub(super) fn neon_badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    let pal = styles::current(ui);
    let col = color;
    let font_id = FontId::monospace(10.5);
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), font_id, col);
    let pad = Vec2::new(14.0, 5.0);
    let desired = galley.size() + pad;
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let cr = CornerRadius::same(pal.control_radius.min(5));
    let p = ui.painter();
    p.rect_filled(
        rect,
        cr,
        Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), if pal.is_light { 24 } else { 28 }),
    );
    p.rect_stroke(
        rect,
        cr,
        Stroke::new(1.0_f32, col),
        StrokeKind::Inside,
    );
    let text_pos = Pos2::new(
        rect.min.x + pad.x * 0.5,
        rect.center().y - galley.size().y * 0.5,
    );
    p.galley(text_pos, galley, col);
}

pub(super) fn phase_pill(ui: &mut egui::Ui, text: &str, active: bool, done: bool) {
    let pal = styles::current(ui);
    let col = if done {
        pal.good
    } else if active {
        pal.accent
    } else {
        pal.muted
    };
    let prefix = if done { "✔ " } else if active { "▸ " } else { "○ " };
    neon_badge(ui, &format!("{prefix}{text}"), col);
}

pub(super) fn section_heading(ui: &mut egui::Ui, title: &str, color: Color32) {
    let pal = styles::current(ui);
    let col = color;
    let formatted = match pal.style {
        styles::UiStyle::Terminal => format!("[ {title} ]"),
        styles::UiStyle::CyberHud => format!("// {title}"),
        _ => title.to_string(),
    };
    let font = if pal.mono_ui {
        FontId::monospace(12.0)
    } else {
        FontId::proportional(12.5)
    };
    ui.label(RichText::new(formatted).font(font).color(col).strong());
    ui.add_space(4.0);
}

pub(super) fn kv_block(ui: &mut egui::Ui, title: &str, body: &str) {
    let pal = styles::current(ui);
    ui.label(
        RichText::new(title.to_uppercase())
            .font(FontId::monospace(11.0))
            .color(pal.accent)
            .strong(),
    );
    ui.label(RichText::new(body).size(12.8).color(pal.text));
    ui.add_space(6.0);
}

pub(super) fn mono_kv(ui: &mut egui::Ui, k: &str, v: &str) {
    let pal = styles::current(ui);
    styles::text_row(ui, |ui| {
        ui.label(
            RichText::new(format!("{k:<14}:"))
                .font(FontId::monospace(11.0))
                .color(pal.muted),
        );
        ui.label(RichText::new(v).font(FontId::monospace(11.0)).color(pal.text_strong));
    });
}

pub(super) fn av_row(ui: &mut egui::Ui, d: &DetectionEntry) {
    let pal = styles::current(ui);
    let col = match d.bucket.as_str() {
        "high_severity_malware" => pal.danger,
        "crack_hacktool_pua" => pal.info,
        "packer_obfuscator" => pal.purple,
        _ => pal.warn,
    };
    styles::text_row(ui, |ui| {
        ui.label(
            RichText::new(format!("{}{:<18}", if d.tier1 { "★ " } else { "  " }, d.engine))
                .font(FontId::monospace(11.5))
                .color(if d.tier1 { pal.text_strong } else { pal.text })
                .strong(),
        );
        neon_badge(ui, &d.bucket, col);
        ui.label(RichText::new(&d.result).font(FontId::monospace(11.5)).color(pal.muted));
    });
}

pub(super) fn draw_cyber_gauge(
    ui: &mut egui::Ui,
    fraction: f32,
    center_val: &str,
    sub_label: &str,
    accent: Color32,
    size: f32,
    tooltip: &str,
) {
    let pal = styles::current(ui);
    let eff_accent = accent;
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    resp.on_hover_text(tooltip);
    let p = ui.painter();
    let c = rect.center();
    let r = size * 0.42;

    p.circle_stroke(c, r, Stroke::new(7.0_f32, pal.border));
    let sweep = fraction.clamp(0.0, 1.0) * TAU;
    if sweep > 0.02 {
        draw_arc(p, c, r, -TAU / 4.0, sweep, Stroke::new(7.0_f32, eff_accent));
    }
    p.text(
        Pos2::new(c.x, c.y - 6.0),
        egui::Align2::CENTER_CENTER,
        center_val,
        FontId::new(16.5, FontFamily::Monospace),
        pal.text_strong,
    );
    p.text(
        Pos2::new(c.x, c.y + 13.0),
        egui::Align2::CENTER_CENTER,
        sub_label,
        FontId::new(8.5, FontFamily::Monospace),
        pal.muted,
    );
}

pub(super) fn draw_arc(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    start_angle: f32,
    sweep: f32,
    stroke: Stroke,
) {
    let segs = 36usize;
    let pts: Vec<Pos2> = (0..=segs)
        .map(|i| {
            let a = start_angle + sweep * (i as f32 / segs as f32);
            Pos2::new(center.x + radius * a.cos(), center.y + radius * a.sin())
        })
        .collect();
    for pair in pts.windows(2) {
        painter.line_segment([pair[0], pair[1]], stroke);
    }
}

pub(super) fn draw_intent_bar(ui: &mut egui::Ui, hi: usize, cr: usize, pk: usize, gn: usize) {
    let pal = styles::current(ui);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 12.0), Sense::hover());
    let p = ui.painter();
    let track = pal.card_alt;
    p.rect_filled(rect, CornerRadius::same(pal.control_radius.min(4)), track);
    let total = hi + cr + pk + gn;
    if total == 0 {
        p.rect_filled(
            rect,
            CornerRadius::same(pal.control_radius.min(4)),
            Color32::from_rgba_unmultiplied(pal.good.r(), pal.good.g(), pal.good.b(), 95),
        );
        return;
    }
    let mut x = rect.min.x;
    for (count, col) in [(hi, pal.danger), (cr, pal.info), (pk, pal.purple), (gn, pal.warn)] {
        if count > 0 {
            let w = rect.width() * (count as f32 / total as f32);
            p.rect_filled(
                Rect::from_min_size(Pos2::new(x, rect.min.y), Vec2::new(w, rect.height())),
                CornerRadius::same(2),
                col,
            );
            x += w;
        }
    }
}

/// Short verdict name for badges.
pub(super) fn verdict_badge(verdict: &str) -> &'static str {
    match verdict {
        "CLEAN" => "CLEAN",
        "BENIGN_CRACK_OR_TOOL" => "CRACK / TOOL",
        "MALICIOUS_NON_CRACK" => "MALICIOUS",
        "INCONCLUSIVE" => "INCONCLUSIVE",
        _ => "CAUTION",
    }
}

pub(super) fn verdict_color_title(verdict: &str) -> (Color32, &'static str) {
    match verdict {
        "CLEAN" => (tone::good(), "CLEAN / SAFE"),
        "BENIGN_CRACK_OR_TOOL" => (tone::info(), "LIKELY BENIGN CRACK / HACKTOOL"),
        "MALICIOUS_NON_CRACK" => (tone::danger(), "MALICIOUS — NON-CRACK BEHAVIOR"),
        "INCONCLUSIVE" => (tone::muted(), "INCONCLUSIVE / NO DATA"),
        _ => (tone::warn(), "SUSPICIOUS / UNVERIFIED"),
    }
}
