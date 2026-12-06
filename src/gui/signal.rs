use super::styles::{self, StylePalette, UiStyle};
use super::{
    local_static_tab_color, scan_controls, scanner_ai_tab_color, scanner_tab_badge, styled_tab_btn,
    ActiveScanners, CompletedScan, CyberScannerApp, ResultTab, NEON_CYAN,
};
use crate::config::{AppConfig, ScannerProvider};
use crate::scan_control::{ScanOutcome, ScanState, ScanTarget};
use crate::static_analyzer::format_size;
use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Frame, Layout, Margin, Pos2, RichText, Sense,
    Stroke, StrokeKind, Vec2,
};
use std::path::Path;

#[cfg(test)]
pub(super) const STYLE_ID: &str = "signal";
#[cfg(test)]
pub(super) const BACKGROUND: Color32 = Color32::from_rgb(16, 24, 33);

#[derive(Default)]
pub(super) struct ScanDetails {
    filename: String,
    size: Option<String>,
    targets: Vec<ScanTarget>,
    upload_policy: &'static str,
    allow_upload: bool,
}

impl ScanDetails {
    pub(super) fn new(file: &Path, cfg: &AppConfig, allow_upload: bool) -> Self {
        let providers = cfg.scanners.enabled_providers();
        let upload_policy = if providers.iter().all(|provider| provider.is_local_only()) {
            "Local file scanners only"
        } else if allow_upload {
            "Allowed by scan settings"
        } else {
            "Hash lookups only"
        };
        let mut targets = Vec::new();
        if cfg.preferences.enable_local_pe_yarax {
            targets.push(ScanTarget::LocalStatic);
        }
        targets.extend(providers.into_iter().map(ScanTarget::Provider));
        Self {
            filename: file
                .file_name()
                .unwrap_or(file.as_os_str())
                .to_string_lossy()
                .into_owned(),
            size: file
                .metadata()
                .ok()
                .map(|metadata| format_size(metadata.len())),
            targets,
            upload_policy,
            allow_upload,
        }
    }
}

fn format_scan_elapsed(ms: u64) -> String {
    if ms < 60_000 {
        format!("in {:.1}s", ms as f64 / 1000.0)
    } else {
        let secs = ms / 1000;
        format!("in {}m {:02}s", secs / 60, secs % 60)
    }
}

fn scan_target_mode_badge(
    target: ScanTarget,
    allow_upload: bool,
    pal: StylePalette,
) -> (&'static str, Color32, &'static str) {
    match target {
        ScanTarget::LocalStatic => (
            "LOCAL",
            pal.muted,
            "100% offline local PE & YARA-X analysis (never uploads your file).",
        ),
        ScanTarget::Provider(p) if p.is_local_only() => (
            "LOCAL",
            pal.muted,
            "100% offline local tool on your PC (never uploads your file).",
        ),
        ScanTarget::Provider(ScannerProvider::Malwarebazaar) => (
            "HASH",
            pal.info,
            "SHA-256 hash lookup only (never uploads your file).",
        ),
        ScanTarget::Provider(ScannerProvider::Threatfox | ScannerProvider::Otx) => (
            "HASH · IOC",
            pal.info,
            "SHA-256 hash lookup + IP/domain/URL IOC pivoting (never uploads your file).",
        ),
        ScanTarget::Provider(
            ScannerProvider::Virustotal
            | ScannerProvider::HybridAnalysis
            | ScannerProvider::Filescan
            | ScannerProvider::Triage,
        ) => {
            if allow_upload {
                (
                    "HASH · UPLOAD · VM",
                    pal.purple,
                    "Checks SHA-256 hash first; if unseen, uploads file for Cloud AV & VM Sandbox analysis.",
                )
            } else {
                (
                    "HASH",
                    pal.info,
                    "Hash-only mode enabled — cloud upload & VM execution skipped.",
                )
            }
        }
        ScanTarget::Provider(ScannerProvider::Metadefender) => {
            if allow_upload {
                (
                    "HASH · UPLOAD",
                    pal.accent,
                    "Checks SHA-256 hash first; if unseen, uploads file to 30+ cloud AV engines & sandbox.",
                )
            } else {
                (
                    "HASH",
                    pal.info,
                    "Hash-only mode enabled — file upload skipped.",
                )
            }
        }
        ScanTarget::Provider(_) => ("LOCAL", pal.muted, "Local analysis"),
    }
}

fn compact_tag_pill(ui: &mut egui::Ui, text: &str, color: Color32, tooltip: &str) {
    let pal = styles::current(ui);
    let col = styles::adapt_semantic_color(color, pal);
    let font = FontId::monospace(9.5);
    let galley = ui.painter().layout_no_wrap(text.to_string(), font, col);
    let pad = Vec2::new(10.0, 3.0);
    let desired = galley.size() + pad;
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::hover());
    let cr = CornerRadius::same(pal.control_radius.min(4));
    let p = ui.painter();
    p.rect_filled(
        rect,
        cr,
        Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), if pal.is_light { 22 } else { 24 }),
    );
    p.rect_stroke(
        rect,
        cr,
        Stroke::new(0.8_f32, Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 150)),
        StrokeKind::Inside,
    );
    p.galley(
        Pos2::new(
            rect.min.x + pad.x * 0.5,
            rect.center().y - galley.size().y * 0.5,
        ),
        galley,
        col,
    );
    resp.on_hover_text(tooltip);
}

fn styled_heading(ui: &mut egui::Ui, title: &str, pal: StylePalette) {
    match pal.style {
        UiStyle::Terminal => {
            ui.label(
                RichText::new(format!("[ {} ]", title.to_uppercase()))
                    .font(FontId::monospace(13.0))
                    .color(pal.accent)
                    .strong(),
            );
        }
        UiStyle::CyberHud => {
            ui.label(
                RichText::new(format!("▸ {}", title.to_uppercase()))
                    .font(FontId::monospace(13.0))
                    .color(pal.accent)
                    .strong(),
            );
        }
        _ => {
            ui.label(RichText::new(title).size(15.0).color(pal.text_strong).strong());
        }
    }
}

fn card(ui: &mut egui::Ui, accent: Color32, content: impl FnOnce(&mut egui::Ui)) {
    styles::render_card_sized(ui, accent, None, content);
}

fn status_label(ui: &mut egui::Ui, status: &str, color: Color32) {
    ui.label(RichText::new(format!("• {status}")).small().color(color).strong());
}

impl CyberScannerApp {
    pub(super) fn ui_signal_start(&mut self, ui: &mut egui::Ui) {
        let pal = styles::current(ui);
        let ws_title = match pal.style {
            UiStyle::Terminal => "> SCAN_WORKSPACE",
            UiStyle::CyberHud => "◈ SCAN WORKSPACE",
            UiStyle::Obsidian => "Threat Studio",
            UiStyle::Daylight => "Security Workspace",
            UiStyle::Signal => "Scan workspace",
        };
        ui.label(RichText::new(ws_title).size(16.0).color(pal.text_strong).strong());
        ui.add_space(8.0);
        card(ui, pal.accent, |ui| {
            let hero = if pal.style == UiStyle::Terminal {
                "> SELECT TARGET FILE OR DIRECTORY"
            } else {
                "Scan a file or folder"
            };
            ui.label(
                RichText::new(hero)
                    .size(if pal.style == UiStyle::Terminal { 20.0 } else { 28.0 })
                    .color(pal.text_strong)
                    .strong(),
            );
            ui.label(
                RichText::new("Drop a file or folder here, or choose one below.")
                    .color(pal.muted),
            );
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                let file_lbl = if pal.style == UiStyle::Terminal {
                    "[ SELECT FILE ]"
                } else {
                    "Select file"
                };
                let file = egui::Button::new(RichText::new(file_lbl).strong().color(pal.accent_ink))
                    .fill(pal.accent);
                if ui.add(file).clicked() {
                    if let Some(path) = rfd::FileDialog::new().pick_file() {
                        self.start_scan(path, false);
                    }
                }
                let folder_lbl = if pal.style == UiStyle::Terminal {
                    "[ AUDIT FOLDER ]"
                } else {
                    "Audit folder"
                };
                if ui.button(folder_lbl).clicked() {
                    if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                        self.start_folder_scan(folder);
                    }
                }
                let cfg_lbl = if pal.style == UiStyle::Terminal {
                    "[ API & SCANNERS ]"
                } else {
                    "API & Scanners"
                };
                if ui.button(cfg_lbl).clicked() {
                    self.page = super::SidebarPage::ApiConfig;
                }
            });
            ui.separator();
            ui.label(RichText::new("Enabled scanners").small().color(pal.muted));
            ui.label(RichText::new(self.cfg.enabled_scanner_summary()).color(pal.text));
        });
    }

    pub(super) fn ui_signal_scan(&mut self, ui: &mut egui::Ui, active: &ActiveScanners) {
        let Some(control) = self.scan_control.clone() else {
            return;
        };
        let pal = styles::current(ui);
        let state = control.state();
        let outcomes = control.outcomes();
        let total = self.signal_scan.targets.len();
        let finished = self
            .signal_scan
            .targets
            .iter()
            .filter(|target| outcomes.contains_key(target))
            .count();
        let elapsed = self
            .scan_started_at
            .map(|started| started.elapsed().as_secs())
            .unwrap_or_default();
        let (status, status_color) = match state {
            ScanState::Paused => ("Paused", pal.warn),
            ScanState::Cancelled => ("Cancelling…", pal.danger),
            ScanState::Running if self.scan_phase == 3 => ("Analyzing results", pal.info),
            ScanState::Running => ("Scanning", pal.info),
        };

        // ── LIVE TOP RESULT TAB BAR: pops in each finished scanner as a clickable tab right at the top! ──
        Frame::new()
            .fill(pal.card)
            .stroke(Stroke::new(1.0_f32, pal.border))
            .corner_radius(CornerRadius::same(pal.card_radius.min(8)))
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if styled_tab_btn(
                        ui,
                        &format!("◈ LIVE SCAN ({finished}/{total})"),
                        NEON_CYAN,
                        self.live_inspect.is_none(),
                        "View live progress, active scanner controls, and real-time scan log.",
                    ) {
                        self.live_inspect = None;
                    }

                    let finished_tabs: Vec<ScanTarget> = self.live_finish_order.clone();
                    for target in finished_tabs {
                        let is_active = self.live_inspect == Some(target);
                        match target {
                            ScanTarget::Provider(provider) => {
                                if let Some(sr) = self.live_results.iter().find(|r| r.provider == provider) {
                                    let ai_sum = self.live_scanner_ai.get(&target);
                                    let (tab_label, tab_col) = scanner_tab_badge(sr, ai_sum);
                                    if styled_tab_btn(
                                        ui,
                                        &tab_label,
                                        tab_col,
                                        is_active,
                                        &format!(
                                            "Inspect completed {} results now while remaining scanners finish.",
                                            sr.provider_name
                                        ),
                                    ) {
                                        self.live_inspect = Some(target);
                                    }
                                }
                            }
                            ScanTarget::LocalStatic => {
                                if let Some((ref local, true, _)) = self.live_local {
                                    let yara_hits = local.yarax.matches.len();
                                    let local_ai = self.live_scanner_ai.get(&target);
                                    let local_col = local_static_tab_color(local, local_ai);
                                    if styled_tab_btn(
                                        ui,
                                        &format!("LOCAL PE & YARA-X ({yara_hits})"),
                                        local_col,
                                        is_active,
                                        "Inspect completed offline PE, signature, archive, and YARA-X results.",
                                    ) {
                                        self.live_inspect = Some(target);
                                    }
                                }
                            }
                        }
                    }
                });
            });
        ui.add_space(8.0);

        // If the user selected a completed scanner tab mid-scan, show its full results right below the live top bar!
        if let Some(inspect_target) = self.live_inspect {
            egui::ScrollArea::vertical()
                .id_salt("live_inspect_scroll")
                .auto_shrink([false; 2])
                .show(ui, |ui| {
                    card(ui, pal.accent, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(&self.signal_scan.filename)
                                    .color(pal.text_strong)
                                    .strong(),
                            );
                            ui.separator();
                            ui.label(
                                RichText::new(format!("{finished} of {total} scanners finished"))
                                    .small()
                                    .color(pal.muted),
                            );
                            status_label(ui, status, status_color);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                scan_controls(ui, &control, &[], true);
                            });
                        });
                        ui.add(
                            egui::ProgressBar::new(finished as f32 / total.max(1) as f32)
                                .desired_width(ui.available_width())
                                .desired_height(5.0)
                                .fill(pal.accent),
                        );
                    });
                    ui.add_space(8.0);

                    match inspect_target {
                        ScanTarget::LocalStatic => {
                            if let Some((local, _, _)) = self.live_local.clone() {
                                self.ui_local_static_view(ui, &local, None, false);
                            } else {
                                card(ui, pal.border, |ui| {
                                    ui.label(
                                        RichText::new("Waiting for Local PE & YARA-X results…")
                                            .color(pal.muted),
                                    );
                                });
                            }
                        }
                        ScanTarget::Provider(provider) => {
                            if let Some((idx, sr)) = self
                                .live_results
                                .iter()
                                .enumerate()
                                .find(|(_, r)| r.provider == provider)
                                .map(|(i, r)| (i, r.clone()))
                            {
                                self.ui_individual_scanner_tab(ui, idx, &sr);
                            } else {
                                card(ui, pal.border, |ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "Waiting for {} results…",
                                            provider.display_name()
                                        ))
                                        .color(pal.muted),
                                    );
                                });
                            }
                        }
                    }
                });
            return;
        }

        let mut clicked_inspect: Option<ScanTarget> = None;
        let mut clicked_ai: Option<ScanTarget> = None;

        egui::ScrollArea::vertical()
            .id_salt("signal_live_scan")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let ws_title = match pal.style {
                        UiStyle::Terminal => "> LIVE_SCAN_CONSOLE",
                        UiStyle::CyberHud => "◈ LIVE SCAN HUD",
                        UiStyle::Obsidian => "Active Investigation",
                        UiStyle::Daylight => "Scan workspace",
                        UiStyle::Signal => "Scan workspace",
                    };
                    ui.label(RichText::new(ws_title).size(16.0).color(pal.text_strong).strong());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        status_label(ui, status, status_color);
                    });
                });
                ui.add_space(8.0);

                // Top Hero Card: Current file + progress bar + Pause/Cancel controls on one crisp header row
                card(ui, pal.accent, |ui| {
                    let wide_hero = ui.available_width() >= 620.0;
                    if wide_hero {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(if pal.style == UiStyle::Terminal {
                                        "[ CURRENT TARGET ]"
                                    } else {
                                        "CURRENT FILE"
                                    })
                                    .monospace()
                                    .small()
                                    .color(pal.muted),
                                );
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        RichText::new(&self.signal_scan.filename)
                                            .size(if pal.style == UiStyle::Terminal { 19.0 } else { 22.0 })
                                            .color(pal.text_strong)
                                            .strong(),
                                    )
                                    .on_hover_text(&self.target_path_label);
                                    if let Some(size) = &self.signal_scan.size {
                                        ui.label(RichText::new(format!("({size})")).monospace().color(pal.muted));
                                    }
                                    ui.separator();
                                    ui.label(
                                        RichText::new(format!("{finished} of {total} scanners finished"))
                                            .color(pal.muted),
                                    );
                                });
                            });
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                scan_controls(ui, &control, &[], true);
                            });
                        });
                    } else {
                        ui.label(
                            RichText::new(if pal.style == UiStyle::Terminal {
                                "[ CURRENT TARGET ]"
                            } else {
                                "CURRENT FILE"
                            })
                            .monospace()
                            .small()
                            .color(pal.muted),
                        );
                        ui.label(
                            RichText::new(&self.signal_scan.filename)
                                .size(if pal.style == UiStyle::Terminal { 19.0 } else { 22.0 })
                                .color(pal.text_strong)
                                .strong(),
                        )
                        .on_hover_text(&self.target_path_label);
                        ui.horizontal_wrapped(|ui| {
                            if let Some(size) = &self.signal_scan.size {
                                ui.label(RichText::new(size).monospace().color(pal.muted));
                                ui.separator();
                            }
                            ui.label(
                                RichText::new(format!("{finished} of {total} scanners finished"))
                                    .color(pal.muted),
                            );
                        });
                        scan_controls(ui, &control, &[], true);
                    }
                    if pal.style == UiStyle::CyberHud {
                        ui.add_space(2.0);
                        ui.horizontal_wrapped(|ui| {
                            super::phase_pill(ui, "1. LOCAL PE/YARA", self.scan_phase >= 1, self.live_local.is_some());
                            super::phase_pill(ui, "2. SCANNERS", self.scan_phase >= 2, self.scan_phase > 2);
                            super::phase_pill(ui, "3. AI SUMMARIES", self.scan_phase >= 3, false);
                        });
                    }
                    ui.add_space(4.0);
                    ui.add(
                        egui::ProgressBar::new(finished as f32 / total.max(1) as f32)
                            .desired_width(ui.available_width())
                            .desired_height(if pal.style == UiStyle::Terminal { 7.0 } else { 6.0 })
                            .corner_radius(CornerRadius::same(pal.control_radius))
                            .fill(pal.accent),
                    );
                });
                ui.add_space(8.0);

                let targets = &self.signal_scan.targets;
                let allow_upload = self.signal_scan.allow_upload;
                let live_local_elapsed = self.live_local.as_ref().map(|(_, _, ms)| *ms);
                let live_local_ready = self.live_local.is_some();
                let live_results = &self.live_results;
                let live_scanner_ai = &self.live_scanner_ai;
                let ai_summarizing = &self.ai_summarizing_targets;
                let live_logs = &self.live_logs;
                let upload_policy = self.signal_scan.upload_policy;
                let scan_phase = self.scan_phase;
                let live_ai_ready_count = self.live_scanner_ai.len();

                let has_result = |target: ScanTarget| -> bool {
                    match target {
                        ScanTarget::LocalStatic => live_local_ready,
                        ScanTarget::Provider(p) => live_results.iter().any(|r| r.provider == p),
                    }
                };
                let elapsed_for = |target: ScanTarget| -> Option<u64> {
                    match target {
                        ScanTarget::LocalStatic => live_local_elapsed,
                        ScanTarget::Provider(p) => {
                            live_results.iter().find(|r| r.provider == p).map(|r| r.elapsed_ms)
                        }
                    }
                };

                let mut render_scanner_panel = |ui: &mut egui::Ui| {
                    card(ui, pal.accent, |ui| {
                        ui.horizontal(|ui| {
                            styled_heading(
                                ui,
                                if pal.style == UiStyle::Terminal {
                                    "Scanner matrix"
                                } else {
                                    "Scanner status"
                                },
                                pal,
                            );
                            if finished > 0 {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new("Click View on finished scanners")
                                            .small()
                                            .color(pal.muted),
                                    );
                                });
                            }
                        });
                        for target in targets {
                            let active_skip = (state != ScanState::Cancelled
                                && !outcomes.contains_key(target))
                            .then(|| {
                                active
                                    .iter()
                                    .find(|(running, _)| running == target)
                                    .map(|(_, skip)| skip)
                            })
                            .flatten();
                            let outcome = outcomes.get(target).copied();
                            let can_view = has_result(*target)
                                && !matches!(outcome, Some(ScanOutcome::Skipped));
                            let done_ms = if matches!(
                                outcome,
                                Some(ScanOutcome::Complete | ScanOutcome::Limited | ScanOutcome::Failed)
                            ) {
                                elapsed_for(*target)
                            } else {
                                None
                            };
                            let (mode_lbl, mode_col, mode_tip) =
                                scan_target_mode_badge(*target, allow_upload, pal);
                            let (label, color) = match outcome {
                                Some(ScanOutcome::Complete) => ("Complete", pal.good),
                                Some(ScanOutcome::Limited) => ("Limited", pal.warn),
                                Some(ScanOutcome::Skipped) => ("Skipped", pal.muted),
                                Some(ScanOutcome::Failed) => ("Failed", pal.danger),
                                None if state == ScanState::Cancelled => ("Cancelling…", pal.danger),
                                None if active_skip.is_some() => (status, status_color),
                                None => ("Waiting", pal.muted),
                            };
                            let live_ai = live_scanner_ai.get(target);
                            ui.separator();
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(target.label())
                                        .color(pal.text_strong)
                                        .strong(),
                                );
                                compact_tag_pill(ui, mode_lbl, mode_col, mode_tip);
                                // RTL order: [elapsed time] far right -> [• Status] -> [View/Skip] -> [AI risk score]
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if let Some(ms) = done_ms {
                                        ui.label(
                                            RichText::new(format_scan_elapsed(ms))
                                                .monospace()
                                                .small()
                                                .color(pal.muted),
                                        );
                                    }
                                    status_label(ui, label, color);
                                    if let Some(skip) = active_skip {
                                        let skip_txt = if pal.style == UiStyle::Terminal {
                                            "[SKIP]"
                                        } else {
                                            "Skip"
                                        };
                                        if ui
                                            .small_button(
                                                RichText::new(skip_txt).small().color(pal.text),
                                            )
                                            .on_hover_text(format!(
                                                "Skip {} for the current file.",
                                                target.label()
                                            ))
                                            .clicked()
                                        {
                                            skip.send_replace(true);
                                        }
                                    } else if can_view {
                                        let view_txt = if pal.style == UiStyle::Terminal {
                                            "[VIEW]"
                                        } else {
                                            "View"
                                        };
                                        if ui
                                            .small_button(
                                                RichText::new(view_txt)
                                                    .small()
                                                    .color(pal.accent)
                                                    .strong(),
                                            )
                                            .on_hover_text(format!(
                                                "Inspect {} results now while remaining scanners finish.",
                                                target.label()
                                            ))
                                            .clicked()
                                        {
                                            clicked_inspect = Some(*target);
                                        }
                                        let is_ai_busy = ai_summarizing.contains(target);
                                        let ai_btn_lbl = if is_ai_busy {
                                            "⏳ AI"
                                        } else if live_ai.is_some() {
                                            "↻ AI"
                                        } else {
                                            "✦ AI"
                                        };
                                        if ui
                                            .add_enabled(
                                                !is_ai_busy,
                                                egui::Button::new(
                                                    RichText::new(ai_btn_lbl)
                                                        .small()
                                                        .color(if is_ai_busy { pal.muted } else { pal.purple })
                                                        .strong(),
                                                )
                                                .small(),
                                            )
                                            .on_hover_text(format!(
                                                "Ask AI to summarize ONLY {}'s report on demand.",
                                                target.label()
                                            ))
                                            .clicked()
                                        {
                                            clicked_ai = Some(*target);
                                        }
                                        if let Some(sum) = live_ai {
                                            let sc = sum.effective_risk_score();
                                            if !(sum.verdict == "INCONCLUSIVE" && sc == 0) {
                                                let ai_col = scanner_ai_tab_color(sum);
                                                compact_tag_pill(
                                                    ui,
                                                    &format!("{sc}/100"),
                                                    ai_col,
                                                    &format!("AI Risk Score ({}) — click View to read full AI summary.", sum.verdict),
                                                );
                                            }
                                        }
                                    }
                                });
                            });
                        }
                    });
                };

                let render_details_panel = |ui: &mut egui::Ui| {
                    card(ui, pal.purple, |ui| {
                        styled_heading(
                            ui,
                            if pal.style == UiStyle::Terminal {
                                "Telemetry"
                            } else {
                                "Scan details"
                            },
                            pal,
                        );
                        ui.add_space(4.0);
                        let ai_status_txt = if scan_phase == 3 {
                            status.to_string()
                        } else if live_ai_ready_count > 0 {
                            format!("{live_ai_ready_count} on-demand ready")
                        } else {
                            "Runs at end (Summary)".to_string()
                        };
                        if ui.available_width() >= 340.0 {
                            ui.columns(3, |kpi| {
                                kpi[0].label(RichText::new("Elapsed").small().color(pal.muted));
                                kpi[0].label(
                                    RichText::new(format!("{:02}:{:02}", elapsed / 60, elapsed % 60))
                                        .monospace()
                                        .size(18.0)
                                        .color(pal.accent)
                                        .strong(),
                                );
                                kpi[1].label(RichText::new("File uploads").small().color(pal.muted));
                                kpi[1].label(RichText::new(upload_policy).color(pal.text_strong).strong());
                                kpi[2].label(RichText::new("AI summary").small().color(pal.muted));
                                kpi[2].label(RichText::new(&ai_status_txt).color(pal.text_strong).strong());
                            });
                        } else {
                            ui.label(RichText::new("Elapsed").small().color(pal.muted));
                            ui.label(
                                RichText::new(format!("{:02}:{:02}", elapsed / 60, elapsed % 60))
                                    .monospace()
                                    .size(18.0)
                                    .color(pal.accent)
                                    .strong(),
                            );
                            ui.separator();
                            ui.label(RichText::new("File uploads").small().color(pal.muted));
                            ui.label(RichText::new(upload_policy).color(pal.text_strong).strong());
                            ui.separator();
                            ui.label(RichText::new("AI summary").small().color(pal.muted));
                            ui.label(RichText::new(ai_status_txt).color(pal.text_strong).strong());
                        }
                    });
                };

                let render_log_panel = |ui: &mut egui::Ui, target_card_h: f32| {
                    let scroll_h = (target_card_h - 54.0).max(160.0);
                    styles::render_card_sized(ui, pal.info, Some(target_card_h), |ui| {
                        styled_heading(
                            ui,
                            if pal.style == UiStyle::Terminal {
                                "Live console"
                            } else {
                                "Scan log"
                            },
                            pal,
                        );
                        ui.separator();
                        egui::ScrollArea::vertical()
                            .id_salt("signal_log")
                            .min_scrolled_height(scroll_h)
                            .max_height(scroll_h)
                            .auto_shrink([false, false])
                            .stick_to_bottom(true)
                            .show(ui, |ui| {
                                if live_logs.is_empty() {
                                    ui.label(
                                        RichText::new("Waiting for log events…")
                                            .monospace()
                                            .small()
                                            .color(pal.muted),
                                    );
                                } else {
                                    for line in live_logs {
                                        let line_col = if pal.style == UiStyle::Terminal {
                                            pal.accent
                                        } else {
                                            pal.muted
                                        };
                                        ui.label(
                                            RichText::new(line)
                                                .monospace()
                                                .small()
                                                .color(line_col),
                                        );
                                    }
                                }
                            });
                    });
                };

                // Clean, balanced 2-column layout where Scan log stretches flush to the bottom of Scanner status!
                let avail_w = ui.available_width();
                if avail_w >= 680.0 {
                    let gap = 10.0_f32;
                    let left_w = ((avail_w - gap) * 0.58).floor();
                    let right_w = (avail_w - gap - left_w).max(240.0);
                    ui.horizontal_top(|ui| {
                        let left_resp = ui.allocate_ui_with_layout(
                            Vec2::new(left_w, 0.0),
                            Layout::top_down(Align::Min),
                            |ui| {
                                ui.set_width(left_w);
                                render_scanner_panel(ui);
                            },
                        );
                        let left_h = left_resp.response.rect.height();
                        ui.add_space(gap);
                        ui.allocate_ui_with_layout(
                            Vec2::new(right_w, 0.0),
                            Layout::top_down(Align::Min),
                            |ui| {
                                ui.set_width(right_w);
                                let details_resp = ui.scope(|ui| {
                                    render_details_panel(ui);
                                });
                                let details_h = details_resp.response.rect.height();
                                ui.add_space(8.0);
                                let log_card_h = (left_h - details_h - 8.0).max(200.0);
                                render_log_panel(ui, log_card_h);
                            },
                        );
                    });
                } else {
                    render_scanner_panel(ui);
                    ui.add_space(8.0);
                    render_details_panel(ui);
                    ui.add_space(8.0);
                    render_log_panel(ui, 240.0);
                }
            });

        if let Some(target) = clicked_inspect {
            self.live_inspect = Some(target);
        }
        if let Some(target) = clicked_ai {
            self.request_scanner_ai_summary(target);
        }
    }

    /// Persistent Completed Scan Status tab — stays open right beside Summary (ALL) after scanning finishes!
    pub(super) fn ui_completed_scan_status(&mut self, ui: &mut egui::Ui, cur: &CompletedScan) {
        let pal = styles::current(ui);
        let allow_upload = self.signal_scan.allow_upload;
        let upload_policy = if self.signal_scan.upload_policy.is_empty() {
            if self.opt_no_upload { "Hash lookups only" } else { "Allowed by scan settings" }
        } else {
            self.signal_scan.upload_policy
        };

        let mut rows: Vec<(ScanTarget, Option<usize>, u64, ScanOutcome)> = Vec::new();
        if cur.local_enabled {
            let outcome = self
                .last_scan_outcomes
                .get(&ScanTarget::LocalStatic)
                .copied()
                .unwrap_or(ScanOutcome::Complete);
            rows.push((ScanTarget::LocalStatic, None, cur.local_elapsed_ms, outcome));
        }
        for (idx, sr) in cur.bundle.results.iter().enumerate() {
            let target = ScanTarget::Provider(sr.provider);
            let outcome = if sr.was_skipped() {
                ScanOutcome::Skipped
            } else if sr.error.is_some() {
                ScanOutcome::Failed
            } else if sr.analysis_limit().is_some() {
                ScanOutcome::Limited
            } else {
                self.last_scan_outcomes
                    .get(&target)
                    .copied()
                    .unwrap_or(ScanOutcome::Complete)
            };
            rows.push((target, Some(idx), sr.elapsed_ms, outcome));
        }

        let total = rows.len();
        let elapsed = if self.last_scan_elapsed_secs > 0 {
            self.last_scan_elapsed_secs
        } else {
            rows.iter().map(|(_, _, ms, _)| *ms).max().unwrap_or(0) / 1000
        };

        let mut open_tab: Option<ResultTab> = None;
        let mut clicked_ai: Option<ScanTarget> = None;
        let mut clicked_export_ai = false;

        // Top Completed Hero Card
        card(ui, pal.good, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("COMPLETED SCAN")
                            .monospace()
                            .small()
                            .color(pal.muted),
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(&cur.local.file_name)
                                .size(22.0)
                                .color(pal.text_strong)
                                .strong(),
                        );
                        ui.label(
                            RichText::new(format!("({})", cur.local.size_human))
                                .monospace()
                                .color(pal.muted),
                        );
                        ui.separator();
                        ui.label(
                            RichText::new(format!("{total} of {total} scanners finished"))
                                .color(pal.good),
                        );
                    });
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .button(
                            RichText::new("◈ OPEN SUMMARY →")
                                .font(FontId::monospace(11.0))
                                .color(pal.accent)
                                .strong(),
                        )
                        .clicked()
                    {
                        open_tab = Some(ResultTab::Summary);
                    }
                    if ui
                        .button(
                            RichText::new("⬇ EXPORT ALL FOR AI")
                                .font(FontId::monospace(11.0))
                                .color(pal.good)
                                .strong(),
                        )
                        .on_hover_text(
                            "Download ALL scanner reports + Local PE/YARA-X in 1 file to test in ChatGPT, Claude, Gemini Web, or DeepSeek.",
                        )
                        .clicked()
                    {
                        clicked_export_ai = true;
                    }
                    status_label(ui, "Complete", pal.good);
                });
            });
            ui.add_space(4.0);
            ui.add(
                egui::ProgressBar::new(1.0)
                    .desired_width(ui.available_width())
                    .desired_height(6.0)
                    .corner_radius(CornerRadius::same(pal.control_radius))
                    .fill(pal.good),
            );
        });
        ui.add_space(8.0);

        let ai_summarizing = &self.ai_summarizing_targets;
        let live_logs = &self.live_logs;

        let mut render_scanner_panel = |ui: &mut egui::Ui| {
            card(ui, pal.accent, |ui| {
                ui.horizontal(|ui| {
                    styled_heading(ui, "Scanner status", pal);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new("Click View or ✦ AI on any scanner")
                                .small()
                                .color(pal.muted),
                        );
                    });
                });
                for (target, idx_opt, elapsed_ms, outcome) in &rows {
                    let (mode_lbl, mode_col, mode_tip) =
                        scan_target_mode_badge(*target, allow_upload, pal);
                    let (label, color) = match outcome {
                        ScanOutcome::Complete => ("Complete", pal.good),
                        ScanOutcome::Limited => ("Limited", pal.warn),
                        ScanOutcome::Skipped => ("Skipped", pal.muted),
                        ScanOutcome::Failed => ("Failed", pal.danger),
                    };
                    let ai_sum = match target {
                        ScanTarget::LocalStatic => cur.analysis.summary_for_local_static(),
                        ScanTarget::Provider(p) => cur.analysis.summary_for_provider(*p),
                    };
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(target.label())
                                .color(pal.text_strong)
                                .strong(),
                        );
                        compact_tag_pill(ui, mode_lbl, mode_col, mode_tip);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if !matches!(outcome, ScanOutcome::Skipped) {
                                ui.label(
                                    RichText::new(format_scan_elapsed(*elapsed_ms))
                                        .monospace()
                                        .small()
                                        .color(pal.muted),
                                );
                            }
                            status_label(ui, label, color);
                            if !matches!(outcome, ScanOutcome::Skipped) {
                                if ui
                                    .small_button(
                                        RichText::new("View").small().color(pal.accent).strong(),
                                    )
                                    .on_hover_text(format!("Open the full {} tab.", target.label()))
                                    .clicked()
                                {
                                    open_tab = Some(match idx_opt {
                                        Some(i) => ResultTab::Scanner(*i),
                                        None => ResultTab::LocalStatic,
                                    });
                                }
                                let is_ai_busy = ai_summarizing.contains(target);
                                let ai_btn_lbl = if is_ai_busy {
                                    "⏳ AI"
                                } else if ai_sum.is_some() {
                                    "↻ AI"
                                } else {
                                    "✦ AI"
                                };
                                if ui
                                    .add_enabled(
                                        !is_ai_busy,
                                        egui::Button::new(
                                            RichText::new(ai_btn_lbl)
                                                .small()
                                                .color(if is_ai_busy { pal.muted } else { pal.purple })
                                                .strong(),
                                        )
                                        .small(),
                                    )
                                    .on_hover_text(format!(
                                        "Generate/refresh an isolated AI summary using ONLY {}'s report.",
                                        target.label()
                                    ))
                                    .clicked()
                                {
                                    clicked_ai = Some(*target);
                                }
                                if let Some(sum) = ai_sum {
                                    let sc = sum.effective_risk_score();
                                    if !(sum.verdict == "INCONCLUSIVE" && sc == 0) {
                                        let ai_col = scanner_ai_tab_color(sum);
                                        compact_tag_pill(
                                            ui,
                                            &format!("{sc}/100"),
                                            ai_col,
                                            &format!("AI Risk Score ({}) — click View to read full AI summary.", sum.verdict),
                                        );
                                    }
                                }
                            }
                        });
                    });
                }
            });
        };

        let render_details_panel = |ui: &mut egui::Ui| {
            card(ui, pal.purple, |ui| {
                styled_heading(ui, "Scan details", pal);
                ui.add_space(4.0);
                ui.columns(3, |kpi| {
                    kpi[0].label(RichText::new("Total time").small().color(pal.muted));
                    kpi[0].label(
                        RichText::new(format!("{:02}:{:02}", elapsed / 60, elapsed % 60))
                            .monospace()
                            .size(18.0)
                            .color(pal.accent)
                            .strong(),
                    );
                    kpi[1].label(RichText::new("File uploads").small().color(pal.muted));
                    kpi[1].label(RichText::new(upload_policy).color(pal.text_strong).strong());
                    kpi[2].label(RichText::new("AI model").small().color(pal.muted));
                    kpi[2].label(RichText::new(&cur.model_used).color(pal.text_strong).strong());
                });
            });
        };

        let render_log_panel = |ui: &mut egui::Ui, target_card_h: f32| {
            let scroll_h = (target_card_h - 54.0).max(160.0);
            styles::render_card_sized(ui, pal.info, Some(target_card_h), |ui| {
                styled_heading(ui, "Scan log", pal);
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt("completed_scan_log")
                    .min_scrolled_height(scroll_h)
                    .max_height(scroll_h)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if live_logs.is_empty() {
                            ui.label(
                                RichText::new("Loaded from scan history — live console logs were not recorded in this session.")
                                    .monospace()
                                    .small()
                                    .color(pal.muted),
                            );
                        } else {
                            for line in live_logs {
                                ui.label(
                                    RichText::new(line)
                                        .monospace()
                                        .small()
                                        .color(pal.muted),
                                );
                            }
                        }
                    });
            });
        };

        let avail_w = ui.available_width();
        if avail_w >= 680.0 {
            let gap = 10.0_f32;
            let left_w = ((avail_w - gap) * 0.58).floor();
            let right_w = (avail_w - gap - left_w).max(240.0);
            ui.horizontal_top(|ui| {
                let left_resp = ui.allocate_ui_with_layout(
                    Vec2::new(left_w, 0.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_width(left_w);
                        render_scanner_panel(ui);
                    },
                );
                let left_h = left_resp.response.rect.height();
                ui.add_space(gap);
                ui.allocate_ui_with_layout(
                    Vec2::new(right_w, 0.0),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.set_width(right_w);
                        let details_resp = ui.scope(|ui| {
                            render_details_panel(ui);
                        });
                        let details_h = details_resp.response.rect.height();
                        ui.add_space(8.0);
                        let log_card_h = (left_h - details_h - 8.0).max(200.0);
                        render_log_panel(ui, log_card_h);
                    },
                );
            });
        } else {
            render_scanner_panel(ui);
            ui.add_space(8.0);
            render_details_panel(ui);
            ui.add_space(8.0);
            render_log_panel(ui, 240.0);
        }

        if let Some(tab) = open_tab {
            self.result_tab = tab;
        }
        if let Some(target) = clicked_ai {
            self.request_scanner_ai_summary(target);
        }
        if clicked_export_ai {
            self.export_all_reports_for_ai(&cur.local, &cur.bundle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppPaths, ScannerProvider, UiSettings};
    use crate::gui::apply_cyber_theme;
    use crate::scanner::ScannerRunResult;
    use std::path::PathBuf;

    #[test]
    fn signal_preference_round_trips_and_updates_the_palette() {
        let context = egui::Context::default();
        let mut settings: UiSettings = toml::from_str("").unwrap();
        apply_cyber_theme(&context, &settings);
        let classic_background = context.style().visuals.panel_fill;

        settings.accent_theme = STYLE_ID.into();
        let restored: UiSettings = toml::from_str(&toml::to_string(&settings).unwrap()).unwrap();
        apply_cyber_theme(&context, &restored);
        assert_eq!(restored.accent_theme, STYLE_ID);
        assert_eq!(context.style().visuals.panel_fill, BACKGROUND);

        // Verify all 5 distinct styles apply unique palettes (4 dark + 1 light)
        let mut backgrounds = std::collections::HashSet::new();
        let mut light_count = 0;
        let mut dark_count = 0;
        for style in UiStyle::ALL {
            let mut s = UiSettings::default();
            s.accent_theme = style.id().into();
            apply_cyber_theme(&context, &s);
            backgrounds.insert(context.style().visuals.panel_fill);
            if context.style().visuals.dark_mode {
                dark_count += 1;
            } else {
                light_count += 1;
            }
        }
        assert_eq!(backgrounds.len(), 5, "All 5 UI styles should have distinct canvases");
        assert_eq!(dark_count, 4, "Should have 4 dark UI styles");
        assert_eq!(light_count, 1, "Should have 1 light UI style");

        apply_cyber_theme(&context, &UiSettings::default());
        assert_ne!(classic_background, BACKGROUND);
        assert_eq!(context.style().visuals.panel_fill, classic_background);
    }

    #[test]
    fn scan_workspace_renders_terminal_states_and_active_controls() {
        let paths = AppPaths {
            root_dir: PathBuf::new(),
            config_path: PathBuf::new(),
            rules_dir: PathBuf::new(),
            reports_dir: PathBuf::new(),
        };
        let mut cfg = AppConfig::default();
        cfg.ui.accent_theme = STYLE_ID.into();
        let mut app = CyberScannerApp::new(cfg, paths, false, false, true);
        let capa = ScanTarget::Provider(ScannerProvider::Capa);
        let floss = ScanTarget::Provider(ScannerProvider::Floss);
        app.signal_scan = ScanDetails {
            filename: "sample-installer.exe".into(),
            size: Some("35.9 MB".into()),
            targets: vec![ScanTarget::LocalStatic, capa, floss],
            upload_policy: "Local file scanners only",
            allow_upload: true,
        };
        app.live_logs.push("[12:00:00] Starting scan".into());
        app.live_results.push(ScannerRunResult {
            provider: ScannerProvider::Floss,
            provider_name: "Mandiant FLARE FLOSS".into(),
            short_label: "Mandiant FLOSS".into(),
            intel: None,
            error: Some("Timed out".into()),
            elapsed_ms: 1200,
        });
        let control = app.begin_scan_control();
        let _capa_run = control.register(capa);
        control.record_outcome(ScanTarget::LocalStatic, ScanOutcome::Complete);
        control.record_outcome(floss, ScanOutcome::Limited);

        fn collect_text(shape: &egui::Shape, texts: &mut Vec<(String, egui::Pos2)>) {
            match shape {
                egui::Shape::Text(text) => texts.push((text.galley.job.text.clone(), text.pos)),
                egui::Shape::Vec(shapes) => {
                    shapes.iter().for_each(|shape| collect_text(shape, texts))
                }
                _ => {}
            }
        }

        for width in [460.0, 900.0] {
            let context = egui::Context::default();
            apply_cyber_theme(&context, &app.cfg.ui);
            let output = context.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 800.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        app.ui_signal_scan(ui, &control.active_scanners());
                    });
                },
            );
            let mut labels = Vec::new();
            for entry in &output.shapes {
                collect_text(&entry.shape, &mut labels);
            }
            for expected in [
                "sample-installer.exe",
                "2 of 3 scanners finished",
                "• Complete",
                "• Limited",
                "in 1.2s",
                "LOCAL",
                "• Scanning",
                "Skip",
                "View",
                "Pause scan",
                "Scan details",
                "Scan log",
                "[12:00:00] Starting scan",
            ] {
                assert!(
                    labels.iter().any(|(label, _)| label == expected),
                    "{width}px is missing {expected}"
                );
            }
            assert_eq!(labels.iter().filter(|(label, _)| label == "Skip").count(), 1);
            assert!(
                !labels
                    .iter()
                    .any(|(label, _)| label == "Skip capa" || label == "Skip FLOSS")
            );

            let capa_pos = labels.iter().find(|(l, _)| l == "Mandiant capa").unwrap().1;
            let skip_pos = labels.iter().find(|(l, _)| l == "Skip").unwrap().1;
            let row_scanning_pos = labels
                .iter()
                .filter(|(l, _)| l == "• Scanning")
                .find(|(_, p)| (p.y - capa_pos.y).abs() < 12.0)
                .expect("active scanner row should show • Scanning")
                .1;
            assert!(
                (skip_pos.y - row_scanning_pos.y).abs() < 12.0,
                "Skip should align with • Scanning"
            );
            assert!(
                skip_pos.x < row_scanning_pos.x,
                "Skip should sit on the LEFT of • Scanning"
            );

            let details_pos = labels.iter().find(|(l, _)| l == "Scan details").unwrap().1;
            let log_pos = labels.iter().find(|(l, _)| l == "Scan log").unwrap().1;
            assert!(
                log_pos.y > details_pos.y,
                "Scan log should sit below Scan details"
            );
            assert!(
                (log_pos.x - details_pos.x).abs() < 4.0,
                "Scan log should align with Scan details card"
            );
        }

        // Verify mid-scan live top tabs and live inspection render completed scanner details cleanly
        app.live_finish_order.push(floss);
        app.live_inspect = Some(floss);
        let context = egui::Context::default();
        apply_cyber_theme(&context, &app.cfg.ui);
        let output = context.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(900.0, 800.0),
                )),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    app.ui_signal_scan(ui, &control.active_scanners());
                });
            },
        );
        let mut labels = Vec::new();
        for entry in &output.shapes {
            collect_text(&entry.shape, &mut labels);
        }
        assert!(labels.iter().any(|(l, _)| l.contains("LIVE SCAN")));
        assert!(labels.iter().any(|(l, _)| l.contains("MANDIANT FLOSS")));
        assert!(labels.iter().any(|(l, _)| l == "MANDIANT FLARE FLOSS"));
    }

    #[test]
    fn tab_colors_reflect_ai_risk_and_verdict() {
        use crate::ai_analyst::{ScannerAiSummary, ThreatAnalysisResult};
        use crate::gui::{scanner_tab_badge, summary_tab_color, NEON_AMBER, NEON_CYAN, NEON_GREEN, NEON_RED};
        use crate::scanner::{ScanIntelligence, ScanStats};

        let mut analysis = ThreatAnalysisResult {
            verdict: "MALICIOUS_NON_CRACK".into(),
            risk_score: 92,
            confidence: "HIGH".into(),
            has_non_crack_behavior: true,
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
        assert_eq!(summary_tab_color(&analysis), NEON_RED);
        analysis.verdict = "SUSPICIOUS_CAUTION".into();
        analysis.risk_score = 55;
        assert_eq!(summary_tab_color(&analysis), NEON_AMBER);
        analysis.verdict = "BENIGN_CRACK_OR_TOOL".into();
        analysis.risk_score = 25;
        assert_eq!(summary_tab_color(&analysis), NEON_CYAN);
        analysis.verdict = "CLEAN".into();
        analysis.risk_score = 5;
        assert_eq!(summary_tab_color(&analysis), NEON_GREEN);

        let vt_run = ScannerRunResult {
            provider: ScannerProvider::Virustotal,
            provider_name: "VirusTotal".into(),
            short_label: "VirusTotal".into(),
            elapsed_ms: 1000,
            intel: Some(ScanIntelligence {
                provider: "VirusTotal".into(),
                sha256: "aaaa".into(),
                web_url: "https://virustotal.com".into(),
                found_in_db: true,
                uploaded_fresh: false,
                rescanned: false,
                skipped_upload_reason: None,
                stats: ScanStats { malicious: 4, suspicious: 0, undetected: 63, harmless: 0 },
                popular_threat_label: None,
                reputation: Some(0),
                total_votes: None,
                first_seen: None,
                last_analysis: None,
                times_submitted: None,
                tags: vec![],
                names_seen: vec![],
                categorized_detections: Default::default(),
                sandbox_verdicts: serde_json::json!({}),
                crowdsourced_yara: vec![],
                crowdsourced_ids: vec![],
                sigma_results: vec![],
                behaviour_summary: serde_json::json!({}),
                mitre_attack: serde_json::json!({}),
                relationships: serde_json::json!({}),
                community_comments: vec![],
                provider_raw_summary: serde_json::json!({}),
                enrichment_notes: vec![],
            }),
            error: None,
        };
        let vt_ai_mal = ScannerAiSummary {
            scanner_id: "virustotal".into(),
            scanner_name: "VirusTotal".into(),
            verdict: "MALICIOUS_NON_CRACK".into(),
            risk_score: Some(85),
            summary: "Malicious cookie theft + injection.".into(),
            key_findings: vec![],
            model_used: None,
        };
        let (lbl, col) = scanner_tab_badge(&vt_run, Some(&vt_ai_mal));
        assert_eq!(lbl, "VIRUSTOTAL · 4/67");
        assert_eq!(col, NEON_RED);
    }
}
