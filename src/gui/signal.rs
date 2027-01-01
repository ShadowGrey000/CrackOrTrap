use super::styles::{self, StylePalette, UiStyle};
use super::{
    local_static_tab_color, scan_controls, scanner_ai_tab_color, scanner_tab_badge, styled_tab_btn,
    ActiveScanners, CompletedScan, CyberScannerApp, HistoryEntry, HistoryKind, ResultTab, tone,
};
use crate::config::{AppConfig, ScannerProvider};
use crate::reporter::ScanRecordStatus;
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
    #[allow(dead_code)]
    pub(super) fn new(file: &Path, cfg: &AppConfig, allow_upload: bool) -> Self {
        let providers = cfg.scanners.enabled_providers();
        Self::from_targets(
            file,
            &providers,
            cfg.preferences.enable_local_pe_yarax,
            allow_upload,
        )
    }

    pub(super) fn from_targets(
        file: &Path,
        providers: &[ScannerProvider],
        local_enabled: bool,
        allow_upload: bool,
    ) -> Self {
        let upload_policy = if providers.iter().all(|provider| provider.is_local_only()) {
            "Local file scanners only"
        } else if allow_upload {
            "Allowed by scan settings"
        } else {
            "Hash lookups only"
        };
        let mut targets = Vec::new();
        if local_enabled {
            targets.push(ScanTarget::LocalStatic);
        }
        targets.extend(providers.iter().copied().map(ScanTarget::Provider));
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
    let col = color;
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
            UiStyle::CyberHud => "◆ SCAN WORKSPACE",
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
                RichText::new("Drop files or a folder here, or choose them below. Files are only read, never run.")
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
                    self.pick_files_to_scan();
                }
                let folder_lbl = if pal.style == UiStyle::Terminal {
                    "[ AUDIT FOLDER ]"
                } else {
                    "Audit folder"
                };
                if ui.button(folder_lbl).clicked() {
                    self.pick_folder_to_audit();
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
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("AI for this scan:").small().color(pal.muted));
                self.ui_ai_mission_picker(ui, "signal_start_ai_picker", 220.0);
            });
            ui.add_space(4.0);
            ui.label(RichText::new("Enabled scanners").small().color(pal.muted));
            ui.label(RichText::new(self.cfg.enabled_scanner_summary()).color(pal.text));
        });
        self.ui_recent_scans(ui);
    }

    /// The latest reports, one click away from the start page.
    pub(super) fn ui_recent_scans(&mut self, ui: &mut egui::Ui) {
        const MAX_RECENT: usize = 6;
        let pal = styles::current(ui);
        let recent: Vec<HistoryEntry> = self
            .history_items
            .iter()
            .filter(|e| matches!(e.kind, HistoryKind::FileScan { .. }))
            .take(MAX_RECENT)
            .cloned()
            .collect();
        if recent.is_empty() {
            return;
        }
        let mut open_entry = None;
        ui.add_space(8.0);
        card(ui, pal.border, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Recent scans").size(16.0).color(pal.text_strong).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("All history").clicked() {
                        self.page = super::SidebarPage::History;
                    }
                });
            });
            ui.add_space(2.0);
            ui.spacing_mut().item_spacing.y = 2.0;
            for entry in &recent {
                let HistoryKind::FileScan { html_path, verdict, risk_score, scan_status, .. } = &entry.kind else {
                    continue;
                };
                let (color, badge, score) = if scan_status.is_complete() {
                    (
                        super::verdict_color_title(verdict).0,
                        super::verdict_badge(verdict),
                        format!("{risk_score}/100"),
                    )
                } else {
                    let color = if scan_status.is_failed() { pal.danger } else { pal.warn };
                    (color, scan_status.badge_label(), String::new())
                };
                let (rect, row) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), 30.0),
                    egui::Sense::click(),
                );
                let row = row
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text(format!("Open this report\n{}", entry.scanners_label));
                if row.hovered() {
                    ui.painter()
                        .rect_filled(rect, egui::CornerRadius::same(pal.control_radius), pal.card_alt);
                }
                let painter = ui.painter_at(rect);
                let mono = |size| egui::FontId::monospace(size);
                let mid = rect.center().y;
                painter.circle_filled(egui::pos2(rect.min.x + 12.0, mid), 4.0, color);
                let left = egui::Align2::LEFT_CENTER;
                painter.text(egui::pos2(rect.min.x + 26.0, mid), left, badge, mono(11.0), color);
                painter.text(egui::pos2(rect.min.x + 128.0, mid), left, score, mono(11.0), color);
                let date = painter.text(
                    egui::pos2(rect.max.x - 10.0, mid),
                    egui::Align2::RIGHT_CENTER,
                    &entry.generated_at,
                    mono(10.5),
                    pal.muted,
                );
                let name_x = rect.min.x + 190.0;
                let mut name = egui::text::LayoutJob::simple_singleline(
                    entry.display_name.clone(),
                    mono(12.5),
                    pal.text_strong,
                );
                name.wrap = egui::text::TextWrapping::truncate_at_width((date.min.x - name_x - 12.0).max(40.0));
                let name = painter.layout_job(name);
                painter.galley(egui::pos2(name_x, mid - name.size().y * 0.5), name, pal.text_strong);
                if row.clicked() {
                    open_entry = Some((entry.dir.clone(), html_path.clone(), entry.display_name.clone()));
                }
            }
        });
        if let Some((dir, html, name)) = open_entry {
            self.load_history_file_into_hud(&dir, &html, &name);
        }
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
                        &format!("◆ LIVE SCAN ({finished}/{total})"),
                        tone::info(),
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
                        UiStyle::CyberHud => "◆ LIVE SCAN HUD",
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
                                Some(ScanOutcome::Cancelled) => ("Cancelled", pal.warn),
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
                                            .add(styles::small_button(
                                                RichText::new(skip_txt).small().color(pal.text),
                                            ))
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
                                            .add(styles::small_button(
                                                RichText::new(view_txt)
                                                    .small()
                                                    .color(pal.accent)
                                                    .strong(),
                                            ))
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
                                            "⚡ AI"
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
                                                .small().min_size(styles::SMALL_BUTTON),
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
                            styles::text_columns(ui, 3, |kpi| {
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
                    let right_w = (avail_w - gap - left_w - ui.spacing().item_spacing.x).max(240.0);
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
        let allow_upload = cur
            .resume_state
            .as_ref()
            .map_or(!self.opt_no_upload, |rs| rs.allow_upload);
        let upload_policy = if allow_upload {
            "Allowed by scan settings"
        } else {
            "Hash lookups only"
        };

        let mut rows: Vec<(ScanTarget, Option<usize>, u64, ScanOutcome)> = Vec::new();
        if cur.local_enabled {
            let local_done = cur
                .resume_state
                .as_ref()
                .map(|rs| rs.local_completed)
                .unwrap_or(true);
            let skipped = cur.local.authenticode["Status"] == "Skipped by user";
            let outcome = if local_done {
                ScanOutcome::Complete
            } else if !cur.local.yarax.errors.is_empty() {
                ScanOutcome::Failed
            } else if skipped {
                ScanOutcome::Skipped
            } else {
                ScanOutcome::Cancelled
            };
            rows.push((ScanTarget::LocalStatic, None, cur.local_elapsed_ms, outcome));
        }
        for (idx, sr) in cur.bundle.results.iter().enumerate() {
            let target = ScanTarget::Provider(sr.provider);
            let outcome = if sr.was_skipped() {
                ScanOutcome::Skipped
            } else if sr.was_cancelled() {
                ScanOutcome::Cancelled
            } else if sr.error.is_some() {
                ScanOutcome::Failed
            } else if sr.analysis_limit().is_some() {
                ScanOutcome::Limited
            } else {
                ScanOutcome::Complete
            };
            rows.push((target, Some(idx), sr.elapsed_ms, outcome));
        }

        let total = rows.len();
        let finished_count = rows
            .iter()
            .filter(|(_, _, _, o)| !matches!(o, ScanOutcome::Cancelled))
            .count();
        let elapsed = if self.last_scan_elapsed_secs > 0 {
            self.last_scan_elapsed_secs
        } else {
            rows.iter().map(|(_, _, ms, _)| *ms).max().unwrap_or(0) / 1000
        };

        let mut open_tab: Option<ResultTab> = None;
        let mut clicked_ai: Option<ScanTarget> = None;
        let mut clicked_retry_scanner: Option<(usize, ScannerProvider)> = None;
        let mut clicked_export_ai = false;
        let mut clicked_resume = false;
        let mut clicked_retry_ai = false;
        let mut clicked_retry_full = false;
        let busy = self.scan_control.is_some();

        let (hero_kicker, hero_status_txt, hero_col) = match cur.scan_status {
            ScanRecordStatus::Completed => ("COMPLETED SCAN", "Complete", pal.good),
            ScanRecordStatus::Cancelled => ("CANCELLED SCAN", "Cancelled", pal.warn),
            ScanRecordStatus::Incomplete | ScanRecordStatus::InProgress => {
                ("INCOMPLETE SCAN", "Incomplete", pal.warn)
            }
            ScanRecordStatus::AiFailed => ("AI ANALYSIS FAILED", "AI Failed", pal.danger),
            ScanRecordStatus::Failed => ("FAILED SCAN", "Failed", pal.danger),
        };
        let progress_frac = if total == 0 {
            if cur.scan_status.is_complete() { 1.0 } else { 0.0 }
        } else {
            finished_count as f32 / total as f32
        };

        // Top Scan Status Hero Card
        card(ui, hero_col, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(hero_kicker)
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
                            RichText::new(format!("{finished_count} of {total} scanners finished"))
                                .color(hero_col),
                        );
                    });
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .button(
                            RichText::new("◆ OPEN SUMMARY →")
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
                    if cur.scan_status.can_resume()
                        && ui
                            .add_enabled(
                                !busy,
                                egui::Button::new(
                                    RichText::new("▶ RESUME SCAN")
                                        .font(FontId::monospace(11.0))
                                        .color(pal.accent_ink)
                                        .strong(),
                                )
                                .fill(pal.accent),
                            )
                            .clicked()
                    {
                        clicked_resume = true;
                    }
                    if cur.scan_status == ScanRecordStatus::AiFailed
                        && ui
                            .add_enabled(
                                !busy,
                                egui::Button::new(
                                    RichText::new("↻ RETRY AI")
                                        .font(FontId::monospace(11.0))
                                        .color(pal.accent_ink)
                                        .strong(),
                                )
                                .fill(pal.good),
                            )
                            .clicked()
                    {
                        clicked_retry_ai = true;
                    }
                    if cur.scan_status.is_failed()
                        && cur.filepath.as_ref().is_some_and(|p| p.is_file())
                        && ui
                            .add_enabled(
                                !busy,
                                egui::Button::new(
                                    RichText::new("↻ RETRY SCAN")
                                        .font(FontId::monospace(11.0))
                                        .color(pal.warn)
                                        .strong(),
                                ),
                            )
                            .clicked()
                    {
                        clicked_retry_full = true;
                    }
                    status_label(ui, hero_status_txt, hero_col);
                });
            });
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("AI for ⚡ AI / Retry / Resume:")
                        .small()
                        .color(pal.muted),
                );
                self.ui_ai_mission_picker(ui, "completed_status_ai_picker", 210.0);
            });
            ui.add_space(4.0);
            ui.add(
                egui::ProgressBar::new(progress_frac)
                    .desired_width(ui.available_width())
                    .desired_height(6.0)
                    .corner_radius(CornerRadius::same(pal.control_radius))
                    .fill(hero_col),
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
                            RichText::new("Click View, ↻ Retry, or ⚡ AI on any scanner")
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
                        ScanOutcome::Cancelled => ("Cancelled", pal.warn),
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
                            if !matches!(outcome, ScanOutcome::Skipped | ScanOutcome::Cancelled) {
                                ui.label(
                                    RichText::new(format_scan_elapsed(*elapsed_ms))
                                        .monospace()
                                        .small()
                                        .color(pal.muted),
                                );
                            }
                            status_label(ui, label, color);
                            if matches!(
                                outcome,
                                ScanOutcome::Failed | ScanOutcome::Cancelled | ScanOutcome::Skipped
                            ) {
                                if let (Some(i), ScanTarget::Provider(prov)) = (*idx_opt, *target) {
                                    if ui
                                        .add_enabled(
                                            !busy,
                                            egui::Button::new(
                                                RichText::new("↻ Retry")
                                                    .small()
                                                    .color(pal.warn)
                                                    .strong(),
                                            )
                                            .small().min_size(styles::SMALL_BUTTON),
                                        )
                                        .on_hover_text(format!("Retry scanning with {} only.", target.label()))
                                        .clicked()
                                    {
                                        clicked_retry_scanner = Some((i, prov));
                                    }
                                }
                            }
                            if !matches!(outcome, ScanOutcome::Skipped | ScanOutcome::Cancelled) {
                                if ui
                                    .add(styles::small_button(
                                        RichText::new("View").small().color(pal.accent).strong(),
                                    ))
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
                                    "⚡ AI"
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
                                        .small().min_size(styles::SMALL_BUTTON),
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
                styles::text_columns(ui, 3, |kpi| {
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
            let right_w = (avail_w - gap - left_w - ui.spacing().item_spacing.x).max(240.0);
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
        if let Some((i, prov)) = clicked_retry_scanner {
            self.start_single_scanner_scan(i, prov);
        }
        if clicked_export_ai {
            self.export_all_reports_for_ai(&cur.local, &cur.bundle);
        }
        if clicked_resume {
            self.resume_scan(cur);
        } else if clicked_retry_ai {
            self.retry_ai_analysis();
        } else if clicked_retry_full {
            if let Some(fp) = cur.filepath.clone() {
                self.retry_failed_scan(fp, Some(cur.report_dir.clone()));
            }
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
            let s = UiSettings {
                accent_theme: style.id().into(),
                ..Default::default()
            };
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
        use crate::gui::{scanner_tab_badge, summary_tab_color, tone};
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
        assert_eq!(summary_tab_color(&analysis), tone::danger());
        analysis.verdict = "SUSPICIOUS_CAUTION".into();
        analysis.risk_score = 55;
        assert_eq!(summary_tab_color(&analysis), tone::warn());
        analysis.verdict = "BENIGN_CRACK_OR_TOOL".into();
        analysis.risk_score = 25;
        assert_eq!(summary_tab_color(&analysis), tone::info());
        analysis.verdict = "CLEAN".into();
        analysis.risk_score = 5;
        assert_eq!(summary_tab_color(&analysis), tone::good());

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
        assert_eq!(col, tone::danger());
    }

    #[test]
    fn history_loads_folder_audits_cancelled_and_failed_scans_and_renders_actions() {
        use crate::ai_analyst::build_incomplete_analysis;
        use crate::config::{AiApiProfile, AiProvider};
        use crate::gui::{history::load_scan_history, scan_flow::minimal_local_report, HistoryKind};
        use crate::reporter::{
            allocate_batch_dir, save_batch_audit, save_reports_with_status,
            BatchItemPersistedStatus, SavedBatchAudit, SavedBatchItem, ScanResumeState,
        };
        use crate::scanner::{MultiScanBundle, SCANNER_CANCELLED};

        let tmp_root = std::env::temp_dir().join("cot_test_gui_history_and_multi_ai");
        let _ = std::fs::remove_dir_all(&tmp_root);
        let reports_dir = tmp_root.join("reports");
        std::fs::create_dir_all(&reports_dir).unwrap();

        // 1. Save a cancelled single scan
        let dummy_file = tmp_root.join("sample.exe");
        std::fs::write(&dummy_file, b"MZtest").unwrap();
        let local = minimal_local_report(&dummy_file, "abcd1234", 6, "Cancelled");
        let bundle = MultiScanBundle {
            sha256: "abcd1234".into(),
            results: vec![ScannerRunResult {
                provider: ScannerProvider::Virustotal,
                provider_name: "VirusTotal API v3".into(),
                short_label: "VirusTotal".into(),
                intel: None,
                error: Some(SCANNER_CANCELLED.into()),
                elapsed_ms: 0,
            }],
        };
        let analysis = build_incomplete_analysis(&local, &bundle, "cancelled", "Stopped by user");
        let rs = ScanResumeState {
            filepath: dummy_file.display().to_string(),
            planned_providers: vec![ScannerProvider::Virustotal],
            planned_local_enabled: true,
            local_completed: false,
            allow_upload: true,
            deep_vt: false,
            force_rescan: false,
            failure_reason: Some("Stopped by user".into()),
            ai_completed: false,
            batch_id: None,
        };
        save_reports_with_status(
            None,
            &reports_dir,
            &local,
            &bundle,
            &analysis,
            "Gemini Primary",
            "pending",
            false,
            ScanRecordStatus::Cancelled,
            Some(&rs),
        )
        .unwrap();

        // 2. Save an AI-failed single scan
        let ai_fail_analysis =
            build_incomplete_analysis(&local, &bundle, "ai_failed", "HTTP 429: No credits");
        let mut rs_ai = rs.clone();
        rs_ai.failure_reason = Some("HTTP 429: No credits".into());
        save_reports_with_status(
            None,
            &reports_dir,
            &local,
            &bundle,
            &ai_fail_analysis,
            "OpenAI",
            "failed",
            false,
            ScanRecordStatus::AiFailed,
            Some(&rs_ai),
        )
        .unwrap();

        // 3. Save a cancelled Folder Audit
        let batch_dir = allocate_batch_dir(&reports_dir, "LosslessScaling").unwrap();
        let audit = SavedBatchAudit {
            id: batch_dir.file_name().unwrap().to_string_lossy().to_string(),
            folder_name: "LosslessScaling".into(),
            folder_path: tmp_root.display().to_string(),
            started_at: "2026-12-06T20:00:00+02:00".into(),
            updated_at: "2026-12-06T20:05:00+02:00".into(),
            status: ScanRecordStatus::Cancelled,
            scanners_label: "VirusTotal + Win Defender".into(),
            allow_upload: true,
            deep_vt: false,
            items: vec![
                SavedBatchItem {
                    path: dummy_file.display().to_string(),
                    rel_label: "LosslessScaling.exe".into(),
                    status: BatchItemPersistedStatus::Cancelled,
                    report_dir: None,
                    verdict: None,
                    risk_score: None,
                    error: None,
                },
                SavedBatchItem {
                    path: dummy_file.display().to_string(),
                    rel_label: "helper.dll".into(),
                    status: BatchItemPersistedStatus::Failed,
                    report_dir: None,
                    verdict: None,
                    risk_score: None,
                    error: Some("AI quota exceeded".into()),
                },
            ],
        };
        save_batch_audit(&batch_dir, &audit).unwrap();

        let loaded = load_scan_history(&reports_dir, &[]);
        assert_eq!(load_scan_history(&reports_dir, &loaded).len(), loaded.len());
        assert_eq!(loaded.len(), 3, "History must include folder audit + cancelled + AI-failed scans");
        assert!(loaded.iter().any(|e| matches!(e.kind, HistoryKind::FolderAudit { .. })));
        assert!(loaded.iter().any(|e| matches!(
            e.kind,
            HistoryKind::FileScan {
                scan_status: ScanRecordStatus::Cancelled,
                ..
            }
        )));
        assert!(loaded.iter().any(|e| matches!(
            e.kind,
            HistoryKind::FileScan {
                scan_status: ScanRecordStatus::AiFailed,
                ..
            }
        )));

        // Render History and Multi-AI API Config pages to verify zero panics & expected buttons
        let mut cfg = AppConfig::default();
        cfg.ai.profiles = vec![
            AiApiProfile::new("Gemini Primary", AiProvider::Gemini, "key1", "", ""),
            AiApiProfile::new("Groq Backup", AiProvider::OpenaiCompatible, "key2", "https://api.groq.com/openai/v1", "llama-3.3-70b-versatile"),
        ];
        let paths = AppPaths {
            root_dir: tmp_root.clone(),
            config_path: tmp_root.join("config.enc"),
            rules_dir: tmp_root.join("rules"),
            reports_dir: reports_dir.clone(),
        };
        let mut app = CyberScannerApp::new(cfg, paths, false, false, false);
        app.ai_model_states[0].models = vec!["gemini-2.5-flash".into(), "gemini-2.5-pro".into()];
        app.history_items = loaded; // the app loads this in the background

        fn collect_text(shape: &egui::Shape, texts: &mut Vec<String>) {
            match shape {
                egui::Shape::Text(text) => texts.push(text.galley.job.text.clone()),
                egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| collect_text(s, texts)),
                _ => {}
            }
        }

        let ctx = egui::Context::default();
        apply_cyber_theme(&ctx, &app.cfg.ui);
        let out_hist = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 800.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    app.ui_history(ui);
                });
            },
        );
        let mut htexts = Vec::new();
        for e in &out_hist.shapes {
            collect_text(&e.shape, &mut htexts);
        }
        assert!(htexts.iter().any(|t| t.contains("FOLDER AUDIT")));
        assert!(htexts.iter().any(|t| t.contains("LosslessScaling")));
        assert!(htexts.iter().any(|t| t.contains("RESUME")));
        assert!(htexts.iter().any(|t| t.contains("RETRY AI")));
        assert!(htexts.iter().any(|t| t.contains("RETRY FAILED")));

        let out_cfg = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 3200.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    app.ui_api_config(ui);
                });
            },
        );
        let mut ctexts = Vec::new();
        for e in &out_cfg.shapes {
            collect_text(&e.shape, &mut ctexts);
        }
        assert!(ctexts.iter().any(|t| t.contains("MULTI-API FAILOVER CHAIN")));
        assert!(ctexts.iter().any(|t| t.contains("AVAILABLE")));
        assert!(ctexts.iter().any(|t| t.contains("FREE ONLY")));
        assert!(ctexts.iter().any(|t| t.contains("TEST API")));
        assert!(ctexts.iter().any(|t| t.contains("TEST ALL AI APIs")));
        assert!(ctexts.iter().any(|t| t.contains("TEST ENABLED SCANNERS")));
        assert!(ctexts.iter().any(|t| t.contains("#2 BACKUP")));

        // Verify cfg_for_ai_mission pins a specific AI API when chosen
        app.ai_mission_target = crate::gui::AiMissionTarget::Specific(1);
        let pinned_cfg = app.cfg_for_ai_mission();
        assert_eq!(pinned_cfg.ai.profiles.len(), 1);
        assert_eq!(pinned_cfg.ai.profiles[0].name, "Groq Backup");
        assert_eq!(pinned_cfg.ai.model, "llama-3.3-70b-versatile");

        app.ai_mission_target = crate::gui::AiMissionTarget::AutoFailover;
        let auto_cfg = app.cfg_for_ai_mission();
        assert_eq!(auto_cfg.ai.profiles.len(), 2);

        // Verify cancelled scan status view renders RESUME SCAN + per-scanner Retry
        let cancelled_cur = crate::gui::CompletedScan {
            filepath: Some(dummy_file.clone()),
            local,
            local_enabled: true,
            local_elapsed_ms: 0,
            bundle,
            analysis,
            ai_provider: "Gemini Primary".into(),
            model_used: "pending".into(),
            compact_telemetry: serde_json::json!({}),
            report_dir: reports_dir.clone(),
            html_path: reports_dir.join("report.html"),
            scan_status: ScanRecordStatus::Cancelled,
            resume_state: Some(rs),
        };
        let out_status = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1200.0, 900.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    app.ui_completed_scan_status(ui, &cancelled_cur);
                });
            },
        );
        let mut stexts = Vec::new();
        for e in &out_status.shapes {
            collect_text(&e.shape, &mut stexts);
        }
        assert!(stexts.iter().any(|t| t.contains("CANCELLED SCAN")));
        assert!(stexts.iter().any(|t| t.contains("RESUME SCAN")));
        assert!(stexts.iter().any(|t| t.contains("Retry")));

        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn all_ui_non_ascii_glyphs_have_egui_font_support() {
        let ctx = egui::Context::default();
        crate::gui::configure_ui_fonts(&ctx);
        let _ = ctx.run(egui::RawInput::default(), |_ctx| {});

        let sources = [
            ("gui.rs", include_str!("../gui.rs")),
            ("signal.rs", include_str!("signal.rs")),
        ];
        let mut missing: Vec<String> = Vec::new();
        let mut checked: std::collections::BTreeSet<char> = std::collections::BTreeSet::new();

        for (_fname, src) in sources {
            for line in src.lines() {
                // Skip pure comments and only check string literals in code
                let trimmed = line.trim();
                if trimmed.starts_with("//") {
                    continue;
                }
                let code_part = trimmed.split("//").next().unwrap_or("");
                if !code_part.contains('"') {
                    continue;
                }
                for ch in code_part.chars() {
                    if (ch as u32) > 127 {
                        checked.insert(ch);
                    }
                }
            }
        }

        ctx.fonts(|fonts| {
            for ch in &checked {
                // Check glyph resolution in both Monospace and Proportional app fonts
                let has_mono = fonts.has_glyph(&egui::FontId::monospace(12.0), *ch);
                let has_prop = fonts.has_glyph(&egui::FontId::proportional(12.0), *ch);
                if !has_mono || !has_prop {
                    missing.push(format!(
                        "U+{:04X} '{}' (mono={}, prop={})",
                        *ch as u32, ch, has_mono, has_prop
                    ));
                }
            }
        });

        assert!(
            missing.is_empty(),
            "Found UI characters missing from app egui fonts (will render as missing-glyph box):\n{}",
            missing.join("\n")
        );
    }
}
