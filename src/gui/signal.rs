use super::styles::{self, StylePalette, UiStyle};
use super::{scan_controls, ActiveScanners, CyberScannerApp};
use crate::config::AppConfig;
use crate::scan_control::{ScanOutcome, ScanState, ScanTarget};
use crate::static_analyzer::format_size;
use eframe::egui::{self, Align, Color32, CornerRadius, FontId, Layout, RichText};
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
        }
    }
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
    fn has_live_result(&self, target: ScanTarget) -> bool {
        match target {
            ScanTarget::LocalStatic => self.live_local.is_some(),
            ScanTarget::Provider(p) => self.live_results.iter().any(|r| r.provider == p),
        }
    }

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

        // If the user clicked a completed scanner mid-scan, show its full results with a live top bar!
        if let Some(inspect_target) = self.live_inspect {
            egui::ScrollArea::vertical()
                .id_salt("live_inspect_scroll")
                .auto_shrink([false; 2])
                .show(ui, |ui| {
                    card(ui, pal.accent, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            let back_btn = egui::Button::new(
                                RichText::new("← Back to live scan")
                                    .color(pal.accent_ink)
                                    .strong(),
                            )
                            .fill(pal.accent);
                            if ui.add(back_btn).clicked() {
                                self.live_inspect = None;
                            }
                            ui.separator();
                            ui.label(
                                RichText::new(&self.signal_scan.filename)
                                    .color(pal.text_strong)
                                    .strong(),
                            );
                            ui.label(
                                RichText::new(format!("{finished} of {total} finished"))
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
                        // Quick-switch chips for every already-completed scanner!
                        let ready_targets: Vec<ScanTarget> = self
                            .signal_scan
                            .targets
                            .iter()
                            .copied()
                            .filter(|t| self.has_live_result(*t))
                            .collect();
                        if !ready_targets.is_empty() {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    RichText::new("Ready results:")
                                        .small()
                                        .color(pal.muted),
                                );
                                for target in ready_targets {
                                    let sel = self.live_inspect == Some(target);
                                    let chip = egui::Button::new(
                                        RichText::new(target.label())
                                            .small()
                                            .color(if sel { pal.accent_ink } else { pal.text })
                                            .strong(),
                                    )
                                    .fill(if sel { pal.accent } else { pal.card_alt });
                                    if ui.add(chip).clicked() {
                                        self.live_inspect = Some(target);
                                    }
                                }
                            });
                        }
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

                // Top Hero Card: Current file + progress bar + Pause/Cancel controls
                card(ui, pal.accent, |ui| {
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
                            .size(if pal.style == UiStyle::Terminal { 22.0 } else { 28.0 })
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
                        if pal.style == UiStyle::CyberHud {
                            ui.separator();
                            super::phase_pill(ui, "1. LOCAL PE/YARA", self.scan_phase >= 1, self.scan_phase > 1);
                            super::phase_pill(ui, "2. SCANNERS", self.scan_phase >= 2, self.scan_phase > 2);
                            super::phase_pill(ui, "3. AI SUMMARY", self.scan_phase >= 3, false);
                        }
                    });
                    ui.add(
                        egui::ProgressBar::new(finished as f32 / total.max(1) as f32)
                            .desired_width(ui.available_width())
                            .desired_height(if pal.style == UiStyle::Terminal { 8.0 } else { 6.0 })
                            .corner_radius(CornerRadius::same(pal.control_radius))
                            .fill(pal.accent),
                    );
                    scan_controls(ui, &control, &[], true);
                });
                ui.add_space(8.0);

                let targets = &self.signal_scan.targets;
                let live_local_ready = self.live_local.is_some();
                let live_results = &self.live_results;
                let live_logs = &self.live_logs;
                let upload_policy = self.signal_scan.upload_policy;
                let scan_phase = self.scan_phase;

                let has_result = |target: ScanTarget| -> bool {
                    match target {
                        ScanTarget::LocalStatic => live_local_ready,
                        ScanTarget::Provider(p) => live_results.iter().any(|r| r.provider == p),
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
                            let (label, color) = match outcome {
                                Some(ScanOutcome::Complete) => ("Complete", pal.good),
                                Some(ScanOutcome::Limited) => ("Limited", pal.warn),
                                Some(ScanOutcome::Skipped) => ("Skipped", pal.muted),
                                Some(ScanOutcome::Failed) => ("Failed", pal.danger),
                                None if state == ScanState::Cancelled => ("Cancelling…", pal.danger),
                                None if active_skip.is_some() => (status, status_color),
                                None => ("Waiting", pal.muted),
                            };
                            ui.separator();
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(target.label())
                                        .color(pal.text_strong)
                                        .strong(),
                                );
                                // RTL order: status_label sits far right; Skip / View sits immediately to its LEFT!
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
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
                        ui.label(RichText::new("Elapsed").small().color(pal.muted));
                        ui.label(
                            RichText::new(format!("{:02}:{:02}", elapsed / 60, elapsed % 60))
                                .monospace()
                                .size(18.0)
                                .color(pal.text_strong)
                                .strong(),
                        );
                        ui.separator();
                        ui.label(RichText::new("File uploads").small().color(pal.muted));
                        ui.label(RichText::new(upload_policy).color(pal.text_strong).strong());
                        ui.separator();
                        ui.label(RichText::new("AI summary").small().color(pal.muted));
                        ui.label(
                            RichText::new(if scan_phase == 3 {
                                status
                            } else {
                                "Waiting for scanner results"
                            })
                            .color(pal.text_strong)
                            .strong(),
                        );
                    });
                };

                let render_log_panel = |ui: &mut egui::Ui, max_h: f32| {
                    card(ui, pal.info, |ui| {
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
                            .max_height(max_h)
                            .auto_shrink([false, true])
                            .stick_to_bottom(true)
                            .show(ui, |ui| {
                                ui.set_min_height(140.0);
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

                // Distinct spatial layouts per style!
                match pal.style {
                    UiStyle::Obsidian if ui.available_width() >= 560.0 => {
                        // Obsidian Editorial layout: Horizontal 3-KPI strip on top,
                        // followed by side-by-side Scanner status & Scan log cards.
                        card(ui, pal.accent, |ui| {
                            ui.columns(3, |kpi| {
                                kpi[0].label(RichText::new("ELAPSED").small().color(pal.muted));
                                kpi[0].label(
                                    RichText::new(format!("{:02}:{:02}", elapsed / 60, elapsed % 60))
                                        .monospace()
                                        .size(20.0)
                                        .color(pal.accent)
                                        .strong(),
                                );
                                kpi[1].label(RichText::new("FILE UPLOADS").small().color(pal.muted));
                                kpi[1].label(
                                    RichText::new(upload_policy).color(pal.text_strong).strong(),
                                );
                                kpi[2].label(RichText::new("AI SUMMARY").small().color(pal.muted));
                                kpi[2].label(
                                    RichText::new(if scan_phase == 3 {
                                        status
                                    } else {
                                        "Waiting for scanner results"
                                    })
                                    .color(pal.text_strong)
                                    .strong(),
                                );
                            });
                        });
                        ui.add_space(8.0);
                        ui.columns(2, |columns| {
                            render_scanner_panel(&mut columns[0]);
                            render_log_panel(&mut columns[1], 360.0);
                        });
                    }
                    _ if ui.available_width() >= 560.0 => {
                        ui.columns(2, |columns| {
                            render_scanner_panel(&mut columns[0]);
                            render_details_panel(&mut columns[1]);
                            columns[1].add_space(8.0);
                            render_log_panel(&mut columns[1], 240.0);
                        });
                    }
                    _ => {
                        render_scanner_panel(ui);
                        ui.add_space(8.0);
                        render_details_panel(ui);
                        ui.add_space(8.0);
                        render_log_panel(ui, 220.0);
                    }
                }
            });

        if let Some(target) = clicked_inspect {
            self.live_inspect = Some(target);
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

        // Verify mid-scan live inspection renders completed scanner details cleanly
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
        assert!(labels.iter().any(|(l, _)| l == "← Back to live scan"));
        assert!(labels.iter().any(|(l, _)| l == "MANDIANT FLARE FLOSS"));
    }
}
