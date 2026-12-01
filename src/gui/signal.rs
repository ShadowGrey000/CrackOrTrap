use super::{scan_controls, ActiveScanners, CyberScannerApp};
use crate::config::AppConfig;
use crate::scan_control::{ScanOutcome, ScanState, ScanTarget};
use crate::static_analyzer::format_size;
use eframe::egui::{self, Align, Color32, CornerRadius, Frame, Layout, Margin, RichText, Stroke};
use std::path::Path;

pub(super) const STYLE_ID: &str = "signal";
pub(super) const BACKGROUND: Color32 = Color32::from_rgb(16, 24, 33);
pub(super) const SIDEBAR: Color32 = Color32::from_rgb(16, 25, 37);
pub(super) const EDGE: Color32 = Color32::from_rgb(42, 57, 75);
pub(super) const GRID: Color32 = Color32::from_rgba_premultiplied(7, 10, 13, 40);
pub(super) const ACCENT: Color32 = Color32::from_rgb(108, 228, 209);
pub(super) const ACCENT_INK: Color32 = Color32::from_rgb(7, 43, 41);
pub(super) const DANGER: Color32 = Color32::from_rgb(255, 165, 170);
const PANEL: Color32 = Color32::from_rgb(21, 31, 44);
const TEXT: Color32 = Color32::from_rgb(237, 244, 254);
const MUTED: Color32 = Color32::from_rgb(159, 175, 195);
const RUNNING: Color32 = Color32::from_rgb(121, 186, 255);
const COMPLETE: Color32 = Color32::from_rgb(109, 224, 173);
const LIMITED: Color32 = Color32::from_rgb(248, 200, 125);

pub(super) fn style_visuals(visuals: &mut egui::Visuals) {
    visuals.window_fill = PANEL;
    visuals.window_stroke = Stroke::new(1.0_f32, EDGE);
    visuals.panel_fill = BACKGROUND;
    visuals.faint_bg_color = PANEL;
    visuals.extreme_bg_color = SIDEBAR;
    visuals.override_text_color = Some(TEXT);
    visuals.widgets.noninteractive.bg_fill = PANEL;
    visuals.widgets.inactive.bg_fill = PANEL;
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(27, 52, 62);
    visuals.widgets.active.bg_fill = EDGE;
    visuals.widgets.inactive.weak_bg_fill = PANEL;
    visuals.widgets.hovered.weak_bg_fill = visuals.widgets.hovered.bg_fill;
    visuals.widgets.active.weak_bg_fill = EDGE;
    for widget in [
        &mut visuals.widgets.noninteractive,
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.open,
    ] {
        widget.corner_radius = CornerRadius::same(7);
    }
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, EDGE);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, EDGE);
}

pub(super) fn sidebar_brand(ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        egui::Frame::new()
            .fill(ACCENT)
            .corner_radius(CornerRadius::same(7))
            .inner_margin(Margin::symmetric(8, 5))
            .show(ui, |ui| {
                ui.label(RichText::new("◇").color(ACCENT_INK).strong());
            });
        ui.label(RichText::new("CrackOrTrap").size(17.0).strong());
    });
}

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
            filename: file.file_name().unwrap_or(file.as_os_str()).to_string_lossy().into_owned(),
            size: file.metadata().ok().map(|metadata| format_size(metadata.len())),
            targets,
            upload_policy,
        }
    }
}

impl CyberScannerApp {
    pub(super) fn ui_signal_start(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Scan workspace").size(16.0).strong());
        ui.add_space(8.0);
        panel(ui, |ui| {
            ui.label(RichText::new("Scan a file or folder").size(28.0).strong());
            ui.label(RichText::new("Drop a file or folder here, or choose one below.").color(MUTED));
            ui.horizontal_wrapped(|ui| {
                let file = egui::Button::new(RichText::new("Select file").strong().color(ACCENT_INK))
                    .fill(ACCENT);
                if ui.add(file).clicked() {
                    if let Some(path) = rfd::FileDialog::new().pick_file() {
                        self.start_scan(path, false);
                    }
                }
                if ui.button("Audit folder").clicked() {
                    if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                        self.start_folder_scan(folder);
                    }
                }
                if ui.button("API & Scanners").clicked() {
                    self.page = super::SidebarPage::ApiConfig;
                }
            });
            ui.separator();
            ui.label(RichText::new("Enabled scanners").small().color(MUTED));
            ui.label(self.cfg.enabled_scanner_summary());
        });
    }

    pub(super) fn ui_signal_scan(&self, ui: &mut egui::Ui, active: &ActiveScanners) {
        let Some(control) = &self.scan_control else { return };
        let state = control.state();
        let outcomes = control.outcomes();
        let total = self.signal_scan.targets.len();
        let finished = self.signal_scan.targets.iter().filter(|target| outcomes.contains_key(target)).count();
        let elapsed = self.scan_started_at.map(|started| started.elapsed().as_secs()).unwrap_or_default();
        let (status, status_color) = match state {
            ScanState::Paused => ("Paused", LIMITED),
            ScanState::Cancelled => ("Cancelling…", DANGER),
            ScanState::Running if self.scan_phase == 3 => ("Analyzing results", RUNNING),
            ScanState::Running => ("Scanning", RUNNING),
        };

        egui::ScrollArea::vertical().id_salt("signal_live_scan").auto_shrink([false; 2]).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Scan workspace").size(16.0).strong());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    status_label(ui, status, status_color);
                });
            });
            ui.add_space(8.0);

            panel(ui, |ui| {
                ui.label(RichText::new("CURRENT FILE").monospace().small().color(MUTED));
                ui.label(RichText::new(&self.signal_scan.filename).size(28.0).strong())
                    .on_hover_text(&self.target_path_label);
                ui.horizontal_wrapped(|ui| {
                    if let Some(size) = &self.signal_scan.size {
                        ui.label(RichText::new(size).monospace().color(MUTED));
                        ui.separator();
                    }
                    ui.label(RichText::new(format!("{finished} of {total} scanners finished")).color(MUTED));
                });
                ui.add(egui::ProgressBar::new(finished as f32 / total.max(1) as f32)
                    .desired_width(ui.available_width())
                    .desired_height(6.0)
                    .fill(ACCENT));
                scan_controls(ui, control, active, true);
            });
            ui.add_space(8.0);

            let scanner_panel = |ui: &mut egui::Ui| {
                panel(ui, |ui| {
                    ui.label(RichText::new("Scanner status").size(15.0).strong());
                    for target in &self.signal_scan.targets {
                        let (label, color) = match outcomes.get(target) {
                            Some(ScanOutcome::Complete) => ("Complete", COMPLETE),
                            Some(ScanOutcome::Limited) => ("Limited", LIMITED),
                            Some(ScanOutcome::Skipped) => ("Skipped", MUTED),
                            Some(ScanOutcome::Failed) => ("Failed", DANGER),
                            None if state == ScanState::Cancelled => ("Cancelling…", DANGER),
                            None if active.iter().any(|(running, _)| running == target) => {
                                (status, status_color)
                            }
                            None => ("Waiting", MUTED),
                        };
                        ui.separator();
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(target.label()).strong());
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                status_label(ui, label, color);
                            });
                        });
                    }
                });
            };
            let details_panel = |ui: &mut egui::Ui| {
                panel(ui, |ui| {
                    ui.label(RichText::new("Scan details").size(15.0).strong());
                    ui.label(RichText::new("Elapsed").small().color(MUTED));
                    ui.label(RichText::new(format!("{:02}:{:02}", elapsed / 60, elapsed % 60)).monospace().size(18.0).strong());
                    ui.separator();
                    ui.label(RichText::new("File uploads").small().color(MUTED));
                    ui.label(RichText::new(self.signal_scan.upload_policy).strong());
                    ui.separator();
                    ui.label(RichText::new("AI summary").small().color(MUTED));
                    ui.label(RichText::new(if self.scan_phase == 3 { status } else { "Waiting for scanner results" }).strong());
                });
            };
            if ui.available_width() >= 560.0 {
                ui.columns(2, |columns| {
                    scanner_panel(&mut columns[0]);
                    details_panel(&mut columns[1]);
                });
            } else {
                scanner_panel(ui);
                details_panel(ui);
            }

            ui.collapsing("Scan log", |ui| {
                egui::ScrollArea::vertical().id_salt("signal_log").max_height(190.0)
                    .stick_to_bottom(true).show(ui, |ui| {
                        for line in &self.live_logs {
                            ui.label(RichText::new(line).monospace().color(MUTED));
                        }
                    });
            });
        });
    }
}

fn panel(ui: &mut egui::Ui, content: impl FnOnce(&mut egui::Ui)) {
    let width = (ui.available_width() - 30.0).max(0.0);
    Frame::new().fill(PANEL).stroke(Stroke::new(1.0_f32, EDGE))
        .corner_radius(CornerRadius::same(10)).inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(width);
            content(ui);
        });
}

fn status_label(ui: &mut egui::Ui, status: &str, color: Color32) {
    ui.label(RichText::new(format!("• {status}")).small().color(color).strong());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppPaths, ScannerProvider, UiSettings};
    use crate::gui::apply_cyber_theme;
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
        let control = app.begin_scan_control();
        let _capa_run = control.register(capa);
        control.record_outcome(ScanTarget::LocalStatic, ScanOutcome::Complete);
        control.record_outcome(floss, ScanOutcome::Limited);

        fn collect_text(shape: &egui::Shape, texts: &mut Vec<String>) {
            match shape {
                egui::Shape::Text(text) => texts.push(text.galley.job.text.clone()),
                egui::Shape::Vec(shapes) => shapes.iter().for_each(|shape| collect_text(shape, texts)),
                _ => {}
            }
        }

        for width in [460.0, 900.0] {
            let context = egui::Context::default();
            apply_cyber_theme(&context, &app.cfg.ui);
            let output = context.run(egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(width, 800.0))),
                ..Default::default()
            }, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    app.ui_signal_scan(ui, &control.active_scanners());
                });
            });
            let mut labels = Vec::new();
            for entry in &output.shapes {
                collect_text(&entry.shape, &mut labels);
            }
            for expected in ["sample-installer.exe", "2 of 3 scanners finished", "• Complete", "• Limited", "Skip capa", "Pause scan"] {
                assert!(labels.iter().any(|label| label == expected), "{width}px is missing {expected}");
            }
            assert!(!labels.iter().any(|label| label == "Skip FLOSS"));
        }
    }
}
