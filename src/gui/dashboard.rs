//! The start page and the frame around scan results.

use super::*;

impl CyberScannerApp {
    pub(super) fn ui_dashboard(&mut self, ui: &mut egui::Ui) {
        // The incomplete-scan banner below already shows the reason saved with the scan.
        let shown_in_banner = |scan: &CompletedScan, err: &str| {
            !scan.scan_status.is_complete()
                && scan.resume_state.as_ref().and_then(|r| r.failure_reason.as_deref()) == Some(err)
        };
        let separate_error = self
            .last_error
            .clone()
            .filter(|err| !self.current.as_ref().is_some_and(|c| shown_in_banner(c, err)));
        if let Some(err) = separate_error {
            let can_retry_ai = self
                .current
                .as_ref()
                .is_some_and(|c| c.scan_status == ScanRecordStatus::AiFailed)
                && self.scan_control.is_none();
            let retry_fp = self
                .last_failed_target
                .clone()
                .or_else(|| self.current.as_ref().and_then(|c| c.filepath.clone()))
                .filter(|p| p.is_file());
            let retry_dir = self.last_failed_report_dir.clone();

            let mut do_retry_ai = false;
            let mut do_retry_full = false;
            cyber_card(ui, tone::danger(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("✖ SCAN ERROR")
                            .font(FontId::monospace(13.5))
                            .color(tone::danger())
                            .strong(),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("OPEN API & SCANNERS").clicked() {
                            self.page = SidebarPage::ApiConfig;
                        }
                        if ui.button("DISMISS").clicked() {
                            self.last_error = None;
                        }
                        if retry_fp.is_some() {
                            let busy = self.scan_control.is_some();
                            let btn = egui::Button::new(
                                RichText::new("↻ RETRY SCAN")
                                    .font(FontId::monospace(11.0))
                                    .color(if busy { tone::muted() } else { tone::warn() })
                                    .strong(),
                            );
                            if ui.add_enabled(!busy, btn).clicked() {
                                do_retry_full = true;
                            }
                        }
                        if can_retry_ai {
                            let btn = egui::Button::new(
                                RichText::new(if self.ai_retrying {
                                    "⏳ RETRYING AI..."
                                } else {
                                    "↻ RETRY AI ONLY"
                                })
                                .font(FontId::monospace(11.0))
                                .color(tone::ink())
                                .strong(),
                            )
                            .fill(tone::good());
                            if ui
                                .add_enabled(!self.ai_retrying, btn)
                                .on_hover_text(
                                    "Re-run ONLY AI analysis on the preserved scanner telemetry using the selected AI API.",
                                )
                                .clicked()
                            {
                                do_retry_ai = true;
                            }
                            self.ui_ai_mission_picker(ui, "err_banner_ai_picker", 190.0);
                        }
                    });
                });
                ui.add_space(4.0);
                ScrollArea::vertical()
                    .id_salt("scan_error_scroll")
                    .max_height(150.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.label(RichText::new(err).font(FontId::monospace(11.8)));
                    });
            });
            ui.add_space(12.0);
            if do_retry_ai {
                self.retry_ai_analysis();
            } else if do_retry_full {
                if let Some(fp) = retry_fp {
                    self.retry_failed_scan(fp, retry_dir);
                }
            }
        }

        // ── DROP-A-FOLDER MULTI-FILE AUDIT QUEUE TABLE (shown whenever a folder audit is active or completed) ──
        if !self.batch_items.is_empty() {
            self.ui_batch_queue_card(ui);
            ui.add_space(10.0);
        }

        let Some(cur) = self.current.clone() else {
            if !self.batch_items.is_empty() {
                cyber_card(ui, tone::info(), |ui| {
                    ui.label(
                        RichText::new(if self.batch_running {
                            "◆ The first finished file opens here. Click any finished file above to see its report."
                        } else {
                            "◆ Click any scanned file above to see its report."
                        })
                            .font(FontId::monospace(12.0))
                            .color(tone::info()),
                    );
                });
            } else if styles::UiStyle::from_id(&self.cfg.ui.accent_theme) != styles::UiStyle::CyberHud {
                self.ui_signal_start(ui);
            } else {
                self.ui_empty_dropzone(ui);
                self.ui_recent_scans(ui);
            }
            return;
        };

        // ── INCOMPLETE / CANCELLED / FAILED SCAN ACTION BANNER ──
        if !cur.scan_status.is_complete() {
            let busy = self.scan_control.is_some();
            let banner_col = if cur.scan_status.is_failed() {
                tone::danger()
            } else {
                tone::warn()
            };
            let finished_cnt = cur
                .bundle
                .results
                .iter()
                .filter(|r| r.intel.is_some() || r.was_skipped())
                .count()
                + usize::from(
                    cur.resume_state
                        .as_ref()
                        .map(|rs| rs.local_completed)
                        .unwrap_or(cur.local.yarax.available || cur.local.pe_analysis.is_some()),
                );
            let total_cnt = cur.bundle.results.len() + usize::from(cur.local_enabled);
            let mut action: Option<&str> = None;

            cyber_card(ui, banner_col, |ui| {
                ui.horizontal_wrapped(|ui| {
                    neon_badge(ui, cur.scan_status.badge_label(), banner_col);
                    let msg = match cur.scan_status {
                        ScanRecordStatus::Cancelled | ScanRecordStatus::Incomplete | ScanRecordStatus::InProgress => {
                            format!(
                                "Viewing incomplete scan ({finished_cnt}/{total_cnt} scanners finished). Resume it, or open the finished tabs below."
                            )
                        }
                        ScanRecordStatus::AiFailed => {
                            format!(
                                "Scanners finished ({finished_cnt}/{total_cnt}), but the AI summary failed. The scanner tabs below are complete."
                            )
                        }
                        ScanRecordStatus::Failed => {
                            let reason = cur
                                .resume_state
                                .as_ref()
                                .and_then(|r| r.failure_reason.as_deref())
                                .unwrap_or("Scan failed.");
                            format!("Scan failed: {reason}")
                        }
                        ScanRecordStatus::Completed => String::new(),
                    };
                    ui.label(RichText::new(msg).font(FontId::monospace(11.5)).color(tone::text()));
                });
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if let Some(ref fp) = cur.filepath {
                            if fp.is_file()
                                && ui
                                    .add_enabled(
                                        !busy,
                                        egui::Button::new(
                                            RichText::new("↻ RETRY FULL SCAN")
                                                .font(FontId::monospace(10.8))
                                                .color(tone::warn()),
                                        ),
                                    )
                                    .clicked()
                            {
                                action = Some("retry_full");
                            }
                        }
                        if cur.scan_status == ScanRecordStatus::AiFailed {
                            let btn = egui::Button::new(
                                RichText::new(if self.ai_retrying {
                                    "⏳ RETRYING AI..."
                                } else {
                                    "↻ RETRY AI ONLY"
                                })
                                .font(FontId::monospace(10.8))
                                .color(tone::ink())
                                .strong(),
                            )
                            .fill(tone::good());
                            if ui.add_enabled(!busy, btn).clicked() {
                                action = Some("retry_ai");
                            }
                        }
                        if cur.scan_status.can_resume() {
                            let btn = egui::Button::new(
                                RichText::new("▶ RESUME SCAN")
                                    .font(FontId::monospace(10.8))
                                    .color(tone::ink())
                                    .strong(),
                            )
                            .fill(tone::info());
                            if ui
                                .add_enabled(!busy, btn)
                                .on_hover_text("Continue from where this scan stopped — keeps all already-completed scanners.")
                                .clicked()
                            {
                                action = Some("resume");
                            }
                        }
                        if cur.scan_status.is_failed() && ui.button("API & SCANNERS").clicked() {
                            self.page = SidebarPage::ApiConfig;
                        }
                        self.ui_ai_mission_picker(ui, "incomplete_banner_ai_picker", 185.0);
                    });
                });
                if cur.scan_status == ScanRecordStatus::AiFailed {
                    if let Some(reason) = cur.resume_state.as_ref().and_then(|r| r.failure_reason.as_deref()) {
                        ScrollArea::vertical()
                            .id_salt("ai_failed_reason")
                            .max_height(110.0)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                ui.label(RichText::new(reason).font(FontId::monospace(11.0)).color(tone::muted()));
                            });
                    }
                }
            });
            ui.add_space(8.0);

            match action {
                Some("resume") => {
                    self.resume_scan(&cur);
                    return;
                }
                Some("retry_ai") => {
                    self.retry_ai_analysis();
                }
                Some("retry_full") => {
                    if let Some(fp) = cur.filepath.clone() {
                        self.retry_failed_scan(fp, Some(cur.report_dir.clone()));
                        return;
                    }
                }
                _ => {}
            }
        }

        // ── ORGANIZED TOP RESULT TAB STRIP: [SUMMARY] + [EACH SCANNER] + [LOCAL PE & YARA-X] ──
        let tab_pal = styles::current(ui);
        Frame::new()
            .fill(tab_pal.card)
            .stroke(Stroke::new(1.0_f32, tab_pal.border))
            .corner_radius(CornerRadius::same(tab_pal.card_radius.min(8)))
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let total_scanners = cur.bundle.results.len() + if cur.local_enabled { 1 } else { 0 };
                    let done_scanners = cur
                        .bundle
                        .results
                        .iter()
                        .filter(|r| !r.was_cancelled())
                        .count()
                        + usize::from(
                            cur.local_enabled
                                && cur
                                    .resume_state
                                    .as_ref()
                                    .map(|rs| rs.local_completed)
                                    .unwrap_or(true),
                        );
                    result_tab_btn(
                        ui,
                        &format!("◆ SCAN STATUS ({done_scanners}/{total_scanners})"),
                        if cur.scan_status.is_complete() { tone::info() } else { tone::warn() },
                        self.result_tab == ResultTab::ScanStatus,
                        "View the scanning status page (timings, scan modes, log, resume/retry, and per-scanner AI buttons).",
                        &mut self.result_tab,
                        ResultTab::ScanStatus,
                    );

                    let sum_col = summary_tab_color(&cur.analysis);
                    result_tab_btn(
                        ui,
                        "◆ SUMMARY (ALL)",
                        sum_col,
                        self.result_tab == ResultTab::Summary,
                        "Unified overview combining all scanners, local checks, Plain-English summary, and Crack-vs-Malware verdict.",
                        &mut self.result_tab,
                        ResultTab::Summary,
                    );

                    for (idx, sr) in cur.bundle.results.iter().enumerate() {
                        let ai_sum = cur.analysis.summary_for_provider(sr.provider);
                        let (tab_label, tab_col) = scanner_tab_badge(sr, ai_sum);
                        result_tab_btn(
                            ui,
                            &tab_label,
                            tab_col,
                            self.result_tab == ResultTab::Scanner(idx),
                            &format!("View detailed results returned specifically by {}.", sr.provider_name),
                            &mut self.result_tab,
                            ResultTab::Scanner(idx),
                        );
                    }

                    if cur.local_enabled {
                        let yara_hits = cur.local.yarax.matches.len();
                        let local_ai = cur.analysis.summary_for_local_static();
                        let local_col = local_static_tab_color(&cur.local, local_ai);
                        result_tab_btn(
                            ui,
                            &format!("LOCAL PE & YARA-X ({yara_hits})"),
                            local_col,
                            self.result_tab == ResultTab::LocalStatic,
                            "Offline inspection: file hashes, digital signature, PE structure/entropy, YARA-X matches, and IOCs.",
                            &mut self.result_tab,
                            ResultTab::LocalStatic,
                        );
                    }
                });
            });

        ui.add_space(12.0);

        ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| match self.result_tab {
            ResultTab::ScanStatus => self.ui_completed_scan_status(ui, &cur),
            ResultTab::Summary => self.ui_summary_tab(ui, &cur),
            ResultTab::Scanner(idx) => {
                if let Some(sr) = cur.bundle.results.get(idx) {
                    self.ui_individual_scanner_tab(ui, idx, sr);
                }
            }
            ResultTab::LocalStatic => self.ui_local_static_tab(ui, &cur),
        });
    }

    pub(super) fn ui_empty_dropzone(&mut self, ui: &mut egui::Ui) {
        let avail = ui.available_size();
        ui.vertical_centered(|ui| {
            ui.add_space((avail.y * 0.14).max(20.0));
            let w = (avail.x * 0.72).clamp(480.0, 740.0);
            ui.allocate_ui(Vec2::new(w, 320.0), |ui| {
                cyber_card(ui, tone::info(), |ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(18.0);
                        ui.label(
                            RichText::new("◆ MULTI-SCANNER CYBER THREAT ANALYZER ◆")
                                .font(FontId::new(17.5, FontFamily::Monospace))
                                .color(tone::info())
                                .strong(),
                        );
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new("DRAG & DROP ANY FILE OR FOLDER HERE TO RUN ALL SELECTED SCANNERS")
                                .font(FontId::monospace(12.0))
                                .color(styles::current(ui).text),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Use 1-Click Presets (QUICK / DEEP / OFFLINE) in the left sidebar • Drop a whole crack folder for batch audit")
                                .size(12.5)
                                .color(tone::muted()),
                        );
                        ui.add_space(22.0);
                        ui.horizontal(|ui| {
                            ui.add_space((ui.available_width() - 500.0).max(0.0) / 2.0);
                            let btn = egui::Button::new(
                                RichText::new("  + SELECT FILE  ")
                                    .font(FontId::monospace(12.0))
                                    .color(tone::ink())
                                    .strong(),
                            )
                            .fill(tone::info());
                            if ui.add_sized([155.0, 38.0], btn).clicked() {
                                self.pick_files_to_scan();
                            }
                            ui.add_space(10.0);
                            let fld_btn = egui::Button::new(
                                RichText::new("  + AUDIT FOLDER  ")
                                    .font(FontId::monospace(12.0))
                                    .color(tone::info())
                                    .strong(),
                            )
                            .fill(styles::current(ui).card_alt)
                            .stroke(Stroke::new(1.2_f32, tone::info()));
                            if ui.add_sized([165.0, 38.0], fld_btn).clicked() {
                                self.pick_folder_to_audit();
                            }
                            ui.add_space(10.0);
                            let cfg_btn = egui::Button::new(
                                RichText::new("  ⚙ API & SCANNERS  ")
                                    .font(FontId::monospace(12.0))
                                    .color(tone::purple())
                                    .strong(),
                            )
                            .fill(styles::current(ui).card_alt)
                            .stroke(Stroke::new(1.2_f32, tone::purple()));
                            if ui.add_sized([160.0, 38.0], cfg_btn).clicked() {
                                self.page = SidebarPage::ApiConfig;
                            }
                        });
                        ui.add_space(16.0);
                        ui.horizontal(|ui| {
                            ui.add_space((ui.available_width() - 320.0).max(0.0) / 2.0);
                            ui.label(
                                RichText::new("AI FOR THIS SCAN:")
                                    .font(FontId::monospace(10.5))
                                    .color(tone::purple())
                                    .strong(),
                            );
                            self.ui_ai_mission_picker(ui, "empty_dropzone_ai_picker", 210.0);
                        });
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(format!(
                                "ENABLED SCANNERS: {}",
                                self.cfg.enabled_scanner_summary()
                            ))
                            .font(FontId::monospace(11.5))
                            .color(tone::good()),
                        );
                        ui.add_space(14.0);
                    });
                });
            });
        });
    }
}
