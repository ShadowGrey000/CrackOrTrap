//! Saved scans: loading, listing, reopening and deleting.

use super::*;

impl CyberScannerApp {
    /// Re-read the reports folder in the background; large histories must not freeze the window.
    pub(super) fn refresh_history(&mut self) {
        self.history_seq += 1;
        self.history_loading = true;
        let seq = self.history_seq;
        let previous = self.history_items.clone();
        let reports_dir = self.paths.reports_dir.clone();
        let tx = self.tx.clone();
        self.rt.spawn_blocking(move || {
            let _ = tx.send(GuiEvent::HistoryLoaded(
                seq,
                load_scan_history(&reports_dir, &previous),
            ));
        });
    }

    pub(super) fn load_file_report_from_dir(dir: &Path) -> Option<CompletedScan> {
        let json_path = dir.join("vt_full_report.json");
        let html_path = dir.join("report.html");
        let raw = fs::read_to_string(&json_path).ok()?;
        let v: Value = serde_json::from_str(&raw).ok()?;

        let local = v
            .get("local_static")
            .and_then(|x| serde_json::from_value::<LocalStaticReport>(x.clone()).ok())?;
        let bundle = v
            .get("multi_scanner")
            .and_then(|x| serde_json::from_value::<MultiScanBundle>(x.clone()).ok())
            .or_else(|| {
                let single = v.get("cloud_scanner").and_then(|x| {
                    serde_json::from_value::<crate::scanner::ScanIntelligence>(x.clone()).ok()
                })?;
                Some(MultiScanBundle {
                    sha256: single.sha256.clone(),
                    results: vec![ScannerRunResult {
                        provider: ScannerProvider::Virustotal,
                        provider_name: single.provider.clone(),
                        short_label: single.provider.clone(),
                        intel: Some(single),
                        error: None,
                        elapsed_ms: 0,
                    }],
                })
            })?;

        let mut scan_status: ScanRecordStatus = v
            .get("scan_status")
            .and_then(|x| serde_json::from_value(x.clone()).ok())
            .unwrap_or(ScanRecordStatus::Completed);
        if scan_status == ScanRecordStatus::InProgress {
            scan_status = ScanRecordStatus::Incomplete;
        }
        let resume_state: Option<ScanResumeState> = v
            .get("resume_state")
            .and_then(|x| serde_json::from_value(x.clone()).ok());

        let analysis = v
            .get("ai_analysis")
            .and_then(|x| serde_json::from_value::<ThreatAnalysisResult>(x.clone()).ok())
            .unwrap_or_else(|| {
                let reason = resume_state
                    .as_ref()
                    .and_then(|r| r.failure_reason.as_deref())
                    .unwrap_or("Saved without completed AI analysis.");
                build_incomplete_analysis(&local, &bundle, "incomplete", reason)
            });

        let ai_provider = v
            .get("ai_provider")
            .and_then(|x| x.as_str())
            .unwrap_or("gemini")
            .to_string();
        let model_used = v
            .get("ai_model")
            .and_then(|x| x.as_str())
            .unwrap_or("unknown")
            .to_string();
        let compact_telemetry = build_compact_telemetry(&local, &bundle);
        let fp = resume_state
            .as_ref()
            .map(|r| PathBuf::from(&r.filepath))
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| PathBuf::from(&local.file_path));
        let local_enabled = resume_state
            .as_ref()
            .map(|r| r.planned_local_enabled)
            .unwrap_or_else(|| local.yarax.available || local.pe_analysis.is_some());

        Some(CompletedScan {
            filepath: if fp.is_file() { Some(fp) } else { None },
            local,
            local_enabled,
            local_elapsed_ms: 0,
            bundle,
            analysis,
            ai_provider,
            model_used,
            compact_telemetry,
            report_dir: dir.to_path_buf(),
            html_path,
            scan_status,
            resume_state,
        })
    }

    pub(super) fn load_history_file_into_hud(&mut self, dir: &Path, html_path: &Path, label: &str) -> Option<Arc<CompletedScan>> {
        if self.scan_control.is_some() && !self.batch_running {
            self.set_toast("Finish or cancel the current scan before opening a saved result", tone::warn());
            return None;
        }
        match Self::load_file_report_from_dir(dir) {
            Some(scan) => {
                let scan = Arc::new(scan);
                let status = scan.scan_status;
                self.last_error = if status.is_failed() {
                    scan.resume_state
                        .as_ref()
                        .and_then(|rs| rs.failure_reason.clone())
                } else {
                    None
                };
                self.last_failed_target = scan.filepath.clone();
                self.last_failed_report_dir = Some(scan.report_dir.clone());
                self.set_current_view(Some(scan.clone()));
                self.batch_active_idx = self.batch_items.iter().position(|item| {
                    matches!(
                        &item.status,
                        BatchItemStatus::Done(s) | BatchItemStatus::AiFailed(s, _)
                            if s.report_dir == scan.report_dir
                    )
                });
                self.page = SidebarPage::Dashboard;
                self.result_tab = if status.can_resume() {
                    ResultTab::ScanStatus
                } else {
                    ResultTab::Summary
                };
                self.set_toast(format!("Loaded {label} ({})", status.badge_label()), tone::info());
                Some(scan)
            }
            None => {
                if html_path.is_file() {
                    self.set_toast("Opening legacy HTML report", tone::warn());
                    let _ = open::that(html_path);
                } else {
                    self.set_toast("Failed to read report JSON", tone::danger());
                }
                None
            }
        }
    }

    pub(super) fn load_folder_audit_from_history(
        &mut self,
        dir: &Path,
        audit: &SavedBatchAudit,
        auto_action: Option<&str>,
    ) {
        if self.scan_control.is_some() {
            self.set_toast("Finish or cancel the active scan before opening a folder audit", tone::warn());
            return;
        }
        self.batch_dir = Some(dir.to_path_buf());
        self.batch_folder_name = Some(audit.folder_name.clone());
        self.batch_folder_path = (!audit.folder_path.is_empty()).then(|| PathBuf::from(&audit.folder_path));
        self.batch_started_at_iso = audit.started_at.clone();
        self.batch_allow_upload = audit.allow_upload;
        self.batch_deep = audit.deep_vt;
        self.batch_running = false;
        self.batch_active_idx = None;
        self.last_error = None;

        let mut loaded_items = Vec::with_capacity(audit.items.len());
        let mut first_viewable: Option<(usize, Arc<CompletedScan>)> = None;

        for (idx, si) in audit.items.iter().enumerate() {
            let resolve_report_dir = |rd: &str| -> PathBuf {
                let p = PathBuf::from(rd);
                if p.is_dir() {
                    p
                } else {
                    self.paths.reports_dir.join(rd)
                }
            };
            let status = match si.status {
                BatchItemPersistedStatus::Done => {
                    if let Some(ref rd) = si.report_dir {
                        let rdir = resolve_report_dir(rd);
                        if let Some(comp) = Self::load_file_report_from_dir(&rdir).map(Arc::new) {
                            if first_viewable.is_none() {
                                first_viewable = Some((idx, comp.clone()));
                            }
                            BatchItemStatus::Done(comp)
                        } else {
                            BatchItemStatus::Failed("Saved report folder no longer exists".into(), None)
                        }
                    } else {
                        BatchItemStatus::Failed("Missing report link".into(), None)
                    }
                }
                BatchItemPersistedStatus::AiFailed => {
                    let err = si.error.clone().unwrap_or_else(|| "AI analysis failed".into());
                    if let Some(ref rd) = si.report_dir {
                        let rdir = resolve_report_dir(rd);
                        if let Some(comp) = Self::load_file_report_from_dir(&rdir).map(Arc::new) {
                            if first_viewable.is_none() {
                                first_viewable = Some((idx, comp.clone()));
                            }
                            BatchItemStatus::AiFailed(comp, err)
                        } else {
                            BatchItemStatus::Failed(err, Some(rdir))
                        }
                    } else {
                        BatchItemStatus::Failed(err, None)
                    }
                }
                BatchItemPersistedStatus::Failed => {
                    let err = si.error.clone().unwrap_or_else(|| "Scan failed".into());
                    let rdir = si.report_dir.as_deref().map(resolve_report_dir);
                    BatchItemStatus::Failed(err, rdir)
                }
                BatchItemPersistedStatus::Skipped => BatchItemStatus::Skipped,
                BatchItemPersistedStatus::Cancelled
                | BatchItemPersistedStatus::Queued
                | BatchItemPersistedStatus::Scanning => BatchItemStatus::Cancelled,
            };
            loaded_items.push(BatchItem {
                path: PathBuf::from(&si.path),
                rel_label: si.rel_label.clone(),
                status,
            });
        }

        self.batch_items = loaded_items;
        if let Some((i, comp)) = first_viewable {
            self.set_current_view(Some(comp));
            self.batch_active_idx = Some(i);
            self.result_tab = ResultTab::Summary;
        } else {
            self.set_current_view(None);
        }
        self.batch_status = format!(
            "Loaded folder audit '{}' ({})",
            audit.folder_name,
            audit.status.badge_label()
        );
        self.page = SidebarPage::Dashboard;

        match auto_action {
            Some("resume") => self.resume_folder_audit(),
            Some("retry_failed") => self.retry_failed_batch_items(),
            _ => self.set_toast(self.batch_status.clone(), tone::info()),
        }
    }

    /// Two-click delete button. Returns true once the user confirmed.
    pub(super) fn history_delete_button(&mut self, ui: &mut egui::Ui, dir: &Path, hover: &str) -> bool {
        let armed = self.history_confirm_delete.as_deref() == Some(dir);
        let label = if armed { "CONFIRM DELETE" } else { "DELETE" };
        let color = if armed { tone::danger() } else { tone::muted() };
        let clicked = ui
            .add_enabled(
                self.scan_control.is_none(),
                egui::Button::new(RichText::new(label).color(color)),
            )
            .on_hover_text(hover)
            .clicked();
        if clicked {
            self.history_confirm_delete = (!armed).then(|| dir.to_path_buf());
        }
        clicked && armed
    }

    pub(super) fn delete_history_entry(&mut self, dir: &Path) {
        // Only ever remove a direct child of the reports folder.
        if dir.parent() != Some(self.paths.reports_dir.as_path()) {
            self.set_toast("This record is outside the reports folder and was not deleted.", tone::danger());
            return;
        }
        match fs::remove_dir_all(dir) {
            Ok(()) => {
                if self.current.as_ref().is_some_and(|c| c.report_dir == dir) {
                    self.set_current_view(None);
                    self.last_error = None;
                }
                if self.batch_dir.as_deref() == Some(dir) {
                    self.batch_dir = None;
                    self.batch_items.clear();
                    self.batch_active_idx = None;
                }
                self.set_toast("Report deleted", tone::good());
            }
            Err(e) => self.set_toast(format!("Could not delete the report: {e}"), tone::danger()),
        }
        self.refresh_history();
    }

    pub(super) fn ui_history(&mut self, ui: &mut egui::Ui) {
        let theme_col = theme_accent(&self.cfg.ui.accent_theme);
        let all_count = self.history_items.len();
        let folders_count = self
            .history_items
            .iter()
            .filter(|i| matches!(i.kind, HistoryKind::FolderAudit { .. }))
            .count();
        let completed_count = self
            .history_items
            .iter()
            .filter(|i| match &i.kind {
                HistoryKind::FileScan { scan_status, .. } => scan_status.is_complete(),
                HistoryKind::FolderAudit { audit } => audit.status.is_complete(),
            })
            .count();
        let incomplete_count = self
            .history_items
            .iter()
            .filter(|i| match &i.kind {
                HistoryKind::FileScan { scan_status, .. } => scan_status.can_resume(),
                HistoryKind::FolderAudit { audit } => audit.status.can_resume(),
            })
            .count();
        let failed_count = self
            .history_items
            .iter()
            .filter(|i| match &i.kind {
                HistoryKind::FileScan { scan_status, .. } => scan_status.is_failed(),
                HistoryKind::FolderAudit { audit } => {
                    audit.status.is_failed()
                        || audit.items.iter().any(|x| {
                            matches!(
                                x.status,
                                BatchItemPersistedStatus::Failed | BatchItemPersistedStatus::AiFailed
                            )
                        })
                }
            })
            .count();

        ui.horizontal_wrapped(|ui| {
            section_heading(ui, &format!("SCAN HISTORY ({all_count})"), theme_col);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("↻ REFRESH").clicked() {
                    self.refresh_history();
                }
                if ui.button("▤ OPEN FOLDER").clicked() {
                    let _ = open::that(&self.paths.reports_dir);
                }
            });
        });
        ui.add_space(6.0);
        self.ui_quarantine(ui);

        // Filter strip + search bar
        ui.horizontal_wrapped(|ui| {
            for (filt, lbl, col) in [
                (HistoryFilter::All, format!("ALL ({all_count})"), theme_col),
                (HistoryFilter::Folders, format!("FOLDERS ({folders_count})"), tone::purple()),
                (HistoryFilter::Completed, format!("COMPLETED ({completed_count})"), tone::good()),
                (
                    HistoryFilter::Incomplete,
                    format!("INCOMPLETE / CANCELLED ({incomplete_count})"),
                    tone::warn(),
                ),
                (HistoryFilter::Failed, format!("FAILED ({failed_count})"), tone::danger()),
            ] {
                if styled_tab_btn(
                    ui,
                    &lbl,
                    col,
                    self.history_filter == filt,
                    "Filter scan history entries by type or completion state.",
                ) {
                    self.history_filter = filt;
                }
            }
            ui.add_space(6.0);
            ui.add(
                TextEdit::singleline(&mut self.history_search).margin(styles::INPUT_MARGIN)
                    .hint_text(styles::hint("Search file or folder name..."))
                    .desired_width(210.0)
                    .font(FontId::monospace(11.0)),
            );
        });
        ui.add_space(8.0);

        let search_low = self.history_search.trim().to_lowercase();
        let items: Vec<HistoryEntry> = self
            .history_items
            .iter()
            .filter(|i| {
                let match_filter = match self.history_filter {
                    HistoryFilter::All => true,
                    HistoryFilter::Folders => matches!(i.kind, HistoryKind::FolderAudit { .. }),
                    HistoryFilter::Completed => match &i.kind {
                        HistoryKind::FileScan { scan_status, .. } => scan_status.is_complete(),
                        HistoryKind::FolderAudit { audit } => audit.status.is_complete(),
                    },
                    HistoryFilter::Incomplete => match &i.kind {
                        HistoryKind::FileScan { scan_status, .. } => scan_status.can_resume(),
                        HistoryKind::FolderAudit { audit } => audit.status.can_resume(),
                    },
                    HistoryFilter::Failed => match &i.kind {
                        HistoryKind::FileScan { scan_status, .. } => scan_status.is_failed(),
                        HistoryKind::FolderAudit { audit } => {
                            audit.status.is_failed()
                                || audit.items.iter().any(|x| {
                                    matches!(
                                        x.status,
                                        BatchItemPersistedStatus::Failed | BatchItemPersistedStatus::AiFailed
                                    )
                                })
                        }
                    },
                };
                let match_search = search_low.is_empty()
                    || i.display_name.to_lowercase().contains(&search_low)
                    || i.scanners_label.to_lowercase().contains(&search_low);
                match_filter && match_search
            })
            .cloned()
            .collect();

        let busy = self.scan_control.is_some();

        ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
            if items.is_empty() {
                cyber_card(ui, tone::border(), |ui| {
                    ui.label(
                        RichText::new("No matching scan reports or folder audits found.")
                            .color(tone::muted()),
                    );
                });
                return;
            }
            for item in &items {
                match &item.kind {
                    HistoryKind::FolderAudit { audit } => {
                        let done_n = audit
                            .items
                            .iter()
                            .filter(|x| x.status == BatchItemPersistedStatus::Done)
                            .count();
                        let fail_n = audit
                            .items
                            .iter()
                            .filter(|x| {
                                matches!(
                                    x.status,
                                    BatchItemPersistedStatus::Failed | BatchItemPersistedStatus::AiFailed
                                )
                            })
                            .count();
                        let stop_n = audit
                            .items
                            .iter()
                            .filter(|x| {
                                matches!(
                                    x.status,
                                    BatchItemPersistedStatus::Cancelled
                                        | BatchItemPersistedStatus::Queued
                                        | BatchItemPersistedStatus::Scanning
                                )
                            })
                            .count();
                        let status_col = if audit.status.is_complete() {
                            tone::good()
                        } else if audit.status.is_failed() {
                            tone::danger()
                        } else {
                            tone::warn()
                        };
                        let mut open_action: Option<&str> = None;

                        cyber_card(ui, tone::purple(), |ui| {
                            ui.horizontal_wrapped(|ui| {
                                neon_badge(ui, "FOLDER AUDIT", tone::purple());
                                neon_badge(ui, audit.status.badge_label(), status_col);
                                ui.label(
                                    RichText::new(&item.display_name)
                                        .font(FontId::monospace(12.5))
                                        .color(styles::current(ui).text_strong)
                                        .strong(),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "{done_n}/{} done{}{}",
                                        audit.items.len(),
                                        if fail_n > 0 { format!(" · {fail_n} failed") } else { String::new() },
                                        if stop_n > 0 { format!(" · {stop_n} stopped") } else { String::new() },
                                    ))
                                    .font(FontId::monospace(10.8))
                                    .color(status_col),
                                );
                                ui.label(
                                    RichText::new(&item.generated_at)
                                        .font(FontId::monospace(10.2))
                                        .color(tone::muted()),
                                );

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if self.history_delete_button(
                                        ui,
                                        &item.dir,
                                        "Delete this folder audit record. The reports of its files are kept.",
                                    ) {
                                        open_action = Some("delete");
                                    }
                                    if ui.button("FOLDER").clicked() {
                                        let _ = open::that(&item.dir);
                                    }
                                    if ui
                                        .add_enabled(
                                            !busy,
                                            egui::Button::new(
                                                RichText::new("VIEW AUDIT").color(theme_col),
                                            ),
                                        )
                                        .clicked()
                                    {
                                        open_action = Some("view");
                                    }
                                    if fail_n > 0
                                        && ui
                                            .add_enabled(
                                                !busy,
                                                egui::Button::new(
                                                    RichText::new("↻ RETRY FAILED")
                                                        .color(tone::warn())
                                                        .strong(),
                                                ),
                                            )
                                            .clicked()
                                    {
                                        open_action = Some("retry_failed");
                                    }
                                    if stop_n > 0
                                        && ui
                                            .add_enabled(
                                                !busy,
                                                egui::Button::new(
                                                    RichText::new("▶ RESUME")
                                                        .color(tone::ink())
                                                        .strong(),
                                                )
                                                .fill(tone::info()),
                                            )
                                            .clicked()
                                    {
                                        open_action = Some("resume");
                                    }
                                });
                            });
                        });
                        if open_action == Some("delete") {
                            self.delete_history_entry(&item.dir);
                        } else if let Some(act) = open_action {
                            let auto = if act == "view" { None } else { Some(act) };
                            self.load_folder_audit_from_history(&item.dir, audit, auto);
                        }
                    }
                    HistoryKind::FileScan {
                        html_path,
                        verdict,
                        risk_score,
                        scan_status,
                        completed_scanners,
                        total_scanners,
                        failure_reason,
                        source_filepath,
                        ..
                    } => {
                        let col = if scan_status.is_complete() {
                            verdict_color_title(verdict).0
                        } else if scan_status.is_failed() {
                            tone::danger()
                        } else {
                            tone::warn()
                        };
                        let mut file_action: Option<&str> = None;

                        cyber_card(ui, col, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                if scan_status.is_complete() {
                                    neon_badge(ui, verdict_badge(verdict), col);
                                    ui.label(
                                        RichText::new(format!("{risk_score}/100"))
                                            .font(FontId::monospace(11.5))
                                            .color(col)
                                            .strong(),
                                    );
                                } else {
                                    neon_badge(ui, scan_status.badge_label(), col);
                                    if *total_scanners > 0 {
                                        ui.label(
                                            RichText::new(format!("{completed_scanners}/{total_scanners} scanners"))
                                                .font(FontId::monospace(10.5))
                                                .color(col)
                                                .strong(),
                                        );
                                    }
                                }
                                ui.label(
                                    RichText::new(&item.display_name)
                                        .font(FontId::monospace(12.5))
                                        .color(styles::current(ui).text_strong)
                                        .strong(),
                                );
                                let progress_shown = !scan_status.is_complete() && *total_scanners > 0;
                                if !item.scanners_label.is_empty() && !progress_shown {
                                    let count = item.scanners_label.split(" + ").count();
                                    let short = if count > 2 {
                                        format!("{count} scanners")
                                    } else {
                                        item.scanners_label.clone()
                                    };
                                    ui.label(
                                        RichText::new(short)
                                            .font(FontId::monospace(10.2))
                                            .color(theme_col),
                                    )
                                    .on_hover_text(&item.scanners_label);
                                }
                                ui.label(
                                    RichText::new(&item.generated_at)
                                        .font(FontId::monospace(10.2))
                                        .color(tone::muted()),
                                );

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if self.history_delete_button(
                                        ui,
                                        &item.dir,
                                        "Permanently delete this saved report. The scanned file is not touched.",
                                    ) {
                                        file_action = Some("delete");
                                    }
                                    if ui.button("FOLDER").clicked() {
                                        let _ = open::that(&item.dir);
                                    }
                                    if html_path.is_file() && ui.button("HTML").clicked() {
                                        let _ = open::that(html_path);
                                    }
                                    let view_lbl = if scan_status.is_complete() {
                                        "OPEN"
                                    } else {
                                        "VIEW"
                                    };
                                    if ui
                                        .button(RichText::new(view_lbl).color(theme_col))
                                        .clicked()
                                    {
                                        file_action = Some("view");
                                    }
                                    if *scan_status == ScanRecordStatus::AiFailed
                                        && ui
                                            .add_enabled(
                                                !busy,
                                                egui::Button::new(
                                                    RichText::new("↻ RETRY AI")
                                                        .color(tone::ink())
                                                        .strong(),
                                                )
                                                .fill(tone::good()),
                                            )
                                            .clicked()
                                    {
                                        file_action = Some("retry_ai");
                                    }
                                    if scan_status.is_failed()
                                        && source_filepath.as_ref().is_some_and(|p| p.is_file())
                                        && ui
                                            .add_enabled(
                                                !busy,
                                                egui::Button::new(
                                                    RichText::new("↻ RETRY")
                                                        .color(tone::warn())
                                                        .strong(),
                                                ),
                                            )
                                            .clicked()
                                    {
                                        file_action = Some("retry_full");
                                    }
                                    if scan_status.can_resume()
                                        && ui
                                            .add_enabled(
                                                !busy,
                                                egui::Button::new(
                                                    RichText::new("▶ RESUME")
                                                        .color(tone::ink())
                                                        .strong(),
                                                )
                                                .fill(tone::info()),
                                            )
                                            .clicked()
                                    {
                                        file_action = Some("resume");
                                    }
                                });
                            });
                            if let Some(ref reason) = failure_reason {
                                if !scan_status.is_complete() && !reason.trim().is_empty() {
                                    ui.label(
                                        RichText::new(format!(
                                            "↳ {}",
                                            reason.chars().take(160).collect::<String>()
                                        ))
                                        .font(FontId::monospace(10.0))
                                        .color(tone::warn()),
                                    )
                                    .on_hover_text(reason);
                                }
                            }
                        });

                        match file_action {
                            Some("delete") => self.delete_history_entry(&item.dir),
                            Some("view") => {
                                self.load_history_file_into_hud(&item.dir, html_path, &item.display_name);
                            }
                            Some("resume") => {
                                if let Some(scan) = self.load_history_file_into_hud(
                                    &item.dir,
                                    html_path,
                                    &item.display_name,
                                ) {
                                    self.resume_scan(&scan);
                                }
                            }
                            Some("retry_ai") => {
                                if self
                                    .load_history_file_into_hud(&item.dir, html_path, &item.display_name)
                                    .is_some()
                                {
                                    self.retry_ai_analysis();
                                }
                            }
                            Some("retry_full") => {
                                if let Some(fp) = source_filepath.clone() {
                                    self.retry_failed_scan(fp, Some(item.dir.clone()));
                                }
                            }
                            _ => {}
                        }
                    }
                }
                ui.add_space(6.0);
            }
        });
    }
}

pub(super) fn load_scan_history(reports_dir: &Path, previous: &[HistoryEntry]) -> Vec<HistoryEntry> {
    let known: HashMap<&Path, &HistoryEntry> =
        previous.iter().map(|e| (e.dir.as_path(), e)).collect();
    let stamp_of = |file: &Path| {
        let meta = fs::metadata(file).ok()?;
        Some((meta.modified().ok()?, meta.len()))
    };
    let readable_time = |iso: &str| iso.chars().take(19).collect::<String>().replace('T', "  ");
    let mut entries = Vec::new();
    let Ok(rd) = fs::read_dir(reports_dir) else {
        return entries;
    };
    for ent in rd.flatten() {
        let dir = ent.path();
        if !dir.is_dir() {
            continue;
        }
        let folder_name = ent.file_name().to_string_lossy().to_string();

        let batch_path = dir.join("batch_audit.json");
        let stamp = stamp_of(&batch_path).or_else(|| stamp_of(&dir.join("vt_full_report.json")));
        if let Some(entry) = known.get(dir.as_path()).filter(|e| stamp.is_some() && e.stamp == stamp) {
            entries.push((*entry).clone());
            continue;
        }

        // 1. Folder Audit record (batch_audit.json)
        if batch_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&batch_path) {
                if let Ok(mut audit) = serde_json::from_str::<SavedBatchAudit>(&raw) {
                    if audit.status == ScanRecordStatus::InProgress {
                        audit.status = ScanRecordStatus::Incomplete;
                    }
                    let generated_at: String = readable_time(&audit.updated_at);
                    let sort_key = if !audit.updated_at.is_empty() {
                        audit.updated_at.clone()
                    } else {
                        folder_name.clone()
                    };
                    entries.push(HistoryEntry {
                        folder_name,
                        dir,
                        display_name: audit.folder_name.clone(),
                        scanners_label: audit.scanners_label.clone(),
                        generated_at,
                        sort_key,
                        sha256: String::new(),
                        size_bytes: 0,
                        stamp,
                        kind: HistoryKind::FolderAudit { audit },
                    });
                }
            }
            continue;
        }

        // 2. File Scan record (vt_full_report.json — completed, cancelled, incomplete, AI failed, or failed)
        let json_path = dir.join("vt_full_report.json");
        let html_path = dir.join("report.html");
        if !json_path.is_file() {
            continue;
        }
        let mut file_name = folder_name.clone();
        let mut verdict = "UNKNOWN".to_string();
        let mut risk_score = 0u8;
        let mut sha256 = String::new();
        let mut size_bytes = 0u64;
        let mut scanners_label = String::new();
        let mut generated_at = String::new();
        let mut sort_key = folder_name.clone();
        let mut scan_status = ScanRecordStatus::Completed;
        let mut completed_scanners = 0usize;
        let mut total_scanners = 0usize;
        let mut failure_reason = None;
        let mut source_filepath = None;

        if let Ok(raw) = fs::read_to_string(&json_path) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(n) = v.pointer("/local_static/file_name").and_then(|x| x.as_str()) {
                    file_name = n.to_string();
                }
                if let Some(sha) = v.pointer("/local_static/sha256").and_then(|x| x.as_str()) {
                    sha256 = sha.to_string();
                }
                size_bytes = v.pointer("/local_static/size_bytes").and_then(|x| x.as_u64()).unwrap_or(0);
                if let Some(vd) = v.pointer("/ai_analysis/verdict").and_then(|x| x.as_str()) {
                    verdict = vd.to_string();
                }
                if let Some(rs) = v.pointer("/ai_analysis/risk_score").and_then(|x| x.as_u64()) {
                    risk_score = rs as u8;
                }
                if let Some(sp) = v
                    .get("scanner_providers")
                    .or_else(|| v.get("scanner_provider"))
                    .and_then(|x| x.as_str())
                {
                    scanners_label = sp.to_string();
                }
                if let Some(ga) = v.get("generated_at").and_then(|x| x.as_str()) {
                    generated_at = readable_time(ga);
                    sort_key = ga.to_string();
                }
                if let Some(st) = v
                    .get("scan_status")
                    .and_then(|x| serde_json::from_value::<ScanRecordStatus>(x.clone()).ok())
                {
                    scan_status = if st == ScanRecordStatus::InProgress {
                        ScanRecordStatus::Incomplete
                    } else {
                        st
                    };
                }
                if let Some(rs) = v
                    .get("resume_state")
                    .and_then(|x| serde_json::from_value::<ScanResumeState>(x.clone()).ok())
                {
                    failure_reason = rs.failure_reason.clone();
                    if !rs.filepath.is_empty() {
                        source_filepath = Some(PathBuf::from(&rs.filepath));
                    }
                    total_scanners = rs.planned_providers.len() + usize::from(rs.planned_local_enabled);
                    if rs.local_completed {
                        completed_scanners += 1;
                    }
                }
                if source_filepath.is_none() {
                    if let Some(fp) = v.pointer("/local_static/file_path").and_then(|x| x.as_str()) {
                        if !fp.is_empty() {
                            source_filepath = Some(PathBuf::from(fp));
                        }
                    }
                }
                if let Some(results) = v.pointer("/multi_scanner/results").and_then(|x| x.as_array()) {
                    if total_scanners == 0 {
                        total_scanners = results.len();
                    }
                    let done_cloud = results
                        .iter()
                        .filter(|r| {
                            r.get("intel").is_some_and(|i| !i.is_null())
                                || r.get("error").and_then(|e| e.as_str()) == Some("Skipped by user")
                        })
                        .count();
                    completed_scanners += done_cloud;
                }
            }
        }

        entries.push(HistoryEntry {
            folder_name,
            dir,
            display_name: file_name,
            scanners_label,
            generated_at,
            sort_key,
            sha256,
            size_bytes,
            stamp,
            kind: HistoryKind::FileScan {
                html_path,
                verdict,
                risk_score,
                scan_status,
                completed_scanners,
                total_scanners,
                failure_reason,
                source_filepath,
            },
        });
    }
    entries.sort_by(|a, b| b.sort_key.cmp(&a.sort_key).then_with(|| b.folder_name.cmp(&a.folder_name)));
    entries.truncate(MAX_HISTORY_ENTRIES);
    entries
}
