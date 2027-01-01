//! Everything that happens around a scan: quarantine, comparing with the original, watching the
//! Downloads folder, update notices and telling the user that a scan is done.

use super::*;
use crate::downloads::{DownloadWatcher, POLL_SECS};
use crate::quarantine::{self, QuarantinedFile};
use crate::rule_verdict::{self, RULES_MODEL_LABEL, RULES_PROVIDER_LABEL};
use crate::updates::{self, Updates};
use crate::win::{self, KnownFolder};

/// From this risk on, a download is worth interrupting the user.
const ALERT_RISK: u8 = 40;
/// Services asked about a new download. They only ever get its hash.
const DOWNLOAD_PROVIDERS: [ScannerProvider; 3] =
    [ScannerProvider::Virustotal, ScannerProvider::Malwarebazaar, ScannerProvider::Threatfox];

/// A message that stays on top of the window until it is used or closed.
pub(super) enum Notice {
    AppUpdate(String),
    RulesUpdate(String),
    Download(Arc<CompletedScan>),
}

impl CyberScannerApp {
    /// Called once when the window opens; not by tests, because it goes online.
    pub(super) fn start_background_features(&mut self) {
        let prefs = &self.cfg.preferences;
        let since = chrono::Utc::now().timestamp() - prefs.last_update_check;
        // A clock that was set back must not switch the check off.
        if prefs.check_updates && !(0..updates::CHECK_INTERVAL_SECS).contains(&since) {
            self.check_for_updates(false);
        }
        self.sync_download_watcher();
    }

    /// `by_hand` also reports that everything is up to date, or that the check failed.
    pub(super) fn check_for_updates(&mut self, by_hand: bool) {
        let rules_dir = self.paths.rules_dir.clone();
        let tx = self.tx.clone();
        self.rt.spawn(async move {
            let result = updates::check(&rules_dir).await.map_err(|e| format!("{e:#}"));
            let _ = tx.send(GuiEvent::UpdatesChecked { by_hand, result });
        });
    }

    pub(super) fn updates_checked(&mut self, by_hand: bool, result: Result<Updates, String>) {
        match result {
            Ok(found) => {
                self.cfg.preferences.last_update_check = chrono::Utc::now().timestamp();
                self.cfg_dirty = Some(Instant::now());
                self.notices.retain(|n| matches!(n, Notice::Download(_)));
                if by_hand && found == Updates::default() {
                    self.set_toast("CrackOrTrap and its rules are up to date", tone::good());
                }
                self.notices.extend(found.app.map(Notice::AppUpdate));
                self.notices.extend(found.rules.map(Notice::RulesUpdate));
            }
            Err(e) if by_hand => self.set_toast(format!("Could not check for updates: {e}"), tone::warn()),
            // Offline at start is normal.
            Err(_) => {}
        }
    }

    pub(super) fn ui_notices(&mut self, ctx: &egui::Context) {
        if self.notices.is_empty() {
            return;
        }
        let pal = styles::palette_for(&self.cfg.ui.accent_theme);
        let busy = self.scan_control.is_some();
        let (mut closed, mut opened) = (None, None);
        egui::TopBottomPanel::top("notices")
            .frame(Frame::new().fill(pal.card).inner_margin(Margin::symmetric(14, 7)))
            .show(ctx, |ui| {
                // Several bad downloads at once must not push the page out of the window.
                ScrollArea::vertical().max_height(120.0).show(ui, |ui| {
                    for (i, notice) in self.notices.iter().enumerate() {
                        let (text, color, link, button) = match notice {
                            Notice::AppUpdate(tag) => (
                                format!("CrackOrTrap {tag} is available."),
                                pal.info,
                                Some(updates::APP_RELEASE_PAGE),
                                "SEE WHAT'S NEW",
                            ),
                            Notice::RulesUpdate(date) => (
                                format!("Newer YARA-Forge rules are available ({date})."),
                                pal.info,
                                Some(updates::RULES_RELEASE_PAGE),
                                "DOWNLOAD PAGE",
                            ),
                            Notice::Download(scan) => (
                                format!(
                                    "New download '{}': {} ({}/100). Do not open it yet.",
                                    scan.local.file_name,
                                    verdict_color_title(&scan.analysis.verdict).1,
                                    scan.analysis.risk_score
                                ),
                                if scan.analysis.risk_score >= 70 { pal.danger } else { pal.warn },
                                None,
                                "OPEN RESULT",
                            ),
                        };
                        ui.horizontal(|ui| {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.small_button("✖").on_hover_text("Close").clicked() {
                                    closed = Some(i);
                                }
                                if ui.add_enabled(link.is_some() || !busy, egui::Button::new(button)).clicked() {
                                    match link {
                                        Some(url) => {
                                            let _ = open::that(url);
                                        }
                                        None => opened = Some(i),
                                    }
                                }
                                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                    ui.add(egui::Label::new(RichText::new(&text).color(color)).truncate())
                                        .on_hover_text(&text);
                                });
                            });
                        });
                    }
                });
            });
        if let Some(i) = opened {
            if let Notice::Download(scan) = self.notices.remove(i) {
                self.last_error = None;
                self.batch_active_idx = None;
                self.set_current_view(Some(scan));
                self.page = SidebarPage::Dashboard;
                self.result_tab = ResultTab::Summary;
            }
        } else if let Some(i) = closed {
            self.notices.remove(i);
        }
    }

    /// Remember to tell the user. Done in `deliver_attention`, which knows whether the window is in front.
    pub(super) fn notify_user(&mut self, warning: bool) {
        if self.cfg.preferences.notify_when_done {
            self.attention = Some(warning || self.attention == Some(true));
        }
    }

    pub(super) fn deliver_attention(&mut self, ctx: &egui::Context) {
        let Some(warning) = self.attention.take() else { return };
        if !ctx.input(|i| i.focused) {
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(if warning {
                egui::UserAttentionType::Critical
            } else {
                egui::UserAttentionType::Informational
            }));
            win::play_sound(warning);
        }
    }

    /// Start or stop the watcher so that it matches the setting.
    pub(super) fn sync_download_watcher(&mut self) {
        if !self.cfg.preferences.watch_downloads {
            if let Some(task) = self.download_watcher.take() {
                task.abort();
            }
            return;
        }
        if self.download_watcher.is_some() {
            return;
        }
        let Some(dir) = win::known_folder(KnownFolder::Downloads) else {
            self.cfg.preferences.watch_downloads = false;
            self.set_toast("The Downloads folder was not found, so it cannot be watched.", tone::warn());
            return;
        };
        let tx = self.tx.clone();
        let task = self.rt.spawn(async move {
            let mut watcher = DownloadWatcher::new(dir);
            loop {
                tokio::time::sleep(Duration::from_secs(POLL_SECS)).await;
                for path in watcher.poll() {
                    if tx.send(GuiEvent::DownloadFound(path)).is_err() {
                        return;
                    }
                }
            }
        });
        self.download_watcher = Some(task.abort_handle());
    }

    /// Check a new download in the background: hash lookups, the local engine and the fixed rules.
    /// Nothing is uploaded and no AI is used, whatever the scan settings say.
    pub(super) fn check_download(&mut self, path: PathBuf) {
        if !self.cfg.preferences.watch_downloads {
            return;
        }
        let providers: Vec<ScannerProvider> =
            DOWNLOAD_PROVIDERS.into_iter().filter(|p| self.scanner_is_ready(*p)).collect();
        let cfg = self.cfg.clone();
        let (rules_dir, reports_dir) = (self.paths.rules_dir.clone(), self.paths.reports_dir.clone());
        let tx = self.tx.clone();
        let turn = self.download_turn.clone();
        self.rt.spawn(async move {
            // One at a time: several downloads at once must not slow the PC down or hit API limits.
            let _turn = turn.lock().await;
            let name = path.file_name().unwrap_or_default().to_string_lossy().to_string();
            let result = quick_check(&cfg, path, providers, rules_dir, &reports_dir).await;
            let _ = tx.send(GuiEvent::DownloadChecked(result.map(Arc::new).map_err(|e| format!("{name}: {e:#}"))));
        });
    }

    pub(super) fn download_checked(&mut self, result: Result<Arc<CompletedScan>, String>) {
        match result {
            Ok(scan) => {
                self.refresh_history();
                if scan.analysis.risk_score >= ALERT_RISK {
                    self.notify_user(true);
                    self.notices.push(Notice::Download(scan));
                } else if scan.analysis.verdict == "INCONCLUSIVE" {
                    self.set_toast(format!("New download '{}': unknown file, not judged", scan.local.file_name), tone::info());
                } else {
                    self.set_toast(format!("New download '{}': no warning signs", scan.local.file_name), tone::good());
                }
            }
            Err(e) => self.set_toast(format!("Could not check the new download {e}"), tone::warn()),
        }
    }

    pub(super) fn choose_original_and_compare(&mut self, file: PathBuf, sha256: String) {
        let Some(original) = rfd::FileDialog::new()
            .set_title("Choose the original, unmodified file")
            .pick_file()
        else {
            return;
        };
        if original == file {
            self.set_toast("That is the scanned file itself. Choose the original one.", tone::warn());
            return;
        }
        self.comparing = true;
        self.set_toast("Comparing with the original (nothing is executed)...", tone::info());
        let rules_dir = self.paths.rules_dir.clone();
        let tx = self.tx.clone();
        self.rt.spawn_blocking(move || {
            let result = crate::static_analyzer::compare_with_original(&file, &original, &rules_dir);
            let _ = tx.send(GuiEvent::Compared(sha256, result.map(Box::new).map_err(|e| format!("{e:#}"))));
        });
    }

    pub(super) fn compared(&mut self, sha256: &str, result: Result<Box<FileComparison>, String>) {
        self.comparing = false;
        match result {
            Ok(comparison) => {
                // The user may have opened another result while this was running.
                let Some(cur) = self.current.as_mut().filter(|c| c.local.sha256 == sha256) else {
                    self.set_toast("The comparison finished, but another result is open now.", tone::warn());
                    return;
                };
                Arc::make_mut(cur).local.comparison = Some(*comparison);
                self.save_current_report();
                self.result_tab = ResultTab::Summary;
                self.set_toast("Comparison added to the result", tone::good());
            }
            Err(e) => self.set_toast(format!("Comparison failed: {e}"), tone::danger()),
        }
    }

    pub(super) fn refresh_quarantine(&mut self) {
        self.quarantine_items = quarantine::list(&self.paths.quarantine_dir());
    }

    /// Run a quarantine action in the background; large files take a while to copy.
    fn quarantine_task(&mut self, job: impl FnOnce(&Path) -> anyhow::Result<(String, Option<PathBuf>)> + Send + 'static) {
        self.quarantine_busy = true;
        let root = self.paths.quarantine_dir();
        let tx = self.tx.clone();
        self.rt.spawn_blocking(move || {
            let _ = tx.send(GuiEvent::QuarantineDone(job(&root).map_err(|e| format!("{e:#}"))));
        });
    }

    pub(super) fn quarantine_file(&mut self, file: PathBuf, sha256: String, verdict: String) {
        self.quarantine_task(move |root| {
            let entry = quarantine::add(root, &file, &sha256, &verdict)?;
            Ok((format!("'{}' is in quarantine. Undo it on the History page.", entry.file_name()), Some(file)))
        });
    }

    /// `removed` is the file that is no longer at its place.
    pub(super) fn quarantine_done(&mut self, result: Result<(String, Option<PathBuf>), String>) {
        self.quarantine_busy = false;
        self.refresh_quarantine();
        match result {
            Ok((message, removed)) => {
                if let Some(cur) = self.current.as_mut().filter(|c| removed.is_some() && c.filepath == removed) {
                    Arc::make_mut(cur).filepath = None;
                }
                self.set_toast(message, tone::good());
            }
            Err(e) => self.set_toast(format!("Quarantine: {e}"), tone::danger()),
        }
    }

    /// Button that acts on the second click. `id` names the action and its file.
    pub(super) fn confirm_button(&mut self, ui: &mut egui::Ui, id: String, label: &str, confirm: &str, hover: &str) -> bool {
        let armed = self.confirm_action.as_deref() == Some(id.as_str());
        let (text, color) = if armed { (confirm, tone::danger()) } else { (label, tone::warn()) };
        let clicked = ui
            .add_enabled(
                !self.quarantine_busy && self.scan_control.is_none(),
                egui::Button::new(RichText::new(text).font(FontId::monospace(11.0)).color(color)),
            )
            .on_hover_text(hover)
            .clicked();
        if clicked {
            self.confirm_action = (!armed).then_some(id);
        }
        clicked && armed
    }

    /// Quarantine and comparison buttons of a result whose file is still there.
    pub(super) fn ui_file_actions(&mut self, ui: &mut egui::Ui, cur: &CompletedScan, file: &Path) {
        if cur.local.sha256.is_empty() {
            return;
        }
        if cur.local.pe_analysis.is_some()
            && ui
                .add_enabled(
                    !self.comparing && self.scan_control.is_none(),
                    egui::Button::new(RichText::new("≡ COMPARE WITH ORIGINAL").font(FontId::monospace(11.0))),
                )
                .on_hover_text(
                    "Choose the clean original (for example the unpatched game file) and see exactly what was changed.\n\
                     Both files are only read.",
                )
                .clicked()
        {
            self.choose_original_and_compare(file.to_path_buf(), cur.local.sha256.clone());
        }
        if self.confirm_button(
            ui,
            format!("quarantine {}", file.display()),
            "▼ QUARANTINE FILE",
            "CLICK AGAIN TO QUARANTINE",
            "Move the file out of its folder into a scrambled copy that cannot run.\n\
             You can restore it or delete it for good on the History page.",
        ) {
            self.quarantine_file(file.to_path_buf(), cur.local.sha256.clone(), cur.analysis.verdict.clone());
        }
    }

    /// What is in quarantine, shown above the history. Takes no room when it is empty.
    pub(super) fn ui_quarantine(&mut self, ui: &mut egui::Ui) {
        if self.quarantine_items.is_empty() {
            return;
        }
        let items: Vec<QuarantinedFile> = self.quarantine_items.clone();
        cyber_card(ui, tone::warn(), |ui| {
            egui::CollapsingHeader::new(
                RichText::new(format!("QUARANTINE ({})", items.len())).color(tone::warn()).strong(),
            )
            .id_salt("quarantine_list")
            .show(ui, |ui| {
                ScrollArea::vertical().id_salt("quarantine_scroll").max_height(220.0).show(ui, |ui| {
                    for entry in &items {
                        ui.horizontal_wrapped(|ui| {
                            let (color, title) = verdict_color_title(&entry.verdict);
                            neon_badge(ui, title, color);
                            ui.label(RichText::new(entry.file_name()).color(styles::current(ui).text_strong))
                                .on_hover_text(format!("{}\nSHA-256: {}", entry.original_path.display(), entry.sha256));
                            ui.label(
                                RichText::new(format!(
                                    "{}  •  {}",
                                    format_size(entry.size_bytes),
                                    entry.quarantined_at.chars().take(16).collect::<String>().replace('T', "  ")
                                ))
                                .size(11.0)
                                .color(tone::muted()),
                            );
                            if self.confirm_button(
                                ui,
                                format!("restore {}", entry.id),
                                "RESTORE",
                                "CLICK AGAIN TO RESTORE",
                                "Put the file back where it was.",
                            ) {
                                let entry = entry.clone();
                                self.quarantine_task(move |root| {
                                    quarantine::restore(root, &entry)?;
                                    Ok((format!("'{}' is back in its folder", entry.file_name()), None))
                                });
                            }
                            if self.confirm_button(
                                ui,
                                format!("delete {}", entry.id),
                                "DELETE FOREVER",
                                "CLICK AGAIN TO DELETE",
                                "Delete the quarantined file. This cannot be undone.",
                            ) {
                                let entry = entry.clone();
                                self.quarantine_task(move |root| {
                                    quarantine::delete(root, &entry)?;
                                    Ok((format!("'{}' was deleted", entry.file_name()), None))
                                });
                            }
                        });
                    }
                });
            });
        });
        ui.add_space(8.0);
    }
}

async fn quick_check(
    cfg: &AppConfig,
    path: PathBuf,
    providers: Vec<ScannerProvider>,
    rules_dir: PathBuf,
    reports_dir: &Path,
) -> anyhow::Result<CompletedScan> {
    let started = Instant::now();
    let file = path.clone();
    let (local, local_completed) = tokio::task::spawn_blocking(move || {
        run_local_static_analysis_controlled(&file, &rules_dir, true, || Ok(true))
    })
    .await??;
    let local_elapsed_ms = started.elapsed().as_millis() as u64;
    let bundle = collect_selected_scan_intelligence(
        cfg,
        providers.clone(),
        &path,
        &local.sha256,
        local.size_bytes,
        false,
        false,
        false,
        Arc::new(|_| {}),
        None,
        None,
    )
    .await?;
    let analysis = rule_verdict::assess(&local, &bundle).into_analysis(
        &local,
        &bundle,
        "Automatic check of a new download: hash lookups and local analysis only, no upload and no AI.",
    );
    let resume = ScanResumeState {
        filepath: path.display().to_string(),
        planned_providers: providers,
        planned_local_enabled: true,
        local_completed,
        allow_upload: false,
        ai_completed: true,
        ..Default::default()
    };
    let saved = save_reports_with_status(
        None,
        reports_dir,
        &local,
        &bundle,
        &analysis,
        RULES_PROVIDER_LABEL,
        RULES_MODEL_LABEL,
        false,
        ScanRecordStatus::Completed,
        Some(&resume),
    )?;
    Ok(CompletedScan {
        filepath: Some(path),
        compact_telemetry: build_compact_telemetry(&local, &bundle),
        local,
        local_enabled: true,
        local_elapsed_ms,
        bundle,
        analysis,
        ai_provider: RULES_PROVIDER_LABEL.into(),
        model_used: RULES_MODEL_LABEL.into(),
        report_dir: saved.dir,
        html_path: saved.html,
        scan_status: ScanRecordStatus::Completed,
        resume_state: Some(resume),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::prompts::tests::{saved_scan, shown_text, test_app, wait_until};

    #[test]
    fn a_quarantined_file_leaves_its_folder_and_can_come_back() {
        let (mut app, root) = test_app("quarantine");
        let file = root.join("bad.exe");
        fs::write(&file, b"MZ bad").unwrap();
        let scan = saved_scan(&app, &file, 95);
        app.current = Some(Arc::new(scan.clone()));
        app.quarantine_file(file.clone(), scan.local.sha256.clone(), scan.analysis.verdict.clone());
        wait_until(&mut app, |app| !app.quarantine_busy);
        assert!(!file.exists());
        assert_eq!(app.quarantine_items.len(), 1);
        assert_eq!(app.current.as_ref().unwrap().filepath, None);

        let text = shown_text(&mut app, |app, ctx| {
            egui::CentralPanel::default().show(ctx, |ui| app.ui_quarantine(ui));
        });
        assert!(text.contains("QUARANTINE (1)"), "{text}");

        let entry = app.quarantine_items[0].clone();
        app.quarantine_task(move |q| quarantine::restore(q, &entry).map(|()| (String::new(), None)));
        wait_until(&mut app, |app| !app.quarantine_busy);
        assert!(file.exists() && app.quarantine_items.is_empty());
        drop(app);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn closing_does_not_wait_for_a_stuck_thread_but_finishes_a_quarantine_job() {
        let (mut app, root) = test_app("closing");
        app.rt.spawn_blocking(|| std::thread::sleep(Duration::from_secs(20)));
        std::thread::sleep(Duration::from_millis(50));
        let started = Instant::now();
        drop(app);
        assert!(started.elapsed() < Duration::from_secs(8));

        app = test_app("closing").0;
        let marker = root.join("done");
        let path = marker.clone();
        app.quarantine_task(move |_| {
            std::thread::sleep(Duration::from_secs(4));
            fs::write(path, "x")?;
            Ok((String::new(), None))
        });
        drop(app);
        assert!(marker.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_bad_download_raises_an_alert_and_leaves_the_open_result_alone() {
        let (mut app, root) = test_app("download");
        let file = root.join("game.exe");
        fs::write(&file, b"MZ game").unwrap();
        let open = Arc::new(saved_scan(&app, &file, 5));
        app.current = Some(open.clone());

        app.download_checked(Ok(open.clone()));
        assert!(app.notices.is_empty() && app.attention.is_none());
        app.download_checked(Ok(Arc::new(saved_scan(&app, &file, 90))));
        assert_eq!(app.attention, Some(true));
        assert!(Arc::ptr_eq(app.current.as_ref().unwrap(), &open));
        let text = shown_text(&mut app, |app, ctx| app.ui_notices(ctx));
        assert!(text.contains("game.exe") && text.contains("90/100"), "{text}");
        drop(app);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_download_is_judged_without_keys_uploads_or_ai() {
        let (app, root) = test_app("quick_check");
        let file = root.join("tool.exe");
        fs::write(&file, b"MZ tool").unwrap();
        let check = quick_check(&app.cfg, file, vec![], root.join("rules"), &app.paths.reports_dir);
        let scan = app.rt.block_on(check).unwrap();
        assert_eq!((scan.analysis.verdict.as_str(), scan.ai_provider.as_str()), ("INCONCLUSIVE", RULES_PROVIDER_LABEL));
        assert!(!scan.resume_state.unwrap().allow_upload);
        assert!(CyberScannerApp::load_file_report_from_dir(&scan.report_dir).is_some(), "not in the history");
        drop(app);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn updates_are_shown_and_remembered() {
        let (mut app, root) = test_app("updates");
        let found = Updates { app: Some("v9.0.0".into()), rules: None };
        app.updates_checked(false, Ok(found));
        assert!(app.cfg.preferences.last_update_check > 0);
        assert!(shown_text(&mut app, |app, ctx| app.ui_notices(ctx)).contains("CrackOrTrap v9.0.0 is available"));
        app.updates_checked(false, Ok(Updates::default()));
        assert!(app.notices.is_empty() && app.toast.is_none());
        app.updates_checked(false, Err("offline".into()));
        assert!(app.toast.is_none(), "being offline at start is normal");
        drop(app);
        fs::remove_dir_all(root).unwrap();
    }
}
