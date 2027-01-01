//! Applies results from background tasks to the window state.

use super::*;

impl CyberScannerApp {
    pub(super) fn push_log(&mut self, msg: String) {
        let ts = Local::now().format("%H:%M:%S");
        self.live_logs.push(format!("[{ts}] {msg}"));
        if self.live_logs.len() > 100 {
            self.live_logs.remove(0);
        }
    }

    /// While an audit runs, its status line names the files being scanned right now.
    pub(super) fn refresh_running_batch_status(&mut self) {
        let running: Vec<&str> = self
            .batch_items
            .iter()
            .filter(|i| matches!(i.status, BatchItemStatus::Scanning(_)))
            .map(|i| i.rel_label.as_str())
            .collect();
        if !running.is_empty() {
            self.batch_status = format!("Scanning {}", running.join(", "));
        }
    }

    pub(super) fn drain_events(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                GuiEvent::Phase(p, msg) => {
                    if p != self.scan_phase || msg != self.scan_status {
                        self.scan_phase = p;
                        self.scan_status = msg.clone();
                        self.push_log(format!("PHASE {p}/3 :: {msg}"));
                    }
                }
                GuiEvent::Log(m) => self.push_log(m),
                GuiEvent::LiveLocalDone(local, enabled, elapsed_ms) => {
                    self.live_local = Some((*local, enabled, elapsed_ms));
                    if enabled && !self.live_finish_order.contains(&ScanTarget::LocalStatic) {
                        self.live_finish_order.push(ScanTarget::LocalStatic);
                    }
                }
                GuiEvent::LiveScannerDone(run) => {
                    let run = *run;
                    let target = ScanTarget::Provider(run.provider);
                    let skipped = run.was_skipped();
                    if let Some(slot) = self.live_results.iter_mut().find(|r| r.provider == run.provider) {
                        *slot = run;
                    } else {
                        self.live_results.push(run);
                    }
                    if !skipped && !self.live_finish_order.contains(&target) {
                        self.live_finish_order.push(target);
                    }
                }
                GuiEvent::LiveScannerAiDone(view, target, summary) => {
                    if view != self.view_seq {
                        continue;
                    }
                    self.ai_summarizing_targets.remove(&target);
                    if self.scanning {
                        // Merged into the report when this scan finishes.
                        self.live_scanner_ai.insert(target, *summary);
                    } else if let Some(cur) = self.current.as_mut() {
                        let one = HashMap::from([(target, *summary)]);
                        merge_live_scanner_summaries(&mut Arc::make_mut(cur).analysis, &one);
                        self.save_current_report();
                    }
                    self.set_toast(format!("AI Summary ready for {}", target.label()), tone::good());
                }
                GuiEvent::ScannerAiFailed(view, target, err) => {
                    if view != self.view_seq {
                        continue;
                    }
                    self.ai_summarizing_targets.remove(&target);
                    self.push_log(format!("AI ERROR ({}) :: {err}", target.label()));
                    self.set_toast(format!("AI Summary failed for {}: {err}", target.label()), tone::warn());
                }
                GuiEvent::ScanDone(mut done) => {
                    if let Some(started) = self.scan_started_at {
                        self.last_scan_elapsed_secs = started.elapsed().as_secs();
                    }
                    let live_summaries = std::mem::take(&mut self.live_scanner_ai);
                    if !live_summaries.is_empty() {
                        merge_live_scanner_summaries(&mut Arc::make_mut(&mut done).analysis, &live_summaries);
                    }
                    self.scanning = false;
                    self.ai_retrying = false;
                    self.scan_control = None;
                    self.scan_phase = 3;
                    self.live_local = None;
                    self.live_results.clear();
                    self.live_scanner_ai.clear();
                    self.live_finish_order.clear();
                    self.live_inspect = None;
                    self.last_error = None;
                    self.last_failed_target = None;
                    self.last_failed_report_dir = None;
                    self.sync_batch_item(&done);
                    self.notify_user(done.analysis.risk_score >= 40);
                    self.current = Some(done);
                    if !live_summaries.is_empty() {
                        self.save_current_report();
                    }
                    self.result_tab = ResultTab::Summary;
                    self.refresh_history();
                    self.set_toast("Scan complete — summary ready", tone::good());
                }
                GuiEvent::ScanPartialSaved(partial, banner_err) => {
                    if let Some(started) = self.scan_started_at {
                        self.last_scan_elapsed_secs = started.elapsed().as_secs();
                    }
                    let status = partial.scan_status;
                    self.scanning = false;
                    self.ai_retrying = false;
                    self.scan_control = None;
                    self.live_local = None;
                    self.live_results.clear();
                    self.live_finish_order.clear();
                    self.live_scanner_ai.clear();
                    self.ai_summarizing_targets.clear();
                    self.live_inspect = None;
                    self.last_failed_target = partial.filepath.clone();
                    self.last_failed_report_dir = Some(partial.report_dir.clone());
                    self.last_error = banner_err.clone();
                    self.sync_batch_item(&partial);
                    let stopped_msg = partial
                        .resume_state
                        .as_ref()
                        .and_then(|r| r.failure_reason.clone())
                        .unwrap_or_else(|| "Scan stopped — partial results were saved.".into());
                    self.current = Some(partial);
                    self.result_tab = if status == ScanRecordStatus::Cancelled {
                        ResultTab::ScanStatus
                    } else {
                        ResultTab::Summary
                    };
                    self.refresh_history();
                    if let Some(ref err) = banner_err {
                        self.notify_user(true);
                        self.push_log(format!("ERROR :: {err}"));
                        self.set_toast(
                            "SCAN SAVED WITH ERROR — VIEW RESULTS OR CLICK RETRY",
                            tone::danger(),
                        );
                    } else {
                        self.set_toast(stopped_msg, tone::warn());
                    }
                }
                GuiEvent::ScanFailed(err, target_fp, report_dir) => {
                    self.scanning = false;
                    self.ai_retrying = false;
                    self.scan_control = None;
                    self.live_local = None;
                    self.live_results.clear();
                    self.live_finish_order.clear();
                    self.live_scanner_ai.clear();
                    self.ai_summarizing_targets.clear();
                    self.live_inspect = None;
                    self.last_error = Some(err.clone());
                    self.last_failed_target = target_fp;
                    self.last_failed_report_dir = report_dir;
                    self.refresh_history();
                    self.notify_user(true);
                    self.push_log(format!("ERROR :: {err}"));
                    self.set_toast("SCAN FAILED — CLICK RETRY OR CHECK API CONFIG", tone::danger());
                }
                GuiEvent::ScanStopped(message) => {
                    self.scanning = false;
                    self.ai_retrying = false;
                    self.single_scanning = None;
                    self.scan_control = None;
                    self.live_local = None;
                    self.live_results.clear();
                    self.live_finish_order.clear();
                    self.live_scanner_ai.clear();
                    self.ai_summarizing_targets.clear();
                    self.live_inspect = None;
                    self.set_toast(message, tone::warn());
                }
                GuiEvent::AiRetryDone(updated) => {
                    self.ai_retrying = false;
                    self.scan_control = None;
                    self.last_error = None;
                    self.sync_batch_item(&updated);
                    self.current = Some(updated);
                    self.refresh_history();
                    self.result_tab = ResultTab::Summary;
                    self.set_toast("AI analysis complete — Summary updated!", tone::good());
                }
                GuiEvent::AiRetryFailed(err) => {
                    self.ai_retrying = false;
                    self.scan_control = None;
                    self.last_error = Some(err.clone());
                    if let Some(cur) = self.current.as_mut().filter(|c| !c.scan_status.is_complete()) {
                        let cur = Arc::make_mut(cur);
                        cur.scan_status = ScanRecordStatus::AiFailed;
                        if let Some(ref mut rs) = cur.resume_state {
                            rs.failure_reason = Some(err);
                        }
                    }
                    self.refresh_history();
                    self.set_toast("AI retry failed — check the error or add a backup AI API", tone::danger());
                }
                GuiEvent::AiModelsLoaded(idx, mode, res) => {
                    self.sync_ai_ui_vecs();
                    if let Some(st) = self.ai_model_states.get_mut(idx) {
                        st.loading = false;
                        match res {
                            Ok(models) => {
                                let count = models.len();
                                st.models = models.clone();
                                st.loaded_mode = Some(mode);
                                st.error = None;
                                if let Some(prof) = self.cfg.ai.profiles.get_mut(idx) {
                                    match mode {
                                        ModelListMode::FreeOnly => {
                                            prof.cached_free_models = models;
                                            if prof.free_only
                                                && !prof.model.trim().is_empty()
                                                && !is_model_allowed_in_free_mode(prof, &prof.model)
                                            {
                                                prof.model.clear();
                                            }
                                        }
                                        ModelListMode::AvailableOnly => {
                                            prof.cached_available_models = models;
                                        }
                                    }
                                    self.cfg.ai.sync_legacy_from_profiles();
                                    self.cfg_dirty = Some(Instant::now());
                                }
                                let mode_lbl = match mode {
                                    ModelListMode::AvailableOnly => "available",
                                    ModelListMode::FreeOnly => "free ($0)",
                                };
                                self.set_toast(
                                    format!(
                                        "Loaded {count} {mode_lbl} models for AI API #{}",
                                        idx + 1
                                    ),
                                    tone::good(),
                                );
                            }
                            Err(e) => {
                                st.error = Some(e.clone());
                                self.set_toast(format!("Failed loading models: {e}"), tone::danger());
                            }
                        }
                    }
                }
                GuiEvent::AiApiTested(idx, res) => {
                    self.sync_ai_ui_vecs();
                    let label = self
                        .cfg
                        .ai
                        .profiles
                        .get(idx)
                        .map(|p| p.display_label(idx))
                        .unwrap_or_else(|| format!("AI API #{}", idx + 1));
                    if let Some(st) = self.ai_test_states.get_mut(idx) {
                        st.testing = false;
                        st.ok = Some(res.ok);
                        st.elapsed_ms = res.elapsed_ms;
                        st.message = res.message.clone();
                    }
                    if res.ok {
                        self.set_toast(
                            format!("✔ {label} OK ({}ms) — {}", res.elapsed_ms, res.model_tested),
                            tone::good(),
                        );
                    } else {
                        self.set_toast(format!("✖ {label} test failed: {}", res.message), tone::danger());
                    }
                }
                GuiEvent::ScannerApiTested(idx, res) => {
                    if let Some(st) = self.scanner_test_states.get_mut(idx) {
                        st.testing = false;
                        st.ok = Some(res.ok);
                        st.elapsed_ms = res.elapsed_ms;
                        st.message = res.message.clone();
                    }
                    let label = ScannerProvider::ALL
                        .get(idx)
                        .map(|p| p.short_label())
                        .unwrap_or("Scanner");
                    if res.ok {
                        self.set_toast(
                            format!("✔ {label} OK ({}ms) — {}", res.elapsed_ms, res.message),
                            tone::good(),
                        );
                    } else {
                        self.set_toast(format!("✖ {label} test failed: {}", res.message), tone::danger());
                    }
                }
                GuiEvent::SingleStatus(msg) => {
                    if let Some((idx, _, started_at)) = self.single_scanning {
                        self.single_scanning = Some((idx, msg, started_at));
                    }
                }
                GuiEvent::SingleScanDone(label, updated, ai_error) => {
                    self.single_scanning = None;
                    self.scan_control = None;
                    self.sync_batch_item(&updated);
                    self.notify_user(updated.analysis.risk_score >= 40);
                    self.current = Some(updated);
                    self.refresh_history();
                    match ai_error {
                        None => self.set_toast(format!("{label} scan complete & Summary updated!"), tone::good()),
                        Some(e) => self.set_toast(
                            format!("{label} scan saved, but the AI summary was not refreshed: {e}"),
                            tone::warn(),
                        ),
                    }
                }
                GuiEvent::SingleScanFailed(err) => {
                    self.single_scanning = None;
                    self.scan_control = None;
                    self.set_toast(format!("Single scanner error: {err}"), tone::danger());
                }
                GuiEvent::BatchItemStarted(idx) => {
                    if let Some(item) = self.batch_items.get_mut(idx) {
                        item.status = BatchItemStatus::Scanning(String::new());
                    }
                    self.refresh_running_batch_status();
                }
                GuiEvent::BatchItemProgress(idx, msg) => {
                    if let Some(BatchItemStatus::Scanning(progress)) =
                        self.batch_items.get_mut(idx).map(|item| &mut item.status)
                    {
                        *progress = msg;
                    }
                }
                GuiEvent::BatchItemDone(idx, done) => {
                    if let Some(item) = self.batch_items.get_mut(idx) {
                        item.status = BatchItemStatus::Done(done.clone());
                    }
                    self.refresh_running_batch_status();
                    if self.current.is_none() || self.batch_active_idx == Some(idx) {
                        self.set_current_view(Some(done));
                        self.batch_active_idx = Some(idx);
                        self.result_tab = ResultTab::Summary;
                    }
                    self.persist_current_batch_audit();
                    self.refresh_history();
                }
                GuiEvent::BatchItemAiFailed(idx, partial, err) => {
                    if let Some(item) = self.batch_items.get_mut(idx) {
                        item.status = BatchItemStatus::AiFailed(partial.clone(), err);
                    }
                    self.refresh_running_batch_status();
                    if self.current.is_none() || self.batch_active_idx == Some(idx) {
                        self.set_current_view(Some(partial));
                        self.batch_active_idx = Some(idx);
                    }
                    self.persist_current_batch_audit();
                    self.refresh_history();
                }
                GuiEvent::BatchItemFailed(idx, err, report_dir) => {
                    if let Some(item) = self.batch_items.get_mut(idx) {
                        item.status = BatchItemStatus::Failed(err, report_dir);
                    }
                    self.refresh_running_batch_status();
                    self.persist_current_batch_audit();
                    self.refresh_history();
                }
                GuiEvent::BatchItemSkipped(idx) => {
                    if let Some(item) = self.batch_items.get_mut(idx) {
                        item.status = BatchItemStatus::Skipped;
                    }
                    self.refresh_running_batch_status();
                    self.persist_current_batch_audit();
                }
                GuiEvent::BatchAllDone => {
                    self.batch_running = false;
                    let cancelled = self.scan_control.take().is_some_and(|control| {
                        control.state() == ScanState::Cancelled
                    });
                    if cancelled {
                        for item in &mut self.batch_items {
                            if matches!(item.status, BatchItemStatus::Queued | BatchItemStatus::Scanning(_)) {
                                item.status = BatchItemStatus::Cancelled;
                            }
                        }
                    }
                    let done_n = self
                        .batch_items
                        .iter()
                        .filter(|i| matches!(i.status, BatchItemStatus::Done(_)))
                        .count();
                    let failed_n = self
                        .batch_items
                        .iter()
                        .filter(|i| matches!(i.status, BatchItemStatus::Failed(_, _) | BatchItemStatus::AiFailed(_, _)))
                        .count();
                    if !cancelled {
                        let risky = self.batch_items.iter().any(
                            |i| matches!(&i.status, BatchItemStatus::Done(s) if s.analysis.risk_score >= 40),
                        );
                        self.notify_user(risky || failed_n > 0);
                    }
                    let outcome = if cancelled {
                        "cancelled — click Resume Audit to continue"
                    } else if failed_n > 0 {
                        "finished with errors — click Retry Failed"
                    } else {
                        "complete"
                    };
                    self.batch_status = format!(
                        "Folder audit {outcome} ({done_n}/{} done{})",
                        self.batch_items.len(),
                        if failed_n > 0 { format!(", {failed_n} failed") } else { String::new() }
                    );
                    self.persist_current_batch_audit();
                    self.refresh_history();
                    self.set_toast(
                        self.batch_status.clone(),
                        if cancelled || failed_n > 0 { tone::warn() } else { tone::good() },
                    );
                }
                GuiEvent::ChatProgress { view, status } => {
                    if view == self.view_seq && self.chat_waiting {
                        self.chat_status = status;
                    }
                }
                GuiEvent::ChatReply { view, question, answer, engine } => {
                    if view != self.view_seq {
                        continue;
                    }
                    self.chat_waiting = false;
                    self.chat_last_error = None;
                    self.chat_failed_question = None;
                    self.chat_pending_question = None;
                    self.chat_last_engine = Some(engine);
                    self.chat_history.push((question, answer));
                }
                GuiEvent::ChatFailed { view, question, error } => {
                    if view != self.view_seq {
                        continue;
                    }
                    self.chat_waiting = false;
                    self.set_toast(format!("AI Chat error: {error}"), tone::danger());
                    self.chat_last_error = Some(error);
                    self.chat_pending_question = None;
                    self.chat_failed_question = Some(question);
                }
                GuiEvent::HistoryLoaded(seq, items) => {
                    if seq == self.history_seq {
                        self.history_items = items;
                        self.history_loading = false;
                        if let Some(path) = self.checking_file.take() {
                            self.scan_unless_known(path);
                        }
                    }
                }
                GuiEvent::ArchiveExtracted(archive, result) => {
                    self.extracting_archive = false;
                    match result {
                        Ok(out_dir) => self.audit_extracted_folder(out_dir),
                        Err(ExtractError::NeedsPassword { tried }) => {
                            self.toast = None;
                            self.prompt = Some(Prompt::ArchivePassword {
                                archive,
                                tried,
                                password: String::new(),
                                show: false,
                            });
                        }
                        Err(ExtractError::Other(e)) => {
                            self.set_toast(format!("Archive extract failed: {e:#}"), tone::warn())
                        }
                    }
                }
                GuiEvent::FileHashed(path, sha256) => self.file_hashed(path, &sha256),
                GuiEvent::DownloadFound(path) => self.check_download(path),
                GuiEvent::DownloadChecked(result) => self.download_checked(result),
                GuiEvent::Compared(sha256, result) => self.compared(&sha256, result),
                GuiEvent::QuarantineDone(result) => self.quarantine_done(result),
                GuiEvent::UpdatesChecked { by_hand, result } => self.updates_checked(by_hand, result),
            }
        }
    }
}

pub(super) fn merge_live_scanner_summaries(
    analysis: &mut ThreatAnalysisResult,
    live_map: &HashMap<ScanTarget, ScannerAiSummary>,
) {
    for (target, sum) in live_map {
        match target {
            ScanTarget::Provider(p) => {
                analysis
                    .scanner_summaries
                    .retain(|existing| !summary_matches_provider(existing, *p));
            }
            ScanTarget::LocalStatic => {
                analysis
                    .scanner_summaries
                    .retain(|existing| !summary_matches_local_static(existing));
            }
        }
        analysis.scanner_summaries.push(sum.clone());
    }
}
