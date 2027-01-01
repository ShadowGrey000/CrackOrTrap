//! Folder audits: several files as one queue.

use super::*;

impl CyberScannerApp {
    /// Keep the folder-audit row of a re-scanned file in step with its new result.
    pub(super) fn sync_batch_item(&mut self, scan: &Arc<CompletedScan>) {
        self.batch_active_idx = self
            .batch_items
            .iter()
            .position(|item| scan.filepath.as_ref() == Some(&item.path));
        let Some(item) = self.batch_active_idx.and_then(|i| self.batch_items.get_mut(i)) else {
            return;
        };
        match scan.scan_status {
            ScanRecordStatus::Completed => item.status = BatchItemStatus::Done(scan.clone()),
            ScanRecordStatus::AiFailed => {
                let reason = scan
                    .resume_state
                    .as_ref()
                    .and_then(|r| r.failure_reason.clone())
                    .unwrap_or_else(|| "AI analysis failed".into());
                item.status = BatchItemStatus::AiFailed(scan.clone(), reason);
            }
            _ => return,
        }
        self.persist_current_batch_audit();
    }

    pub(super) fn persist_current_batch_audit(&self) {
        let Some(ref batch_dir) = self.batch_dir else {
            return;
        };
        if self.batch_items.is_empty() {
            return;
        }
        let any_scanning = self.batch_running;
        let any_cancelled = self
            .batch_items
            .iter()
            .any(|i| matches!(i.status, BatchItemStatus::Cancelled | BatchItemStatus::Queued));
        let any_failed = self.batch_items.iter().any(|i| {
            matches!(
                i.status,
                BatchItemStatus::Failed(_, _) | BatchItemStatus::AiFailed(_, _)
            )
        });
        let any_done = self
            .batch_items
            .iter()
            .any(|i| matches!(i.status, BatchItemStatus::Done(_)));

        let status = if any_scanning {
            ScanRecordStatus::InProgress
        } else if any_cancelled {
            ScanRecordStatus::Cancelled
        } else if any_failed {
            if any_done {
                ScanRecordStatus::Incomplete
            } else {
                ScanRecordStatus::Failed
            }
        } else {
            ScanRecordStatus::Completed
        };

        let items: Vec<SavedBatchItem> = self
            .batch_items
            .iter()
            .map(|item| {
                let rel_report_name = |dir: &Path| -> Option<String> {
                    dir.file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .or_else(|| Some(dir.display().to_string()))
                };
                match &item.status {
                    BatchItemStatus::Queued => SavedBatchItem {
                        path: item.path.display().to_string(),
                        rel_label: item.rel_label.clone(),
                        status: BatchItemPersistedStatus::Queued,
                        report_dir: None,
                        verdict: None,
                        risk_score: None,
                        error: None,
                    },
                    BatchItemStatus::Scanning(_) => SavedBatchItem {
                        path: item.path.display().to_string(),
                        rel_label: item.rel_label.clone(),
                        status: BatchItemPersistedStatus::Scanning,
                        report_dir: None,
                        verdict: None,
                        risk_score: None,
                        error: None,
                    },
                    BatchItemStatus::Cancelled => SavedBatchItem {
                        path: item.path.display().to_string(),
                        rel_label: item.rel_label.clone(),
                        status: BatchItemPersistedStatus::Cancelled,
                        report_dir: None,
                        verdict: None,
                        risk_score: None,
                        error: None,
                    },
                    BatchItemStatus::Skipped => SavedBatchItem {
                        path: item.path.display().to_string(),
                        rel_label: item.rel_label.clone(),
                        status: BatchItemPersistedStatus::Skipped,
                        report_dir: None,
                        verdict: None,
                        risk_score: None,
                        error: None,
                    },
                    BatchItemStatus::Done(comp) => SavedBatchItem {
                        path: item.path.display().to_string(),
                        rel_label: item.rel_label.clone(),
                        status: BatchItemPersistedStatus::Done,
                        report_dir: rel_report_name(&comp.report_dir),
                        verdict: Some(comp.analysis.verdict.clone()),
                        risk_score: Some(comp.analysis.risk_score),
                        error: None,
                    },
                    BatchItemStatus::AiFailed(comp, err) => SavedBatchItem {
                        path: item.path.display().to_string(),
                        rel_label: item.rel_label.clone(),
                        status: BatchItemPersistedStatus::AiFailed,
                        report_dir: rel_report_name(&comp.report_dir),
                        verdict: Some("AI_FAILED".into()),
                        risk_score: Some(comp.analysis.risk_score),
                        error: Some(err.clone()),
                    },
                    BatchItemStatus::Failed(err, dir_opt) => SavedBatchItem {
                        path: item.path.display().to_string(),
                        rel_label: item.rel_label.clone(),
                        status: BatchItemPersistedStatus::Failed,
                        report_dir: dir_opt.as_deref().and_then(rel_report_name),
                        verdict: None,
                        risk_score: None,
                        error: Some(err.clone()),
                    },
                }
            })
            .collect();

        let id = batch_dir
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "folder_audit".into());
        let audit = SavedBatchAudit {
            id,
            folder_name: self
                .batch_folder_name
                .clone()
                .unwrap_or_else(|| "Folder".into()),
            folder_path: self
                .batch_folder_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            started_at: if self.batch_started_at_iso.is_empty() {
                Local::now().to_rfc3339()
            } else {
                self.batch_started_at_iso.clone()
            },
            updated_at: Local::now().to_rfc3339(),
            status,
            scanners_label: self.cfg.enabled_scanner_summary(),
            allow_upload: self.batch_allow_upload,
            deep_vt: self.batch_deep,
            items,
        };
        let _ = save_batch_audit(batch_dir, &audit);
    }

    pub(super) fn start_folder_scan(&mut self, folder: PathBuf) {
        if self.scan_control.is_some() {
            self.set_toast("A scan or folder audit is already running...", tone::warn());
            return;
        }
        if self.cfg.scanners.enabled_providers().is_empty()
            && !self.cfg.preferences.enable_local_pe_yarax
        {
            self.set_toast("Enable at least one scanner in the sidebar first!", tone::danger());
            return;
        }

        let targets = collect_folder_targets(&folder, MAX_FOLDER_FILES);
        if targets.files.is_empty() {
            self.set_toast(
                "No programs, scripts, shortcuts or archives found in this folder.",
                tone::warn(),
            );
            return;
        }
        let folder_name = folder
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| folder.display().to_string());
        self.start_batch(folder_name, Some(folder), targets.files, targets.total_found);
    }

    /// Audit several dropped or selected files and folders as one batch.
    pub(super) fn start_multi_scan(&mut self, paths: Vec<PathBuf>) {
        let mut seen = HashSet::new();
        let mut files = Vec::new();
        let mut total = 0;
        for path in paths {
            let found = if path.is_dir() {
                let folder = collect_folder_targets(&path, MAX_FOLDER_FILES);
                total += folder.total_found - folder.files.len();
                folder.files
            } else if path.is_file() {
                let name = path.file_name().map(|n| n.to_string_lossy().to_string());
                vec![(path.clone(), name.unwrap_or_else(|| path.display().to_string()))]
            } else {
                continue;
            };
            files.extend(found.into_iter().filter(|(p, _)| seen.insert(p.clone())));
        }
        total += files.len();
        files.truncate(MAX_FOLDER_FILES);
        match files.as_slice() {
            [] => self.set_toast("None of the selected items can be scanned.", tone::warn()),
            [(single, _)] => self.start_scan(single.clone(), false),
            _ => {
                let name = format!("{} selected files", files.len());
                self.start_batch(name, None, files, total);
            }
        }
    }

    pub(super) fn start_batch(
        &mut self,
        folder_name: String,
        folder: Option<PathBuf>,
        targets: Vec<(PathBuf, String)>,
        total_found: usize,
    ) {
        if self.scan_control.is_some() {
            self.set_toast("A scan or folder audit is already running...", tone::warn());
            return;
        }
        if self.cfg.scanners.enabled_providers().is_empty()
            && !self.cfg.preferences.enable_local_pe_yarax
        {
            self.set_toast("Enable at least one scanner in the sidebar first!", tone::danger());
            return;
        }
        if total_found > targets.len() {
            self.set_toast(
                format!(
                    "Found {total_found} files: auditing the {} most relevant ones (programs and scripts first).",
                    targets.len()
                ),
                tone::warn(),
            );
        }
        let batch_dir = allocate_batch_dir(&self.paths.reports_dir, &folder_name)
            .unwrap_or_else(|_| self.paths.reports_dir.join("folder_audit"));
        self.batch_dir = Some(batch_dir);
        self.batch_folder_name = Some(folder_name.clone());
        self.batch_folder_path = folder;
        self.batch_started_at_iso = Local::now().to_rfc3339();
        self.batch_allow_upload = !self.opt_no_upload;
        self.batch_deep = self.opt_deep;
        self.batch_items = targets
            .iter()
            .map(|(p, rel)| BatchItem {
                path: p.clone(),
                rel_label: rel.clone(),
                status: BatchItemStatus::Queued,
            })
            .collect();
        self.batch_active_idx = None;
        self.set_current_view(None);
        self.last_error = None;
        self.page = SidebarPage::Dashboard;
        self.result_tab = ResultTab::Summary;

        let all_indices: Vec<usize> = (0..self.batch_items.len()).collect();
        self.run_batch_indices(all_indices);
    }

    pub(super) fn resume_folder_audit(&mut self) {
        let indices: Vec<usize> = self
            .batch_items
            .iter()
            .enumerate()
            .filter_map(|(i, item)| {
                matches!(item.status, BatchItemStatus::Cancelled | BatchItemStatus::Queued).then_some(i)
            })
            .collect();
        if indices.is_empty() {
            self.set_toast("No cancelled or queued files left to resume.", tone::warn());
            return;
        }
        self.run_batch_indices(indices);
    }

    pub(super) fn retry_failed_batch_items(&mut self) {
        let indices: Vec<usize> = self
            .batch_items
            .iter()
            .enumerate()
            .filter_map(|(i, item)| {
                matches!(
                    item.status,
                    BatchItemStatus::Failed(_, _) | BatchItemStatus::AiFailed(_, _)
                )
                .then_some(i)
            })
            .collect();
        if indices.is_empty() {
            self.set_toast("No failed files to retry in this folder audit.", tone::warn());
            return;
        }
        self.run_batch_indices(indices);
    }

    pub(super) fn retry_single_batch_item(&mut self, idx: usize) {
        if idx < self.batch_items.len() {
            self.run_batch_indices(vec![idx]);
        }
    }

    pub(super) fn run_batch_indices(&mut self, indices: Vec<usize>) {
        if self.scan_control.is_some() {
            self.set_toast("A scan or folder audit is already running...", tone::warn());
            return;
        }
        if indices.is_empty() {
            return;
        }
        let (providers, retry) = (self.cfg.scanners.enabled_providers(), indices.clone());
        if self.ask_before_first_upload(&providers, self.batch_allow_upload, move |app, allow| {
            app.batch_allow_upload = allow;
            app.run_batch_indices(retry);
        }) {
            return;
        }

        // Capture any preserved AI-failed partial scans BEFORE marking them Queued, so we can smart-retry AI only!
        let mut work_items: Vec<(usize, PathBuf, Option<Arc<CompletedScan>>)> = Vec::new();
        for idx in indices {
            if let Some(item) = self.batch_items.get_mut(idx) {
                let ai_retry_seed = match &item.status {
                    BatchItemStatus::AiFailed(comp, _) => Some(comp.clone()),
                    _ => None,
                };
                item.status = BatchItemStatus::Queued;
                work_items.push((idx, item.path.clone(), ai_retry_seed));
            }
        }

        let folder_name = self
            .batch_folder_name
            .clone()
            .unwrap_or_else(|| "Folder".into());
        self.batch_running = true;
        self.batch_started_at = Some(Instant::now());
        self.batch_status = format!("Processing {} files from {folder_name}...", work_items.len());
        self.persist_current_batch_audit();
        self.refresh_history();

        let cfg = self.cfg_for_ai_mission();
        let rules_dir = self.paths.rules_dir.clone();
        let reports_dir = self.paths.reports_dir.clone();
        let allow_upload = self.batch_allow_upload;
        let deep = self.batch_deep;
        let batch_id = self
            .batch_dir
            .as_ref()
            .and_then(|d| d.file_name())
            .map(|n| n.to_string_lossy().to_string());
        let tx = self.tx.clone();
        let control = self.begin_scan_control();

        self.rt.spawn(async move {
            let local_enabled = cfg.preferences.enable_local_pe_yarax;
            let planned_providers = cfg.scanners.enabled_providers();
            let sem = Arc::new(tokio::sync::Semaphore::new(3));
            let mut join_set = tokio::task::JoinSet::new();

            for (idx, filepath, ai_retry_seed) in work_items {
                let sem_c = sem.clone();
                let cfg_c = cfg.clone();
                let rules_c = rules_dir.clone();
                let reports_c = reports_dir.clone();
                let tx_c = tx.clone();
                let ctrl_c = control.clone();
                let planned_c = planned_providers.clone();
                let batch_id_c = batch_id.clone();

                join_set.spawn(async move {
                    let Ok(_permit) = sem_c.acquire_owned().await else {
                        return;
                    };
                    if !ctrl_c.ready().await {
                        return;
                    }
                    let _ = tx_c.send(GuiEvent::BatchItemStarted(idx));

                    // Fast smart-retry path: if all scanners already succeeded previously and only AI failed,
                    // re-run ONLY AI synthesis on the saved telemetry!
                    if let Some(prev) = ai_retry_seed {
                        let mut analyst = match AiAnalyst::new(cfg_c.ai.timeout_secs) {
                            Ok(a) => a,
                            Err(e) => {
                                let _ = tx_c.send(GuiEvent::BatchItemAiFailed(
                                    idx,
                                    prev,
                                    format!("AI init error: {e:#}"),
                                ));
                                return;
                            }
                        };
                        let outcome = ctrl_c
                            .run(analyst.analyze(&cfg_c, &prev.local, &prev.bundle, |msg| {
                                let _ = tx_c.send(GuiEvent::BatchItemProgress(idx, format!("AI: {msg}")));
                            }))
                            .await;
                        match outcome {
                            None => return,
                            Some(Ok((analysis, model_used, compact_telemetry))) => {
                                let ai_provider = if analyst.active_provider_label.is_empty() {
                                    cfg_c.ai.primary_profile().display_label(0)
                                } else {
                                    analyst.active_provider_label.clone()
                                };
                                let mut rs = prev.resume_state.clone().unwrap_or_default();
                                rs.ai_completed = true;
                                rs.failure_reason = None;
                                let existing_dir = (!prev.report_dir.as_os_str().is_empty())
                                    .then_some(prev.report_dir.as_path());
                                match save_reports_with_status(
                                    existing_dir,
                                    &reports_c,
                                    &prev.local,
                                    &prev.bundle,
                                    &analysis,
                                    &ai_provider,
                                    &model_used,
                                    false,
                                    ScanRecordStatus::Completed,
                                    Some(&rs),
                                ) {
                                    Ok(saved) => {
                                        let mut updated = (*prev).clone();
                                        updated.analysis = analysis;
                                        updated.ai_provider = ai_provider;
                                        updated.model_used = model_used;
                                        updated.compact_telemetry = compact_telemetry;
                                        updated.report_dir = saved.dir;
                                        updated.html_path = saved.html;
                                        updated.scan_status = ScanRecordStatus::Completed;
                                        updated.resume_state = Some(rs);
                                        let _ = tx_c.send(GuiEvent::BatchItemDone(idx, Arc::new(updated)));
                                    }
                                    Err(e) => {
                                        let _ = tx_c.send(GuiEvent::BatchItemAiFailed(
                                            idx,
                                            prev,
                                            format!("Report could not be saved: {e:#}"),
                                        ));
                                    }
                                }
                                return;
                            }
                            Some(Err(e)) => {
                                let _ = tx_c.send(GuiEvent::BatchItemAiFailed(
                                    idx,
                                    prev,
                                    format!("AI error: {e:#}"),
                                ));
                                return;
                            }
                        }
                    }

                    let fp_hash = filepath.clone();
                    let hash_res = ctrl_c
                        .run(tokio::task::spawn_blocking(move || {
                            compute_fast_sha256_and_size(&fp_hash)
                        }))
                        .await;
                    let (sha256, size_bytes) = match hash_res {
                        None => return,
                        Some(Ok(Ok(pair))) => pair,
                        Some(Ok(Err(e))) => {
                            let _ = tx_c.send(GuiEvent::BatchItemFailed(
                                idx,
                                format!("Read error: {e:#}"),
                                None,
                            ));
                            return;
                        }
                        Some(Err(e)) => {
                            let _ = tx_c.send(GuiEvent::BatchItemFailed(
                                idx,
                                format!("Hash error: {e:#}"),
                                None,
                            ));
                            return;
                        }
                    };

                    let fp_local = filepath.clone();
                    let ctrl_local = ctrl_c.clone();
                    let local_fut = async move {
                        let local_started = Instant::now();
                        let res = tokio::task::spawn_blocking(move || {
                            let runtime = tokio::runtime::Handle::current();
                            run_local_static_analysis_controlled(&fp_local, &rules_c, local_enabled, || {
                                let running = match ctrl_local.state() {
                                    ScanState::Running => true,
                                    ScanState::Paused => runtime.block_on(ctrl_local.ready()),
                                    ScanState::Cancelled => false,
                                };
                                anyhow::ensure!(running, "Scan cancelled");
                                Ok(true)
                            })
                        })
                        .await;
                        (res, local_started.elapsed().as_millis() as u64)
                    };

                    let progress_tx = tx_c.clone();
                    let send_progress = move |msg: String| {
                        let _ = progress_tx.send(GuiEvent::BatchItemProgress(idx, msg));
                    };
                    let report_scanner = send_progress.clone();
                    let waiting_for = std::sync::Mutex::new(planned_c.clone());
                    let total_scanners = planned_c.len();
                    let on_scanner_done = move |run: ScannerRunResult| {
                        let mut waiting = waiting_for.lock().unwrap_or_else(|e| e.into_inner());
                        waiting.retain(|p| *p != run.provider);
                        let names: Vec<&str> = waiting.iter().map(|p| p.short_label()).collect();
                        let done = total_scanners - names.len();
                        report_scanner(if names.is_empty() {
                            format!("{done}/{total_scanners} scanners done")
                        } else {
                            format!("{done}/{total_scanners} scanners done, waiting for {}", names.join(", "))
                        });
                    };

                    let multi_fut = async {
                        if planned_c.is_empty() {
                            Some(Ok(MultiScanBundle {
                                sha256: sha256.clone(),
                                results: vec![],
                            }))
                        } else {
                            ctrl_c
                                .run(collect_selected_scan_intelligence(
                                    &cfg_c,
                                    planned_c.clone(),
                                    &filepath,
                                    &sha256,
                                    size_bytes,
                                    false,
                                    allow_upload,
                                    deep,
                                    Arc::new(|_: String| {}),
                                    Some(Arc::new(on_scanner_done)),
                                    None,
                                ))
                                .await
                        }
                    };

                    let ((local_join, local_elapsed_ms), multi_opt) = tokio::join!(local_fut, multi_fut);

                    if !ctrl_c.ready().await {
                        return;
                    }
                    let (local, local_ran) = match local_join {
                        Ok(Ok(r)) => r,
                        Ok(Err(e)) => {
                            let _ = tx_c.send(GuiEvent::BatchItemFailed(
                                idx,
                                format!("Static error: {e:#}"),
                                None,
                            ));
                            return;
                        }
                        Err(e) => {
                            let _ = tx_c.send(GuiEvent::BatchItemFailed(
                                idx,
                                format!("Static join error: {e:#}"),
                                None,
                            ));
                            return;
                        }
                    };
                    let mut bundle = match multi_opt {
                        None => return,
                        Some(Ok(b)) => b,
                        Some(Err(e)) => {
                            let _ = tx_c.send(GuiEvent::BatchItemFailed(
                                idx,
                                format!("Scanner error: {e:#}"),
                                None,
                            ));
                            return;
                        }
                    };

                    if !local_ran && bundle.results.iter().all(ScannerRunResult::was_skipped) {
                        let _ = tx_c.send(GuiEvent::BatchItemSkipped(idx));
                        return;
                    }
                    if ctrl_c
                        .run(pivot_iocs_for_bundle(&cfg_c, &local, &mut bundle, |_| {}))
                        .await
                        .is_none()
                    {
                        return;
                    }

                    let save_ai_failed = |err_msg: String| {
                        let fallback =
                            build_incomplete_analysis(&local, &bundle, "ai_failed", &err_msg);
                        let rs = ScanResumeState {
                            filepath: filepath.display().to_string(),
                            planned_providers: planned_c.clone(),
                            planned_local_enabled: local_enabled,
                            local_completed: local_ran,
                            allow_upload,
                            deep_vt: deep,
                            force_rescan: false,
                            failure_reason: Some(err_msg.clone()),
                            ai_completed: false,
                            batch_id: batch_id_c.clone(),
                        };
                        let ai_label = cfg_c.ai.primary_profile().display_label(0);
                        let (dir_out, html_out) = match save_reports_with_status(
                            None,
                            &reports_c,
                            &local,
                            &bundle,
                            &fallback,
                            &ai_label,
                            "failed",
                            false,
                            ScanRecordStatus::AiFailed,
                            Some(&rs),
                        ) {
                            Ok(s) => (s.dir, s.html),
                            Err(_) => (PathBuf::new(), PathBuf::new()),
                        };
                        let compact = build_compact_telemetry(&local, &bundle);
                        let _ = tx_c.send(GuiEvent::BatchItemAiFailed(
                            idx,
                            Arc::new(CompletedScan {
                                filepath: Some(filepath.clone()),
                                local: local.clone(),
                                local_enabled: local_ran,
                                local_elapsed_ms,
                                bundle: bundle.clone(),
                                analysis: fallback,
                                ai_provider: ai_label,
                                model_used: "failed".into(),
                                compact_telemetry: compact,
                                report_dir: dir_out,
                                html_path: html_out,
                                scan_status: ScanRecordStatus::AiFailed,
                                resume_state: Some(rs),
                            }),
                            err_msg,
                        ));
                    };

                    let mut analyst = match AiAnalyst::new(cfg_c.ai.timeout_secs) {
                        Ok(a) => a,
                        Err(e) => {
                            save_ai_failed(format!("AI init error: {e:#}"));
                            return;
                        }
                    };
                    let outcome = ctrl_c
                        .run(analyst.analyze(&cfg_c, &local, &bundle, |msg| send_progress(format!("AI: {msg}"))))
                        .await;
                    let (analysis, model_used, compact_telemetry) = match outcome {
                        None => return,
                        Some(Ok(r)) => r,
                        Some(Err(e)) => {
                            save_ai_failed(format!("AI error: {e:#}"));
                            return;
                        }
                    };

                    if !ctrl_c.ready().await {
                        return;
                    }
                    let ai_provider = if analyst.active_provider_label.is_empty() {
                        cfg_c.ai.primary_profile().display_label(0)
                    } else {
                        analyst.active_provider_label.clone()
                    };
                    let done_rs = ScanResumeState {
                        filepath: filepath.display().to_string(),
                        planned_providers: planned_c,
                        planned_local_enabled: local_enabled,
                        local_completed: local_ran,
                        allow_upload,
                        deep_vt: deep,
                        force_rescan: false,
                        failure_reason: None,
                        ai_completed: true,
                        batch_id: batch_id_c,
                    };
                    let saved = match save_reports_with_status(
                        None,
                        &reports_c,
                        &local,
                        &bundle,
                        &analysis,
                        &ai_provider,
                        &model_used,
                        false,
                        ScanRecordStatus::Completed,
                        Some(&done_rs),
                    ) {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = tx_c.send(GuiEvent::BatchItemFailed(
                                idx,
                                format!("Report error: {e:#}"),
                                None,
                            ));
                            return;
                        }
                    };

                    let _ = tx_c.send(GuiEvent::BatchItemDone(
                        idx,
                        Arc::new(CompletedScan {
                            filepath: Some(filepath),
                            local,
                            local_enabled: local_ran,
                            local_elapsed_ms,
                            bundle,
                            analysis,
                            ai_provider,
                            model_used,
                            compact_telemetry,
                            report_dir: saved.dir,
                            html_path: saved.html,
                            scan_status: ScanRecordStatus::Completed,
                            resume_state: Some(done_rs),
                        }),
                    ));
                });
            }

            while join_set.join_next().await.is_some() {}
            let _ = tx.send(GuiEvent::BatchAllDone);
        });
    }

    /// Drop-a-Folder Multi-File Verdict Table — click any completed/partial row to open its full multi-scanner tabs,
    /// resume cancelled files, or retry failed items!
    pub(super) fn ui_batch_queue_card(&mut self, ui: &mut egui::Ui) {
        let theme_col = theme_accent(&self.cfg.ui.accent_theme);
        let folder = self.batch_folder_name.clone().unwrap_or_else(|| "Folder".into());
        let total = self.batch_items.len();
        let done_n = self
            .batch_items
            .iter()
            .filter(|i| matches!(i.status, BatchItemStatus::Done(_)))
            .count();
        let failed_n = self
            .batch_items
            .iter()
            .filter(|i| {
                matches!(
                    i.status,
                    BatchItemStatus::Failed(_, _) | BatchItemStatus::AiFailed(_, _)
                )
            })
            .count();
        let resumable_n = self
            .batch_items
            .iter()
            .filter(|i| matches!(i.status, BatchItemStatus::Cancelled | BatchItemStatus::Queued))
            .count();
        let mal_n = self
            .batch_items
            .iter()
            .filter(|i| {
                matches!(&i.status, BatchItemStatus::Done(c) if c.analysis.verdict == "MALICIOUS_NON_CRACK")
            })
            .count();

        let accent = if mal_n > 0 {
            tone::danger()
        } else if self.batch_running {
            tone::purple()
        } else if failed_n > 0 || resumable_n > 0 {
            tone::warn()
        } else {
            theme_col
        };

        let mut select_idx: Option<usize> = None;
        let mut retry_idx: Option<usize> = None;
        let mut do_resume_batch = false;
        let mut do_retry_failed = false;
        let mut clear_queue = false;
        let busy = self.scan_control.is_some();

        cyber_card(ui, accent, |ui| {
            ui.horizontal_wrapped(|ui| {
                section_heading(
                    ui,
                    &format!(
                        "FOLDER AUDIT QUEUE :: {} ({}/{} DONE{}{}{})",
                        folder.to_uppercase(),
                        done_n,
                        total,
                        if failed_n > 0 { format!(", {failed_n} FAILED") } else { String::new() },
                        if resumable_n > 0 && !self.batch_running {
                            format!(", {resumable_n} STOPPED")
                        } else {
                            String::new()
                        },
                        if mal_n > 0 { format!(" | {mal_n} MALICIOUS!") } else { String::new() },
                    ),
                    accent,
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if !self.batch_running
                        && ui
                            .add(styles::small_button(RichText::new("✖ CLEAR").font(FontId::monospace(10.2)).color(tone::muted())))
                            .clicked()
                    {
                        clear_queue = true;
                    }
                    if !self.batch_running && failed_n > 0 {
                        let btn = egui::Button::new(
                            RichText::new(format!("↻ RETRY FAILED ({failed_n})"))
                                .font(FontId::monospace(10.5))
                                .color(tone::ink())
                                .strong(),
                        )
                        .fill(tone::warn())
                        .small().min_size(styles::SMALL_BUTTON);
                        if ui
                            .add_enabled(!busy, btn)
                            .on_hover_text("Retry all failed files (AI-failed items only re-run AI without re-scanning!).")
                            .clicked()
                        {
                            do_retry_failed = true;
                        }
                    }
                    if !self.batch_running && resumable_n > 0 {
                        let btn = egui::Button::new(
                            RichText::new(format!("▶ RESUME AUDIT ({resumable_n} LEFT)"))
                                .font(FontId::monospace(10.5))
                                .color(tone::ink())
                                .strong(),
                        )
                        .fill(tone::info())
                        .small().min_size(styles::SMALL_BUTTON);
                        if ui
                            .add_enabled(!busy, btn)
                            .on_hover_text("Resume scanning the cancelled/remaining files in this folder right where it stopped.")
                            .clicked()
                        {
                            do_resume_batch = true;
                        }
                    }
                    if !self.batch_running && (failed_n > 0 || resumable_n > 0) {
                        self.ui_ai_mission_picker(ui, "batch_header_ai_picker", 175.0);
                    }
                });
            });

            if !self.batch_status.is_empty() {
                ui.label(
                    RichText::new(&self.batch_status)
                        .font(FontId::monospace(10.8))
                        .color(if self.batch_running { tone::info() } else { tone::muted() }),
                );
                ui.add_space(3.0);
            }

            ScrollArea::vertical()
                .id_salt("batch_queue_table_scroll")
                .max_height(190.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for (idx, item) in self.batch_items.iter().enumerate() {
                        let is_selected = self.batch_active_idx == Some(idx);
                        let row_bg = if is_selected {
                            Color32::from_rgba_unmultiplied(theme_col.r(), theme_col.g(), theme_col.b(), 26)
                        } else {
                            tone::card_alt()
                        };
                        let row_border = if is_selected { theme_col } else { tone::border() };

                        Frame::new()
                            .fill(row_bg)
                            .stroke(Stroke::new(1.0_f32, row_border))
                            .corner_radius(CornerRadius::same(4))
                            .inner_margin(Margin::symmetric(8, 4))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("#{:02}", idx + 1))
                                            .font(FontId::monospace(10.5))
                                            .color(tone::muted()),
                                    );
                                    ui.label(
                                        RichText::new(&item.rel_label)
                                            .font(FontId::monospace(11.0))
                                            .color(if is_selected { theme_col } else { tone::text() })
                                            .strong(),
                                    );

                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        match &item.status {
                                            BatchItemStatus::Queued => {
                                                neon_badge(ui, "QUEUED", tone::muted());
                                            }
                                            BatchItemStatus::Scanning(progress) => {
                                                neon_badge(ui, "SCANNING...", tone::info());
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(progress)
                                                            .font(FontId::monospace(10.0))
                                                            .color(tone::muted()),
                                                    )
                                                    .truncate(),
                                                );
                                            }
                                            BatchItemStatus::Cancelled => {
                                                if !busy
                                                    && ui
                                                        .add(styles::small_button(
                                                            RichText::new("▶ RESUME")
                                                                .font(FontId::monospace(10.0))
                                                                .color(tone::info()),
                                                        ))
                                                        .clicked()
                                                {
                                                    retry_idx = Some(idx);
                                                }
                                                neon_badge(ui, "CANCELLED", tone::warn());
                                            }
                                            BatchItemStatus::Skipped => {
                                                neon_badge(ui, "SKIPPED", tone::muted());
                                            }
                                            BatchItemStatus::AiFailed(_comp, err) => {
                                                let btn_lbl = if is_selected { "VIEWING" } else { "VIEW" };
                                                if ui
                                                    .add_enabled(
                                                        self.single_scanning.is_none(),
                                                        egui::Button::new(
                                                            RichText::new(btn_lbl)
                                                                .font(FontId::monospace(10.0))
                                                                .color(if is_selected { tone::good() } else { theme_col }),
                                                        )
                                                        .small().min_size(styles::SMALL_BUTTON),
                                                    )
                                                    .on_hover_text("View captured scanner results for this file.")
                                                    .clicked()
                                                {
                                                    select_idx = Some(idx);
                                                }
                                                if ui
                                                    .add_enabled(
                                                        !busy,
                                                        egui::Button::new(
                                                            RichText::new("↻ RETRY AI")
                                                                .font(FontId::monospace(10.0))
                                                                .color(tone::warn())
                                                                .strong(),
                                                        )
                                                        .small().min_size(styles::SMALL_BUTTON),
                                                    )
                                                    .on_hover_text(format!("Retry AI analysis only. Last error: {err}"))
                                                    .clicked()
                                                {
                                                    retry_idx = Some(idx);
                                                }
                                                neon_badge(ui, "AI FAILED", tone::danger());
                                                ui.label(
                                                    RichText::new(err.chars().take(42).collect::<String>())
                                                        .font(FontId::monospace(9.8))
                                                        .color(tone::warn()),
                                                )
                                                .on_hover_text(err);
                                            }
                                            BatchItemStatus::Failed(err, _) => {
                                                if ui
                                                    .add_enabled(
                                                        !busy,
                                                        egui::Button::new(
                                                            RichText::new("↻ RETRY")
                                                                .font(FontId::monospace(10.0))
                                                                .color(tone::warn())
                                                                .strong(),
                                                        )
                                                        .small().min_size(styles::SMALL_BUTTON),
                                                    )
                                                    .on_hover_text(format!("Retry scanning this file. Error: {err}"))
                                                    .clicked()
                                                {
                                                    retry_idx = Some(idx);
                                                }
                                                neon_badge(ui, "FAILED", tone::danger());
                                                ui.label(
                                                    RichText::new(err.chars().take(44).collect::<String>())
                                                        .font(FontId::monospace(9.8))
                                                        .color(tone::warn()),
                                                )
                                                .on_hover_text(err);
                                            }
                                            BatchItemStatus::Done(comp) => {
                                                let btn_lbl = if is_selected { "VIEWING" } else { "OPEN →" };
                                                if ui
                                                    .add_enabled(
                                                        self.single_scanning.is_none(),
                                                        egui::Button::new(
                                                            RichText::new(btn_lbl)
                                                                .font(FontId::monospace(10.2))
                                                                .color(if is_selected { tone::good() } else { theme_col }),
                                                        )
                                                        .small().min_size(styles::SMALL_BUTTON),
                                                    )
                                                    .clicked()
                                                {
                                                    select_idx = Some(idx);
                                                }
                                                let comb = comp.bundle.combined_stats();
                                                ui.label(
                                                    RichText::new(format!("AV {}/{}", comb.malicious, comb.total()))
                                                        .font(FontId::monospace(10.2))
                                                        .color(tone::muted()),
                                                );
                                                let (vcol, _) = verdict_color_title(&comp.analysis.verdict);
                                                ui.label(
                                                    RichText::new(format!("{}/100", comp.analysis.risk_score))
                                                        .font(FontId::monospace(10.8))
                                                        .color(vcol)
                                                        .strong(),
                                                );
                                                neon_badge(ui, verdict_badge(&comp.analysis.verdict), vcol);
                                            }
                                        }
                                    });
                                });
                            });
                        ui.add_space(3.0);
                    }
                });
        });

        if let Some(i) = select_idx {
            match self.batch_items.get(i).map(|b| b.status.clone()) {
                _ if self.scan_control.is_some() && !self.batch_running => {
                    self.set_toast("Finish or cancel the current scan first", tone::warn());
                }
                Some(BatchItemStatus::Done(comp)) => {
                    self.set_current_view(Some(comp));
                    self.batch_active_idx = Some(i);
                    self.last_error = None;
                    self.result_tab = ResultTab::Summary;
                }
                Some(BatchItemStatus::AiFailed(comp, err)) => {
                    self.set_current_view(Some(comp));
                    self.batch_active_idx = Some(i);
                    self.last_error = Some(err);
                    self.result_tab = ResultTab::Summary;
                }
                _ => {}
            }
        }
        if do_resume_batch {
            self.resume_folder_audit();
        } else if do_retry_failed {
            self.retry_failed_batch_items();
        } else if let Some(i) = retry_idx {
            self.retry_single_batch_item(i);
        }
        if clear_queue {
            self.batch_dir = None;
            self.batch_items.clear();
            self.batch_folder_name = None;
            self.batch_folder_path = None;
            self.batch_active_idx = None;
            self.batch_status.clear();
        }
    }
}
