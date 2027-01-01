//! Starting, resuming and retrying scans.

use super::*;

impl CyberScannerApp {
    /// Write the shown scan back into its report folder.
    pub(super) fn save_current_report(&mut self) {
        let Some(cur) = self.current.as_ref() else {
            return;
        };
        let existing_dir = (!cur.report_dir.as_os_str().is_empty()).then_some(cur.report_dir.as_path());
        let saved = save_reports_with_status(
            existing_dir,
            &self.paths.reports_dir,
            &cur.local,
            &cur.bundle,
            &cur.analysis,
            &cur.ai_provider,
            &cur.model_used,
            false,
            cur.scan_status,
            cur.resume_state.as_ref(),
        );
        if let Err(e) = saved {
            self.set_toast(format!("Could not update the saved report: {e:#}"), tone::danger());
        }
    }

    pub(super) fn begin_scan_control(&mut self) -> ScanControl {
        let control = ScanControl::new();
        self.scan_control = Some(control.clone());
        control
    }

    /// Scan whatever was dropped or passed on the command line: one file, one folder, or a mix.
    pub(super) fn start_targets(&mut self, targets: Vec<PathBuf>, force_rescan: bool) {
        match targets.as_slice() {
            [] => {}
            [file] if file.is_file() => self.start_scan(file.clone(), force_rescan),
            [folder] if folder.is_dir() => self.start_folder_scan(folder.clone()),
            [missing] => {
                self.set_toast(format!("File not found: {}", missing.display()), tone::danger());
            }
            many => self.start_multi_scan(many.to_vec()),
        }
    }

    pub(super) fn start_scan(&mut self, filepath: PathBuf, force_rescan: bool) {
        if self.scan_control.is_some() {
            self.set_toast("A scan is already running...", tone::warn());
        } else if force_rescan {
            self.checking_file = None;
            self.start_or_resume_scan(filepath, true, None);
        } else {
            self.scan_unless_known(filepath);
        }
    }

    pub(super) fn retry_failed_scan(&mut self, filepath: PathBuf, existing_report_dir: Option<PathBuf>) {
        let seed = existing_report_dir.map(|report_dir| ResumeSeed {
            report_dir,
            existing_local: None,
            existing_results: Vec::new(),
            planned_providers: self.cfg.scanners.enabled_providers(),
            planned_local_enabled: self.cfg.preferences.enable_local_pe_yarax,
            allow_upload: !self.opt_no_upload,
            deep: self.opt_deep,
            expected_sha256: String::new(),
        });
        self.start_or_resume_scan(filepath, false, seed);
    }

    pub(super) fn resume_scan(&mut self, scan: &CompletedScan) {
        if self.scan_control.is_some() {
            self.set_toast("A scan is already running...", tone::warn());
            return;
        }
        let filepath = match scan
            .filepath
            .clone()
            .filter(|p| p.is_file())
            .or_else(|| {
                scan.resume_state
                    .as_ref()
                    .map(|rs| PathBuf::from(&rs.filepath))
                    .filter(|p| p.is_file())
            })
            .or_else(|| {
                let p = PathBuf::from(&scan.local.file_path);
                p.is_file().then_some(p)
            }) {
            Some(fp) => fp,
            None => match rfd::FileDialog::new()
                .set_title(format!("Locate '{}' to resume scan", scan.local.file_name))
                .pick_file()
            {
                Some(fp) => fp,
                None => {
                    self.set_toast("Source file not found — cannot resume scan.", tone::warn());
                    return;
                }
            },
        };

        let rs = scan.resume_state.clone().unwrap_or_default();
        let planned_providers = if rs.planned_providers.is_empty() {
            let from_bundle: Vec<ScannerProvider> =
                scan.bundle.results.iter().map(|r| r.provider).collect();
            if from_bundle.is_empty() {
                self.cfg.scanners.enabled_providers()
            } else {
                from_bundle
            }
        } else {
            rs.planned_providers
        };
        let planned_local_enabled = if scan.resume_state.is_some() {
            rs.planned_local_enabled
        } else {
            scan.local_enabled || self.cfg.preferences.enable_local_pe_yarax
        };
        let local_completed = if scan.resume_state.is_some() {
            rs.local_completed
        } else {
            scan.local_enabled && (scan.local.yarax.available || scan.local.pe_analysis.is_some())
        };
        let existing_local = if local_completed {
            Some((scan.local.clone(), scan.local_elapsed_ms))
        } else {
            None
        };
        // Keep every scanner that already succeeded or was skipped by the user, and re-run the ones
        // that were cancelled, failed or never started. When nothing succeeded at all, skipped
        // scanners run again too: otherwise there would be nothing left to resume.
        let anything_succeeded =
            existing_local.is_some() || scan.bundle.results.iter().any(|r| r.intel.is_some());
        let existing_results: Vec<ScannerRunResult> = scan
            .bundle
            .results
            .iter()
            .filter(|r| r.intel.is_some() || (r.was_skipped() && anything_succeeded))
            .cloned()
            .collect();

        let seed = ResumeSeed {
            report_dir: scan.report_dir.clone(),
            existing_local,
            existing_results,
            planned_providers,
            planned_local_enabled,
            allow_upload: if scan.resume_state.is_some() {
                rs.allow_upload
            } else {
                !self.opt_no_upload
            },
            deep: if scan.resume_state.is_some() {
                rs.deep_vt
            } else {
                self.opt_deep
            },
            expected_sha256: scan.local.sha256.clone(),
        };
        self.start_or_resume_scan(filepath, rs.force_rescan, Some(seed));
    }

    pub(super) fn retry_ai_analysis(&mut self) {
        if self.scan_control.is_some() {
            self.set_toast("A scan is already running...", tone::warn());
            return;
        }
        let Some(cur) = self.current.clone() else {
            return;
        };
        self.ai_retrying = true;
        self.last_error = None;
        self.toast = None;

        let tx = self.tx.clone();
        let cfg = self.cfg_for_ai_mission();
        let reports_dir = self.paths.reports_dir.clone();
        let control = self.begin_scan_control();

        self.rt.spawn(async move {
            let mut analyst = match AiAnalyst::new(cfg.ai.timeout_secs) {
                Ok(a) => a,
                Err(e) => {
                    let _ = tx.send(GuiEvent::AiRetryFailed(format!("AI client init failed: {e:#}")));
                    return;
                }
            };
            let ai_res = control
                .run(analyst.analyze(&cfg, &cur.local, &cur.bundle, |msg| {
                    let _ = tx.send(GuiEvent::Log(format!("AI RETRY :: {msg}")));
                }))
                .await;
            let Some(ai_res) = ai_res else {
                let _ = tx.send(GuiEvent::ScanStopped("AI retry cancelled".into()));
                return;
            };
            match ai_res {
                Ok((analysis, model_used, _)) => {
                    let ai_provider = if analyst.active_provider_label.is_empty() {
                        cfg.ai.primary_profile().display_label(0)
                    } else {
                        analyst.active_provider_label.clone()
                    };
                    let mut rs = cur.resume_state.clone().unwrap_or_default();
                    rs.ai_completed = true;
                    rs.failure_reason = None;
                    let existing_dir = (!cur.report_dir.as_os_str().is_empty())
                        .then_some(cur.report_dir.as_path());
                    match save_reports_with_status(
                        existing_dir,
                        &reports_dir,
                        &cur.local,
                        &cur.bundle,
                        &analysis,
                        &ai_provider,
                        &model_used,
                        cfg.preferences.save_to_desktop,
                        ScanRecordStatus::Completed,
                        Some(&rs),
                    ) {
                        Ok(saved) => {
                            let mut updated = (*cur).clone();
                            updated.analysis = analysis;
                            updated.ai_provider = ai_provider;
                            updated.model_used = model_used;
                            updated.report_dir = saved.dir;
                            updated.html_path = saved.html;
                            updated.scan_status = ScanRecordStatus::Completed;
                            updated.resume_state = Some(rs);
                            let _ = tx.send(GuiEvent::AiRetryDone(Arc::new(updated)));
                        }
                        Err(e) => {
                            let _ = tx.send(GuiEvent::AiRetryFailed(format!(
                                "AI succeeded but failed saving report: {e:#}"
                            )));
                        }
                    }
                }
                Err(e) => {
                    let msg = format!("AI analysis error: {e:#}");
                    if cur.scan_status.is_complete() {
                        // The saved report already holds a good analysis: keep it.
                        let _ = tx.send(GuiEvent::AiRetryFailed(msg));
                        return;
                    }
                    let mut rs = cur.resume_state.clone().unwrap_or_default();
                    rs.ai_completed = false;
                    rs.failure_reason = Some(msg.clone());
                    let existing_dir = (!cur.report_dir.as_os_str().is_empty())
                        .then_some(cur.report_dir.as_path());
                    let fallback = build_incomplete_analysis(&cur.local, &cur.bundle, "ai_failed", &msg);
                    let _ = save_reports_with_status(
                        existing_dir,
                        &reports_dir,
                        &cur.local,
                        &cur.bundle,
                        &fallback,
                        &cur.ai_provider,
                        &cur.model_used,
                        false,
                        ScanRecordStatus::AiFailed,
                        Some(&rs),
                    );
                    let _ = tx.send(GuiEvent::AiRetryFailed(msg));
                }
            }
        });
    }

    pub(super) fn start_or_resume_scan(
        &mut self,
        filepath: PathBuf,
        force_rescan: bool,
        resume_seed: Option<ResumeSeed>,
    ) {
        if self.scan_control.is_some() {
            self.set_toast("A scan is already running...", tone::warn());
            return;
        }
        let is_resume = resume_seed.as_ref().is_some_and(|s| {
            s.existing_local.is_some() || !s.existing_results.is_empty()
        });
        let planned_providers = resume_seed
            .as_ref()
            .map(|s| s.planned_providers.clone())
            .unwrap_or_else(|| self.cfg.scanners.enabled_providers());
        let planned_local_enabled = resume_seed
            .as_ref()
            .map(|s| s.planned_local_enabled)
            .unwrap_or(self.cfg.preferences.enable_local_pe_yarax);
        let allow_upload = resume_seed
            .as_ref()
            .map(|s| s.allow_upload)
            .unwrap_or(!self.opt_no_upload);
        let deep = resume_seed
            .as_ref()
            .map(|s| s.deep)
            .unwrap_or(self.opt_deep);

        if planned_providers.is_empty() && !planned_local_enabled {
            self.set_toast("Enable at least one scanner in the sidebar first!", tone::danger());
            return;
        }
        if allow_upload && !self.cfg.preferences.upload_consent {
            // The question may come first, so what is needed afterwards moves into it.
            let (path, mut seed) = (filepath.clone(), resume_seed.clone());
            if self.ask_before_first_upload(&planned_providers, allow_upload, move |app, allow| {
                if let Some(seed) = &mut seed {
                    seed.allow_upload = allow;
                }
                app.start_or_resume_scan(path, force_rescan, seed);
            }) {
                return;
            }
        }

        let existing_local = resume_seed.as_ref().and_then(|s| s.existing_local.clone());
        let existing_results = resume_seed
            .as_ref()
            .map(|s| s.existing_results.clone())
            .unwrap_or_default();
        let existing_report_dir = resume_seed
            .as_ref()
            .map(|s| s.report_dir.clone())
            .filter(|d| !d.as_os_str().is_empty());

        let completed_provider_set: HashSet<ScannerProvider> =
            existing_results.iter().map(|r| r.provider).collect();
        let remaining_providers: Vec<ScannerProvider> = planned_providers
            .iter()
            .copied()
            .filter(|p| !completed_provider_set.contains(p))
            .collect();
        let run_local_now = planned_local_enabled && existing_local.is_none();

        let expected_sha256 = resume_seed
            .as_ref()
            .map(|s| s.expected_sha256.clone())
            .unwrap_or_default();

        self.reset_view_state();
        self.batch_active_idx = None;
        self.page = SidebarPage::Dashboard;
        self.result_tab = ResultTab::Summary;
        self.scanning = true;
        self.scan_phase = 1;
        self.scan_started_at = Some(Instant::now());
        self.target_path_label = filepath.display().to_string();
        self.signal_scan = signal::ScanDetails::from_targets(
            &filepath,
            &planned_providers,
            planned_local_enabled,
            allow_upload,
        );
        self.scan_status = if is_resume {
            format!(
                "Resuming scan ({} already finished, {} remaining)...",
                existing_results.len() + usize::from(existing_local.is_some()),
                remaining_providers.len() + usize::from(run_local_now)
            )
        } else {
            "Initializing native static, PE & YARA-X engine...".into()
        };
        self.last_error = None;
        self.last_failed_target = None;
        self.last_failed_report_dir = None;
        self.live_local = existing_local.as_ref().map(|(l, ms)| (l.clone(), true, *ms));
        self.live_results = existing_results.clone();
        self.live_scanner_ai.clear();
        self.live_finish_order.clear();
        if existing_local.is_some() {
            self.live_finish_order.push(ScanTarget::LocalStatic);
        }
        for r in &existing_results {
            if !r.was_skipped() {
                self.live_finish_order.push(ScanTarget::Provider(r.provider));
            }
        }
        self.live_inspect = None;
        self.live_logs.clear();
        self.last_scan_elapsed_secs = 0;
        self.push_log(format!(
            "{} :: {} | SCANNERS: {}",
            if is_resume { "RESUMING SCAN" } else { "TARGET LOCKED" },
            filepath
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| filepath.display().to_string()),
            planned_providers
                .iter()
                .map(|p| p.short_label())
                .collect::<Vec<_>>()
                .join(" + ")
        ));

        let tx = self.tx.clone();
        let cfg = self.cfg_for_ai_mission();
        let rules_dir = self.paths.rules_dir.clone();
        let reports_dir = self.paths.reports_dir.clone();
        let control = self.begin_scan_control();

        // Pre-record already completed outcomes so progress bar & status reflect resumed work immediately!
        if existing_local.is_some() {
            control.record_outcome(ScanTarget::LocalStatic, ScanOutcome::Complete);
        }
        for r in &existing_results {
            let outcome = if r.was_skipped() {
                ScanOutcome::Skipped
            } else if r.analysis_limit().is_some() {
                ScanOutcome::Limited
            } else {
                ScanOutcome::Complete
            };
            control.record_outcome(ScanTarget::Provider(r.provider), outcome);
        }

        self.rt.spawn(async move {
            let log = |m: String| {
                let _ = tx.send(GuiEvent::Log(m));
            };
            let fname_str = filepath
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| filepath.display().to_string());
            let report_dir = match existing_report_dir {
                Some(d) => {
                    let _ = fs::create_dir_all(&d);
                    d
                }
                None => allocate_report_dir(&reports_dir, &fname_str)
                    .unwrap_or_else(|_| reports_dir.join("scan_partial")),
            };

            let build_merged_bundle = |sha: &str, finished_new: &[ScannerRunResult]| -> MultiScanBundle {
                let mut by_provider: HashMap<ScannerProvider, ScannerRunResult> = HashMap::new();
                for r in &existing_results {
                    by_provider.insert(r.provider, r.clone());
                }
                for r in finished_new {
                    by_provider.insert(r.provider, r.clone());
                }
                let mut ordered = Vec::with_capacity(planned_providers.len());
                for &p in &planned_providers {
                    if let Some(r) = by_provider.remove(&p) {
                        ordered.push(r);
                    } else {
                        ordered.push(ScannerRunResult {
                            provider: p,
                            provider_name: p.display_name().to_string(),
                            short_label: p.short_label().to_string(),
                            intel: None,
                            error: Some(SCANNER_CANCELLED.into()),
                            elapsed_ms: 0,
                        });
                    }
                }
                MultiScanBundle {
                    sha256: sha.to_string(),
                    results: ordered,
                }
            };

            let save_and_emit_partial = |local_opt: Option<(LocalStaticReport, bool, u64)>,
                                         sha: &str,
                                         size_bytes: u64,
                                         finished_new: &[ScannerRunResult],
                                         status: ScanRecordStatus,
                                         reason: &str,
                                         banner_err: Option<String>| {
                let (local_rep, local_done, local_ms) = match local_opt {
                    Some((l, done, ms)) => (l, done, ms),
                    None => (
                        minimal_local_report(&filepath, sha, size_bytes, status.badge_label()),
                        false,
                        0,
                    ),
                };
                let bundle = build_merged_bundle(sha, finished_new);
                let tag = match status {
                    ScanRecordStatus::Cancelled => "cancelled",
                    ScanRecordStatus::AiFailed => "ai_failed",
                    ScanRecordStatus::Failed => "failed",
                    _ => "incomplete",
                };
                let analysis = build_incomplete_analysis(&local_rep, &bundle, tag, reason);
                let rs = ScanResumeState {
                    filepath: filepath.display().to_string(),
                    planned_providers: planned_providers.clone(),
                    planned_local_enabled,
                    local_completed: local_done,
                    allow_upload,
                    deep_vt: deep,
                    force_rescan,
                    failure_reason: Some(reason.to_string()),
                    ai_completed: false,
                    batch_id: None,
                };
                let ai_label = cfg.ai.primary_profile().display_label(0);
                let saved = save_reports_with_status(
                    Some(&report_dir),
                    &reports_dir,
                    &local_rep,
                    &bundle,
                    &analysis,
                    &ai_label,
                    if status == ScanRecordStatus::AiFailed { "failed" } else { "pending" },
                    false,
                    status,
                    Some(&rs),
                );
                let (dir_out, html_out) = match saved {
                    Ok(s) => (s.dir, s.html),
                    Err(_) => (report_dir.clone(), report_dir.join("report.html")),
                };
                let compact = build_compact_telemetry(&local_rep, &bundle);
                let _ = tx.send(GuiEvent::ScanPartialSaved(
                    Arc::new(CompletedScan {
                        filepath: Some(filepath.clone()),
                        local: local_rep,
                        local_enabled: planned_local_enabled,
                        local_elapsed_ms: local_ms,
                        bundle,
                        analysis,
                        ai_provider: ai_label,
                        model_used: if status == ScanRecordStatus::AiFailed {
                            "failed".into()
                        } else {
                            "pending".into()
                        },
                        compact_telemetry: compact,
                        report_dir: dir_out,
                        html_path: html_out,
                        scan_status: status,
                        resume_state: Some(rs),
                    }),
                    banner_err,
                ));
            };

            if !control.ready().await {
                save_and_emit_partial(
                    existing_local.as_ref().map(|(l, ms)| (l.clone(), true, *ms)),
                    &expected_sha256,
                    0,
                    &[],
                    ScanRecordStatus::Cancelled,
                    "Stopped by user before scanning started.",
                    None,
                );
                return;
            }

            let _ = tx.send(GuiEvent::Phase(
                2,
                if is_resume {
                    format!(
                        "Resuming remaining scanners ({} left)...",
                        remaining_providers.len() + usize::from(run_local_now)
                    )
                } else {
                    format!(
                        "Running ALL scanners in parallel ({}{})...",
                        if planned_local_enabled { "Local PE & YARA-X + " } else { "" },
                        planned_providers
                            .iter()
                            .map(|p| p.short_label())
                            .collect::<Vec<_>>()
                            .join(" + ")
                    )
                },
            ));

            let fp_hash = filepath.clone();
            let hash_res = control
                .run(tokio::task::spawn_blocking(move || {
                    compute_fast_sha256_and_size(&fp_hash)
                }))
                .await;
            let Some(hash_join) = hash_res else {
                save_and_emit_partial(
                    existing_local.as_ref().map(|(l, ms)| (l.clone(), true, *ms)),
                    &expected_sha256,
                    0,
                    &[],
                    ScanRecordStatus::Cancelled,
                    "Stopped while computing file hash.",
                    None,
                );
                return;
            };
            let (sha256, size_bytes) = match hash_join {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => {
                    let msg = format!("Failed reading file: {e:#}");
                    save_and_emit_partial(
                        existing_local.as_ref().map(|(l, ms)| (l.clone(), true, *ms)),
                        &expected_sha256,
                        0,
                        &[],
                        ScanRecordStatus::Failed,
                        &msg,
                        Some(msg.clone()),
                    );
                    return;
                }
                Err(e) => {
                    let msg = format!("Hash task failed: {e:#}");
                    save_and_emit_partial(
                        existing_local.as_ref().map(|(l, ms)| (l.clone(), true, *ms)),
                        &expected_sha256,
                        0,
                        &[],
                        ScanRecordStatus::Failed,
                        &msg,
                        Some(msg.clone()),
                    );
                    return;
                }
            };
            if is_resume && !expected_sha256.is_empty() && expected_sha256 != sha256 {
                let _ = tx.send(GuiEvent::ScanFailed(
                    "This is not the same file as in the saved scan (its SHA-256 is different), so \
                     the old results cannot be continued. Start a new scan for it instead."
                        .into(),
                    Some(filepath),
                    None,
                ));
                return;
            }
            log(format!(
                "HASH READY :: SHA-256 {}... — launching {} scanners concurrently!",
                &sha256[..16.min(sha256.len())],
                remaining_providers.len() + usize::from(run_local_now)
            ));

            // Save an initial InProgress checkpoint so even an unexpected app crash shows up in History!
            {
                let init_local = existing_local
                    .as_ref()
                    .map(|(l, _)| l.clone())
                    .unwrap_or_else(|| minimal_local_report(&filepath, &sha256, size_bytes, "In progress"));
                let init_bundle = build_merged_bundle(&sha256, &[]);
                let init_analysis = build_incomplete_analysis(
                    &init_local,
                    &init_bundle,
                    "incomplete",
                    "Scan was interrupted before completing.",
                );
                let init_rs = ScanResumeState {
                    filepath: filepath.display().to_string(),
                    planned_providers: planned_providers.clone(),
                    planned_local_enabled,
                    local_completed: existing_local.is_some(),
                    allow_upload,
                    deep_vt: deep,
                    force_rescan,
                    failure_reason: None,
                    ai_completed: false,
                    batch_id: None,
                };
                let _ = save_reports_with_status(
                    Some(&report_dir),
                    &reports_dir,
                    &init_local,
                    &init_bundle,
                    &init_analysis,
                    &cfg.ai.primary_profile().display_label(0),
                    "in_progress",
                    false,
                    ScanRecordStatus::InProgress,
                    Some(&init_rs),
                );
            }

            let collected_new: Arc<std::sync::Mutex<Vec<ScannerRunResult>>> =
                Arc::new(std::sync::Mutex::new(Vec::new()));

            let tx_local = tx.clone();
            let fp_local = filepath.clone();
            let ctrl_local = control.clone();
            let existing_local_clone = existing_local.clone();
            let local_fut = async move {
                if let Some((prev_local, prev_ms)) = existing_local_clone {
                    return (Ok((prev_local, true)), prev_ms);
                }
                let local_start = Instant::now();
                let res = scan_local(fp_local, rules_dir, planned_local_enabled, ctrl_local).await;
                let elapsed_ms = local_start.elapsed().as_millis() as u64;
                if let Ok((ref local, ran_deep)) = res {
                    let _ = tx_local.send(GuiEvent::LiveLocalDone(
                        Box::new(local.clone()),
                        ran_deep,
                        elapsed_ms,
                    ));
                    let _ = tx_local.send(GuiEvent::Log(format!(
                        "LOCAL PE/YARA-X OK ({:.1}s) :: {} | Entropy {} | YARA-X hits: {}",
                        elapsed_ms as f32 / 1000.0,
                        local.size_human,
                        local.overall_entropy,
                        local.yarax.matches.len()
                    )));
                }
                (res, elapsed_ms)
            };

            let collected_for_cb = collected_new.clone();
            let multi_fut = async {
                if remaining_providers.is_empty() {
                    Ok(MultiScanBundle {
                        sha256: sha256.clone(),
                        results: vec![],
                    })
                } else {
                    let tx_cb = tx.clone();
                    let tx_res = tx.clone();
                    collect_selected_scan_intelligence(
                        &cfg,
                        remaining_providers.clone(),
                        &filepath,
                        &sha256,
                        size_bytes,
                        force_rescan,
                        allow_upload,
                        deep,
                        Arc::new(move |msg: String| {
                            let _ = tx_cb.send(GuiEvent::Phase(2, msg));
                        }),
                        Some(Arc::new(move |run: ScannerRunResult| {
                            if let Ok(mut guard) = collected_for_cb.lock() {
                                guard.push(run.clone());
                            }
                            let _ = tx_res.send(GuiEvent::LiveScannerDone(Box::new(run)));
                        })),
                        Some(&control),
                    )
                    .await
                }
            };

            let ((local_res, local_elapsed_ms), bundle_res) = tokio::join!(local_fut, multi_fut);

            let finished_new_snapshot: Vec<ScannerRunResult> = match &bundle_res {
                Ok(b) => b.results.clone(),
                Err(_) => collected_new
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default(),
            };
            let local_opt_so_far = local_res
                .as_ref()
                .ok()
                .map(|(l, ran)| (l.clone(), *ran, local_elapsed_ms));

            if !control.ready().await {
                save_and_emit_partial(
                    local_opt_so_far,
                    &sha256,
                    size_bytes,
                    &finished_new_snapshot,
                    ScanRecordStatus::Cancelled,
                    "Scan cancelled by user. Partial results were saved — click Resume to continue.",
                    None,
                );
                return;
            }

            let (local, local_completed) = match local_res {
                Ok(l) => l,
                Err(e) => {
                    let msg = format!("Local triage failed: {e:#}");
                    save_and_emit_partial(
                        None,
                        &sha256,
                        size_bytes,
                        &finished_new_snapshot,
                        ScanRecordStatus::Failed,
                        &msg,
                        Some(msg.clone()),
                    );
                    return;
                }
            };
            let new_bundle = match bundle_res {
                Ok(b) => b,
                Err(e) => {
                    let msg = format!("Multi-scanner error: {e:#}");
                    save_and_emit_partial(
                        Some((local, local_completed, local_elapsed_ms)),
                        &sha256,
                        size_bytes,
                        &finished_new_snapshot,
                        ScanRecordStatus::Failed,
                        &msg,
                        Some(msg.clone()),
                    );
                    return;
                }
            };

            let mut bundle = build_merged_bundle(&sha256, &new_bundle.results);
            if !local_completed && bundle.results.iter().all(ScannerRunResult::was_skipped) {
                save_and_emit_partial(
                    Some((local, false, local_elapsed_ms)),
                    &sha256,
                    size_bytes,
                    &bundle.results,
                    ScanRecordStatus::Cancelled,
                    "Every scanner was skipped, so there is nothing to analyze. Resume to run them again.",
                    None,
                );
                return;
            }

            // IOC Pivoting
            let tx_piv = tx.clone();
            let pivot_opt = control
                .run(pivot_iocs_for_bundle(&cfg, &local, &mut bundle, |msg| {
                    let _ = tx_piv.send(GuiEvent::Phase(2, msg.to_string()));
                    let _ = tx_piv.send(GuiEvent::Log(format!("IOC PIVOT :: {msg}")));
                }))
                .await;
            let Some(pivoted_providers) = pivot_opt else {
                save_and_emit_partial(
                    Some((local, local_completed, local_elapsed_ms)),
                    &sha256,
                    size_bytes,
                    &bundle.results,
                    ScanRecordStatus::Cancelled,
                    "Scan cancelled during IOC pivoting. All scanner telemetry was saved — click Resume to finish AI synthesis.",
                    None,
                );
                return;
            };
            for p in pivoted_providers {
                if let Some(updated_run) = bundle.results.iter().find(|r| r.provider == p).cloned() {
                    let _ = tx.send(GuiEvent::LiveScannerDone(Box::new(updated_run)));
                }
            }

            let comb = bundle.combined_stats();
            log(format!(
                "ALL SCANNERS COMPLETE :: {}/{} engines succeeded | Combined detections: {}/{}",
                bundle.successful_count(),
                bundle.results.len(),
                comb.malicious,
                comb.total()
            ));

            // Phase 3: Unified Cross-Scanner AI Summary (with automatic multi-API failover!)
            let active_ai_count = cfg.ai.active_chain().len();
            let primary_label = cfg.ai.primary_profile().display_label(0);
            let _ = tx.send(GuiEvent::Phase(
                3,
                if active_ai_count > 1 {
                    format!("Synthesizing results with {primary_label} (+{} backup APIs)...", active_ai_count - 1)
                } else {
                    format!("Synthesizing all scanner results with {primary_label}...")
                },
            ));
            let mut analyst = match AiAnalyst::new(cfg.ai.timeout_secs) {
                Ok(a) => a,
                Err(e) => {
                    let msg = format!("AI client init failed: {e:#}");
                    save_and_emit_partial(
                        Some((local, local_completed, local_elapsed_ms)),
                        &sha256,
                        size_bytes,
                        &bundle.results,
                        ScanRecordStatus::AiFailed,
                        &msg,
                        Some(msg.clone()),
                    );
                    return;
                }
            };
            let ai_res = control
                .run(analyst.analyze(&cfg, &local, &bundle, |msg| {
                    let _ = tx.send(GuiEvent::Phase(3, msg.to_string()));
                }))
                .await;
            let Some(ai_res) = ai_res else {
                save_and_emit_partial(
                    Some((local, local_completed, local_elapsed_ms)),
                    &sha256,
                    size_bytes,
                    &bundle.results,
                    ScanRecordStatus::Cancelled,
                    "Scan cancelled during AI synthesis. All scanner results were saved — click Resume to run AI synthesis.",
                    None,
                );
                return;
            };

            let (analysis, model_used, compact_telemetry) = match ai_res {
                Ok(r) => r,
                Err(e) => {
                    let msg = format!("AI analysis error: {e:#}");
                    save_and_emit_partial(
                        Some((local, local_completed, local_elapsed_ms)),
                        &sha256,
                        size_bytes,
                        &bundle.results,
                        ScanRecordStatus::AiFailed,
                        &msg,
                        Some(msg.clone()),
                    );
                    return;
                }
            };
            let ai_provider = if analyst.active_provider_label.is_empty() {
                primary_label
            } else {
                analyst.active_provider_label.clone()
            };
            log(format!(
                "PHASE 3 OK :: Verdict={} | Risk={}/100 | NonCrack={} | AI={} / {}",
                analysis.verdict,
                analysis.risk_score,
                analysis.has_non_crack_behavior,
                ai_provider,
                model_used
            ));

            if !control.ready().await {
                save_and_emit_partial(
                    Some((local, local_completed, local_elapsed_ms)),
                    &sha256,
                    size_bytes,
                    &bundle.results,
                    ScanRecordStatus::Cancelled,
                    "Scan cancelled before final save.",
                    None,
                );
                return;
            }
            let done_rs = ScanResumeState {
                filepath: filepath.display().to_string(),
                planned_providers,
                planned_local_enabled,
                local_completed,
                allow_upload,
                deep_vt: deep,
                force_rescan,
                failure_reason: None,
                ai_completed: true,
                batch_id: None,
            };
            let saved = match save_reports_with_status(
                Some(&report_dir),
                &reports_dir,
                &local,
                &bundle,
                &analysis,
                &ai_provider,
                &model_used,
                cfg.preferences.save_to_desktop,
                ScanRecordStatus::Completed,
                Some(&done_rs),
            ) {
                Ok(s) => s,
                Err(e) => {
                    let _ = tx.send(GuiEvent::ScanFailed(
                        format!("Failed saving reports: {e:#}"),
                        Some(filepath),
                        Some(report_dir),
                    ));
                    return;
                }
            };

            if cfg.preferences.auto_open_html {
                let _ = open::that(&saved.html);
            }

            let _ = tx.send(GuiEvent::ScanDone(Arc::new(CompletedScan {
                filepath: Some(filepath),
                local,
                local_enabled: local_completed,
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
            })));
        });
    }

    /// Re-scan the current file using ONLY one specific scanner tab (updates that tab + refreshes Summary).
    pub(super) fn start_single_scanner_scan(&mut self, idx: usize, provider: ScannerProvider) {
        if self.scan_control.is_some() {
            self.set_toast("A scan is already running...", tone::warn());
            return;
        }
        let Some(cur) = self.current.clone() else {
            return;
        };
        if cur.local.sha256.is_empty() {
            self.set_toast("This scan stopped before the file was read. Resume it first.", tone::warn());
            return;
        }
        if self.ask_before_first_upload(&[provider], !self.opt_no_upload, move |app, _| {
            app.start_single_scanner_scan(idx, provider)
        }) {
            return;
        }
        let filepath = match cur.filepath.clone() {
            Some(fp) if fp.is_file() => fp,
            _ => match rfd::FileDialog::new().pick_file() {
                Some(fp) => fp,
                None => return,
            },
        };

        let short = provider.short_label().to_string();
        let timeout_choice = resolve_single_scan_timeout(
            self.cfg.preferences.single_scan_limit,
            self.cfg.preferences.single_scan_custom_secs,
        );
        let timeout_summary = self
            .cfg
            .preferences
            .single_scan_limit
            .summary(self.cfg.preferences.single_scan_custom_secs);
        self.single_scanning = Some((
            idx,
            format!("Scanning with {short} only ({timeout_summary})..."),
            Instant::now(),
        ));
        self.toast = None;

        let tx = self.tx.clone();
        let cfg = self.cfg_for_ai_mission();
        let reports_dir = self.paths.reports_dir.clone();
        let allow_upload = !self.opt_no_upload;
        let deep = self.opt_deep;
        let sha256 = cur.local.sha256.clone();
        self.batch_active_idx = None;
        let size_bytes = cur.local.size_bytes;
        let control = self.begin_scan_control();

        self.rt.spawn(async move {
            let fp_hash = filepath.clone();
            let hashed = control
                .run(tokio::task::spawn_blocking(move || {
                    compute_fast_sha256_and_size(&fp_hash)
                }))
                .await;
            let problem = match hashed {
                None => {
                    let _ = tx.send(GuiEvent::ScanStopped("Scan cancelled".into()));
                    return;
                }
                Some(Ok(Ok((found, _)))) if found == sha256 => None,
                Some(Ok(Ok(_))) => Some(
                    "the file is not the one in this report (different SHA-256). Start a new scan for it."
                        .to_string(),
                ),
                Some(Ok(Err(e))) => Some(format!("cannot read the file: {e:#}")),
                Some(Err(e)) => Some(format!("cannot read the file: {e}")),
            };
            if let Some(problem) = problem {
                let _ = tx.send(GuiEvent::SingleScanFailed(problem));
                return;
            }

            let tx_cb = tx.clone();
            let scan = run_one_scanner(
                &cfg,
                provider,
                &filepath,
                &sha256,
                size_bytes,
                false,
                allow_upload,
                deep,
                Some(timeout_choice),
                Arc::new(move |msg: String| {
                    let _ = tx_cb.send(GuiEvent::SingleStatus(msg));
                }),
            );
            let Some(res) = control.run_scanner(provider, scan).await else {
                let message = if control.state() == ScanState::Cancelled {
                    "Scan cancelled".into()
                } else {
                    format!("Skipped {short}")
                };
                let _ = tx.send(GuiEvent::ScanStopped(message));
                return;
            };

            let sr = match res {
                Ok(r) => r,
                Err(e) => {
                    let _ = tx.send(GuiEvent::SingleScanFailed(format!("{e:#}")));
                    return;
                }
            };

            let mut updated = (*cur).clone();
            updated.filepath = Some(filepath);
            match updated
                .bundle
                .results
                .iter_mut()
                .find(|r| r.provider == provider)
            {
                Some(slot) => *slot = sr,
                None => updated.bundle.results.push(sr),
            }
            updated.compact_telemetry = build_compact_telemetry(&updated.local, &updated.bundle);

            // Refresh the overall summary with the new data.
            let _ = tx.send(GuiEvent::SingleStatus(format!(
                "[{short}] Complete — refreshing AI Summary..."
            )));
            let ai_result = match AiAnalyst::new(cfg.ai.timeout_secs) {
                Err(e) => Err(format!("{e:#}")),
                Ok(mut analyst) => {
                    let outcome = control
                        .run(analyst.analyze(&cfg, &updated.local, &updated.bundle, |msg| {
                            let _ = tx.send(GuiEvent::SingleStatus(format!("AI: {msg}")));
                        }))
                        .await;
                    match outcome {
                        None => Err("cancelled".to_string()),
                        Some(Err(e)) => Err(format!("{e:#}")),
                        Some(Ok((analysis, model, _))) => {
                            let label = if analyst.active_provider_label.is_empty() {
                                cfg.ai.primary_profile().display_label(0)
                            } else {
                                analyst.active_provider_label.clone()
                            };
                            Ok((analysis, model, label))
                        }
                    }
                }
            };
            let ai_error = match ai_result {
                Ok((analysis, model, label)) => {
                    updated.analysis = analysis;
                    updated.model_used = model;
                    updated.ai_provider = label;
                    None
                }
                Err(e) => Some(e),
            };

            let local_missing = updated
                .resume_state
                .as_ref()
                .is_some_and(|rs| rs.planned_local_enabled && !rs.local_completed);
            let unfinished = local_missing || updated.bundle.results.iter().any(|r| r.was_cancelled());
            if !unfinished && !updated.scan_status.is_complete() {
                updated.scan_status = if ai_error.is_none() {
                    ScanRecordStatus::Completed
                } else {
                    ScanRecordStatus::AiFailed
                };
            }
            if let Some(ref mut rs) = updated.resume_state {
                rs.ai_completed |= ai_error.is_none();
                if updated.scan_status.is_complete() {
                    rs.failure_reason = None;
                } else if let (ScanRecordStatus::AiFailed, Some(e)) = (updated.scan_status, &ai_error) {
                    rs.failure_reason = Some(format!("AI analysis error: {e}"));
                }
            }

            // Save even when the AI step failed: the fresh scanner result is worth keeping.
            let existing_dir = (!updated.report_dir.as_os_str().is_empty())
                .then_some(updated.report_dir.as_path());
            match save_reports_with_status(
                existing_dir,
                &reports_dir,
                &updated.local,
                &updated.bundle,
                &updated.analysis,
                &updated.ai_provider,
                &updated.model_used,
                cfg.preferences.save_to_desktop && ai_error.is_none(),
                updated.scan_status,
                updated.resume_state.as_ref(),
            ) {
                Ok(saved) => {
                    updated.report_dir = saved.dir;
                    updated.html_path = saved.html;
                }
                Err(e) => {
                    let _ = tx.send(GuiEvent::Log(format!("ERROR :: report not saved: {e:#}")));
                }
            }
            let _ = tx.send(GuiEvent::SingleScanDone(short, Arc::new(updated), ai_error));
        });
    }

    /// On-demand isolated AI summary for a single finished scanner (callable mid-scan OR post-scan).
    pub(super) fn request_scanner_ai_summary(&mut self, target: ScanTarget) {
        if self.ai_summarizing_targets.contains(&target) {
            return;
        }
        let cfg = self.cfg_for_ai_mission();
        let tx = self.tx.clone();
        let view = self.view_seq;
        match target {
            ScanTarget::LocalStatic => {
                let local = if self.scanning {
                    self.live_local.as_ref().map(|(l, _, _)| l.clone())
                } else {
                    self.current.as_ref().map(|c| c.local.clone())
                };
                let Some(local) = local else {
                    self.set_toast("Local PE & YARA-X results are not ready yet.", tone::warn());
                    return;
                };
                self.ai_summarizing_targets.insert(target);
                self.push_log("AI REQUEST :: Generating summary for Local PE & YARA-X...".into());
                self.rt.spawn(async move {
                    match AiAnalyst::new(cfg.ai.timeout_secs) {
                        Ok(mut analyst) => match analyst.summarize_local_static(&cfg, &local).await {
                            Ok(sum) => {
                                let _ = tx.send(GuiEvent::Log(format!(
                                    "AI READY :: Local PE & YARA-X -> {} ({}/100)",
                                    sum.verdict,
                                    sum.effective_risk_score()
                                )));
                                let _ = tx.send(GuiEvent::LiveScannerAiDone(view, target, Box::new(sum)));
                            }
                            Err(e) => {
                                let _ = tx.send(GuiEvent::ScannerAiFailed(view, target, format!("{e:#}")));
                            }
                        },
                        Err(e) => {
                            let _ = tx.send(GuiEvent::ScannerAiFailed(view, target, format!("{e:#}")));
                        }
                    }
                });
            }
            ScanTarget::Provider(provider) => {
                let run = if self.scanning {
                    self.live_results
                        .iter()
                        .find(|r| r.provider == provider)
                        .cloned()
                } else {
                    self.current
                        .as_ref()
                        .and_then(|c| c.bundle.results.iter().find(|r| r.provider == provider).cloned())
                };
                let Some(run) = run else {
                    self.set_toast(format!("{} results are not ready yet.", provider.short_label()), tone::warn());
                    return;
                };
                let fname = self
                    .current
                    .as_ref()
                    .filter(|_| !self.scanning)
                    .map(|c| c.local.file_name.clone())
                    .unwrap_or_else(|| {
                        Path::new(&self.target_path_label)
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "target".into())
                    });
                self.ai_summarizing_targets.insert(target);
                self.push_log(format!("AI REQUEST :: Generating summary for {}...", run.short_label));
                self.rt.spawn(async move {
                    match AiAnalyst::new(cfg.ai.timeout_secs) {
                        Ok(mut analyst) => match analyst.summarize_single_scanner(&cfg, &fname, &run).await {
                            Ok(sum) => {
                                let _ = tx.send(GuiEvent::Log(format!(
                                    "AI READY :: {} -> {} ({}/100)",
                                    run.short_label,
                                    sum.verdict,
                                    sum.effective_risk_score()
                                )));
                                let _ = tx.send(GuiEvent::LiveScannerAiDone(view, target, Box::new(sum)));
                            }
                            Err(e) => {
                                let _ = tx.send(GuiEvent::ScannerAiFailed(view, target, format!("{e:#}")));
                            }
                        },
                        Err(e) => {
                            let _ = tx.send(GuiEvent::ScannerAiFailed(view, target, format!("{e:#}")));
                        }
                    }
                });
            }
        }
    }

    /// Save a single self-contained file containing ALL scanner reports + Local PE/YARA-X + AI prompt header,
    /// ready to upload or paste into ChatGPT, Claude, Gemini Web, DeepSeek, or any external AI.
    pub(super) fn export_all_reports_for_ai(
        &mut self,
        local: &LocalStaticReport,
        bundle: &MultiScanBundle,
    ) {
        let stem: String = Path::new(&local.file_name)
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "scan".into())
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') { c } else { '_' })
            .take(40)
            .collect();
        let default_name = format!("{stem}_ALL_SCANNERS_FOR_AI.md");
        if let Some(save_path) = rfd::FileDialog::new()
            .set_title("Export All Scanner Reports in 1 File (For External AI)")
            .set_file_name(&default_name)
            .add_filter("AI Report Bundle (*.md)", &["md"])
            .add_filter("Plain Text (*.txt)", &["txt"])
            .save_file()
        {
            let content = generate_external_ai_bundle(local, bundle);
            match fs::write(&save_path, content) {
                Ok(_) => {
                    self.set_toast(
                        format!(
                            "Saved 1-file AI bundle: {}",
                            save_path
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| save_path.display().to_string())
                        ),
                        tone::good(),
                    );
                }
                Err(e) => {
                    self.set_toast(format!("Failed saving AI bundle: {e}"), tone::danger());
                }
            }
        }
    }

    pub(super) fn extract_and_audit_archive(&mut self, archive_path: PathBuf) {
        if self.scan_control.is_some() || self.extracting_archive {
            self.set_toast("Wait for the current scan to finish before extracting.", tone::warn());
            return;
        }
        self.extract_archive(archive_path, None);
    }

    pub(super) fn extract_archive(&mut self, archive_path: PathBuf, password: Option<String>) {
        self.extracting_archive = true;
        self.set_toast("Extracting archive (nothing inside is executed)...", tone::info());
        let reports_dir = self.paths.reports_dir.clone();
        let tx = self.tx.clone();
        self.rt.spawn_blocking(move || {
            let result =
                crate::payload::extract(&archive_path, &reports_dir, password.as_deref(), &crate::payload::LIMITS);
            let _ = tx.send(GuiEvent::ArchiveExtracted(archive_path, result));
        });
    }

    pub(super) fn audit_extracted_folder(&mut self, out_dir: PathBuf) {
        let mut files: Vec<PathBuf> = collect_folder_targets(&out_dir, MAX_FOLDER_FILES)
            .files
            .into_iter()
            .map(|(path, _)| path)
            .collect();
        if files.len() > 1 {
            self.start_folder_scan(out_dir);
            return;
        }
        if files.is_empty() {
            files = crate::payload::extracted_files(&out_dir, 10);
        }
        match files.as_slice() {
            [] => self.set_toast("No files were extracted from this archive.", tone::warn()),
            [single] => self.start_scan(single.clone(), false),
            _ => {
                let _ = open::that(&out_dir);
                self.set_toast(
                    "The archive holds no programs or scripts — opened the extracted folder.",
                    tone::info(),
                );
            }
        }
    }
}

pub(super) fn resolve_single_scan_timeout(choice: SingleScanLimitChoice, custom_secs: u64) -> SingleScanTimeout {
    match choice {
        SingleScanLimitChoice::Unlimited => SingleScanTimeout::Unlimited,
        SingleScanLimitChoice::Custom => SingleScanTimeout::Seconds(custom_secs.max(10)),
        other => SingleScanTimeout::Seconds(other.minutes().unwrap_or(5) * 60),
    }
}

pub(super) fn minimal_local_report(
    filepath: &Path,
    sha256: &str,
    size_bytes: u64,
    status_label: &str,
) -> LocalStaticReport {
    let file_name = filepath
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| filepath.display().to_string());
    let ext = filepath
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_lowercase()))
        .unwrap_or_default();
    let actual_size = if size_bytes > 0 {
        size_bytes
    } else {
        filepath.metadata().map(|m| m.len()).unwrap_or(0)
    };
    LocalStaticReport {
        file_name,
        file_path: filepath.display().to_string(),
        extension: ext.clone(),
        sha256: sha256.to_string(),
        sha1: String::new(),
        md5: String::new(),
        size_bytes: actual_size,
        size_human: format_size(actual_size),
        magic_hex: String::new(),
        detected_format: if ext.is_empty() {
            "Not analyzed yet".into()
        } else {
            format!("File ({ext})")
        },
        overall_entropy: 0.0,
        authenticode: serde_json::json!({ "Status": status_label }),
        pe_analysis: None,
        archive_analysis: None,
        lnk_analysis: None,
        ioc_strings: IocStrings {
            scanned_partially: true,
            external_urls: vec![],
            external_ips: vec![],
            suspicious_string_hits: vec![],
        },
        yarax: YaraScanReport {
            engine: format!("yara-x ({status_label})"),
            available: false,
            rule_files: vec![],
            loaded_rule_count: 0,
            matches: vec![],
            errors: vec![],
        },
        origin: crate::origin::read(filepath),
        comparison: None,
    }
}

pub(super) async fn scan_local(
    filepath: PathBuf,
    rules_dir: PathBuf,
    enabled: bool,
    control: ScanControl,
) -> anyhow::Result<(LocalStaticReport, bool)> {
    tokio::task::spawn_blocking(move || {
        let scanner = enabled.then(|| control.register(ScanTarget::LocalStatic));
        let runtime = tokio::runtime::Handle::current();
        let result = run_local_static_analysis_controlled(&filepath, &rules_dir, enabled, || {
            let running = match control.state() {
                ScanState::Running => true,
                ScanState::Paused => runtime.block_on(control.ready()),
                ScanState::Cancelled => false,
            };
            anyhow::ensure!(running, "Scan cancelled");
            Ok(scanner.as_ref().is_some_and(|scanner| !scanner.skip_requested()))
        });
        if enabled {
            let outcome = if control.state() == ScanState::Cancelled {
                ScanOutcome::Cancelled
            } else {
                match &result {
                    Ok((_, true)) => ScanOutcome::Complete,
                    Ok((report, false)) if !report.yarax.errors.is_empty() => ScanOutcome::Failed,
                    Ok((_, false)) => ScanOutcome::Skipped,
                    Err(_) => ScanOutcome::Failed,
                }
            };
            control.record_outcome(ScanTarget::LocalStatic, outcome);
        }
        result
    })
    .await?
}
