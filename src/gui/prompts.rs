//! Questions the app asks before it goes on: first upload, known file, archive password.

use super::*;

pub(super) type AfterConsent = Box<dyn FnOnce(&mut CyberScannerApp, bool)>;

pub(super) enum Prompt {
    /// Runs with `true` when files may be uploaded, `false` for hash lookups only.
    FirstUpload(AfterConsent),
    AlreadyScanned { path: PathBuf, entry: Box<HistoryEntry> },
    ArchivePassword { archive: PathBuf, tried: bool, password: String, show: bool },
}

impl CyberScannerApp {
    /// Ask once before the first file leaves this PC. Returns true when the question is now open;
    /// the caller must stop, and `then` continues its work after the answer.
    pub(super) fn ask_before_first_upload(
        &mut self,
        providers: &[ScannerProvider],
        allow_upload: bool,
        then: impl FnOnce(&mut Self, bool) + 'static,
    ) -> bool {
        let needed = allow_upload
            && !self.cfg.preferences.upload_consent
            && providers.iter().any(|p| p.can_upload() && self.scanner_is_ready(*p));
        if needed {
            self.prompt = Some(Prompt::FirstUpload(Box::new(then)));
        }
        needed
    }

    /// Newest finished scan of exactly this content.
    pub(super) fn find_finished_scan(&self, sha256: &str) -> Option<&HistoryEntry> {
        self.history_items.iter().find(|e| {
            !sha256.is_empty()
                && e.sha256.eq_ignore_ascii_case(sha256)
                && matches!(&e.kind, HistoryKind::FileScan { scan_status, .. } if scan_status.is_complete())
        })
    }

    /// Scan `path`, unless the same content was scanned before: then ask what to do.
    pub(super) fn scan_unless_known(&mut self, path: PathBuf) {
        if self.history_loading {
            // Continues as soon as the saved scans are known.
            self.checking_file = Some(path);
            return;
        }
        let size = path.metadata().map(|m| m.len()).unwrap_or(0);
        if !self.history_items.iter().any(|e| !e.sha256.is_empty() && e.size_bytes == size) {
            self.checking_file = None;
            self.start_or_resume_scan(path, false, None);
            return;
        }
        self.checking_file = Some(path.clone());
        let tx = self.tx.clone();
        self.rt.spawn_blocking(move || {
            let sha256 = compute_fast_sha256_and_size(&path).map(|(sha, _)| sha).unwrap_or_default();
            let _ = tx.send(GuiEvent::FileHashed(path, sha256));
        });
    }

    pub(super) fn file_hashed(&mut self, path: PathBuf, sha256: &str) {
        // Another file may have been chosen in the meantime.
        if self.checking_file.as_ref() != Some(&path) {
            return;
        }
        self.checking_file = None;
        match self.find_finished_scan(sha256).cloned() {
            Some(entry) => self.prompt = Some(Prompt::AlreadyScanned { path, entry: Box::new(entry) }),
            None => self.start_or_resume_scan(path, false, None),
        }
    }

    pub(super) fn ui_prompt(&mut self, ctx: &egui::Context) {
        let Some(prompt) = self.prompt.take() else { return };
        let cancelled = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let still_open = match prompt {
            Prompt::FirstUpload(then) => self.ui_first_upload(ctx, then, cancelled),
            Prompt::AlreadyScanned { path, entry } => self.ui_already_scanned(ctx, path, entry, cancelled),
            Prompt::ArchivePassword { archive, tried, password, show } => {
                self.ui_archive_password(ctx, archive, tried, password, show, cancelled)
            }
        };
        if self.prompt.is_none() {
            self.prompt = still_open;
        }
    }

    fn prompt_window(&self, ctx: &egui::Context, title: &str, content: impl FnOnce(&mut egui::Ui)) {
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(460.0)
            .max_width(460.0)
            .frame(
                Frame::new()
                    .fill(styles::palette_for(&self.cfg.ui.accent_theme).card)
                    .stroke(Stroke::new(1.5_f32, theme_accent(&self.cfg.ui.accent_theme)))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(16)),
            )
            .show(ctx, content);
    }

    fn ui_first_upload(&mut self, ctx: &egui::Context, then: AfterConsent, cancelled: bool) -> Option<Prompt> {
        let uploaders: Vec<&str> = self
            .cfg
            .scanners
            .enabled_providers()
            .into_iter()
            .filter(|p| p.can_upload() && self.scanner_is_ready(*p))
            .map(|p| p.short_label())
            .collect();
        let (mut allow, mut hash_only, mut cancel) = (false, false, cancelled);
        self.prompt_window(ctx, "MAY FILES BE UPLOADED?", |ui| {
            let pal = styles::current(ui);
            for text in [
                format!(
                    "Files that are not known online yet are sent in full to: {}.",
                    if uploaders.is_empty() { "the online scanners of this scan".into() } else { uploaders.join(", ") }
                ),
                "These services can keep the file and share it with security companies and, on some plans, \
                 with other users. Do not upload private documents or files that hold passwords."
                    .into(),
                "With \"Hash only\" nothing but the file's fingerprint is sent. Brand-new files then give fewer results."
                    .into(),
            ] {
                ui.label(RichText::new(text).size(12.5).color(pal.text));
                ui.add_space(6.0);
            }
            ui.label(
                RichText::new("Asked once. You can change it in UI & Settings.")
                    .size(11.5)
                    .color(pal.muted),
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                allow = ui.add(primary_button("ALLOW UPLOADS", pal.accent)).clicked();
                hash_only = ui.button("HASH ONLY").clicked();
                cancel |= ui.button("CANCEL SCAN").clicked();
            });
        });
        if allow {
            self.cfg.preferences.upload_consent = true;
            self.cfg_dirty = Some(Instant::now());
            then(self, true);
        } else if hash_only {
            self.opt_no_upload = true;
            self.cfg.preferences.allow_upload_by_default = false;
            self.cfg_dirty = Some(Instant::now());
            then(self, false);
        } else if !cancel {
            return Some(Prompt::FirstUpload(then));
        }
        None
    }

    fn ui_already_scanned(
        &mut self,
        ctx: &egui::Context,
        path: PathBuf,
        entry: Box<HistoryEntry>,
        cancelled: bool,
    ) -> Option<Prompt> {
        let (mut open, mut rescan, mut cancel) = (false, false, cancelled);
        self.prompt_window(ctx, "ALREADY SCANNED", |ui| {
            let pal = styles::current(ui);
            ui.label(RichText::new("This exact file was scanned before.").size(12.5).color(pal.text));
            ui.add_space(6.0);
            if let HistoryKind::FileScan { verdict, risk_score, .. } = &entry.kind {
                let (color, title) = verdict_color_title(verdict);
                ui.horizontal_wrapped(|ui| {
                    neon_badge(ui, title, color);
                    ui.label(RichText::new(format!("{risk_score}/100")).monospace().color(color));
                });
            }
            ui.label(
                RichText::new(format!("{}  •  {}", entry.generated_at, entry.scanners_label))
                    .size(11.5)
                    .color(pal.muted),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new("Scan again if the result is old: antivirus engines learn about new threats every day.")
                    .size(11.5)
                    .color(pal.muted),
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                open = ui.add(primary_button("OPEN RESULT", pal.accent)).clicked();
                rescan = ui.button("SCAN AGAIN").clicked();
                cancel |= ui.button("CANCEL").clicked();
            });
        });
        if open {
            let html = entry.dir.join("report.html");
            if self.load_history_file_into_hud(&entry.dir, &html, &entry.display_name).is_some() {
                // The same content, but maybe another copy than the one scanned back then.
                if let Some(cur) = self.current.as_mut() {
                    Arc::make_mut(cur).filepath = Some(path);
                }
            }
        } else if rescan {
            self.start_or_resume_scan(path, false, None);
        } else if !cancel {
            return Some(Prompt::AlreadyScanned { path, entry });
        }
        None
    }

    fn ui_archive_password(
        &mut self,
        ctx: &egui::Context,
        archive: PathBuf,
        tried: bool,
        mut password: String,
        mut show: bool,
        cancelled: bool,
    ) -> Option<Prompt> {
        let (mut extract, mut cancel) = (false, cancelled);
        self.prompt_window(ctx, "ARCHIVE PASSWORD", |ui| {
            let pal = styles::current(ui);
            let name = archive.file_name().unwrap_or_default().to_string_lossy();
            ui.label(RichText::new(format!("'{name}' is locked with a password.")).size(12.5).color(pal.text));
            ui.label(
                RichText::new("The download page usually names it. It is used once and never saved.")
                    .size(11.5)
                    .color(pal.muted),
            );
            ui.add_space(8.0);
            let field = ui.add(
                TextEdit::singleline(&mut password)
                    .margin(styles::INPUT_MARGIN)
                    .password(!show)
                    .hint_text(styles::hint("Password..."))
                    .desired_width(f32::INFINITY),
            );
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if password.is_empty() {
                field.request_focus();
            }
            ui.checkbox(&mut show, "Show");
            if tried {
                ui.label(RichText::new("✖ That password does not open it.").color(pal.danger));
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let button = ui.add_enabled(!password.is_empty(), primary_button("EXTRACT", pal.accent));
                extract = button.clicked() || (enter && !password.is_empty());
                cancel |= ui.button("CANCEL").clicked();
            });
        });
        if extract {
            self.extract_archive(archive, Some(password));
        } else if !cancel {
            return Some(Prompt::ArchivePassword { archive, tried, password, show });
        }
        None
    }
}

fn primary_button(label: &str, color: Color32) -> egui::Button<'_> {
    egui::Button::new(RichText::new(label).color(tone::ink()).strong()).fill(color)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// An app with its own empty folders. Nothing is started and nothing goes online.
    pub(in crate::gui) fn test_app(name: &str) -> (CyberScannerApp, PathBuf) {
        let root = std::env::temp_dir().join(format!("cot_gui_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("reports")).unwrap();
        let paths = AppPaths {
            config_path: root.join("config.enc"),
            rules_dir: root.join("rules"),
            reports_dir: root.join("reports"),
            root_dir: root.clone(),
        };
        (CyberScannerApp::new(AppConfig::default(), paths, false, false, false), root)
    }

    /// A finished scan of `file`, saved in the history folder.
    pub(in crate::gui) fn saved_scan(app: &CyberScannerApp, file: &Path, risk: u8) -> CompletedScan {
        let (sha256, size) = compute_fast_sha256_and_size(file).unwrap();
        let local = scan_flow::minimal_local_report(file, &sha256, size, "NotSigned");
        let bundle = MultiScanBundle { sha256, results: vec![] };
        let mut analysis = build_incomplete_analysis(&local, &bundle, "ai_failed", "test");
        analysis.risk_score = risk;
        analysis.verdict = if risk >= 70 { "MALICIOUS_NON_CRACK" } else { "CLEAN" }.into();
        let status = ScanRecordStatus::Completed;
        let saved = save_reports_with_status(
            None, &app.paths.reports_dir, &local, &bundle, &analysis, "test", "test", false, status, None,
        )
        .unwrap();
        CyberScannerApp::load_file_report_from_dir(&saved.dir).unwrap()
    }

    pub(in crate::gui) fn wait_until(app: &mut CyberScannerApp, done: impl Fn(&CyberScannerApp) -> bool) {
        let started = Instant::now();
        while !done(app) {
            assert!(started.elapsed() < Duration::from_secs(20), "nothing happened");
            app.drain_events();
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    pub(in crate::gui) fn shown_text(app: &mut CyberScannerApp, draw: impl Fn(&mut CyberScannerApp, &egui::Context)) -> String {
        fn collect(shape: &egui::Shape, out: &mut String) {
            match shape {
                egui::Shape::Text(t) => {
                    out.push_str(&t.galley.job.text);
                    out.push('\n');
                }
                egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| collect(s, out)),
                _ => {}
            }
        }
        let ctx = egui::Context::default();
        apply_cyber_theme(&ctx, &app.cfg.ui);
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(1000.0, 800.0));
        let mut text = String::new();
        // A new window is invisible in its first frame, while egui measures it.
        for _ in 0..2 {
            let input = egui::RawInput { screen_rect: Some(screen), ..Default::default() };
            let output = ctx.run(input, |ctx| draw(app, ctx));
            text.clear();
            output.shapes.iter().for_each(|s| collect(&s.shape, &mut text));
        }
        text
    }

    #[test]
    fn nothing_is_uploaded_before_the_user_agreed() {
        let (mut app, root) = test_app("consent");
        let file = root.join("new.exe");
        fs::write(&file, b"MZ new").unwrap();
        for p in ScannerProvider::ALL {
            app.cfg.scanners.get_mut(p).enabled = p == ScannerProvider::Virustotal;
        }

        // Without a key nothing can be uploaded, so there is nothing to ask.
        assert!(!app.ask_before_first_upload(&[ScannerProvider::Virustotal], true, |_, _| {}));
        app.cfg.scanners.virustotal.api_key = "key".into();
        assert!(!app.ask_before_first_upload(&[ScannerProvider::Virustotal], false, |_, _| {}));
        assert!(!app.ask_before_first_upload(&[ScannerProvider::Malwarebazaar], true, |_, _| {}));

        app.start_or_resume_scan(file.clone(), false, None);
        assert!(matches!(app.prompt, Some(Prompt::FirstUpload(_))) && !app.scanning && app.scan_control.is_none());
        let text = shown_text(&mut app, |app, ctx| app.ui_prompt(ctx));
        assert!(text.contains("sent in full to: VirusTotal") && text.contains("HASH ONLY"), "{text}");

        app.batch_items = vec![BatchItem { path: file, rel_label: "new.exe".into(), status: BatchItemStatus::Queued }];
        app.prompt = None;
        app.run_batch_indices(vec![0]);
        assert!(app.prompt.is_some() && !app.batch_running);

        app.prompt = None;
        app.cfg.preferences.upload_consent = true;
        assert!(!app.ask_before_first_upload(&[ScannerProvider::Virustotal], true, |_, _| {}));
        drop(app);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_known_file_is_recognized_even_under_another_name() {
        let (mut app, root) = test_app("known");
        let (first, copy, other) = (root.join("a.exe"), root.join("b.exe"), root.join("c.exe"));
        fs::write(&first, b"MZ same").unwrap();
        fs::write(&copy, b"MZ same").unwrap();
        fs::write(&other, b"MZ diff").unwrap();
        saved_scan(&app, &first, 5);
        app.refresh_history();

        // Asked while the history is still loading, as with "Send to" at start.
        app.scan_unless_known(copy.clone());
        wait_until(&mut app, |app| app.prompt.is_some());
        let Some(Prompt::AlreadyScanned { path, entry }) = &app.prompt else { panic!("wrong question") };
        assert_eq!((path, entry.display_name.as_str()), (&copy, "a.exe"));
        assert!(!app.scanning);
        assert!(shown_text(&mut app, |app, ctx| app.ui_prompt(ctx)).contains("OPEN RESULT"));

        let sha = compute_fast_sha256_and_size(&other).unwrap().0;
        assert!(app.find_finished_scan(&sha).is_none() && app.find_finished_scan("").is_none());
        drop(app);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_locked_archive_opens_the_password_box() {
        let (mut app, root) = test_app("locked");
        let event = |tried| GuiEvent::ArchiveExtracted("files.rar".into(), Err(ExtractError::NeedsPassword { tried }));
        for tried in [false, true] {
            app.tx.send(event(tried)).unwrap();
            app.drain_events();
            let text = shown_text(&mut app, |app, ctx| app.ui_prompt(ctx));
            assert!(text.contains("files.rar"), "{text}");
            assert_eq!(text.contains("does not open it"), tried);
        }
        drop(app);
        fs::remove_dir_all(root).unwrap();
    }
}
