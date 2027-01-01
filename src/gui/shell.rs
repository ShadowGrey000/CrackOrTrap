//! The window itself: sidebar, status bar, shortcuts and page switching.

use super::*;

impl CyberScannerApp {
    pub(super) fn pick_files_to_scan(&mut self) {
        if let Some(files) = rfd::FileDialog::new()
            .set_title("Choose one or more files to scan")
            .pick_files()
        {
            self.start_targets(files, false);
        }
    }

    pub(super) fn pick_folder_to_audit(&mut self) {
        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
            self.start_folder_scan(dir);
        }
    }

    pub(super) fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        use egui::{Key, Modifiers};
        if self.backup_modal.is_some() || self.prompt.is_some() {
            return;
        }
        let pressed = |modifiers: Modifiers, key: Key| ctx.input_mut(|i| i.consume_key(modifiers, key));
        for (key, page) in [
            (Key::Num1, SidebarPage::Dashboard),
            (Key::Num2, SidebarPage::AiChat),
            (Key::Num3, SidebarPage::History),
            (Key::Num4, SidebarPage::ApiConfig),
            (Key::Num5, SidebarPage::UiSettings),
        ] {
            if pressed(Modifiers::COMMAND, key) {
                self.page = page;
            }
        }
        // The combination with more modifiers has to be consumed first.
        let folder = pressed(Modifiers::COMMAND | Modifiers::SHIFT, Key::O);
        let file = pressed(Modifiers::COMMAND, Key::O);
        let rescan = pressed(Modifiers::NONE, Key::F5);
        if self.scan_control.is_some() {
            return;
        }
        if folder {
            self.pick_folder_to_audit();
        } else if file {
            self.pick_files_to_scan();
        } else if rescan {
            if let Some(path) = self.current.as_ref().and_then(|c| c.filepath.clone()) {
                self.start_scan(path, true);
            }
        }
    }
}

impl eframe::App for CyberScannerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        self.deliver_attention(ctx);
        self.flush_config(ctx);

        // Apply deferred startup maximize AFTER Windows creates and DPI-scales the normal window
        // (avoids the winit/eframe Windows bug where WS_MAXIMIZE + inner_size shrinks to top-left).
        self.startup_frames = self.startup_frames.saturating_add(1);
        if self.pending_startup_maximize {
            if self.startup_frames >= 2 {
                ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(true));
                self.pending_startup_maximize = false;
            }
            ctx.request_repaint();
        }

        // Track window size & maximized state after startup settles so they persist cleanly across restarts
        if self.startup_frames > 5 {
            let (vp_max, vp_min, vp_rect) = ctx.input(|i| {
                let vp = i.viewport();
                (
                    vp.maximized.unwrap_or(false),
                    vp.minimized.unwrap_or(false),
                    vp.inner_rect,
                )
            });
            if !vp_min {
                self.cfg.ui.window_maximized = vp_max;
                if !vp_max {
                    if let Some(r) = vp_rect {
                        let w = r.width().clamp(960.0, 7680.0);
                        let h = r.height().clamp(620.0, 4320.0);
                        if (w - self.cfg.ui.window_width).abs() > 1.0 {
                            self.cfg.ui.window_width = w;
                        }
                        if (h - self.cfg.ui.window_height).abs() > 1.0 {
                            self.cfg.ui.window_height = h;
                        }
                    }
                }
            }
        }

        if self.scanning
            || self.ai_retrying
            || self.batch_running
            || self.single_scanning.is_some()
            || self.chat_waiting
            || self.history_loading
            || self.extracting_archive
            || self.checking_file.is_some()
            || self.comparing
            || self.quarantine_busy
            || !self.ai_summarizing_targets.is_empty()
            || self.ai_model_states.iter().any(|s| s.loading)
            || self.ai_test_states.iter().any(|s| s.testing)
            || self.scanner_test_states.iter().any(|s| s.testing)
        {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
        if self.download_watcher.is_some() {
            // Its findings arrive while nobody touches the window.
            ctx.request_repaint_after(Duration::from_secs(2));
        }
        if let Some((text, _, shown_at)) = &self.toast {
            // Long messages stay up long enough to be read.
            let visible_ms = (2_500 + 45 * text.chars().count() as u64).clamp(4_000, 15_000);
            if shown_at.elapsed() > Duration::from_millis(visible_ms) {
                self.toast = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(250));
            }
        }

        // Native OS drag-and-drop anywhere on the window (files OR entire folders!)
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        let dropped: Vec<PathBuf> = dropped.into_iter().filter_map(|f| f.path).collect();
        if !dropped.is_empty() {
            self.start_targets(dropped, false);
        }

        self.handle_shortcuts(ctx);

        let pal = styles::palette_for(&self.cfg.ui.accent_theme);
        styles::store_palette(ctx, pal);
        let theme_col = pal.accent;
        let signal = pal.style == styles::UiStyle::Signal;
        let sidebar_fill = pal.sidebar;
        let sidebar_edge = pal.border;

        // ── LEFT SIDEBAR NAVIGATION & QUICK SCANNER TOGGLES (RESIZABLE!) ─────
        let side_resp = egui::SidePanel::left("cyber_sidebar")
            .resizable(true)
            .default_width(self.cfg.ui.sidebar_width.clamp(190.0, 420.0))
            .width_range(190.0..=420.0)
            .frame(
                Frame::new()
                    .fill(sidebar_fill)
                    .inner_margin(Margin::same(12))
                    .stroke(Stroke::new(1.0_f32, sidebar_edge)),
            )
            .show(ctx, |ui| {
                ScrollArea::vertical()
                    .id_salt("cyber_sidebar_main_scroll")
                    .auto_shrink([false; 2])
                    .show(ui, |ui| {
                        styles::sidebar_brand(ui, pal);
                        ui.add_space(10.0);

                        // Primary Scan File + Scan Folder Buttons
                        ui.horizontal(|ui| {
                            let busy = self.scan_control.is_some();
                            let scan_btn = egui::Button::new(
                                RichText::new(" + FILE ")
                                    .font(FontId::monospace(12.0))
                                    .color(pal.accent_ink)
                                    .strong(),
                            )
                            .fill(theme_col)
                            .corner_radius(CornerRadius::same(pal.control_radius));
                            if ui
                                .add_enabled(!busy, scan_btn)
                                .on_hover_text(
                                    "Pick one or more files to scan with all checked scanners (Ctrl+O).\n\
                                     Read-only: the file is NEVER executed.",
                                )
                                .clicked()
                            {
                                self.pick_files_to_scan();
                            }

                            let folder_btn = egui::Button::new(
                                RichText::new(" + FOLDER ")
                                    .font(FontId::monospace(11.5))
                                    .color(theme_col)
                                    .strong(),
                            )
                            .fill(pal.card_alt)
                            .stroke(Stroke::new(1.0_f32, theme_col))
                            .corner_radius(CornerRadius::same(pal.control_radius));
                            if ui
                                .add_enabled(!busy, folder_btn)
                                .on_hover_text(
                                    "Audit an entire folder (e.g. a downloaded game or crack release).\n\
                                     Automatically queues all .exe, .dll, .msi, .lnk, scripts, and archives (up to 50 files).",
                                )
                                .clicked()
                            {
                                self.pick_folder_to_audit();
                            }
                        });

                        ui.add_space(12.0);
                        ui.label(RichText::new("WORKSPACE").font(FontId::monospace(9.5)).color(tone::muted()));
                        ui.add_space(4.0);

                        sidebar_nav_btn(
                            ui,
                            "◉",
                            "Dashboard",
                            None,
                            SidebarPage::Dashboard,
                            &mut self.page,
                            theme_col,
                            "Main results view: unified Summary tab + dedicated tabs for each scanner.",
                        );
                        sidebar_nav_btn(
                            ui,
                            "◆",
                            "AI Analyst",
                            Some(self.chat_history.len()),
                            SidebarPage::AiChat,
                            &mut self.page,
                            theme_col,
                            "Ask follow-up questions to the AI about the currently scanned file.",
                        );
                        sidebar_nav_btn(
                            ui,
                            "◷",
                            "History",
                            Some(self.history_items.len()),
                            SidebarPage::History,
                            &mut self.page,
                            theme_col,
                            "Browse past scans saved in reports/ and reload any scan back into the HUD.",
                        );

                        ui.add_space(8.0);
                        ui.label(RichText::new("CONFIGURATION").font(FontId::monospace(9.5)).color(tone::muted()));
                        ui.add_space(4.0);

                        sidebar_nav_btn(
                            ui,
                            "⚙",
                            "API & Scanners",
                            None,
                            SidebarPage::ApiConfig,
                            &mut self.page,
                            theme_col,
                            "Edit API keys, custom URLs, and switch Scanner or AI providers (Gemini, OpenAI, LM Studio, Ollama, Claude).",
                        );
                        sidebar_nav_btn(
                            ui,
                            "≡",
                            "UI & Settings",
                            None,
                            SidebarPage::UiSettings,
                            &mut self.page,
                            theme_col,
                            "Customize display DPI zoom, font size, cyber accent color theme, sidebar width, and app preferences.",
                        );

                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(6.0);

                        // Quick Multi-Scanner Selector — all 12 scanners + 1-Click Presets!
                        ui.label(
                            RichText::new("ACTIVE SCANNERS")
                                .font(FontId::monospace(10.5))
                                .color(theme_col)
                                .strong(),
                        )
                        .on_hover_text("Check any combination of scanners—all checked scanners run in parallel and get their own result tab.");
                        ui.add_space(4.0);

                        // 1-Click Scan Presets (Quick / Deep / Offline)
                        ui.horizontal(|ui| {
                            let q_btn = egui::Button::new(
                                RichText::new("QUICK")
                                    .font(FontId::monospace(9.5))
                                    .color(pal.info)
                                    .strong(),
                            )
                            .fill(pal.card_alt)
                            .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(pal.info.r(), pal.info.g(), pal.info.b(), 150)))
                            .corner_radius(CornerRadius::same(pal.control_radius.min(4)));
                            if ui
                                .add(q_btn)
                                .on_hover_text("Quick (~5s): VirusTotal + MalwareBazaar + ThreatFox + Win Defender + Detect It Easy + Local PE/YARA-X")
                                .clicked()
                            {
                                self.apply_scan_preset("quick");
                            }

                            let d_btn = egui::Button::new(
                                RichText::new("DEEP")
                                    .font(FontId::monospace(9.5))
                                    .color(pal.purple)
                                    .strong(),
                            )
                            .fill(pal.card_alt)
                            .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(pal.purple.r(), pal.purple.g(), pal.purple.b(), 150)))
                            .corner_radius(CornerRadius::same(pal.control_radius.min(4)));
                            if ui
                                .add(d_btn)
                                .on_hover_text("Deep (Full): Enables ALL configured cloud sandboxes + ALL offline engines (Defender, DIE, capa, FLOSS, YARA-X)")
                                .clicked()
                            {
                                self.apply_scan_preset("deep");
                            }

                            let o_btn = egui::Button::new(
                                RichText::new("OFFLINE")
                                    .font(FontId::monospace(9.5))
                                    .color(pal.good)
                                    .strong(),
                            )
                            .fill(pal.card_alt)
                            .stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(pal.good.r(), pal.good.g(), pal.good.b(), 150)))
                            .corner_radius(CornerRadius::same(pal.control_radius.min(4)));
                            if ui
                                .add(o_btn)
                                .on_hover_text("Offline (Zero Upload): ONLY local tools — Win Defender + Detect It Easy + Mandiant capa + FLOSS + Local PE/YARA-X")
                                .clicked()
                            {
                                self.apply_scan_preset("offline");
                            }
                        });
                        ui.add_space(5.0);

                        ui.spacing_mut().interact_size.y = 18.0; // keep all scanners in view
                        let mut toggled = false;
                        for p in ScannerProvider::ALL {
                            let prof = self.cfg.scanners.get_mut(p);
                            let needs_key = p.requires_api_key() && prof.api_key.trim().is_empty();
                            let led_col = if !prof.enabled {
                                pal.border
                            } else if needs_key {
                                pal.warn
                            } else if p.is_local_only() {
                                pal.purple
                            } else {
                                pal.good
                            };
                            let tip = scanner_tooltip(p);
                            let portal_url = p.api_portal_url();

                            ui.horizontal(|ui| {
                                if ui.checkbox(&mut prof.enabled, "").on_hover_text(&tip).changed() {
                                    toggled = true;
                                }
                                ui.label(RichText::new("●").font(FontId::monospace(10.0)).color(led_col))
                                    .on_hover_text(if !prof.enabled {
                                        "Disabled"
                                    } else if needs_key {
                                        "Enabled, but API key is missing — click the scanner name to get your API key"
                                    } else if p.is_local_only() {
                                        "Enabled (offline, no API key needed)"
                                    } else {
                                        "Enabled and ready"
                                    });
                                let name_text = if portal_url.is_some() {
                                    format!("{} ↗", p.short_label())
                                } else {
                                    p.short_label().to_string()
                                };
                                let mut lbl_resp = ui.add(
                                    egui::Label::new(
                                        RichText::new(name_text)
                                            .font(FontId::monospace(11.0))
                                            .color(if prof.enabled { pal.text } else { pal.muted }),
                                    )
                                    .sense(if portal_url.is_some() {
                                        Sense::click()
                                    } else {
                                        Sense::hover()
                                    }),
                                );
                                if portal_url.is_some() {
                                    lbl_resp = lbl_resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                                }
                                let lbl_resp = lbl_resp.on_hover_text(&tip);
                                if let Some(url) = portal_url {
                                    if lbl_resp.clicked() {
                                        let _ = open::that(url);
                                    }
                                }
                            });
                            if prof.enabled && needs_key {
                                ui.label(
                                    RichText::new("   ↳ API key needed")
                                        .font(FontId::monospace(9.5))
                                        .color(pal.warn),
                                );
                            }
                        }

                        // Local PE & YARA-X offline scanner checkbox right alongside all other scanners!
                        let local_on = self.cfg.preferences.enable_local_pe_yarax;
                        let local_tip = "100% offline scan on your PC: inspects Windows PE structure, digital signature, ZIP contents, and VirusTotal YARA-X pattern rules.\nRead-only: never executes the file.";
                        ui.horizontal(|ui| {
                            if ui
                                .checkbox(&mut self.cfg.preferences.enable_local_pe_yarax, "")
                                .on_hover_text(local_tip)
                                .changed()
                            {
                                toggled = true;
                            }
                            ui.label(
                                RichText::new("●")
                                    .font(FontId::monospace(10.0))
                                    .color(if local_on { pal.purple } else { pal.border }),
                            )
                            .on_hover_text(if local_on {
                                "Enabled (offline, no API key needed)"
                            } else {
                                "Disabled (only fast SHA-256 hash will be computed)"
                            });
                            ui.label(
                                RichText::new("Local PE & YARA-X")
                                    .font(FontId::monospace(11.0))
                                    .color(if local_on { pal.text } else { pal.muted }),
                            )
                            .on_hover_text(local_tip);
                        });

                        if toggled {
                            self.cfg_dirty = Some(Instant::now());
                        }

                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(6.0);

                        ui.label(RichText::new("OPTIONS").font(FontId::monospace(10.0)).color(tone::muted()));
                        let mut opt_changed = false;
                        if ui
                            .checkbox(
                                &mut self.opt_no_upload,
                                RichText::new("Hash-Only (No Upload)").font(FontId::monospace(11.0)),
                            )
                            .on_hover_text(
                                "Only sends the file's SHA-256 fingerprint to cloud scanners—never uploads your file.\n\
                                 Best for private files or instant 2-second lookups without waiting in upload queues.",
                            )
                            .changed()
                        {
                            self.cfg.preferences.allow_upload_by_default = !self.opt_no_upload;
                            opt_changed = true;
                        }
                        if ui
                            .checkbox(
                                &mut self.opt_deep,
                                RichText::new("Deep VT Relationships").font(FontId::monospace(11.0)),
                            )
                            .on_hover_text(
                                "Fetches extra VirusTotal intelligence (contacted IPs/domains, dropped files, parent archives).\n\
                                 Adds ~45–60s on VirusTotal's free 4 req/min tier due to polite rate-limit pauses.",
                            )
                            .changed()
                        {
                            self.cfg.preferences.deep_vt_relationships = self.opt_deep;
                            opt_changed = true;
                        }
                        if opt_changed {
                            self.cfg_dirty = Some(Instant::now());
                        }

                        ui.add_space(10.0);
                        Frame::new()
                            .fill(pal.card)
                            .stroke(Stroke::new(1.0_f32, pal.border))
                            .corner_radius(CornerRadius::same(pal.control_radius))
                            .inner_margin(Margin::same(8))
                            .show(ui, |ui| {
                                let w = (ui.available_width() - 4.0).max(140.0);
                                ui.set_width(w);
                                let chain = self.cfg.ai.active_chain();
                                let primary = self.cfg.ai.primary_profile();
                                ui.label(
                                    RichText::new("AI FOR NEXT MISSION")
                                        .font(FontId::monospace(9.5))
                                        .color(pal.muted),
                                );
                                self.ui_ai_mission_picker(ui, "sidebar_ai_mission_cb", (w - 8.0).max(120.0));
                                ui.add_space(2.0);
                                match self.ai_mission_target {
                                    AiMissionTarget::AutoFailover => {
                                        if chain.len() > 1 {
                                            ui.label(
                                                RichText::new(format!(
                                                    "Failover: {} + {} backup(s)",
                                                    primary.display_label(0),
                                                    chain.len() - 1
                                                ))
                                                .font(FontId::monospace(9.5))
                                                .color(pal.good),
                                            );
                                        } else {
                                            let m = if primary.model.trim().is_empty() {
                                                "auto fallback"
                                            } else {
                                                primary.model.trim()
                                            };
                                            ui.label(
                                                RichText::new(format!("{} · {m}", primary.display_label(0)))
                                                    .font(FontId::monospace(9.5))
                                                    .color(pal.muted),
                                            );
                                        }
                                    }
                                    AiMissionTarget::Specific(i) => {
                                        if let Some(p) = self.cfg.ai.profiles.get(i) {
                                            let mode_tag = if p.free_only { " · FREE ONLY" } else { "" };
                                            ui.label(
                                                RichText::new(format!(
                                                    "Pinned API #{} ({}{mode_tag})",
                                                    i + 1,
                                                    p.provider.as_str()
                                                ))
                                                .font(FontId::monospace(9.5))
                                                .color(if p.free_only { pal.good } else { theme_col }),
                                            );
                                        }
                                    }
                                }
                            });
                    });
            });

        // Automatically persist resized sidebar width when the user drags its edge!
        let cur_sb_w = side_resp.response.rect.width().clamp(190.0, 420.0);
        if (cur_sb_w - self.cfg.ui.sidebar_width).abs() > 2.0 && !ctx.input(|i| i.pointer.any_down()) {
            self.cfg.ui.sidebar_width = cur_sb_w;
            self.cfg_dirty = Some(Instant::now());
        }

        // Take one snapshot for the skip buttons and the live status in both panels.
        let active_scanners = self.scan_control.as_ref()
            .map(ScanControl::active_scanners).unwrap_or_default();
        let show_signal_scan = self.scanning && self.page == SidebarPage::Dashboard;
        let parallel_status = if self.scan_phase == 2 {
            if active_scanners.is_empty() {
                "Waiting for scanner results…".into()
            } else {
                let labels: Vec<_> = active_scanners.iter().map(|(target, _)| target.label()).collect();
                format!("Active scanners: {}", labels.join(", "))
            }
        } else {
            self.scan_status.clone()
        };

        // ── BOTTOM STATUS BAR ─────────────────────────────────────────────────
        egui::TopBottomPanel::bottom("cyber_status")
            .frame(
                Frame::new()
                    .fill(sidebar_fill)
                    .inner_margin(Margin::symmetric(14, 6))
                    .stroke(Stroke::new(1.0_f32, sidebar_edge)),
            )
            .show(ctx, |ui| {
                if let Some(control) = self.scan_control.as_ref().filter(|_| !show_signal_scan) {
                    ui.horizontal_wrapped(|ui| {
                        let ctx_lbl = if self.batch_running {
                            format!(
                                "Folder audit ({}):",
                                self.batch_folder_name.as_deref().unwrap_or("active")
                            )
                        } else if self.ai_retrying {
                            "Retrying AI synthesis:".into()
                        } else if self.single_scanning.is_some() {
                            "Single-scanner run:".into()
                        } else {
                            "Background scan:".into()
                        };
                        ui.label(
                            RichText::new(ctx_lbl)
                                .font(FontId::monospace(10.5))
                                .color(pal.muted),
                        );
                        scan_controls(ui, control, &active_scanners, signal);
                    });
                }
                ui.horizontal(|ui| {
                    if let Some((ref msg, col, _)) = self.toast {
                        ui.label(
                            RichText::new(format!("▸ {msg}"))
                                .font(FontId::monospace(11.5))
                                .color(col)
                                .strong(),
                        );
                    } else if self.ai_retrying {
                        ui.label(
                            RichText::new("▸ RETRYING AI SYNTHESIS :: Querying configured AI API chain...")
                                .font(FontId::monospace(11.5))
                                .color(tone::purple())
                                .strong(),
                        );
                    } else if self.scanning {
                        let timer = self
                            .scan_started_at
                            .map(|t| format!(" [{}]", format_elapsed_timer(t.elapsed())))
                            .unwrap_or_default();
                        let paused = self
                            .scan_control
                            .as_ref()
                            .is_some_and(|control| control.state() == ScanState::Paused);
                        let scan_word = if paused { "PAUSED" } else { "SCANNING" };
                        // The scan workspace already lists the scanners, so show the latest step there.
                        let step = match self.live_logs.last() {
                            Some(line) if show_signal_scan => {
                                line.split_once("] ").map_or(line.as_str(), |(_, msg)| msg)
                            }
                            _ => &parallel_status,
                        };
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("▸ {scan_word}{timer} :: {step}"))
                                    .font(FontId::monospace(11.5))
                                    .color(tone::info()),
                            )
                            .truncate(),
                        );
                    } else if self.batch_running {
                        let timer = self
                            .batch_started_at
                            .map(|t| format!(" [{}]", format_elapsed_timer(t.elapsed())))
                            .unwrap_or_default();
                        ui.label(
                            RichText::new(format!("▸ FOLDER AUDIT{timer} :: {}", self.batch_status))
                                .font(FontId::monospace(11.5))
                                .color(tone::purple())
                                .strong(),
                        );
                    } else if let Some((_, ref s_msg, started_at)) = self.single_scanning {
                        let timer = format_elapsed_timer(started_at.elapsed());
                        ui.label(
                            RichText::new(format!("▸ SINGLE-SCANNER [{timer}] :: {s_msg}"))
                                .font(FontId::monospace(11.5))
                                .color(tone::info())
                                .strong(),
                        );
                    } else {
                        let ready = format!(
                            "▸ READY :: {} scanners active  |  Drag & drop any file or folder to scan",
                            self.cfg.scanners.enabled_providers().len()
                                + usize::from(self.cfg.preferences.enable_local_pe_yarax)
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(ready)
                                    .font(FontId::monospace(11.0))
                                    .color(tone::muted()),
                            )
                            .truncate(),
                        )
                        .on_hover_text(self.cfg.enabled_scanner_summary());
                    }
                });
            });

        self.ui_notices(ctx);

        // ── MAIN CENTRAL WORKSPACE ────────────────────────────────────────────
        egui::CentralPanel::default()
            .frame(Frame::new().fill(ctx.style().visuals.panel_fill).inner_margin(Margin::same(
                if self.cfg.ui.compact_mode { 10 } else { 18 },
            )))
            .show(ctx, |ui| {
                if self.cfg.ui.show_cyber_grid {
                    paint_cyber_grid(ui, signal);
                }

                // Every page, result tab and opened report keeps its own scroll position.
                let page_id = match self.page {
                    SidebarPage::Dashboard => format!("{:?}/{}", self.result_tab, self.view_seq),
                    page => format!("{page:?}"),
                };
                ui.push_id(page_id, |ui| match self.page {
                    SidebarPage::Dashboard if show_signal_scan => {
                        self.ui_signal_scan(ui, &active_scanners);
                    }
                    SidebarPage::Dashboard => self.ui_dashboard(ui),
                    SidebarPage::AiChat => self.ui_ai_chat(ui),
                    SidebarPage::ApiConfig => self.ui_api_config(ui),
                    SidebarPage::UiSettings => self.ui_display_settings(ctx, ui),
                    SidebarPage::History => self.ui_history(ui),
                });
            });

        // Encrypted Export / Import Settings Passphrase Modal
        if self.backup_modal.is_some() {
            self.ui_backup_modal(ctx);
        }
        self.ui_prompt(ctx);

        // Drag-and-drop full-window cyber overlay
        if ctx.input(|i| !i.raw.hovered_files.is_empty()) {
            let screen = ctx.screen_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("drop_overlay"),
            ));
            painter.rect_filled(
                screen,
                CornerRadius::ZERO,
                tone::tint(tone::canvas(), 225),
            );
            painter.rect_stroke(
                screen.shrink(36.0),
                CornerRadius::same(8),
                Stroke::new(2.5_f32, tone::info()),
                StrokeKind::Inside,
            );
            painter.text(
                screen.center(),
                egui::Align2::CENTER_CENTER,
                format!(
                    "◆ DROP FILE OR FOLDER TO SCAN WITH: {} ◆",
                    self.cfg.enabled_scanner_summary().to_uppercase()
                ),
                FontId::new(20.0, FontFamily::Monospace),
                tone::info(),
            );
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Background work may need a moment to stop. Nobody has to watch that.
        crate::win::hide_windows();
        if let Some(ref control) = self.scan_control {
            control.cancel();
        }
        let _ = self.write_config();
    }
}

impl Drop for CyberScannerApp {
    fn drop(&mut self) {
        if let Some(ref control) = self.scan_control {
            control.cancel();
        }
        // A file must never be left half quarantined or half restored.
        self.rt.stop(Duration::from_secs(if self.quarantine_busy { 600 } else { 3 }));
    }
}

pub(super) fn scanner_tooltip(p: ScannerProvider) -> String {
    let (badge, has_sandbox, desc) = p.scan_mode_info();
    let env_line = if has_sandbox {
        "Testing Mode: Cloud Virtual Environment / Sandbox + Database Lookup"
    } else if p.is_local_only() {
        "Testing Mode: 100% Offline Local Engine (No Upload, No Cloud)"
    } else if badge.contains("HASH LOOKUP ONLY") {
        "Testing Mode: Hash Lookup Only in Database (Never Uploads Your File)"
    } else {
        "Testing Mode: Hash Lookup + Multi-AV File Upload (No VM Sandbox)"
    };
    match p.api_portal_url() {
        Some(url) => format!(
            "{}\n[{}]\n{}\n{}\n\n↗ Click the scanner name to open its API website:\n{}",
            p.display_name(),
            badge,
            env_line,
            desc,
            url
        ),
        None => format!(
            "{}\n[{}]\n{}\n{}",
            p.display_name(),
            badge,
            env_line,
            desc
        ),
    }
}

pub(super) fn sidebar_nav_btn(
    ui: &mut egui::Ui,
    icon: &str,
    label: &str,
    count: Option<usize>,
    page: SidebarPage,
    active: &mut SidebarPage,
    accent: Color32,
    tooltip: &str,
) {
    let pal = styles::current(ui);
    let is_active = *active == page;
    let w = ui.available_width().max(120.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 32.0), Sense::click());
    let hovered = resp.hovered();

    let bg = if is_active {
        Color32::from_rgba_unmultiplied(
            accent.r(),
            accent.g(),
            accent.b(),
            if pal.is_light { 34 } else { 32 },
        )
    } else if hovered {
        if pal.is_light {
            Color32::from_rgba_unmultiplied(15, 25, 45, 12)
        } else {
            Color32::from_rgba_unmultiplied(255, 255, 255, 10)
        }
    } else {
        Color32::TRANSPARENT
    };
    let border = match pal.style {
        styles::UiStyle::Signal | styles::UiStyle::Daylight => {
            if is_active && pal.is_light {
                Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 110))
            } else {
                Stroke::NONE
            }
        }
        _ => {
            if is_active {
                Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 170))
            } else if hovered {
                Stroke::new(1.0_f32, pal.border)
            } else {
                Stroke::NONE
            }
        }
    };

    let cr = CornerRadius::same(pal.control_radius);
    let p = ui.painter();
    p.rect_filled(rect, cr, bg);
    if border != Stroke::NONE {
        p.rect_stroke(rect, cr, border, StrokeKind::Inside);
    }
    if is_active && matches!(pal.style, styles::UiStyle::CyberHud | styles::UiStyle::Obsidian | styles::UiStyle::Terminal) {
        let bar = Rect::from_min_size(
            Pos2::new(rect.min.x + 2.0, rect.min.y + 6.0),
            Vec2::new(3.0, rect.height() - 12.0),
        );
        p.rect_filled(bar, CornerRadius::same(pal.control_radius.min(2)), accent);
    }

    let fg = if is_active {
        accent
    } else if hovered {
        pal.text_strong
    } else {
        pal.text
    };

    p.text(
        Pos2::new(rect.min.x + 18.0, rect.center().y),
        egui::Align2::CENTER_CENTER,
        icon,
        FontId::monospace(12.5),
        fg,
    );
    p.text(
        Pos2::new(rect.min.x + 34.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        if pal.mono_ui { FontId::monospace(12.0) } else { FontId::proportional(13.0) },
        fg,
    );

    if let Some(n) = count.filter(|&n| n > 0) {
        let txt = n.to_string();
        let pill_col = if is_active { accent } else { pal.muted };
        let galley = p.layout_no_wrap(txt, FontId::monospace(10.0), pill_col);
        let pill_w = (galley.size().x + 12.0).max(22.0);
        let pill_h = 17.0_f32;
        let pill_rect = Rect::from_min_size(
            Pos2::new(rect.max.x - pill_w - 8.0, rect.center().y - pill_h * 0.5),
            Vec2::new(pill_w, pill_h),
        );
        p.rect_filled(
            pill_rect,
            CornerRadius::same(pal.control_radius.min(4)),
            if is_active { pal.canvas } else { Color32::from_rgba_unmultiplied(pill_col.r(), pill_col.g(), pill_col.b(), 28) },
        );
        p.rect_stroke(
            pill_rect,
            CornerRadius::same(pal.control_radius.min(4)),
            Stroke::new(0.8_f32, Color32::from_rgba_unmultiplied(pill_col.r(), pill_col.g(), pill_col.b(), 120)),
            StrokeKind::Inside,
        );
        p.galley(
            Pos2::new(
                pill_rect.center().x - galley.size().x * 0.5,
                pill_rect.center().y - galley.size().y * 0.5,
            ),
            galley,
            pill_col,
        );
    }

    if resp
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(tooltip)
        .clicked()
    {
        *active = page;
    }
    ui.add_space(3.0);
}
