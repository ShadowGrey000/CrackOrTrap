//! The result of one scanner.

use super::*;

impl CyberScannerApp {
    /// Launch the corresponding local offline tool directly on the currently scanned file!
    pub(super) fn launch_local_tool(&mut self, provider: ScannerProvider) {
        let target_path = self
            .current
            .as_ref()
            .and_then(|c| c.filepath.clone().or_else(|| {
                let p = PathBuf::from(&c.local.file_path);
                if p.is_file() { Some(p) } else { None }
            }));

        match provider {
            ScannerProvider::Die => {
                if let Some(die_gui) = find_bundled_tool("die/die.exe").or_else(|| find_bundled_tool("die.exe")) {
                    let mut cmd = std::process::Command::new(&die_gui);
                    if let Some(ref fp) = target_path {
                        cmd.arg(fp);
                    }
                    match cmd.spawn() {
                        Ok(_) => self.set_toast("Launched Detect It Easy GUI (die.exe)", tone::info()),
                        Err(e) => self.set_toast(format!("Failed launching die.exe: {e}"), tone::danger()),
                    }
                } else {
                    self.set_toast("tools/die/die.exe not found", tone::warn());
                }
            }
            ScannerProvider::Capa => {
                if let Some(capa_exe) = find_bundled_tool("capa.exe") {
                    let ps_cmd = if let Some(ref fp) = target_path {
                        format!(
                            "& '{}' -vv '{}'",
                            capa_exe.display().to_string().replace('\'', "''"),
                            fp.display().to_string().replace('\'', "''")
                        )
                    } else {
                        format!("& '{}' --help", capa_exe.display().to_string().replace('\'', "''"))
                    };
                    match std::process::Command::new("powershell")
                        .args(["-NoProfile", "-NoExit", "-Command", &ps_cmd])
                        .spawn()
                    {
                        Ok(_) => self.set_toast("Opened Mandiant capa (-vv) in PowerShell", tone::purple()),
                        Err(e) => self.set_toast(format!("Failed launching capa terminal: {e}"), tone::danger()),
                    }
                } else {
                    self.set_toast("tools/capa.exe not found", tone::warn());
                }
            }
            ScannerProvider::Floss => {
                if let Some(floss_exe) = find_bundled_tool("floss.exe") {
                    let ps_cmd = if let Some(ref fp) = target_path {
                        format!(
                            "& '{}' '{}'",
                            floss_exe.display().to_string().replace('\'', "''"),
                            fp.display().to_string().replace('\'', "''")
                        )
                    } else {
                        format!("& '{}' --help", floss_exe.display().to_string().replace('\'', "''"))
                    };
                    match std::process::Command::new("powershell")
                        .args(["-NoProfile", "-NoExit", "-Command", &ps_cmd])
                        .spawn()
                    {
                        Ok(_) => self.set_toast("Opened Mandiant FLOSS in PowerShell", tone::purple()),
                        Err(e) => self.set_toast(format!("Failed launching FLOSS terminal: {e}"), tone::danger()),
                    }
                } else {
                    self.set_toast("tools/floss.exe not found", tone::warn());
                }
            }
            ScannerProvider::WindowsDefender => {
                match open::that("windowsdefender://threat") {
                    Ok(_) => self.set_toast("Opened Windows Security (Virus & Threat Protection)", tone::info()),
                    Err(e) => self.set_toast(format!("Failed opening Windows Security: {e}"), tone::danger()),
                }
            }
            _ => {}
        }
    }

    /// Dedicated Tab for one individual Scanner — clean uniform full-width report.html-style panels
    /// showing ALL detailed data from that site + Scan-Only-With-This-Scanner split button!
    pub(super) fn ui_individual_scanner_tab(&mut self, ui: &mut egui::Ui, idx: usize, sr: &ScannerRunResult) {
        let pal = styles::current(ui);
        let theme_col = pal.accent;
        let scanner_ai = self
            .current
            .as_ref()
            .and_then(|c| c.analysis.summary_for_provider(sr.provider))
            .or_else(|| self.live_scanner_ai.get(&ScanTarget::Provider(sr.provider)))
            .cloned();
        let (_, raw_accent) = scanner_tab_badge(sr, scanner_ai.as_ref());
        let accent = raw_accent;
        let (mode_badge, has_sandbox, _) = sr.provider.scan_mode_info();
        let is_this_scanning = matches!(self.single_scanning, Some((i, _, _)) if i == idx);
        let any_busy = self.scan_control.is_some();

        // 1. Header Card + Local/Web Launcher + Single-Scanner Split Button + Ask AI + Universal Top Search Bar
        cyber_card(ui, accent, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(sr.provider_name.to_uppercase())
                        .font(FontId::new(15.5, FontFamily::Monospace))
                        .color(pal.text_strong)
                        .strong(),
                );
                neon_badge(ui, mode_badge, if has_sandbox { pal.purple } else { theme_col });
            });
            ui.label(
                RichText::new(format!("Query time: {:.2}s", sr.elapsed_ms as f32 / 1000.0))
                    .font(FontId::monospace(10.5))
                    .color(pal.muted),
            );
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                // Local Tool Launcher for offline scanners, or Open on Web / Configure Key for cloud scanners
                if sr.provider.is_local_only() {
                    let (loc_lbl, loc_tip) = match sr.provider {
                        ScannerProvider::Die => (
                            "↗ OPEN DIE GUI",
                            "Open the scanned file directly in Detect It Easy desktop GUI (tools/die/die.exe).",
                        ),
                        ScannerProvider::Capa => (
                            "↗ OPEN IN TERMINAL",
                            "Run Mandiant capa (-vv verbose) on this file in a local PowerShell window.",
                        ),
                        ScannerProvider::Floss => (
                            "↗ OPEN IN TERMINAL",
                            "Run Mandiant FLOSS on this file in a local PowerShell window.",
                        ),
                        ScannerProvider::WindowsDefender => (
                            "↗ OPEN WIN SECURITY",
                            "Open Windows Security (Virus & Threat Protection) locally.",
                        ),
                        _ => ("↗ OPEN TOOL", "Open local tool"),
                    };
                    if ui
                        .button(RichText::new(loc_lbl).font(FontId::monospace(11.0)).color(theme_col).strong())
                        .on_hover_text(loc_tip)
                        .clicked()
                    {
                        self.launch_local_tool(sr.provider);
                    }
                } else if let Some(ref intel) = sr.intel {
                    if ui
                        .button(RichText::new("↗ OPEN ON WEB").font(FontId::monospace(11.0)).color(theme_col))
                        .on_hover_text(format!("Open full report on {}", intel.web_url))
                        .clicked()
                    {
                        let _ = open::that(&intel.web_url);
                    }
                } else if sr.provider.requires_api_key()
                    && ui
                        .button(RichText::new("⚙ CONFIGURE KEY").font(FontId::monospace(11.0)).color(pal.warn))
                        .clicked()
                {
                    self.page = SidebarPage::ApiConfig;
                }

                // Split button: [↻ SCAN ONLY WITH <SCANNER> (∞) | ▾]
                let timeout_badge = self
                    .cfg
                    .preferences
                    .single_scan_limit
                    .short_badge(self.cfg.preferences.single_scan_custom_secs);
                let timeout_summary = self
                    .cfg
                    .preferences
                    .single_scan_limit
                    .summary(self.cfg.preferences.single_scan_custom_secs);
                let scan_label = if is_this_scanning {
                    format!("⏳ SCANNING {}...", sr.short_label.to_uppercase())
                } else {
                    format!("↻ SCAN ONLY WITH {} ({})", sr.short_label.to_uppercase(), timeout_badge)
                };
                let btn_fill = if any_busy { pal.card_alt } else { pal.good };
                let btn_ink = if any_busy {
                    pal.muted
                } else if pal.is_light {
                    Color32::WHITE
                } else {
                    tone::ink()
                };
                let cr = pal.control_radius;
                let popup_id = ui.make_persistent_id(format!("single_limit_popup_{idx}"));

                let arrow_resp = ui.scope(|ui| {
                    ui.spacing_mut().item_spacing.x = 1.0;
                    let main_btn = egui::Button::new(
                        RichText::new(scan_label)
                            .font(FontId::monospace(11.0))
                            .color(btn_ink)
                            .strong(),
                    )
                    .fill(btn_fill)
                    .corner_radius(CornerRadius {
                        nw: cr,
                        sw: cr,
                        ne: 0,
                        se: 0,
                    });
                    if ui
                        .add_enabled(!any_busy, main_btn)
                        .on_hover_text(format!(
                            "Scan/re-scan this file using ONLY {} (without re-running the other scanners).\nTime limit: {timeout_summary} (click ▾ to change).\nUpdates this tab and automatically refreshes the Summary.",
                            sr.provider_name
                        ))
                        .clicked()
                    {
                        self.start_single_scanner_scan(idx, sr.provider);
                    }

                    let arrow_btn = egui::Button::new(
                        RichText::new("▾")
                            .font(FontId::monospace(11.5))
                            .color(btn_ink)
                            .strong(),
                    )
                    .fill(btn_fill)
                    .corner_radius(CornerRadius {
                        nw: 0,
                        sw: 0,
                        ne: cr,
                        se: cr,
                    });
                    let arrow_r = ui
                        .add_enabled(!any_busy, arrow_btn)
                        .on_hover_text(format!(
                            "Change single-scanner time limit (current: {timeout_summary})."
                        ));
                    if arrow_r.clicked() {
                        ui.memory_mut(|mem| mem.toggle_popup(popup_id));
                    }
                    arrow_r
                }).inner;

                egui::popup::popup_below_widget(
                    ui,
                    popup_id,
                    &arrow_resp,
                    egui::PopupCloseBehavior::CloseOnClickOutside,
                    |ui| {
                        ui.set_min_width(155.0);
                        ui.label(
                            RichText::new("SINGLE-SCAN TIME LIMIT")
                                .font(FontId::monospace(9.5))
                                .color(pal.muted)
                                .strong(),
                        );
                        ui.separator();
                        let mut limit_changed = false;
                        for choice in SingleScanLimitChoice::ALL {
                            let selected = self.cfg.preferences.single_scan_limit == choice;
                            if ui.selectable_label(selected, choice.label()).clicked() {
                                self.cfg.preferences.single_scan_limit = choice;
                                limit_changed = true;
                                if choice != SingleScanLimitChoice::Custom {
                                    ui.memory_mut(|mem| mem.close_popup());
                                }
                            }
                        }
                        if self.cfg.preferences.single_scan_limit == SingleScanLimitChoice::Custom {
                            ui.separator();
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Seconds:").small().color(pal.muted));
                                if ui
                                    .add(
                                        egui::DragValue::new(&mut self.cfg.preferences.single_scan_custom_secs)
                                            .range(10..=86400)
                                            .suffix("s"),
                                    )
                                    .changed()
                                {
                                    limit_changed = true;
                                }
                            });
                        }
                        if limit_changed {
                            self.cfg_dirty = Some(Instant::now());
                        }
                    },
                );

                // On-demand isolated AI Summary button for THIS specific scanner!
                let this_target = ScanTarget::Provider(sr.provider);
                let is_summarizing = self.ai_summarizing_targets.contains(&this_target);
                let sum_lbl = if is_summarizing {
                    "⏳ AI...".to_string()
                } else if scanner_ai.is_some() {
                    "↻ AI SUMMARY".to_string()
                } else {
                    "⚡ AI SUMMARY".to_string()
                };
                let sum_btn = egui::Button::new(
                    RichText::new(sum_lbl)
                        .font(FontId::monospace(11.0))
                        .color(if is_summarizing { pal.muted } else { pal.accent })
                        .strong(),
                )
                .fill(pal.card_alt)
                .stroke(Stroke::new(1.0_f32, pal.accent));
                if ui
                    .add_enabled(!is_summarizing && !sr.was_skipped(), sum_btn)
                    .on_hover_text(format!(
                        "Generate or refresh an isolated AI Risk Score & Summary using ONLY {}'s report.",
                        sr.provider_name
                    ))
                    .clicked()
                {
                    self.request_scanner_ai_summary(this_target);
                }
                self.ui_ai_mission_picker(ui, &format!("scanner_tab_ai_{idx}"), 160.0);

                // Ask AI specifically about THIS scanner's results!
                let ai_ready = self.current.is_some() && !self.chat_waiting;
                let ask_btn = egui::Button::new(
                    RichText::new(format!("◆ ASK AI FOR {}", sr.short_label.to_uppercase()))
                        .font(FontId::monospace(11.0))
                        .color(if !ai_ready { pal.muted } else { Color32::WHITE })
                        .strong(),
                )
                .fill(if !ai_ready {
                    pal.card_alt
                } else {
                    Color32::from_rgba_unmultiplied(pal.purple.r(), pal.purple.g(), pal.purple.b(), if pal.is_light { 220 } else { 145 })
                })
                .stroke(Stroke::new(1.0_f32, pal.purple));
                if ui
                    .add_enabled(ai_ready, ask_btn)
                    .on_hover_text(if self.current.is_some() {
                        format!(
                            "Open AI Analyst and ask it to explain ONLY what {} found (detections, threat indicators, sandbox/MITRE) and whether it indicates real malware or a benign crack.",
                            sr.provider_name
                        )
                    } else {
                        "Available once the overall scan finishes.".to_string()
                    })
                    .clicked()
                {
                    let q = format!(
                        "Focus ONLY on the results from {} ({}). Explain in detail what this specific scanner found (detections, threat indicators, tags, sandbox behavior, MITRE techniques, or errors) and tell me clearly in plain English whether its specific findings mean this file acts as harmful malware/stealer or just a normal crack/false positive.",
                        sr.provider_name, sr.short_label
                    );
                    self.page = SidebarPage::AiChat;
                    self.send_chat_question(q);
                }

                // Universal Tab Search Bar right beside ASK AI!
                if !self.av_filter.is_empty()
                    && ui
                        .add(styles::small_button(RichText::new("✖").font(FontId::monospace(10.5)).color(tone::muted())))
                        .on_hover_text("Clear search filter")
                        .clicked()
                {
                    self.av_filter.clear();
                }
                ui.add(
                    TextEdit::singleline(&mut self.av_filter).margin(styles::INPUT_MARGIN)
                        .hint_text(styles::hint("Search all details..."))
                        .desired_width(185.0)
                        .font(FontId::monospace(11.0)),
                )
                .on_hover_text("Filter all detections, strings, capabilities, signatures, MITRE techniques, and artifacts in this tab.");
            });

            if let Some((s_idx, ref s_msg, started_at)) = self.single_scanning {
                if s_idx == idx {
                    let timer = format_elapsed_timer(started_at.elapsed());
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!("⏳ LIVE [{timer}] :: {s_msg}"))
                            .font(FontId::monospace(11.0))
                            .color(theme_col)
                            .strong(),
                    );
                }
            }

            if sr.was_skipped() {
                ui.add_space(8.0);
                ui.label(RichText::new("Skipped during this scan.").color(tone::muted()));
                return;
            }
            if let Some(ref err) = sr.error {
                ui.add_space(8.0);
                ui.label(RichText::new(format!("✖ {err}")).font(FontId::monospace(12.0)).color(tone::danger()));
                return;
            }

            if let Some(ref intel) = sr.intel {
                ui.add_space(6.0);
                if let Some(limit) = sr.analysis_limit() {
                    ui.label(RichText::new(limit).color(tone::warn()));
                }
                ui.horizontal_wrapped(|ui| {
                    let det_text = format!(
                        "{} MALICIOUS / {} SUSPICIOUS / {} TOTAL",
                        intel.stats.malicious,
                        intel.stats.suspicious,
                        intel.stats.total()
                    );
                    if sr.analysis_limit().is_none() {
                        neon_badge(ui, &det_text, accent);
                    }
                    if let Some(ref lbl) = intel.popular_threat_label {
                        neon_badge(ui, &format!("LABEL: {lbl}"), tone::warn());
                    }
                    if let Some(rep) = intel.reputation {
                        neon_badge(ui, &format!("SCORE: {rep}"), theme_col);
                    }
                    if let Some(ref fs) = intel.first_seen {
                        neon_badge(ui, &format!("FIRST SEEN: {fs}"), tone::muted());
                    }
                    if let Some(ref la) = intel.last_analysis {
                        neon_badge(ui, &format!("LAST: {la}"), tone::muted());
                    }
                    if let Some(ts) = intel.times_submitted {
                        neon_badge(ui, &format!("SUBMISSIONS: {ts}"), tone::muted());
                    }
                    if let Some(ref votes) = intel.total_votes {
                        let h = votes.get("harmless").and_then(|v| v.as_u64()).unwrap_or(0);
                        let m = votes.get("malicious").and_then(|v| v.as_u64()).unwrap_or(0);
                        if h > 0 || m > 0 {
                            neon_badge(ui, &format!("VOTES: +{h}/-{m}"), if m > h { tone::danger() } else { tone::good() });
                        }
                    }
                });
                if !intel.names_seen.is_empty() {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!(
                            "Known Filenames: {}",
                            intel.names_seen.iter().take(10).cloned().collect::<Vec<_>>().join("  •  ")
                        ))
                        .font(FontId::monospace(10.5))
                        .color(styles::current(ui).text),
                    );
                }
                if !intel.tags.is_empty() {
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("TAGS:").font(FontId::monospace(10.0)).color(tone::muted()));
                        for t in intel.tags.iter().take(24) {
                            neon_badge(ui, t, tone::purple());
                        }
                    });
                }
                for n in &intel.enrichment_notes {
                    ui.label(RichText::new(format!("ℹ {n}")).font(FontId::monospace(10.2)).color(tone::muted()));
                }
            }
        });

        // 1B. Dedicated Per-Scanner AI Summary & Score Gauges Card (matching the main Summary Hero!)
        if !sr.was_skipped() {
            let native_gauge = scanner_native_gauge(sr);
            let this_target = ScanTarget::Provider(sr.provider);
            let is_summarizing = self.ai_summarizing_targets.contains(&this_target);
            if let Some(ref sum) = scanner_ai {
                ui.add_space(10.0);
                ui_scanner_ai_summary_card(ui, &sr.short_label, sum, native_gauge.as_ref());
            } else if self.scanning || is_summarizing {
                ui.add_space(8.0);
                cyber_card(ui, pal.purple, |ui| {
                    ui.horizontal(|ui| {
                        if let Some((frac, val_txt, cap, col, tip)) = native_gauge.as_ref() {
                            draw_cyber_gauge(ui, *frac, val_txt, cap, *col, 74.0, tip);
                            ui.add_space(10.0);
                        }
                        ui.vertical(|ui| {
                            section_heading(ui, &format!("◆ AI SUMMARY — {}", sr.short_label.to_uppercase()), pal.purple);
                            if is_summarizing {
                                ui.label(
                                    RichText::new(format!(
                                        "⏳ Generating isolated AI Risk Score & Summary for {}...",
                                        sr.short_label
                                    ))
                                    .size(12.0)
                                    .color(pal.accent),
                                );
                            } else {
                                ui.label(
                                    RichText::new(format!(
                                        "AI is reserved for the final Summary once all scanners finish. Click below to summarize {} right now.",
                                        sr.short_label
                                    ))
                                    .size(12.0)
                                    .color(pal.muted),
                                );
                                ui.add_space(4.0);
                                if ui
                                    .button(
                                        RichText::new(format!("⚡ SUMMARIZE {} WITH AI NOW", sr.short_label.to_uppercase()))
                                            .font(FontId::monospace(10.8))
                                            .color(pal.accent)
                                            .strong(),
                                    )
                                    .clicked()
                                {
                                    self.request_scanner_ai_summary(this_target);
                                }
                            }
                        });
                    });
                });
            }
        }

        let Some(ref intel) = sr.intel else {
            return;
        };
        let raw = &intel.provider_raw_summary;

        // 2A. FileScan.io Threat Indicators
        if let Some(arr) = raw.get("threat_indicators").and_then(|v| v.as_array()) {
            if !arr.is_empty() {
                ui.add_space(10.0);
                cyber_card(ui, tone::warn(), |ui| {
                    section_heading(ui, &format!("FILESCAN.IO THREAT INDICATORS ({})", arr.len()), theme_col);
                    for (i_idx, ind) in arr.iter().enumerate() {
                        let gid = ind.get("id").and_then(|v| v.as_str()).unwrap_or("SIG");
                        let desc = ind.get("description").and_then(|v| v.as_str()).unwrap_or("");
                        let verdict = ind.get("verdict").and_then(|v| v.as_str()).unwrap_or("UNKNOWN");
                        let vlabel = ind.get("verdict_label").and_then(|v| v.as_str()).unwrap_or("");
                        let badge_txt = if !vlabel.is_empty() {
                            vlabel.replace('_', " ").to_uppercase()
                        } else {
                            verdict.to_uppercase()
                        };
                        let col = match verdict.to_uppercase().as_str() {
                            "MALICIOUS" => tone::danger(),
                            "LIKELY_MALICIOUS" => tone::warn(),
                            "SUSPICIOUS" => theme_col,
                            "NO_THREAT" | "BENIGN" => tone::good(),
                            _ => tone::muted(),
                        };
                        let sigs = ind.get("signals").and_then(|v| v.as_array());
                        let sig_count = sigs.map(|a| a.len()).unwrap_or(0);
                        let inner_w = (ui.available_width() - 20.0).max(120.0);
                        Frame::new()
                            .fill(styles::current(ui).card_alt)
                            .stroke(Stroke::new(1.0_f32, if verdict == "MALICIOUS" { tone::danger() } else { tone::border() }))
                            .corner_radius(CornerRadius::same(4))
                            .inner_margin(Margin::symmetric(8, 6))
                            .show(ui, |ui| {
                                ui.set_width(inner_w);
                                egui::CollapsingHeader::new(
                                    RichText::new(format!("[{gid}] {desc}  —  {badge_txt} ({sig_count} signals)"))
                                        .font(FontId::monospace(11.2))
                                        .color(col)
                                        .strong(),
                                )
                                .id_salt(format!("fs_ind_{i_idx}_{gid}"))
                                .default_open(
                                    verdict == "MALICIOUS"
                                        || verdict == "LIKELY_MALICIOUS"
                                        || vlabel.eq_ignore_ascii_case("high_risk")
                                        || vlabel.eq_ignore_ascii_case("confirmed_threat"),
                                )
                                .show(ui, |ui| {
                                    if let Some(marr) = ind.get("mitre").and_then(|v| v.as_array()) {
                                        if !marr.is_empty() {
                                            ui.horizontal_wrapped(|ui| {
                                                for m in marr {
                                                    if let Some(ms) = m.as_str() {
                                                        neon_badge(ui, ms, tone::purple());
                                                    }
                                                }
                                            });
                                            ui.add_space(3.0);
                                        }
                                    }
                                    if let Some(sarr) = sigs {
                                        for s in sarr {
                                            let txt = s.get("text").and_then(|v| v.as_str()).unwrap_or("");
                                            let strn = s.get("strength").and_then(|v| v.as_f64()).unwrap_or(0.0);
                                            let scol = if strn >= 0.9 { tone::danger() } else if strn >= 0.65 { tone::warn() } else { tone::text() };
                                            ui.label(
                                                RichText::new(format!("  • [{:.0}%] {txt}", strn * 100.0))
                                                    .font(FontId::monospace(10.8))
                                                    .color(scol),
                                            );
                                        }
                                    }
                                });
                            });
                        ui.add_space(4.0);
                    }
                });
            }
        }

        // 2A2. FileScan.io Extracted Files & Embedded Resources
        if let Some(ext_files) = raw.get("extracted_files").and_then(|v| v.as_array()) {
            if !ext_files.is_empty() {
                ui.add_space(10.0);
                cyber_card(ui, theme_col, |ui| {
                    section_heading(
                        ui,
                        &format!("FILESCAN.IO EXTRACTED FILES ({})", ext_files.len()),
                        theme_col,
                    );
                    for f in ext_files.iter().take(30) {
                        let nm = f.get("name").and_then(|v| v.as_str()).unwrap_or("file");
                        let mime = f.get("mime_type").and_then(|v| v.as_str()).unwrap_or("");
                        let sz = f.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                        let verd = f.get("verdict").and_then(|v| v.as_str()).unwrap_or("");
                        let sha = f.get("sha256").and_then(|v| v.as_str()).unwrap_or("");
                        let vcol = match verd.to_lowercase().as_str() {
                            "malicious" | "likely_malicious" | "high_risk" | "confirmed_threat" => tone::danger(),
                            "suspicious" | "low_risk" | "medium_risk" => tone::warn(),
                            "no_threat" | "no_threat_detected" | "benign" => tone::good(),
                            _ => tone::muted(),
                        };
                        ui.horizontal_wrapped(|ui| {
                            if !verd.is_empty() {
                                neon_badge(ui, &verd.replace('_', " ").to_uppercase(), vcol);
                            }
                            ui.label(
                                RichText::new(nm)
                                    .font(FontId::monospace(11.2))
                                    .color(styles::current(ui).text_strong)
                                    .strong(),
                            );
                            if !mime.is_empty() {
                                ui.label(RichText::new(format!("({mime})")).font(FontId::monospace(10.5)).color(theme_col));
                            }
                            if sz > 0 {
                                ui.label(
                                    RichText::new(crate::static_analyzer::format_size(sz))
                                        .font(FontId::monospace(10.2))
                                        .color(tone::muted()),
                                );
                            }
                            if sha.len() >= 16 {
                                ui.label(
                                    RichText::new(format!("{}...", &sha[..16]))
                                        .font(FontId::monospace(10.0))
                                        .color(tone::muted()),
                                );
                            }
                        });
                        ui.add_space(2.0);
                    }
                });
            }
        }

        // 2B. AlienVault OTX Threat Pulses
        if let Some(pulses) = raw.pointer("/pulse_info/pulses").and_then(|v| v.as_array()) {
            if !pulses.is_empty() {
                ui.add_space(10.0);
                cyber_card(ui, tone::warn(), |ui| {
                    section_heading(ui, &format!("ALIENVAULT OTX THREAT PULSES ({})", pulses.len()), tone::warn());
                    for p in pulses.iter().take(25) {
                        let nm = p.get("name").and_then(|v| v.as_str()).unwrap_or("Unnamed Pulse");
                        let author = p.pointer("/author/username").and_then(|v| v.as_str()).unwrap_or("unknown");
                        let created = p.get("created").and_then(|v| v.as_str()).unwrap_or("");
                        let desc = p.get("description").and_then(|v| v.as_str()).unwrap_or("");
                        let inner_w = (ui.available_width() - 20.0).max(120.0);
                        Frame::new()
                            .fill(styles::current(ui).card_alt)
                            .stroke(Stroke::new(1.0_f32, tone::border()))
                            .corner_radius(CornerRadius::same(4))
                            .inner_margin(Margin::symmetric(8, 6))
                            .show(ui, |ui| {
                                ui.set_width(inner_w);
                                ui.horizontal_wrapped(|ui| {
                                    neon_badge(ui, "PULSE", tone::warn());
                                    ui.label(RichText::new(nm).font(FontId::monospace(11.5)).color(styles::current(ui).text_strong).strong());
                                    ui.label(RichText::new(format!("by {author} • {created}")).font(FontId::monospace(10.0)).color(tone::muted()));
                                });
                                if !desc.is_empty() {
                                    ui.label(RichText::new(desc).size(12.0).color(styles::current(ui).text));
                                }
                                if let Some(tarr) = p.get("tags").and_then(|v| v.as_array()) {
                                    if !tarr.is_empty() {
                                        ui.horizontal_wrapped(|ui| {
                                            for t in tarr.iter().take(12) {
                                                if let Some(ts) = t.as_str() {
                                                    neon_badge(ui, ts, tone::purple());
                                                }
                                            }
                                        });
                                    }
                                }
                            });
                        ui.add_space(4.0);
                    }
                });
            }
        }

        // 2B2. AlienVault OTX Cached Analysis (/analysis endpoint: AV plugins, YARA, Cuckoo Sandbox)
        if let Some(otx_an) = raw.get("otx_analysis") {
            let plugins = otx_an.pointer("/analysis/plugins").and_then(|v| v.as_object());
            let file_info = otx_an.pointer("/analysis/info/results").and_then(|v| v.as_object());
            if plugins.is_some() || file_info.is_some() {
                ui.add_space(10.0);
                cyber_card(ui, theme_col, |ui| {
                    section_heading(ui, "ALIENVAULT OTX CACHED SANDBOX & PLUGIN ANALYSIS", theme_col);
                    if let Some(info) = file_info {
                        for (k, lbl) in [
                            ("file_type", "File Type"),
                            ("file_class", "File Class"),
                            ("ssdeep", "SSDEEP"),
                        ] {
                            if let Some(val) = info.get(k).and_then(|v| v.as_str()) {
                                if !val.is_empty() {
                                    mono_kv(ui, lbl, val);
                                }
                            }
                        }
                    }
                    if let Some(pmap) = plugins {
                        let mut shown = 0usize;
                        for (pname, pval) in pmap {
                            let Some(res) = pval.get("results") else { continue };
                            if let Some(det) = res.get("detection").and_then(|v| v.as_str()) {
                                if !det.is_empty() {
                                    ui.horizontal_wrapped(|ui| {
                                        neon_badge(ui, &pname.to_uppercase(), tone::danger());
                                        ui.label(
                                            RichText::new(det)
                                                .font(FontId::monospace(11.0))
                                                .color(styles::current(ui).text_strong),
                                        );
                                    });
                                    shown += 1;
                                }
                            } else if let Some(alerts) = res.get("alerts").and_then(|v| v.as_array()) {
                                if !alerts.is_empty() {
                                    let joined: String = alerts
                                        .iter()
                                        .filter_map(|a| a.as_str())
                                        .take(6)
                                        .collect::<Vec<_>>()
                                        .join(", ");
                                    if !joined.is_empty() {
                                        ui.horizontal_wrapped(|ui| {
                                            neon_badge(ui, &pname.to_uppercase(), tone::danger());
                                            ui.label(
                                                RichText::new(joined)
                                                    .font(FontId::monospace(11.0))
                                                    .color(styles::current(ui).text_strong),
                                            );
                                        });
                                        shown += 1;
                                    }
                                }
                            }
                        }
                        if shown == 0 {
                            ui.label(
                                RichText::new("OTX /analysis plugins present with 0 AV/alert detections.")
                                    .font(FontId::monospace(10.5))
                                    .color(tone::muted()),
                            );
                        }
                    }
                });
            }
        }

        // 2C. Sandbox Signatures (Tria.ge & Hybrid Analysis VM — sorted highest severity first!)
        if let Some(sigs) = raw.get("signatures").and_then(|v| v.as_array()) {
            if !sigs.is_empty() {
                let mut sorted_sigs: Vec<&Value> = sigs.iter().collect();
                sorted_sigs.sort_by(|a, b| {
                    let sa = a
                        .get("threat_level")
                        .or_else(|| a.get("score"))
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    let sb = b
                        .get("threat_level")
                        .or_else(|| b.get("score"))
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    sb.cmp(&sa)
                });
                let mal_n = sorted_sigs
                    .iter()
                    .filter(|s| {
                        s.get("threat_level").and_then(|v| v.as_i64()).unwrap_or(-1) >= 2
                            || s.get("score").and_then(|v| v.as_i64()).unwrap_or(0) >= 7
                    })
                    .count();
                let susp_n = sorted_sigs
                    .iter()
                    .filter(|s| {
                        s.get("threat_level").and_then(|v| v.as_i64()) == Some(1)
                            || (4..7).contains(&s.get("score").and_then(|v| v.as_i64()).unwrap_or(0))
                    })
                    .count();
                let info_n = sorted_sigs.len().saturating_sub(mal_n + susp_n);
                let hdr_title = if mal_n > 0 || susp_n > 0 {
                    format!(
                        "SANDBOX SIGNATURES ({} — {} MALICIOUS, {} SUSPICIOUS, {} INFO)",
                        sigs.len(),
                        mal_n,
                        susp_n,
                        info_n
                    )
                } else {
                    format!("SANDBOX SIGNATURES ({})", sigs.len())
                };
                ui.add_space(10.0);
                cyber_card(ui, if mal_n > 0 { tone::danger() } else { tone::purple() }, |ui| {
                    section_heading(ui, &hdr_title, if mal_n > 0 { tone::danger() } else { tone::purple() });
                    for s in sorted_sigs.iter().take(40) {
                        let name = s.get("name").and_then(|v| v.as_str()).unwrap_or("signature");
                        let desc = s.get("desc").or_else(|| s.get("description")).and_then(|v| v.as_str()).unwrap_or("");
                        let cat = s.get("category").and_then(|v| v.as_str()).unwrap_or("");
                        let (badge_lbl, col) = if let Some(sc) = s.get("score").and_then(|v| v.as_i64()) {
                            let c = if sc >= 7 { tone::danger() } else if sc >= 4 { tone::warn() } else { theme_col };
                            (format!("{sc}/10"), c)
                        } else {
                            let tl_human = s.get("threat_level_human").and_then(|v| v.as_str()).unwrap_or("info");
                            let tl_num = s.get("threat_level").and_then(|v| v.as_i64()).unwrap_or(0);
                            let c = if tl_num >= 2 { tone::danger() } else if tl_num == 1 { tone::warn() } else { theme_col };
                            (tl_human.to_uppercase(), c)
                        };
                        ui.horizontal_wrapped(|ui| {
                            neon_badge(ui, &badge_lbl, col);
                            if !cat.is_empty() {
                                neon_badge(ui, cat, tone::purple());
                            }
                            ui.label(RichText::new(name).font(FontId::monospace(11.5)).color(styles::current(ui).text_strong).strong());
                            if !desc.is_empty() && desc != name {
                                ui.label(RichText::new(format!("— {desc}")).size(11.8).color(tone::muted()));
                            }
                        });
                        ui.add_space(2.0);
                    }
                });
            }
        }

        // 2D. Hybrid Analysis Full Details
        if sr.provider == ScannerProvider::HybridAnalysis
            && raw.as_object().map(|m| !m.is_empty()).unwrap_or(false)
        {
            ui.add_space(10.0);
            cyber_card(ui, theme_col, |ui| {
                section_heading(ui, "HYBRID ANALYSIS (FALCON SANDBOX) FULL DETAILS", theme_col);
                for (lbl, key) in [
                    ("Verdict", "verdict"),
                    ("Threat Score", "threat_score"),
                    ("AV Detect %", "av_detect"),
                    ("Malware Family", "vx_family"),
                    ("Environment", "environment_description"),
                    ("File Type", "type"),
                    ("Architecture", "architecture"),
                    ("Submit Name", "submit_name"),
                ] {
                    if let Some(v) = raw.get(key) {
                        if !v.is_null() {
                            let s = match v { Value::String(st) => st.clone(), other => other.to_string() };
                            if !s.is_empty() { mono_kv(ui, lbl, &s); }
                        }
                    }
                }
                if let Some(ra) = raw.get("risk_assessment").and_then(|v| v.as_object()) {
                    if !ra.is_empty() {
                        ui.add_space(6.0);
                        ui.label(RichText::new("RISK ASSESSMENT CATEGORIES:").font(FontId::monospace(10.5)).color(tone::warn()).strong());
                        for (cat, items) in ra {
                            if let Some(arr) = items.as_array() {
                                let joined: String = arr
                                    .iter()
                                    .filter_map(|x| x.as_str())
                                    .collect::<Vec<_>>()
                                    .join("; ");
                                if !joined.is_empty() {
                                    mono_kv(ui, cat, &joined);
                                }
                            }
                        }
                    }
                }
                if let Some(sv2) = raw.get("scanners_v2").and_then(|v| v.as_object()) {
                    let non_null: Vec<(&String, &Value)> = sv2.iter().filter(|(_, v)| !v.is_null()).collect();
                    if !non_null.is_empty() {
                        ui.add_space(6.0);
                        ui.label(RichText::new("MULTI-SCANNER ENGINES:").font(FontId::monospace(10.5)).color(theme_col).strong());
                        for (k, sc) in non_null {
                            let nm = sc.get("name").and_then(|v| v.as_str()).unwrap_or(k);
                            let st = sc.get("status").and_then(|v| v.as_str()).unwrap_or("unknown");
                            let pos = sc.get("positives").and_then(|v| v.as_u64());
                            let tot = sc.get("total").and_then(|v| v.as_u64());
                            let pct = sc.get("percent").and_then(|v| v.as_u64());
                            let extra = match (pos, tot, pct) {
                                (Some(p), Some(t), _) if t > 0 => format!("{st} ({p}/{t})"),
                                (_, _, Some(pc)) if pc > 0 => format!("{st} ({pc}%)"),
                                _ => st.to_string(),
                            };
                            mono_kv(ui, nm, &extra);
                        }
                    }
                } else if let Some(scanners_arr) = raw.get("scanners").and_then(|v| v.as_array()) {
                    if !scanners_arr.is_empty() {
                        ui.add_space(6.0);
                        ui.label(RichText::new("MULTI-SCANNER ENGINES:").font(FontId::monospace(10.5)).color(theme_col).strong());
                        for sc in scanners_arr {
                            let nm = sc.get("name").and_then(|v| v.as_str()).unwrap_or("scanner");
                            let st = sc.get("status").and_then(|v| v.as_str()).unwrap_or("unknown");
                            let pos = sc.get("positives").and_then(|v| v.as_u64());
                            let tot = sc.get("total").and_then(|v| v.as_u64());
                            let pct = sc.get("percent").and_then(|v| v.as_u64());
                            let extra = match (pos, tot, pct) {
                                (Some(p), Some(t), _) if t > 0 => format!("{st} ({p}/{t})"),
                                (_, _, Some(pc)) if pc > 0 => format!("{st} ({pc}%)"),
                                _ => st.to_string(),
                            };
                            mono_kv(ui, nm, &extra);
                        }
                    }
                }
            });
        }

        // 2D2. VirusTotal File Details, Hashes & Packaging
        if sr.provider == ScannerProvider::Virustotal
            && raw.as_object().map(|m| !m.is_empty()).unwrap_or(false)
        {
            let has_vt_details = [
                "type_description",
                "magic",
                "creation_date",
                "vhash",
                "imphash",
                "ssdeep",
                "tlsh",
                "trid",
                "detectiteasy",
                "packers",
            ]
            .iter()
            .any(|k| raw.get(*k).is_some_and(|v| !v.is_null()));
            if has_vt_details {
                ui.add_space(10.0);
                cyber_card(ui, theme_col, |ui| {
                    section_heading(ui, "VIRUSTOTAL FILE DETAILS & PACKAGING", theme_col);
                    for (lbl, key) in [
                        ("File Type", "type_description"),
                        ("Magic", "magic"),
                        ("Creation Time", "creation_date"),
                        ("Vhash", "vhash"),
                        ("Imphash", "imphash"),
                        ("Authentihash", "authentihash"),
                        ("SSDEEP", "ssdeep"),
                        ("TLSH", "tlsh"),
                    ] {
                        if let Some(s) = raw.get(key).and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                            mono_kv(ui, lbl, s);
                        }
                    }
                    if let Some(trid) = raw.get("trid").and_then(|v| v.as_array()) {
                        let summary: Vec<String> = trid
                            .iter()
                            .take(4)
                            .filter_map(|t| {
                                let ft = t.get("file_type").and_then(|v| v.as_str())?;
                                let pr = t.get("probability").and_then(|v| v.as_f64());
                                Some(match pr {
                                    Some(p) => format!("{ft} ({p:.1}%)"),
                                    None => ft.to_string(),
                                })
                            })
                            .collect();
                        if !summary.is_empty() {
                            mono_kv(ui, "TrID", &summary.join(" | "));
                        }
                    }
                    if let Some(die) = raw.pointer("/detectiteasy/values").and_then(|v| v.as_array()) {
                        let summary: Vec<String> = die
                            .iter()
                            .take(8)
                            .filter_map(|d| {
                                let t = d.get("type").and_then(|v| v.as_str()).unwrap_or("");
                                let n = d.get("name").and_then(|v| v.as_str()).unwrap_or("");
                                let ver = d.get("version").and_then(|v| v.as_str()).unwrap_or("");
                                if n.is_empty() {
                                    None
                                } else if ver.is_empty() {
                                    Some(format!("{t}: {n}"))
                                } else {
                                    Some(format!("{t}: {n} ({ver})"))
                                }
                            })
                            .collect();
                        if !summary.is_empty() {
                            mono_kv(ui, "DetectItEasy", &summary.join(" | "));
                        }
                    }
                    if let Some(pk) = raw.get("packers").and_then(|v| v.as_object()) {
                        if !pk.is_empty() {
                            let p_str: Vec<String> = pk
                                .iter()
                                .map(|(k, v)| format!("{k}: {}", v.as_str().unwrap_or("")))
                                .collect();
                            mono_kv(ui, "Packers", &p_str.join(" | "));
                        }
                    }
                });
            }
        }

        // 2E. MalwareBazaar / ThreatFox Database Records
        if (sr.provider == ScannerProvider::Malwarebazaar || sr.provider == ScannerProvider::Threatfox)
            && raw.get("data").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false)
        {
            if let Some(arr) = raw.get("data").and_then(|v| v.as_array()) {
                ui.add_space(10.0);
                cyber_card(ui, tone::warn(), |ui| {
                    section_heading(ui, &format!("{} DATABASE RECORDS ({})", sr.short_label.to_uppercase(), arr.len()), tone::warn());
                    for rec in arr.iter().take(10) {
                        if let Some(obj) = rec.as_object() {
                            for (k, v) in obj {
                                if v.is_null() { continue; }
                                let s = match v {
                                    Value::String(st) if !st.is_empty() => st.clone(),
                                    Value::Number(n) => n.to_string(),
                                    Value::Bool(b) => b.to_string(),
                                    Value::Array(a) if !a.is_empty() => a.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", "),
                                    _ => continue,
                                };
                                mono_kv(ui, k, &s);
                            }
                            ui.separator();
                        }
                    }
                });
            }
        }

        // 2F. Local Windows Defender CLI Output
        if sr.provider == ScannerProvider::WindowsDefender
            && raw.as_object().map(|m| !m.is_empty()).unwrap_or(false)
        {
            ui.add_space(10.0);
            cyber_card(ui, tone::purple(), |ui| {
                section_heading(ui, "WINDOWS DEFENDER OFFLINE ENGINE OUTPUT", tone::purple());
                if let Some(p) = raw.get("mpcmdrun_path").and_then(|v| v.as_str()) { mono_kv(ui, "Engine Path", p); }
                if let Some(ec) = raw.get("exit_code").and_then(|v| v.as_i64()) {
                    mono_kv(ui, "Exit Code", &format!("{ec} ({})", if ec == 0 { "Clean" } else if ec == 2 { "Threat Detected" } else { "Other" }));
                }
                if let Some(th) = raw.get("threat").and_then(|v| v.as_str()) { mono_kv(ui, "Threat Found", th); }
                if let Some(out) = raw.get("raw_output").or_else(|| raw.get("stdout")).and_then(|v| v.as_str()) {
                    ui.add_space(4.0);
                    Frame::new()
                        .fill(tone::canvas())
                        .stroke(Stroke::new(1.0_f32, tone::border()))
                        .corner_radius(CornerRadius::same(4))
                        .inner_margin(Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            ui.label(RichText::new(out.trim()).font(FontId::monospace(10.8)).color(tone::good()));
                        });
                }
            });
        }

        // 2G. Mandiant FLARE capa Capabilities Panel (ALL capabilities + live search filter)
        let tab_q = self.av_filter.trim().to_lowercase();
        if let Some(caps) = raw.get("capa_capabilities").and_then(|v| v.as_array()) {
            ui.add_space(10.0);
            cyber_card(ui, tone::purple(), |ui| {
                if let Some(meta) = raw.get("capa_meta") {
                    let ver = meta.get("version").and_then(|v| v.as_str()).unwrap_or("");
                    let fmt = meta.pointer("/analysis/format").and_then(|v| v.as_str()).unwrap_or("");
                    let arch = meta.pointer("/analysis/arch").and_then(|v| v.as_str()).unwrap_or("");
                    let os = meta.pointer("/analysis/os").and_then(|v| v.as_str()).unwrap_or("");
                    if !ver.is_empty() || !fmt.is_empty() {
                        mono_kv(ui, "Engine Info", &format!("capa v{} | {fmt} {arch} ({os})", ver.trim_start_matches('v')));
                    }
                }
                let matched_caps: Vec<&Value> = caps
                    .iter()
                    .filter(|cap| {
                        if tab_q.is_empty() {
                            return true;
                        }
                        cap.to_string().to_lowercase().contains(&tab_q)
                    })
                    .collect();
                section_heading(
                    ui,
                    &format!(
                        "MANDIANT CAPA CAPABILITIES DETECTED ({}{})",
                        matched_caps.len(),
                        if !tab_q.is_empty() { format!(" / {} total", caps.len()) } else { String::new() }
                    ),
                    tone::purple(),
                );
                if matched_caps.is_empty() {
                    ui.label(
                        RichText::new(if caps.is_empty() {
                            "0 capabilities matched by Mandiant capa."
                        } else {
                            "0 capabilities match your search filter."
                        })
                        .color(if caps.is_empty() { tone::good() } else { tone::muted() }),
                    );
                } else {
                    for cap in matched_caps {
                        let name = cap.get("name").and_then(|v| v.as_str()).unwrap_or("capability");
                        let ns = cap.get("namespace").and_then(|v| v.as_str()).unwrap_or("");
                        let sev = cap.get("severity").and_then(|v| v.as_str()).unwrap_or("info");
                        let scope = cap.get("scope").and_then(|v| v.as_str()).unwrap_or("");
                        let desc = cap.get("description").and_then(|v| v.as_str()).unwrap_or("");
                        let matches = cap.get("matches").and_then(|v| v.as_u64()).unwrap_or(1);
                        let scol = match sev {
                            "high" => tone::danger(),
                            "medium" => tone::warn(),
                            _ => theme_col,
                        };
                        ui.horizontal_wrapped(|ui| {
                            neon_badge(ui, &sev.to_uppercase(), scol);
                            ui.label(
                                RichText::new(format!("{name}  ({matches}x)"))
                                    .font(FontId::monospace(11.5))
                                    .color(styles::current(ui).text_strong)
                                    .strong(),
                            );
                            if !ns.is_empty() {
                                ui.label(RichText::new(format!("[{ns}]")).font(FontId::monospace(10.0)).color(tone::muted()));
                            }
                            if !scope.is_empty() {
                                ui.label(RichText::new(format!("({scope})")).font(FontId::monospace(9.8)).color(tone::muted()));
                            }
                            if let Some(atks) = cap.get("attack").and_then(|v| v.as_array()) {
                                for a in atks {
                                    if let Some(as_s) = a.as_str() {
                                        neon_badge(ui, as_s, tone::purple());
                                    }
                                }
                            }
                            if let Some(mbcs) = cap.get("mbc").and_then(|v| v.as_array()) {
                                for m in mbcs {
                                    if let Some(ms) = m.as_str() {
                                        neon_badge(ui, ms, tone::warn());
                                    }
                                }
                            }
                        });
                        if !desc.is_empty() {
                            ui.label(RichText::new(format!("   {desc}")).size(11.0).color(tone::muted()));
                        }
                        ui.add_space(2.0);
                    }
                }
            });
        }

        // 2H. Mandiant FLARE FLOSS Deobfuscated / Stack / Tight / Static Strings Panel (ALL strings + live search filter)
        if let Some(floss_obj) = raw.get("floss_results").and_then(|v| v.as_object()) {
            ui.add_space(10.0);
            let dec_n = floss_obj.get("decoded_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let stk_n = floss_obj.get("stack_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let tgt_n = floss_obj.get("tight_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let stc_n = floss_obj.get("static_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let ioc_arr = floss_obj.get("ioc_hits").and_then(|v| v.as_array());
            let ioc_n = ioc_arr.map(|a| a.len()).unwrap_or(0);

            cyber_card(ui, if ioc_n > 0 { tone::danger() } else { tone::purple() }, |ui| {
                section_heading(
                    ui,
                    &format!("MANDIANT FLOSS STRINGS (DECODED: {dec_n} | STACK: {stk_n} | TIGHT: {tgt_n} | STATIC: {stc_n})"),
                    if ioc_n > 0 { tone::danger() } else { tone::purple() },
                );

                if let Some(hits) = ioc_arr {
                    let filtered_hits: Vec<&Value> = hits
                        .iter()
                        .filter(|h| tab_q.is_empty() || h.to_string().to_lowercase().contains(&tab_q))
                        .collect();
                    if !filtered_hits.is_empty() {
                        ui.label(
                            RichText::new(format!("⚠ HIDDEN IOC HITS FOUND IN DEOBFUSCATED STRINGS ({})", filtered_hits.len()))
                                .font(FontId::monospace(11.0))
                                .color(tone::danger())
                                .strong(),
                        );
                        for h in filtered_hits {
                            let sev = h.get("severity").and_then(|v| v.as_str()).unwrap_or("MEDIUM");
                            let src = h.get("source").and_then(|v| v.as_str()).unwrap_or("floss");
                            let cat = h.get("category").and_then(|v| v.as_str()).unwrap_or("IOC");
                            let val = h.get("value").and_then(|v| v.as_str()).unwrap_or("");
                            let col = if sev == "HIGH" { tone::danger() } else { tone::warn() };
                            ui.horizontal_wrapped(|ui| {
                                neon_badge(ui, sev, col);
                                neon_badge(ui, &src.to_uppercase(), tone::purple());
                                ui.label(RichText::new(format!("{cat}: {val}")).font(FontId::monospace(11.0)).color(styles::current(ui).text_strong));
                            });
                        }
                        ui.add_space(6.0);
                    } else if sr.analysis_limit().is_some() {
                        ui.label(RichText::new("Deobfuscated strings could not be assessed.").color(tone::warn()));
                    } else if hits.is_empty() {
                        ui.label(
                            RichText::new("0 hidden stealer/C2/Defender-tampering IOCs found in deobfuscated strings.")
                                .color(tone::good()),
                        );
                    }
                }

                for (title, key) in [
                    ("Decoded Strings", "decoded_strings"),
                    ("Stack Strings", "stack_strings"),
                    ("Tight Strings", "tight_strings"),
                    ("Static Strings", "static_strings"),
                ] {
                    if let Some(arr) = floss_obj.get(key).and_then(|v| v.as_array()) {
                        let matched: Vec<&str> = arr
                            .iter()
                            .filter_map(|s| s.as_str())
                            .filter(|s| tab_q.is_empty() || s.to_lowercase().contains(&tab_q))
                            .collect();
                        if !matched.is_empty() {
                            let hdr = if tab_q.is_empty() {
                                format!("{title} ({})", matched.len())
                            } else {
                                format!("{title} ({} matching / {} total)", matched.len(), arr.len())
                            };
                            let header = egui::CollapsingHeader::new(
                                RichText::new(hdr)
                                    .font(FontId::monospace(11.2))
                                    .color(theme_col),
                            )
                            .id_salt(format!("floss_{idx}_{key}"))
                            .default_open(key == "decoded_strings" && matched.len() <= 30);
                            let header = if !tab_q.is_empty() { header.open(Some(true)) } else { header };
                            header.show(ui, |ui| {
                                ScrollArea::vertical()
                                    .id_salt(format!("floss_sc_{idx}_{key}"))
                                    .max_height(320.0)
                                    .show(ui, |ui| {
                                        for st in matched {
                                            ui.label(RichText::new(format!("  • {st}")).font(FontId::monospace(10.5)).color(styles::current(ui).text));
                                        }
                                    });
                            });
                        }
                    }
                }
            });
        }

        // 2I. Detect It Easy (Packer / Protector / Crypter / Compiler / Installer ID) Panel (ALL detections + live search filter)
        if let Some(die_arr) = raw.get("die_detections").and_then(|v| v.as_array()) {
            ui.add_space(10.0);
            let p_count = raw.get("packer_or_protector_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let die_accent = if p_count > 0 { tone::purple() } else { theme_col };
            let filtered_die: Vec<&Value> = die_arr
                .iter()
                .filter(|d| tab_q.is_empty() || d.to_string().to_lowercase().contains(&tab_q))
                .collect();
            cyber_card(ui, die_accent, |ui| {
                section_heading(
                    ui,
                    &format!(
                        "DETECT IT EASY — SIGNATURES IDENTIFIED ({} TOTAL | {} PACKER/PROTECTOR)",
                        filtered_die.len(),
                        p_count
                    ),
                    die_accent,
                );
                if filtered_die.is_empty() {
                    ui.label(
                        RichText::new(if die_arr.is_empty() {
                            "No packer, compiler, or installer signatures matched."
                        } else {
                            "0 DIE signatures match your search filter."
                        })
                        .color(tone::muted()),
                    );
                } else {
                    for d in filtered_die {
                        let dtype = d.get("type").and_then(|v| v.as_str()).unwrap_or("info");
                        let name = d.get("name").and_then(|v| v.as_str()).unwrap_or("");
                        let ver = d.get("version").and_then(|v| v.as_str()).unwrap_or("");
                        let info = d.get("info").and_then(|v| v.as_str()).unwrap_or("");
                        let ftype = d.get("filetype").and_then(|v| v.as_str()).unwrap_or("");
                        let part = d.get("part").and_then(|v| v.as_str()).unwrap_or("");
                        let offset = d.get("offset").and_then(|v| v.as_str()).unwrap_or("");
                        let is_p = d.get("is_packer_or_protector").and_then(|v| v.as_bool()).unwrap_or(false);
                        let badge_col = if is_p {
                            tone::purple()
                        } else if dtype.eq_ignore_ascii_case("compiler") || dtype.eq_ignore_ascii_case("language") {
                            tone::info()
                        } else if dtype.eq_ignore_ascii_case("installer") || dtype.eq_ignore_ascii_case("sfx") {
                            tone::warn()
                        } else {
                            tone::good()
                        };
                        ui.horizontal_wrapped(|ui| {
                            neon_badge(ui, &dtype.to_uppercase(), badge_col);
                            if !ftype.is_empty() {
                                neon_badge(ui, ftype, tone::muted());
                            }
                            let label_txt = if ver.is_empty() {
                                name.to_string()
                            } else {
                                format!("{name} ({ver})")
                            };
                            ui.label(
                                RichText::new(label_txt)
                                    .font(FontId::monospace(11.5))
                                    .color(styles::current(ui).text_strong)
                                    .strong(),
                            );
                            if !info.is_empty() {
                                ui.label(RichText::new(format!("[{info}]")).font(FontId::monospace(10.5)).color(tone::muted()));
                            }
                            if !part.is_empty() || !offset.is_empty() {
                                ui.label(
                                    RichText::new(format!("@ {part} (off {offset})"))
                                        .font(FontId::monospace(9.8))
                                        .color(tone::muted()),
                                );
                            }
                        });
                        ui.add_space(2.0);
                    }
                }
            });
        }

        ui.add_space(10.0);

        // 3. Antivirus Detections Matrix (uses the universal top search bar!)
        cyber_card(ui, theme_col, |ui| {
            section_heading(ui, "ANTIVIRUS DETECTIONS", theme_col);
            if !intel.categorized_detections.tier1_detections.is_empty() {
                ui.label(RichText::new("★ TIER-1 VENDOR DETECTIONS").font(FontId::monospace(11.0)).color(tone::warn()).strong());
                for d in &intel.categorized_detections.tier1_detections {
                    av_row(ui, d);
                }
                ui.separator();
            }
            let filter = self.av_filter.to_lowercase();
            let mut shown = 0usize;
            for bkey in [
                "high_severity_malware",
                "crack_hacktool_pua",
                "packer_obfuscator",
                "generic_heuristic_ai",
                "other_detection",
            ] {
                if let Some(list) = intel.categorized_detections.buckets.get(bkey) {
                    for d in list {
                        if !filter.is_empty()
                            && !d.engine.to_lowercase().contains(&filter)
                            && !d.result.to_lowercase().contains(&filter)
                        {
                            continue;
                        }
                        av_row(ui, d);
                        shown += 1;
                    }
                }
            }
            if shown == 0 && sr.analysis_limit().is_some() {
                ui.label(RichText::new("Detection counts are unavailable for this limited result.").color(tone::warn()));
            } else if shown == 0 {
                ui.label(
                    RichText::new(if !intel.found_in_db {
                        "Hash not found in this scanner's database."
                    } else {
                        "0 antivirus detections flagged by this scanner."
                    })
                    .color(tone::good()),
                );
            }
        });

        // 4. Sandbox Verdicts (skip null placeholders)
        if let Some(sb_obj) = intel.sandbox_verdicts.as_object() {
            let non_null: Vec<(&String, &Value)> = sb_obj.iter().filter(|(_, v)| !v.is_null()).collect();
            if !non_null.is_empty() {
                ui.add_space(10.0);
                cyber_card(ui, tone::purple(), |ui| {
                    section_heading(ui, &format!("SANDBOX VERDICTS ({})", non_null.len()), tone::purple());
                    for (sb_name, sb_val) in non_null {
                        let summary_str = if let Some(inner) = sb_val.as_object() {
                            let cat = inner.get("category").and_then(|v| v.as_str()).unwrap_or("");
                            let conf = inner.get("confidence").and_then(|v| v.as_u64()).map(|c| format!(" ({c}% conf)")).unwrap_or_default();
                            let cls = inner
                                .get("malware_classification")
                                .and_then(|v| v.as_array())
                                .map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", "))
                                .unwrap_or_default();
                            if !cat.is_empty() {
                                format!("{cat}{conf}{}", if cls.is_empty() { String::new() } else { format!(" — {cls}") })
                            } else {
                                sb_val.to_string()
                            }
                        } else {
                            sb_val.to_string()
                        };
                        mono_kv(ui, sb_name, &summary_str);
                    }
                });
            }
        }

        // 5. MITRE ATT&CK & Sandbox Behaviour (2-column when both present, full-width when only one!)
        let has_mitre = intel.mitre_attack.as_object().map(|m| !m.is_empty()).unwrap_or(false);
        let has_beh = intel.behaviour_summary.as_object().map(|m| !m.is_empty()).unwrap_or(false);
        if has_mitre {
            ui.add_space(10.0);
            cyber_card(ui, tone::purple(), |ui| {
                section_heading(ui, "MITRE ATT&CK TECHNIQUES", tone::purple());
                if let Some(obj) = intel.mitre_attack.as_object() {
                    for (tactic, techs) in obj {
                        let matched_techs: Vec<&Value> = techs
                            .as_array()
                            .map(|arr| {
                                arr.iter()
                                    .filter(|t| {
                                        tab_q.is_empty()
                                            || tactic.to_lowercase().contains(&tab_q)
                                            || t.to_string().to_lowercase().contains(&tab_q)
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        if matched_techs.is_empty() {
                            continue;
                        }
                        ui.label(RichText::new(tactic).font(FontId::monospace(11.5)).color(theme_col).strong());
                        ui.horizontal_wrapped(|ui| {
                            for t in matched_techs {
                                let id = t.get("id").and_then(|v| v.as_str()).unwrap_or("");
                                let nm = t.get("name").and_then(|v| v.as_str()).unwrap_or("");
                                neon_badge(ui, &format!("{id} {nm}"), tone::purple());
                            }
                        });
                        ui.add_space(3.0);
                    }
                }
            });
        }

        if has_beh {
            ui.add_space(10.0);
            cyber_card(ui, theme_col, |ui| {
                section_heading(ui, "SANDBOX BEHAVIOUR ARTIFACTS", theme_col);
                if let Some(obj) = intel.behaviour_summary.as_object() {
                    let mut any = false;
                    for (label, key) in [
                        ("Sandbox Verdicts", "verdicts"),
                        ("Commands Executed", "command_executions"),
                        ("Processes Created", "processes_created"),
                        ("Process Tree", "processes_tree"),
                        ("Processes Injected", "processes_injected"),
                        ("Processes Terminated", "processes_terminated"),
                        ("Services Created", "services_created"),
                        ("Services Started", "services_started"),
                        ("Services Opened", "services_opened"),
                        ("DNS Lookups", "dns_lookups"),
                        ("IP Traffic", "ip_traffic"),
                        ("HTTP Conversations", "http_conversations"),
                        ("Memory Pattern URLs", "memory_pattern_urls"),
                        ("Memory Pattern Domains", "memory_pattern_domains"),
                        ("Memory Pattern IPs", "memory_pattern_ips"),
                        ("Dropped / Extracted Files", "files_dropped"),
                        ("Files Written", "files_written"),
                        ("Files Deleted", "files_deleted"),
                        ("Registry Keys Set", "registry_keys_set"),
                        ("Registry Keys Deleted", "registry_keys_deleted"),
                        ("Sensitive Files Opened", "sensitive_files_opened"),
                        ("Sensitive Registry Opened", "sensitive_registry_keys_opened"),
                        ("Mutexes Created", "mutexes_created"),
                        ("Mutexes Opened", "mutexes_opened"),
                        ("Runtime Modules Loaded", "modules_loaded"),
                        ("Highlighted API Calls", "calls_highlighted"),
                        ("Highlighted Text", "text_highlighted"),
                        ("Malware Behavior Catalog (MBC)", "mbc"),
                    ] {
                        if let Some(arr) = obj.get(key).and_then(|v| v.as_array()) {
                            let matched: Vec<String> = arr
                                .iter()
                                .map(|item| match item {
                                    Value::String(s) => s.clone(),
                                    other => other.to_string(),
                                })
                                .filter(|s| {
                                    tab_q.is_empty()
                                        || label.to_lowercase().contains(&tab_q)
                                        || s.to_lowercase().contains(&tab_q)
                                })
                                .collect();
                            if !matched.is_empty() {
                                any = true;
                                let hdr = egui::CollapsingHeader::new(
                                    RichText::new(format!("{label} ({})", matched.len()))
                                        .font(FontId::monospace(11.5))
                                        .color(theme_col),
                                )
                                .id_salt(format!("tab_beh_{idx}_{key}"));
                                let hdr = if !tab_q.is_empty() { hdr.open(Some(true)) } else { hdr };
                                hdr.show(ui, |ui| {
                                    for s in matched {
                                        ui.label(RichText::new(s).font(FontId::monospace(10.5)));
                                    }
                                });
                            }
                        }
                    }
                    if !any {
                        ui.label(RichText::new("No sandbox behavior fields.").color(tone::muted()));
                    }
                }
            });
        }

        // 6. Rules, IDS & Community Comments
        if !intel.crowdsourced_yara.is_empty()
            || !intel.crowdsourced_ids.is_empty()
            || !intel.sigma_results.is_empty()
            || !intel.community_comments.is_empty()
        {
            ui.add_space(10.0);
            cyber_card(ui, tone::warn(), |ui| {
                section_heading(ui, "RULES, IDS & COMMUNITY COMMENTS", tone::warn());
                for y in &intel.crowdsourced_yara {
                    let rn = y.get("rule_name").and_then(|v| v.as_str()).unwrap_or("yara");
                    let desc = y.get("description").and_then(|v| v.as_str()).unwrap_or("");
                    ui.horizontal_wrapped(|ui| {
                        neon_badge(ui, "YARA", tone::purple());
                        ui.label(RichText::new(format!("{rn} — {desc}")).font(FontId::monospace(11.0)));
                    });
                }
                for ids in &intel.crowdsourced_ids {
                    let msg = ids.get("rule_msg").and_then(|v| v.as_str()).unwrap_or("ids alert");
                    let sev = ids.get("alert_severity").and_then(|v| v.as_str()).unwrap_or("info");
                    ui.horizontal_wrapped(|ui| {
                        neon_badge(ui, &format!("IDS {sev}"), tone::danger());
                        ui.label(RichText::new(msg).font(FontId::monospace(11.0)));
                    });
                }
                for s in &intel.sigma_results {
                    let t = s.get("rule_title").and_then(|v| v.as_str()).unwrap_or("sigma");
                    ui.horizontal_wrapped(|ui| {
                        neon_badge(ui, "SIGMA", tone::danger());
                        ui.label(RichText::new(t).font(FontId::monospace(11.0)));
                    });
                }
                for cm in intel.community_comments.iter().take(15) {
                    let dt = cm.get("date").and_then(|v| v.as_str()).unwrap_or("");
                    let txt = cm.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    let inner_w = (ui.available_width() - 20.0).max(120.0);
                    Frame::new()
                        .fill(styles::current(ui).card_alt)
                        .stroke(Stroke::new(1.0_f32, tone::border()))
                        .corner_radius(CornerRadius::same(4))
                        .inner_margin(Margin::symmetric(8, 6))
                        .show(ui, |ui| {
                            ui.set_width(inner_w);
                            ui.label(RichText::new(dt).font(FontId::monospace(10.0)).color(tone::muted()));
                            ui.label(RichText::new(txt).size(12.2));
                        });
                    ui.add_space(4.0);
                }
            });
        }

        // 7. Deep Relationships
        if let Some(rel_obj) = intel.relationships.as_object() {
            if !rel_obj.is_empty() {
                ui.add_space(10.0);
                cyber_card(ui, theme_col, |ui| {
                    section_heading(ui, "DEEP RELATIONSHIPS & INFRASTRUCTURE", theme_col);
                    for (rel_name, rel_val) in rel_obj {
                        if let Some(arr) = rel_val.as_array() {
                            if arr.is_empty() { continue; }
                            egui::CollapsingHeader::new(
                                RichText::new(format!("{rel_name} ({})", arr.len()))
                                    .font(FontId::monospace(11.5))
                                    .color(theme_col),
                            )
                            .id_salt(format!("tab_rel_{idx}_{rel_name}"))
                            .show(ui, |ui| {
                                for item in arr.iter().take(30) {
                                    ui.label(RichText::new(format!("  • {item}")).font(FontId::monospace(10.5)).color(styles::current(ui).text));
                                }
                            });
                        }
                    }
                });
            }
        }

        // 8. Full Raw API JSON
        if !raw.is_null() && raw.as_object().map(|m| !m.is_empty()).unwrap_or(true) {
            ui.add_space(10.0);
            cyber_card(ui, tone::border(), |ui| {
                ui.horizontal(|ui| {
                    section_heading(ui, "FULL RAW API DATA FROM SITE (JSON)", tone::muted());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(styles::small_button(RichText::new("⎘ COPY FULL JSON").font(FontId::monospace(10.5)).color(theme_col)))
                            .clicked()
                        {
                            if let Ok(pretty) = serde_json::to_string_pretty(raw) {
                                if let Ok(mut cb) = arboard::Clipboard::new() {
                                    let _ = cb.set_text(pretty);
                                    self.set_toast(format!("Copied full {} API JSON", sr.short_label), tone::good());
                                }
                            }
                        }
                    });
                });
                egui::CollapsingHeader::new(
                    RichText::new("Expand complete raw JSON returned by this site")
                        .font(FontId::monospace(10.5))
                        .color(tone::muted()),
                )
                .id_salt(format!("tab_raw_json_{idx}"))
                .show(ui, |ui| {
                    let pretty = serde_json::to_string_pretty(raw).unwrap_or_else(|_| "{}".into());
                    let display = if pretty.len() > 24_000 {
                        let preview: String = pretty.chars().take(24_000).collect();
                        format!("{preview}...\n\n[Truncated preview at 24K chars — click COPY FULL JSON for all {} bytes]", pretty.len())
                    } else {
                        pretty
                    };
                    ScrollArea::vertical()
                        .id_salt(format!("tab_raw_scroll_{idx}"))
                        .max_height(320.0)
                        .show(ui, |ui| {
                            ui.label(RichText::new(display).font(FontId::monospace(10.2)).color(styles::current(ui).text));
                        });
                });
            });
        }
    }
}

pub(super) fn scanner_native_gauge(sr: &ScannerRunResult) -> Option<(f32, String, String, Color32, String)> {
    let intel = sr.intel.as_ref()?;
    let raw = &intel.provider_raw_summary;
    match sr.provider {
        ScannerProvider::HybridAnalysis => {
            if let Some(score) = intel.reputation {
                let s = score.clamp(0, 100);
                let col = if s >= 70 { tone::danger() } else if s >= 35 { tone::warn() } else { tone::good() };
                return Some((
                    s as f32 / 100.0,
                    format!("{s}/100"),
                    "THREAT SCORE".into(),
                    col,
                    "Hybrid Analysis Falcon Sandbox Threat Score (0–100).".into(),
                ));
            }
        }
        ScannerProvider::Filescan => {
            if let Some(tl) = intel.reputation {
                let s = tl.clamp(0, 100);
                let col = if s >= 70 { tone::danger() } else if s >= 35 { tone::warn() } else { tone::good() };
                return Some((
                    s as f32 / 100.0,
                    format!("{s}%"),
                    "THREAT".into(),
                    col,
                    "FileScan.io Adaptive Sandbox Threat Level (0–100%).".into(),
                ));
            }
        }
        ScannerProvider::Triage => {
            if let Some(sc) = intel.reputation {
                let s = sc.clamp(0, 10);
                let col = if s >= 7 { tone::danger() } else if s >= 4 { tone::warn() } else { tone::good() };
                return Some((
                    s as f32 / 10.0,
                    format!("{s}/10"),
                    "SANDBOX".into(),
                    col,
                    "Hatching Tria.ge VM Sandbox Score (0–10).".into(),
                ));
            }
        }
        ScannerProvider::Die => {
            let total = raw.get("total_detections").and_then(|v| v.as_u64()).unwrap_or(0);
            let packers = raw.get("packer_or_protector_count").and_then(|v| v.as_u64()).unwrap_or(0);
            let col = if packers > 0 { tone::purple() } else { tone::info() };
            return Some((
                if packers > 0 { 0.65 } else if total > 0 { 0.25 } else { 0.0 },
                format!("{total}"),
                if packers > 0 { format!("{packers} PACKER") } else { "SIGNATURES".into() },
                col,
                format!("Detect It Easy identified {total} signatures ({packers} packer/protector hits)."),
            ));
        }
        ScannerProvider::Capa => {
            let total = raw.get("total_capabilities").and_then(|v| v.as_u64()).unwrap_or(intel.stats.total());
            let high = raw.get("high_risk_count").and_then(|v| v.as_u64()).unwrap_or(intel.stats.malicious);
            let med = raw.get("medium_risk_count").and_then(|v| v.as_u64()).unwrap_or(intel.stats.suspicious);
            let col = if high > 0 { tone::danger() } else if med > 0 { tone::warn() } else { tone::info() };
            let frac = if total > 0 { ((high * 2 + med) as f32 / (total as f32 * 1.5)).clamp(0.1, 1.0) } else { 0.0 };
            return Some((
                frac,
                if high > 0 { format!("{high}/{total}") } else { format!("{total}") },
                if high > 0 { "HIGH CAPS".into() } else { "CAPS".into() },
                col,
                format!("Mandiant capa mapped {total} capabilities ({high} high-risk, {med} medium-risk)."),
            ));
        }
        ScannerProvider::Floss => {
            let iocs = intel.stats.malicious + intel.stats.suspicious;
            let col = if intel.stats.malicious > 0 { tone::danger() } else if intel.stats.suspicious > 0 { tone::warn() } else { tone::good() };
            return Some((
                if intel.stats.malicious > 0 { 0.85 } else if intel.stats.suspicious > 0 { 0.45 } else { 0.0 },
                format!("{iocs}"),
                "HIDDEN IOCS".into(),
                col,
                format!("Mandiant FLOSS detected {} high-signal IOCs and {} suspicious URLs in decoded strings.", intel.stats.malicious, intel.stats.suspicious),
            ));
        }
        _ => {}
    }
    let total = intel.stats.total();
    if total == 0 {
        let (label, hint) = if intel.found_in_db {
            ("NO VERDICT", "This service knows the file but returned no engine verdict.")
        } else {
            ("NOT IN DB", "Hash not found in this scanner's database.")
        };
        return Some((0.0, "N/A".into(), label.into(), tone::muted(), hint.into()));
    }
    let ratio = if total > 0 { intel.stats.malicious as f32 / total as f32 } else { 0.0 };
    let col = if intel.stats.malicious == 0 {
        if intel.stats.suspicious > 0 { tone::warn() } else { tone::good() }
    } else if intel
        .categorized_detections
        .counts_by_bucket
        .get("high_severity_malware")
        .copied()
        .unwrap_or(0)
        > 0
    {
        tone::danger()
    } else {
        tone::warn()
    };
    Some((
        ratio,
        format!("{}/{total}", intel.stats.malicious),
        "DETECTIONS".into(),
        col,
        format!("{} malicious / {} suspicious out of {total} engines checked.", intel.stats.malicious, intel.stats.suspicious),
    ))
}

pub(super) fn ui_scanner_ai_summary_card(
    ui: &mut egui::Ui,
    scanner_label: &str,
    sum: &ScannerAiSummary,
    native_gauge: Option<&(f32, String, String, Color32, String)>,
) {
    let pal = styles::current(ui);
    let (raw_col, verdict_title) = verdict_color_title(&sum.verdict);
    let accent = raw_col;
    let score = sum.effective_risk_score();
    let is_inconclusive = sum.verdict == "INCONCLUSIVE" && score == 0;

    let score_text = if is_inconclusive {
        "N/A".to_string()
    } else {
        format!("{score}")
    };

    cyber_card(ui, accent, |ui| {
        ui.horizontal(|ui| {
            draw_cyber_gauge(
                ui,
                if is_inconclusive { 0.0 } else { score as f32 / 100.0 },
                &score_text,
                "RISK / 100",
                accent,
                78.0,
                &format!(
                    "{scanner_label} AI Risk Score (0–100):\n• 0–15: Clean / Safe\n• 16–39: Likely benign crack/tool\n• 40–69: Suspicious / Unverified\n• 70–100: Malicious non-crack behavior"
                ),
            );
            if let Some((frac, val_txt, cap, col, tip)) = native_gauge {
                ui.add_space(6.0);
                draw_cyber_gauge(ui, *frac, val_txt, cap, *col, 78.0, tip);
            }
            ui.add_space(12.0);
            ui.vertical(|ui| {
                ui.horizontal_wrapped(|ui| {
                    section_heading(ui, &format!("◆ AI SUMMARY — {}", scanner_label.to_uppercase()), accent);
                    ui.add_space(6.0);
                    neon_badge(ui, verdict_title, accent);
                    if let Some(ref mdl) = sum.model_used {
                        if mdl.to_lowercase().contains("lite") {
                            neon_badge(ui, &format!("⚠ LITE: {mdl}"), tone::warn());
                        } else if !mdl.is_empty() && mdl != "instant-local" {
                            ui.label(
                                RichText::new(format!("({mdl})"))
                                    .font(FontId::monospace(9.8))
                                    .color(pal.muted),
                            );
                        }
                    }
                });
                ui.add_space(3.0);
                ui.label(RichText::new(&sum.summary).size(12.8).color(pal.text_strong));
                if !sum.key_findings.is_empty() {
                    ui.add_space(4.0);
                    for bullet in &sum.key_findings {
                        ui.label(RichText::new(format!("  •  {bullet}")).size(12.0).color(pal.text));
                    }
                }
            });
        });
    });
}
