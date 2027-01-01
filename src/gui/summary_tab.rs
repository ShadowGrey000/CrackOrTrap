//! The combined result of one scan.

use super::*;

impl CyberScannerApp {
    /// Main Tab: Clean, uniform report.html-style Summary of ALL scanners.
    pub(super) fn ui_summary_tab(&mut self, ui: &mut egui::Ui, cur: &CompletedScan) {
        let theme_col = theme_accent(&self.cfg.ui.accent_theme);
        let (accent, verdict_title) = verdict_color_title(&cur.analysis.verdict);
        let comb = cur.bundle.combined_stats();
        let simple_text = if !cur.analysis.plain_english_summary.trim().is_empty() {
            cur.analysis.plain_english_summary.as_str()
        } else {
            cur.analysis.executive_summary.as_str()
        };
        let auth_st = cur
            .local
            .authenticode
            .get("Status")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown");
        let auth_sg = cur
            .local
            .authenticode
            .get("SignerSubject")
            .and_then(|v| v.as_str())
            .map(|s| format!(" ({})", s.chars().take(60).collect::<String>()))
            .unwrap_or_default();

        // 1. Hero Verdict Card (full-width)
        cyber_card(ui, accent, |ui| {
            ui.horizontal(|ui| {
                draw_cyber_gauge(
                    ui,
                    cur.analysis.risk_score as f32 / 100.0,
                    &format!("{}", cur.analysis.risk_score),
                    "RISK / 100",
                    accent,
                    86.0,
                    "Overall Risk Score (0–100):\n• 0–15: Clean / Safe\n• 16–39: Likely benign crack/tool\n• 40–69: Suspicious / Unverified\n• 70–100: Confirmed non-crack malware",
                );
                ui.add_space(6.0);
                let total = comb.total();
                let ratio = if total > 0 { comb.malicious as f32 / total as f32 } else { 0.0 };
                let det_col = if comb.malicious == 0 {
                    tone::good()
                } else if cur
                    .bundle
                    .combined_bucket_counts()
                    .get("high_severity_malware")
                    .copied()
                    .unwrap_or(0)
                    > 0
                    || cur.analysis.risk_score >= 70
                    || cur.analysis.verdict == "MALICIOUS_NON_CRACK"
                {
                    tone::danger()
                } else if cur.analysis.risk_score >= 40 {
                    tone::warn()
                } else {
                    theme_col
                };
                draw_cyber_gauge(
                    ui,
                    ratio,
                    &format!("{}/{}", comb.malicious, total),
                    "COMBINED AV",
                    det_col,
                    86.0,
                    "Combined Antivirus Detections across all cloud scanners that ran.",
                );
                ui.add_space(12.0);
                ui.vertical(|ui| {
                    ui.horizontal_wrapped(|ui| {
                        neon_badge(ui, verdict_title, accent);
                        if cur.analysis.has_non_crack_behavior {
                            neon_badge(ui, "NON-CRACK MALWARE: DETECTED", tone::danger());
                        } else {
                            neon_badge(ui, "NON-CRACK MALWARE: NOT DETECTED", tone::good());
                        }
                        neon_badge(ui, &format!("CONFIDENCE: {}", cur.analysis.confidence), tone::purple());
                        if cur.model_used.to_lowercase().contains("lite") {
                            neon_badge(ui, &format!("⚠ LITE FALLBACK: {}", cur.model_used), tone::warn());
                        }
                    });
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(&cur.local.file_name)
                            .font(FontId::new(18.0, FontFamily::Monospace))
                            .color(styles::current(ui).text_strong)
                            .strong(),
                    );
                    ui.label(
                        RichText::new(format!(
                            "{}  •  {}  •  ENTROPY {}/8.0  •  AI: {} / {}",
                            cur.local.size_human,
                            cur.local.detected_format,
                            cur.local.overall_entropy,
                            cur.ai_provider,
                            cur.model_used
                        ))
                        .font(FontId::monospace(10.5))
                        .color(tone::muted()),
                    );
                    if let Some(origin) = &cur.local.origin {
                        ui.label(
                            RichText::new(format!("Came from: {}", origin_text(origin)))
                                .size(11.5)
                                .color(tone::muted()),
                        )
                        .on_hover_text("Windows recorded this when the file was downloaded.");
                    }
                    ui.add_space(4.0);
                    ui.label(RichText::new(&cur.analysis.executive_summary).size(13.0));
                });
            });

            ui.add_space(6.0);
            ui.separator();
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button(RichText::new("◆ HTML DASHBOARD").font(FontId::monospace(11.0)).color(theme_col))
                    .on_hover_text("Open the standalone Cyber-SOC report.html in your browser.")
                    .clicked()
                {
                    let _ = open::that(&cur.html_path);
                }
                if ui
                    .button(RichText::new("▤ REPORT FOLDER").font(FontId::monospace(11.0)))
                    .on_hover_text("Open the folder containing report.html, analysis_summary.md, and vt_full_report.json.")
                    .clicked()
                {
                    let _ = open::that(&cur.report_dir);
                }
                if ui
                    .button(RichText::new("⎘ COPY BRIEF").font(FontId::monospace(11.0)))
                    .on_hover_text("Copy a clean Markdown summary to clipboard.")
                    .clicked()
                {
                    let md = generate_markdown_report(
                        &cur.local,
                        &cur.bundle,
                        &cur.analysis,
                        &cur.ai_provider,
                        &cur.model_used,
                    );
                    match arboard::Clipboard::new().and_then(|mut cb| cb.set_text(md)) {
                        Ok(_) => self.set_toast("Copied Markdown summary to clipboard", tone::good()),
                        Err(e) => self.set_toast(format!("Clipboard error: {e}"), tone::danger()),
                    }
                }
                if ui
                    .button(
                        RichText::new("⬇ EXPORT ALL FOR AI")
                            .font(FontId::monospace(11.0))
                            .color(tone::good())
                            .strong(),
                    )
                    .on_hover_text(
                        "Download ALL scanner reports + Local PE/YARA-X in ONE self-contained file with a ready-to-use prompt — upload or paste it directly into ChatGPT, Claude, Gemini Web, or DeepSeek.",
                    )
                    .clicked()
                {
                    self.export_all_reports_for_ai(&cur.local, &cur.bundle);
                }
                if ui
                    .button(RichText::new("◆ ASK AI CHAT").font(FontId::monospace(11.0)).color(tone::purple()))
                    .clicked()
                {
                    self.page = SidebarPage::AiChat;
                }
                if let Some(ref fp) = cur.filepath {
                    if ui
                        .button(RichText::new("↻ FORCE RESCAN").font(FontId::monospace(11.0)).color(tone::warn()))
                        .clicked()
                    {
                        self.start_scan(fp.clone(), true);
                    }
                    if is_extractable_archive_or_sfx(&cur.local, &cur.bundle) {
                        let busy = self.scan_control.is_some() || self.extracting_archive;
                        if ui
                            .add_enabled(
                                !busy,
                                egui::Button::new(
                                    RichText::new("📦 EXTRACT & AUDIT PAYLOADS")
                                        .font(FontId::monospace(11.0))
                                        .color(if busy { tone::muted() } else { tone::good() })
                                        .strong(),
                                ),
                            )
                            .on_hover_text(
                                "Safely extract inner files (with 7-Zip, WinRAR or Windows' tar; NEVER executed) into reports/_extracted/ and automatically audit the extracted payload(s).",
                            )
                            .clicked()
                        {
                            self.extract_and_audit_archive(fp.clone());
                        }
                    }
                    self.ui_file_actions(ui, cur, fp);
                }
            });
        });

        ui.add_space(10.0);

        // 2. Simple Summary (Plain English) — full-width
        cyber_card(ui, tone::good(), |ui| {
            let pal = styles::current(ui);
            section_heading(ui, "SIMPLE SUMMARY (PLAIN ENGLISH)", pal.good);
            ui.label(RichText::new(simple_text).size(13.0).color(pal.text_strong));
            if !cur.analysis.plain_english_bullets.is_empty() {
                ui.add_space(5.0);
                for bullet in &cur.analysis.plain_english_bullets {
                    ui.label(RichText::new(format!("  •  {bullet}")).size(12.5).color(pal.text));
                }
            }
        });

        ui.add_space(10.0);

        if let Some(comparison) = &cur.local.comparison {
            let (color, title, details) = comparison_text(comparison);
            let accent = match color {
                ResultTone::Good => tone::good(),
                ResultTone::Warn => tone::warn(),
                ResultTone::Bad => tone::danger(),
                ResultTone::Neutral => tone::info(),
            };
            cyber_card(ui, accent, |ui| {
                section_heading(ui, "COMPARED WITH THE ORIGINAL", accent);
                ui.label(RichText::new(title).size(13.0).color(styles::current(ui).text_strong));
                for line in details {
                    ui.label(RichText::new(format!("  •  {line}")).size(12.0).color(styles::current(ui).text));
                }
            });
            ui.add_space(10.0);
        }

        // 3. Per-Scanner Results Overview — uniform 4-column rows, pixel-exact synced card heights, clickable scanner name →!
        let total_cards = cur.bundle.results.len() + if cur.local_enabled { 1 } else { 0 };
        let run_count = total_cards - cur.bundle.results.iter().filter(|result| result.was_skipped()).count();
        section_heading(ui, &format!("SCANNER RESULTS OVERVIEW ({run_count} RUN)"), theme_col);
        if auth_st == "Skipped by user" {
            ui.label(RichText::new("Local PE & YARA-X was skipped.").color(tone::muted()));
        }
        let ov_h_id = egui::Id::new("scanner_overview_card_h").with(&cur.local.sha256);
        let synced_ov_h = ui.ctx().data(|d| d.get_temp::<f32>(ov_h_id)).unwrap_or(68.0).max(68.0);
        let mut max_ov_nat = 68.0_f32;

        let chunk_size = if ui.available_width() < 760.0 { 2usize } else { 4 };
        let num_rows = total_cards.div_ceil(chunk_size);
        for row in 0..num_rows {
            let row_start = row * chunk_size;
            let row_end = (row_start + chunk_size).min(total_cards);
            // Always use 4 columns (or total_cards if <4) so every card in every row has the EXACT same width!
            let cols_in_row = if total_cards >= chunk_size { chunk_size } else { total_cards.max(1) };
            ui.columns(cols_in_row, |cols| {
                for (c_idx, card_idx) in (row_start..row_end).enumerate() {
                    let col = &mut cols[c_idx];
                    if card_idx < cur.bundle.results.len() {
                        let sr = &cur.bundle.results[card_idx];
                        let ai_sum = cur.analysis.summary_for_provider(sr.provider);
                        let (_, card_accent) = scanner_tab_badge(sr, ai_sum);
                        let nat = cyber_card_sized(col, card_accent, Some(synced_ov_h), |ui| {
                            ui.horizontal(|ui| {
                                let name_resp = ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(sr.short_label.to_uppercase())
                                                .font(FontId::monospace(12.0))
                                                .color(styles::current(ui).text_strong)
                                                .strong(),
                                        )
                                        .sense(Sense::click()),
                                    )
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_text(format!("Click to open the full {} results tab", sr.provider_name));
                                if name_resp.clicked() {
                                    self.result_tab = ResultTab::Scanner(card_idx);
                                }
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(format!("{:.1}s", sr.elapsed_ms as f32 / 1000.0))
                                            .font(FontId::monospace(10.0))
                                            .color(tone::muted()),
                                    );
                                    if let Some(sum) = ai_sum {
                                        let sc = sum.effective_risk_score();
                                        if !(sum.verdict == "INCONCLUSIVE" && sc == 0) {
                                            ui.label(
                                                RichText::new(format!("{sc}/100"))
                                                    .font(FontId::monospace(10.0))
                                                    .color(card_accent)
                                                    .strong(),
                                            );
                                        }
                                    }
                                });
                            });
                            ui.add_space(5.0);
                            if sr.was_skipped() {
                                neon_badge(ui, "SKIPPED", tone::muted());
                            } else if let Some(ref err) = sr.error {
                                neon_badge(ui, "ERROR", tone::warn());
                                ui.add_space(3.0);
                                let short_err: String = err.chars().take(42).collect();
                                ui.label(
                                    RichText::new(if err.len() > 42 { format!("{short_err}...") } else { short_err })
                                        .font(FontId::monospace(10.0))
                                        .color(tone::warn()),
                                )
                                .on_hover_text(err);
                            } else if let Some(ref intel) = sr.intel {
                                ui.horizontal_wrapped(|ui| {
                                    if sr.provider == ScannerProvider::Die {
                                        if intel.stats.suspicious > 0 {
                                            neon_badge(ui, &format!("{} PACKER/PROT", intel.stats.suspicious), tone::purple());
                                        } else {
                                            neon_badge(ui, "IDENTIFIED", tone::info());
                                        }
                                        neon_badge(ui, "OFFLINE", tone::purple());
                                    } else {
                                        let (kind, label) = scanner_status(sr);
                                        let color = match kind {
                                            ResultTone::Bad => card_accent,
                                            ResultTone::Warn => tone::warn(),
                                            ResultTone::Neutral => tone::muted(),
                                            // The AI may distrust a file that no engine flagged.
                                            ResultTone::Good
                                                if card_accent == tone::danger() || card_accent == tone::warn() =>
                                            {
                                                card_accent
                                            }
                                            ResultTone::Good => tone::good(),
                                        };
                                        if label != "LIMITED" {
                                            neon_badge(ui, &label, color);
                                        }
                                    }
                                    if let Some(limit) = sr.analysis_limit() {
                                        ui.label(RichText::new("LIMITED").color(tone::warn())).on_hover_text(limit);
                                    }
                                    if intel.uploaded_fresh {
                                        neon_badge(ui, "UPLOADED", theme_col);
                                    }
                                });
                                if let Some(ref lbl) = intel.popular_threat_label {
                                    ui.add_space(3.0);
                                    let short_lbl: String = lbl.chars().take(34).collect();
                                    ui.label(
                                        RichText::new(if lbl.len() > 34 { format!("{short_lbl}...") } else { short_lbl })
                                            .font(FontId::monospace(10.0))
                                            .color(styles::current(ui).text),
                                    )
                                    .on_hover_text(lbl);
                                }
                            }
                        });
                        max_ov_nat = max_ov_nat.max(nat);
                    } else if cur.local_enabled {
                        let yara_hits = cur.local.yarax.matches.len();
                        let high_hits = cur
                            .local
                            .yarax
                            .matches
                            .iter()
                            .filter(|m| m.severity == "critical" || m.severity == "high")
                            .count();
                        let local_ai = cur.analysis.summary_for_local_static();
                        let card_accent = local_static_tab_color(&cur.local, local_ai);
                        let badge_txt = if high_hits > 0 {
                            format!("{yara_hits} HITS ({high_hits} HIGH)")
                        } else if yara_hits > 0 {
                            format!("{yara_hits} HITS")
                        } else {
                            let base = local_yara_status(&cur.local).1;
                            match local_ai.map(|sum| sum.verdict.as_str()) {
                                Some("MALICIOUS_NON_CRACK") => format!("{base} · MALICIOUS"),
                                Some("SUSPICIOUS_CAUTION") => format!("{base} · CAUTION"),
                                _ => base,
                            }
                        };
                        let nat = cyber_card_sized(col, card_accent, Some(synced_ov_h), |ui| {
                            ui.horizontal(|ui| {
                                let name_resp = ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new("LOCAL PE & YARA-X")
                                                .font(FontId::monospace(12.0))
                                                .color(styles::current(ui).text_strong)
                                                .strong(),
                                        )
                                        .sense(Sense::click()),
                                    )
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_text("Click to open the full offline Local PE & YARA-X tab");
                                if name_resp.clicked() {
                                    self.result_tab = ResultTab::LocalStatic;
                                }
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(format!("{:.1}s", cur.local_elapsed_ms as f32 / 1000.0))
                                            .font(FontId::monospace(10.0))
                                            .color(tone::muted()),
                                    );
                                    if let Some(sum) = local_ai {
                                        let sc = sum.effective_risk_score();
                                        if !(sum.verdict == "INCONCLUSIVE" && sc == 0) {
                                            ui.label(
                                                RichText::new(format!("{sc}/100"))
                                                    .font(FontId::monospace(10.0))
                                                    .color(card_accent)
                                                    .strong(),
                                            );
                                        }
                                    }
                                });
                            });
                            ui.add_space(5.0);
                            ui.horizontal_wrapped(|ui| {
                                neon_badge(ui, &badge_txt, card_accent);
                                neon_badge(ui, "OFFLINE", tone::purple());
                            });
                            ui.add_space(3.0);
                            ui.label(
                                RichText::new(format!("Sig: {auth_st} | Ent: {:.2}", cur.local.overall_entropy))
                                    .font(FontId::monospace(10.0))
                                    .color(tone::muted()),
                            );
                        });
                        max_ov_nat = max_ov_nat.max(nat);
                    }
                }
            });
            if row + 1 < num_rows {
                ui.add_space(8.0);
            }
        }
        if (synced_ov_h - max_ov_nat).abs() > 0.5 {
            ui.ctx().data_mut(|d| d.insert_temp(ov_h_id, max_ov_nat));
            ui.ctx().request_repaint();
        }

        ui.add_space(10.0);

        // 4. Non-Crack Malicious Red Flags (full-width)
        if cur.analysis.non_crack_red_flags.is_empty() {
            cyber_card(ui, tone::good(), |ui| {
                section_heading(ui, "NON-CRACK MALICIOUS RED FLAGS", theme_col);
                ui.label(
                    RichText::new("No specific non-crack malicious behaviors were detected across the scanners and local analysis.")
                        .size(12.8)
                        .color(styles::current(ui).text),
                );
            });
        } else {
            cyber_card(ui, tone::danger(), |ui| {
                section_heading(
                    ui,
                    &format!("⚠ NON-CRACK MALICIOUS RED FLAGS ({})", cur.analysis.non_crack_red_flags.len()),
                    tone::danger(),
                );
                for rf in &cur.analysis.non_crack_red_flags {
                    let sev_col = match rf.severity.as_str() {
                        "CRITICAL" | "HIGH" => tone::danger(),
                        "MEDIUM" => tone::warn(),
                        _ => theme_col,
                    };
                    let inner_w = (ui.available_width() - 20.0).max(120.0);
                    Frame::new()
                        .fill(tone::tint(tone::danger(), 16))
                        .stroke(Stroke::new(1.0_f32, sev_col))
                        .corner_radius(CornerRadius::same(4))
                        .inner_margin(Margin::symmetric(10, 6))
                        .show(ui, |ui| {
                            ui.set_width(inner_w);
                            ui.horizontal_wrapped(|ui| {
                                neon_badge(ui, &rf.severity, sev_col);
                                ui.label(
                                    RichText::new(format!("[{}] {}", rf.category, rf.title))
                                        .font(FontId::monospace(12.0))
                                        .color(styles::current(ui).text_strong)
                                        .strong(),
                                );
                            });
                            ui.label(RichText::new(&rf.evidence).font(FontId::monospace(11.0)).color(tone::muted()));
                        });
                    ui.add_space(4.0);
                }
            });
        }

        ui.add_space(10.0);

        // 5. Side-by-Side Row (matching report.html): Crack vs Non-Crack | Combined Intent Split & Actions (auto-synced equal height!)
        let pair_id = egui::Id::new("crack_intent_pair_h").with(&cur.local.sha256);
        let synced_h: Option<f32> = ui.ctx().data(|d| d.get_temp::<f32>(pair_id));
        let mut left_nat = 0.0_f32;
        let mut right_nat = 0.0_f32;

        styles::text_columns(ui, 2, |cols| {
            left_nat = cyber_card_sized(&mut cols[0], theme_col, synced_h, |ui| {
                section_heading(ui, "CRACK VS NON-CRACK ASSESSMENT", theme_col);
                ui.label(RichText::new(&cur.analysis.non_crack_assessment).size(12.8));
                ui.add_space(6.0);
                ui.label(
                    RichText::new("EXPECTED CRACK / TOOL / PACKER ARTIFACTS")
                        .font(FontId::monospace(10.5))
                        .color(theme_col)
                        .strong(),
                );
                if cur.analysis.expected_crack_behaviors.is_empty() {
                    ui.label(RichText::new("None observed.").color(tone::muted()));
                } else {
                    for b in &cur.analysis.expected_crack_behaviors {
                        ui.label(RichText::new(format!("  • {b}")).color(theme_col).size(12.2));
                    }
                }
                if !cur.analysis.malware_families_identified.is_empty() {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("FAMILIES:").font(FontId::monospace(10.5)).color(tone::muted()));
                        for fam in &cur.analysis.malware_families_identified {
                            neon_badge(ui, fam, tone::warn());
                        }
                    });
                }
            });

            right_nat = cyber_card_sized(&mut cols[1], tone::good(), synced_h, |ui| {
                section_heading(ui, "COMBINED INTENT SPLIT & ACTIONS", tone::purple());
                let c = cur.bundle.combined_bucket_counts();
                let hi = c.get("high_severity_malware").copied().unwrap_or(0);
                let cr = c.get("crack_hacktool_pua").copied().unwrap_or(0);
                let pk = c.get("packer_obfuscator").copied().unwrap_or(0);
                let gn = c.get("generic_heuristic_ai").copied().unwrap_or(0);
                draw_intent_bar(ui, hi, cr, pk, gn);
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("■ High-Sev: {hi}")).font(FontId::monospace(10.5)).color(tone::danger()));
                    ui.label(RichText::new(format!("■ Crack/PUA: {cr}")).font(FontId::monospace(10.5)).color(theme_col));
                    ui.label(RichText::new(format!("■ Packer: {pk}")).font(FontId::monospace(10.5)).color(tone::purple()));
                    ui.label(RichText::new(format!("■ Generic/AI: {gn}")).font(FontId::monospace(10.5)).color(tone::warn()));
                });
                ui.add_space(8.0);
                section_heading(ui, "RECOMMENDED ACTIONS", tone::good());
                for (i, act) in cur.analysis.recommended_actions.iter().enumerate() {
                    ui.label(RichText::new(format!("  {}. {act}", i + 1)).size(12.5));
                }
                if !cur.analysis.data_coverage_limitations.is_empty() {
                    ui.add_space(6.0);
                    ui.label(RichText::new("⚠ COVERAGE NOTES").font(FontId::monospace(10.5)).color(tone::warn()).strong());
                    for lim in &cur.analysis.data_coverage_limitations {
                        ui.label(RichText::new(format!("  • {lim}")).color(tone::warn()).size(11.8));
                    }
                }
            });
        });

        let target_pair_h = left_nat.max(right_nat);
        if synced_h.map(|h| (h - target_pair_h).abs() > 1.0).unwrap_or(true) {
            ui.ctx().data_mut(|d| d.insert_temp(pair_id, target_pair_h));
            ui.ctx().request_repaint();
        }

        ui.add_space(10.0);

        // 6. File & Signature Identity (full-width 2-column KV)
        cyber_card(ui, theme_col, |ui| {
            section_heading(ui, "FILE & SIGNATURE IDENTITY", theme_col);
            styles::text_columns(ui, 2, |cols| {
                mono_kv(&mut cols[0], "File Name", &cur.local.file_name);
                mono_kv(&mut cols[0], "Size", &format!("{} ({} bytes)", cur.local.size_human, cur.local.size_bytes));
                mono_kv(&mut cols[0], "Format", &cur.local.detected_format);
                mono_kv(&mut cols[0], "Entropy", &format!("{:.4} / 8.0", cur.local.overall_entropy));

                mono_kv(&mut cols[1], "Signature", &format!("{auth_st}{auth_sg}"));
                cols[1].horizontal(|ui| {
                    mono_kv(ui, "SHA-256", &match cur.local.sha256.get(..28) {
                        Some(start) => format!("{start}..."),
                        None => "Not computed".to_string(),
                    });
                    if ui.add(styles::small_button("Copy")).on_hover_text("Copy full SHA-256 hash").clicked() {
                        if let Ok(mut cb) = arboard::Clipboard::new() {
                            let _ = cb.set_text(cur.local.sha256.clone());
                            self.set_toast("Copied full SHA-256 hash", tone::good());
                        }
                    }
                });
                mono_kv(&mut cols[1], "AI Analyst", &format!("{} / {}", cur.ai_provider, cur.model_used));
            });
        });

        ui.add_space(10.0);

        // 7. Antivirus Detections (full-width)
        cyber_card(ui, theme_col, |ui| {
            ui.horizontal(|ui| {
                section_heading(ui, "ANTIVIRUS DETECTIONS", theme_col);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.av_filter).margin(styles::INPUT_MARGIN)
                            .hint_text(styles::hint("Filter vendor or label..."))
                            .desired_width(220.0),
                    );
                });
            });
            let filter = self.av_filter.to_lowercase();
            let mut total_dets = 0usize;
            let mut shown_dets = 0usize;
            for sr in &cur.bundle.results {
                let Some(ref intel) = sr.intel else { continue };
                for bkey in [
                    "high_severity_malware",
                    "crack_hacktool_pua",
                    "packer_obfuscator",
                    "generic_heuristic_ai",
                    "other_detection",
                ] {
                    if let Some(list) = intel.categorized_detections.buckets.get(bkey) {
                        for d in list {
                            total_dets += 1;
                            if !filter.is_empty()
                                && !d.engine.to_lowercase().contains(&filter)
                                && !d.result.to_lowercase().contains(&filter)
                                && !sr.short_label.to_lowercase().contains(&filter)
                            {
                                continue;
                            }
                            ui.horizontal_wrapped(|ui| {
                                neon_badge(ui, &sr.short_label, theme_col);
                                av_row(ui, d);
                            });
                            shown_dets += 1;
                        }
                    }
                }
            }
            if total_dets == 0 {
                ui.label(
                    RichText::new("0 antivirus engines flagged this file across all enabled scanners.")
                        .size(12.5)
                        .color(tone::good()),
                );
            } else if shown_dets == 0 {
                ui.label(RichText::new("No antivirus detections match the current filter.").size(12.0).color(tone::muted()));
            }
        });

        ui.add_space(10.0);

        // 8. Sandbox Behaviour & Network Findings (full-width)
        cyber_card(ui, theme_col, |ui| {
            section_heading(ui, "SANDBOX BEHAVIOUR & NETWORK FINDINGS", theme_col);
            if !cur.analysis.behavioral_and_network_findings.trim().is_empty() {
                ui.label(RichText::new(&cur.analysis.behavioral_and_network_findings).size(12.5).color(styles::current(ui).text));
                ui.add_space(4.0);
            }
            let mut any_beh = false;
            for sr in &cur.bundle.results {
                let Some(ref intel) = sr.intel else { continue };
                let Some(obj) = intel.behaviour_summary.as_object() else { continue };
                for (label, key) in [
                    ("Commands Executed", "command_executions"),
                    ("Processes Created", "processes_created"),
                    ("Processes Injected", "processes_injected"),
                    ("DNS Lookups", "dns_lookups"),
                    ("IP Traffic", "ip_traffic"),
                    ("Dropped Files", "files_dropped"),
                    ("Registry Keys Set", "registry_keys_set"),
                    ("Sensitive Files Opened", "sensitive_files_opened"),
                    ("Mutexes Created", "mutexes_created"),
                ] {
                    if let Some(arr) = obj.get(key).and_then(|v| v.as_array()) {
                        if !arr.is_empty() {
                            any_beh = true;
                            egui::CollapsingHeader::new(
                                RichText::new(format!("[{}] {} ({})", sr.short_label, label, arr.len()))
                                    .font(FontId::monospace(11.5))
                                    .color(theme_col)
                                    .strong(),
                            )
                            .id_salt(format!("sum_beh_{}_{}", sr.short_label, key))
                            .show(ui, |ui| {
                                for item in arr.iter().take(25) {
                                    let s = match item { Value::String(s) => s.clone(), other => other.to_string() };
                                    ui.label(RichText::new(format!("  • {s}")).font(FontId::monospace(10.8)).color(styles::current(ui).text));
                                }
                            });
                        }
                    }
                }
            }
            if !any_beh && cur.analysis.behavioral_and_network_findings.trim().is_empty() {
                ui.label(RichText::new("No sandbox execution or network telemetry recorded.").size(12.2).color(tone::muted()));
            }
        });

        ui.add_space(10.0);

        // 9. MITRE ATT&CK Tactics & Techniques (full-width, clean horizontal pills!)
        cyber_card(ui, tone::purple(), |ui| {
            section_heading(ui, "MITRE ATT&CK TACTICS & TECHNIQUES", theme_col);
            let mut any_mitre = false;
            for sr in &cur.bundle.results {
                let Some(ref intel) = sr.intel else { continue };
                let Some(obj) = intel.mitre_attack.as_object() else { continue };
                for (tactic, techs) in obj {
                    let Some(arr) = techs.as_array() else { continue };
                    if arr.is_empty() { continue; }
                    any_mitre = true;
                    ui.label(
                        RichText::new(format!("[{}] {tactic}:", sr.short_label))
                            .font(FontId::monospace(11.5))
                            .color(styles::current(ui).text_strong)
                            .strong(),
                    );
                    ui.horizontal_wrapped(|ui| {
                        for t in arr.iter().take(20) {
                            let id = t.get("id").and_then(|v| v.as_str()).unwrap_or("");
                            let nm = t.get("name").and_then(|v| v.as_str()).unwrap_or("");
                            let badge = if nm.is_empty() { id.to_string() } else { format!("{id} {nm}") };
                            neon_badge(ui, &badge, tone::purple());
                        }
                    });
                    ui.add_space(3.0);
                }
            }
            if !any_mitre {
                ui.label(RichText::new("No MITRE ATT&CK techniques recorded across enabled scanners.").size(12.2).color(tone::muted()));
            }
        });

        ui.add_space(10.0);

        // 10. Community Comments (full-width)
        cyber_card(ui, tone::warn(), |ui| {
            section_heading(ui, "COMMUNITY COMMENTS", theme_col);
            let mut any_comments = false;
            for sr in &cur.bundle.results {
                let Some(ref intel) = sr.intel else { continue };
                for cm in intel.community_comments.iter().take(10) {
                    any_comments = true;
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
                            ui.horizontal_wrapped(|ui| {
                                neon_badge(ui, &sr.short_label, tone::warn());
                                ui.label(RichText::new(dt).font(FontId::monospace(10.0)).color(tone::muted()));
                            });
                            ui.label(RichText::new(txt).size(12.2).color(styles::current(ui).text));
                        });
                    ui.add_space(4.0);
                }
            }
            if !any_comments {
                ui.label(RichText::new("No community comments found.").size(12.2).color(tone::muted()));
            }
        });

        ui.add_space(10.0);

        // 11. Deep Technical Synthesis (full-width collapsible)
        cyber_card(ui, tone::border(), |ui| {
            egui::CollapsingHeader::new(
                RichText::new("// DEEP TECHNICAL SYNTHESIS (CLICK TO EXPAND)")
                    .font(FontId::monospace(11.5))
                    .color(theme_col)
                    .strong(),
            )
            .id_salt("sum_deep_tech")
            .default_open(self.cfg.ui.expand_technical_by_default)
            .show(ui, |ui| {
                ui.add_space(4.0);
                styles::text_columns(ui, 2, |cols| {
                    kv_block(&mut cols[0], "AV Consensus", &cur.analysis.av_consensus_analysis);
                    kv_block(&mut cols[0], "Static, Signature & Community", &cur.analysis.static_and_signature_findings);
                    kv_block(&mut cols[1], "Sandbox & Network Telemetry", &cur.analysis.behavioral_and_network_findings);
                });
            });
        });
    }
}

pub(super) fn is_extractable_archive_or_sfx(local: &LocalStaticReport, bundle: &MultiScanBundle) -> bool {
    if let Some(ref arc) = local.archive_analysis {
        if arc.total_entries > 0 || arc.is_password_protected {
            return true;
        }
    }
    let lower_name = local.file_name.to_lowercase();
    for ext in [".zip", ".7z", ".rar", ".iso", ".cab", ".msi", ".tar", ".tgz", ".gz"] {
        if lower_name.ends_with(ext) {
            return true;
        }
    }
    let mut hay = format!("{} ", local.detected_format.to_lowercase());
    if let Some(ref pe) = local.pe_analysis {
        for h in &pe.packer_hints {
            hay.push_str(&h.to_lowercase());
            hay.push(' ');
        }
    }
    for sr in &bundle.results {
        if let Some(ref intel) = sr.intel {
            for key in ["trid", "detectiteasy"] {
                if let Some(value) = intel.provider_raw_summary.get(key) {
                    hay.push_str(&value.to_string().to_lowercase());
                    hay.push(' ');
                }
            }
            if sr.provider == ScannerProvider::Die {
                hay.push_str(&intel.provider_raw_summary.to_string().to_lowercase());
                hay.push(' ');
            }
        }
    }
    [
        "self extracting",
        "self-extracting",
        "winrar",
        "7-zip",
        "7z sfx",
        "nsis",
        "inno setup",
        "sfx",
        "archive: zip",
        "archive: rar",
    ]
    .iter()
    .any(|kw| hay.contains(kw))
}
