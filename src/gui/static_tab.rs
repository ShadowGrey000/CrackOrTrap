//! The local PE & YARA-X result.

use super::*;

impl CyberScannerApp {
    /// Dedicated Offline Static, PE, Authenticode, Local YARA-X & IOC Tab — uniform 2-column layout!
    pub(super) fn ui_local_static_tab(&mut self, ui: &mut egui::Ui, cur: &CompletedScan) {
        self.ui_local_static_view(ui, &cur.local, Some(&cur.report_dir), true);
    }

    pub(super) fn ui_local_static_view(
        &mut self,
        ui: &mut egui::Ui,
        local: &LocalStaticReport,
        report_dir: Option<&Path>,
        allow_ai: bool,
    ) {
        let pal = styles::current(ui);
        let theme_col = pal.accent;

        cyber_card(ui, pal.purple, |ui| {
            section_heading(ui, "WHAT IS LOCAL PE & YARA-X?", pal.purple);
            ui.label(
                RichText::new(
                    "Runs 100% offline on your PC (read-only — never executes the file). \
                     PE Analysis inspects the executable's signature, sections, entropy, and APIs; \
                     YARA-X checks local rules in rules/ (custom crack/stealer rules + YARA-Forge Core).",
                )
                .size(12.5)
                .color(pal.text),
            );
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if let Some(dir) = report_dir {
                    if ui
                        .button(RichText::new("↗ REPORT FOLDER").font(FontId::monospace(10.5)).color(theme_col))
                        .on_hover_text("Open this scan's saved reports/ folder locally in File Explorer.")
                        .clicked()
                    {
                        let _ = open::that(dir);
                    }
                }
                if ui
                    .button(RichText::new("↗ RULES FOLDER").font(FontId::monospace(10.5)).color(theme_col))
                    .on_hover_text("Open the local rules/ folder (threat_and_crack.yar + yara-forge-core.yar) in File Explorer.")
                    .clicked()
                {
                    let _ = open::that(&self.paths.rules_dir);
                }
                let is_local_summarizing =
                    self.ai_summarizing_targets.contains(&ScanTarget::LocalStatic);
                let has_local_ai = self
                    .current
                    .as_ref()
                    .and_then(|c| c.analysis.summary_for_local_static())
                    .is_some()
                    || self.live_scanner_ai.contains_key(&ScanTarget::LocalStatic);
                let local_sum_lbl = if is_local_summarizing {
                    "⏳ AI..."
                } else if has_local_ai {
                    "↻ AI SUMMARY"
                } else {
                    "⚡ AI SUMMARY"
                };
                let local_sum_btn = egui::Button::new(
                    RichText::new(local_sum_lbl)
                        .font(FontId::monospace(11.0))
                        .color(if is_local_summarizing { pal.muted } else { pal.accent })
                        .strong(),
                )
                .fill(pal.card_alt)
                .stroke(Stroke::new(1.0_f32, pal.accent));
                if ui
                    .add_enabled(!is_local_summarizing, local_sum_btn)
                    .on_hover_text(
                        "Generate or refresh an isolated AI Risk Score & Summary using ONLY Local PE & YARA-X findings.",
                    )
                    .clicked()
                {
                    self.request_scanner_ai_summary(ScanTarget::LocalStatic);
                }
                self.ui_ai_mission_picker(ui, "local_static_ai_picker", 160.0);
                let ai_ready = allow_ai && !self.chat_waiting;
                let ask_btn = egui::Button::new(
                    RichText::new("◆ ASK AI FOR LOCAL PE & YARA-X")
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
                    .on_hover_text(if allow_ai {
                        "Ask AI Analyst to explain ONLY the offline PE structure, digital signature, YARA-X rule matches, and extracted IOC strings."
                    } else {
                        "Available once the overall scan finishes."
                    })
                    .clicked()
                {
                    let q = "Focus ONLY on the offline Local PE & YARA-X static analysis results (digital signature, PE sections/entropy, suspicious API imports, YARA-X matches, and extracted IOC strings). Explain in plain English what they mean and whether they indicate harmful malware/stealer or expected crack/packer artifacts.".to_string();
                    self.page = SidebarPage::AiChat;
                    self.send_chat_question(q);
                }
                if !self.av_filter.is_empty()
                    && ui
                        .add(styles::small_button(RichText::new("✖").font(FontId::monospace(10.5)).color(pal.muted)))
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
                .on_hover_text("Filter PE sections, imported DLLs, suspicious APIs, YARA-X matches, .lnk fields, archive entries, and IOC URLs/IPs.");
            });
        });
        let local_native_gauge = local_static_native_gauge(local);
        let local_ai = self
            .current
            .as_ref()
            .and_then(|c| c.analysis.summary_for_local_static())
            .or_else(|| self.live_scanner_ai.get(&ScanTarget::LocalStatic))
            .cloned();
        let is_local_summarizing = self.ai_summarizing_targets.contains(&ScanTarget::LocalStatic);
        if let Some(sum) = local_ai {
            ui.add_space(10.0);
            ui_scanner_ai_summary_card(ui, "Local PE & YARA-X", &sum, Some(&local_native_gauge));
        } else if self.scanning || is_local_summarizing {
            ui.add_space(8.0);
            cyber_card(ui, pal.purple, |ui| {
                ui.horizontal(|ui| {
                    let (frac, val_txt, cap, col, tip) = &local_native_gauge;
                    draw_cyber_gauge(ui, *frac, val_txt, cap, *col, 74.0, tip);
                    ui.add_space(10.0);
                    ui.vertical(|ui| {
                        section_heading(ui, "◆ AI SUMMARY — LOCAL PE & YARA-X", pal.purple);
                        if is_local_summarizing {
                            ui.label(
                                RichText::new("⏳ Generating isolated AI Risk Score & Summary for Local PE & YARA-X...")
                                    .size(12.0)
                                    .color(pal.accent),
                            );
                        } else {
                            ui.label(
                                RichText::new(
                                    "AI is reserved for the final Summary once all scanners finish. Click below to summarize Local PE & YARA-X right now.",
                                )
                                .size(12.0)
                                .color(pal.muted),
                            );
                            ui.add_space(4.0);
                            if ui
                                .button(
                                    RichText::new("⚡ SUMMARIZE LOCAL PE & YARA-X WITH AI NOW")
                                        .font(FontId::monospace(10.8))
                                        .color(pal.accent)
                                        .strong(),
                                )
                                .clicked()
                            {
                                self.request_scanner_ai_summary(ScanTarget::LocalStatic);
                            }
                        }
                    });
                });
            });
        }
        let loc_q = self.av_filter.trim().to_lowercase();
        ui.add_space(10.0);

        styles::text_columns(ui, 2, |cols| {
            cyber_card(&mut cols[0], theme_col, |ui| {
                ui.horizontal(|ui| {
                    section_heading(ui, "FILE IDENTITY & AUTHENTICODE", theme_col);
                    if ui.add(styles::small_button("Copy SHA-256")).clicked() {
                        if let Ok(mut cb) = arboard::Clipboard::new() {
                            let _ = cb.set_text(local.sha256.clone());
                            self.set_toast("Copied SHA-256 hash", pal.good);
                        }
                    }
                });
                mono_kv(ui, "SHA-256", &local.sha256);
                mono_kv(ui, "SHA-1", &local.sha1);
                mono_kv(ui, "MD5", &local.md5);
                let auth_st = local.authenticode.get("Status").and_then(|v| v.as_str()).unwrap_or("Unknown");
                let auth_sg = local.authenticode.get("SignerSubject").and_then(|v| v.as_str()).unwrap_or("");
                let auth_st = match auth_st {
                    "NotApplicable" => "Not applicable (this file type has no signature)",
                    "NotSigned" => "Not signed",
                    other => other,
                };
                mono_kv(ui, "Authenticode", format!("{auth_st} {auth_sg}").trim_end());

                ui.add_space(10.0);
                section_heading(ui, "PE EXECUTABLE STRUCTURE", theme_col);
                if let Some(ref pe) = local.pe_analysis {
                    mono_kv(ui, "Arch / Subsys", &format!("{} | {}", pe.architecture, pe.subsystem));
                    mono_kv(ui, "Compiled", &pe.compile_time_utc);
                    mono_kv(ui, "Overlay", &format!("{} ({}%)", pe.overlay_size_human, pe.overlay_ratio_percent));
                    if !pe.packer_hints.is_empty() {
                        mono_kv(ui, "Packer Hints", &pe.packer_hints.join(", "));
                    }
                    ui.add_space(6.0);
                    for s in &pe.sections {
                        if !loc_q.is_empty() && !s.name.to_lowercase().contains(&loc_q) && !s.permissions.to_lowercase().contains(&loc_q) {
                            continue;
                        }
                        let ent_col = if s.entropy >= 7.2 { pal.warn } else { pal.good };
                        styles::text_row(ui, |ui| {
                            ui.label(RichText::new(format!("{:<10} {:<4}", s.name, s.permissions)).font(FontId::monospace(11.0)));
                            let frac = (s.entropy as f32 / 8.0).clamp(0.0, 1.0);
                            let (rect, _) = ui.allocate_exact_size(Vec2::new(90.0, 9.0), Sense::hover());
                            ui.painter().rect_filled(rect, CornerRadius::same(2), pal.card_alt);
                            ui.painter().rect_filled(
                                Rect::from_min_size(rect.min, Vec2::new(rect.width() * frac, rect.height())),
                                CornerRadius::same(2),
                                ent_col,
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{:.2}  file {} / memory {}",
                                    s.entropy,
                                    format_size(s.raw_size as u64),
                                    format_size(s.virtual_size as u64)
                                ))
                                    .font(FontId::monospace(10.0))
                                    .color(ent_col),
                            );
                        });
                    }
                    if !pe.suspicious_api_imports.is_empty() {
                        ui.add_space(8.0);
                        ui.label(RichText::new("SUSPICIOUS WINDOWS API IMPORTS").font(FontId::monospace(10.5)).color(pal.warn).strong());
                        for (grp, apis) in &pe.suspicious_api_imports {
                            let line = format!("  {grp}: {}", apis.join(", "));
                            if !loc_q.is_empty() && !line.to_lowercase().contains(&loc_q) {
                                continue;
                            }
                            ui.label(RichText::new(line).font(FontId::monospace(10.2)).color(pal.muted));
                        }
                    }
                    if !pe.imported_dlls_sample.is_empty() {
                        ui.add_space(6.0);
                        let matched_dlls: Vec<&String> = pe
                            .imported_dlls_sample
                            .iter()
                            .filter(|d| loc_q.is_empty() || d.to_lowercase().contains(&loc_q))
                            .collect();
                        if !matched_dlls.is_empty() {
                            let hdr = egui::CollapsingHeader::new(
                                RichText::new(format!(
                                    "Imported DLLs ({} / {} total imports)",
                                    matched_dlls.len(),
                                    pe.total_imports
                                ))
                                .font(FontId::monospace(10.8))
                                .color(theme_col),
                            )
                            .id_salt("loc_imported_dlls");
                            let hdr = if !loc_q.is_empty() { hdr.open(Some(true)) } else { hdr };
                            hdr.show(ui, |ui| {
                                for dll in matched_dlls {
                                    ui.label(RichText::new(format!("  • {dll}")).font(FontId::monospace(10.0)).color(pal.text));
                                }
                            });
                        }
                    }
                } else {
                    let reason = if local.yarax.available {
                        "Not a Windows PE executable/DLL."
                    } else {
                        "The PE structure was not analyzed."
                    };
                    ui.label(RichText::new(reason).color(pal.muted));
                }
            });

            cyber_card(&mut cols[1], pal.purple, |ui| {
                let yara_hdr = if local.yarax.loaded_rule_count > 0 {
                    format!(
                        "LOCAL YARA-X + YARA-FORGE ({} RULES LOADED)",
                        local.yarax.loaded_rule_count
                    )
                } else {
                    "LOCAL VIRUSTOTAL YARA-X MATCHES".to_string()
                };
                section_heading(ui, &yara_hdr, pal.purple);
                if !local.yarax.rule_files.is_empty() {
                    ui.label(
                        RichText::new(format!("Rule packs: {}", local.yarax.rule_files.join("  •  ")))
                            .font(FontId::monospace(10.0))
                            .color(pal.muted),
                    );
                    ui.add_space(3.0);
                }
                for problem in &local.yarax.errors {
                    ui.label(RichText::new(problem).size(11.5).color(pal.warn));
                }
                if !local.yarax.available {
                    ui.label(RichText::new("The YARA rules were not run on this file.").color(pal.muted));
                } else if local.yarax.matches.is_empty() {
                    ui.label(RichText::new("0 local YARA-X / YARA-Forge rules matched.").color(pal.good));
                } else {
                    for m in &local.yarax.matches {
                        if !loc_q.is_empty()
                            && !m.rule.to_lowercase().contains(&loc_q)
                            && !m.description.to_lowercase().contains(&loc_q)
                            && !m.category.to_lowercase().contains(&loc_q)
                        {
                            continue;
                        }
                        let c = if m.severity == "critical" || m.severity == "high" { pal.danger } else { theme_col };
                        ui.horizontal_wrapped(|ui| {
                            neon_badge(ui, &m.severity.to_uppercase(), c);
                            ui.label(RichText::new(&m.rule).font(FontId::monospace(11.5)).color(pal.text_strong).strong());
                            if !m.matched_patterns.is_empty() {
                                ui.label(
                                    RichText::new(format!("[{}]", m.matched_patterns.join(", ")))
                                        .font(FontId::monospace(9.8))
                                        .color(pal.muted),
                                );
                            }
                        });
                        if !m.description.is_empty() {
                            ui.label(RichText::new(&m.description).size(11.5).color(pal.muted));
                        }
                        ui.add_space(3.0);
                    }
                }

                if let Some(ref lnk) = local.lnk_analysis {
                    ui.add_space(10.0);
                    let lnk_col = if lnk.suspicious_indicators.is_empty() { theme_col } else { pal.danger };
                    section_heading(ui, "WINDOWS SHORTCUT (.LNK) TRIAGE", lnk_col);
                    mono_kv(ui, "Window Mode", &lnk.show_command);
                    if let Some(ref t) = lnk.target_path {
                        mono_kv(ui, "Target Path", t);
                    }
                    if let Some(ref r) = lnk.relative_path {
                        mono_kv(ui, "Relative Path", r);
                    }
                    if let Some(ref a) = lnk.arguments {
                        mono_kv(ui, "Arguments", a);
                    }
                    if let Some(ref w) = lnk.working_dir {
                        mono_kv(ui, "Working Dir", w);
                    }
                    if let Some(ref ic) = lnk.icon_location {
                        mono_kv(ui, "Icon Location", ic);
                    }
                    if !lnk.suspicious_indicators.is_empty() {
                        ui.add_space(4.0);
                        for ind in &lnk.suspicious_indicators {
                            ui.label(
                                RichText::new(format!("⚠ {ind}"))
                                    .font(FontId::monospace(10.5))
                                    .color(pal.danger)
                                    .strong(),
                            );
                        }
                    } else {
                        ui.label(RichText::new("No hidden LOLBin or obfuscated shortcut indicators detected.").color(pal.good));
                    }
                }

                if let Some(ref arc) = local.archive_analysis {
                    ui.add_space(10.0);
                    section_heading(ui, "ARCHIVE / INSTALLER TRIAGE (.ZIP/.7Z/.RAR/.ISO/.MSI)", pal.warn);
                    if !arc.format_note.is_empty() {
                        mono_kv(ui, "Format", &arc.format_note);
                    }
                    mono_kv(ui, "Entries", &arc.total_entries.to_string());
                    mono_kv(ui, "Encrypted", if arc.is_password_protected { "YES (password-protected!)" } else { "No" });
                    if !arc.risky_nested_files.is_empty() {
                        ui.label(RichText::new(format!("Risky nested: {}", arc.risky_nested_files.join(", "))).font(FontId::monospace(10.5)).color(pal.warn));
                    }
                    if !arc.sample_entries.is_empty() {
                        egui::CollapsingHeader::new(
                            RichText::new(format!("Sample Contents ({})", arc.sample_entries.len()))
                                .font(FontId::monospace(10.5))
                                .color(theme_col),
                        )
                        .id_salt("arc_sample_entries")
                        .show(ui, |ui| {
                            for e in &arc.sample_entries {
                                ui.label(RichText::new(format!("  • {e}")).font(FontId::monospace(10.0)).color(pal.muted));
                            }
                        });
                    }
                    let extract_fp = self
                        .current
                        .as_ref()
                        .and_then(|c| c.filepath.clone())
                        .filter(|p| p.is_file());
                    if let Some(fp) = extract_fp {
                        ui.add_space(6.0);
                        let busy = self.scan_control.is_some() || self.extracting_archive;
                        if ui
                            .add_enabled(
                                !busy,
                                egui::Button::new(
                                    RichText::new("📦 EXTRACT & AUDIT INNER PAYLOADS")
                                        .font(FontId::monospace(10.8))
                                        .color(if busy { pal.muted } else { pal.good })
                                        .strong(),
                                ),
                            )
                            .on_hover_text(
                                "Read-only extraction into reports/_extracted/ (never executes anything), then audits the extracted executable(s)/script(s).",
                            )
                            .clicked()
                        {
                            self.extract_and_audit_archive(fp);
                        }
                    }
                }

                ui.add_space(10.0);
                section_heading(ui, "EXTRACTED IOC STRINGS", pal.warn);
                for s in &local.ioc_strings.suspicious_string_hits {
                    let line = format!("[{}] {}: {}", s.severity.to_uppercase(), s.indicator, s.evidence);
                    if !loc_q.is_empty() && !line.to_lowercase().contains(&loc_q) {
                        continue;
                    }
                    ui.label(RichText::new(line).font(FontId::monospace(10.5)).color(pal.danger));
                }
                if !local.ioc_strings.external_urls.is_empty() {
                    let matched_urls: Vec<&String> = local
                        .ioc_strings
                        .external_urls
                        .iter()
                        .filter(|u| loc_q.is_empty() || u.to_lowercase().contains(&loc_q))
                        .collect();
                    if !matched_urls.is_empty() {
                        let hdr = egui::CollapsingHeader::new(
                            RichText::new(format!("External URLs ({})", matched_urls.len())).font(FontId::monospace(11.0)),
                        )
                        .id_salt("loc_urls");
                        let hdr = if !loc_q.is_empty() { hdr.open(Some(true)) } else { hdr };
                        hdr.show(ui, |ui| {
                            for u in matched_urls {
                                ui.label(RichText::new(u).font(FontId::monospace(10.0)).color(pal.muted));
                            }
                        });
                    }
                }
                if !local.ioc_strings.external_ips.is_empty() {
                    let matched_ips: Vec<&String> = local
                        .ioc_strings
                        .external_ips
                        .iter()
                        .filter(|ip| loc_q.is_empty() || ip.to_lowercase().contains(&loc_q))
                        .collect();
                    if !matched_ips.is_empty() {
                        let hdr = egui::CollapsingHeader::new(
                            RichText::new(format!("External IPs ({})", matched_ips.len())).font(FontId::monospace(11.0)),
                        )
                        .id_salt("loc_ips");
                        let hdr = if !loc_q.is_empty() { hdr.open(Some(true)) } else { hdr };
                        hdr.show(ui, |ui| {
                            for ip in matched_ips {
                                ui.label(RichText::new(ip).font(FontId::monospace(10.0)).color(pal.muted));
                            }
                        });
                    }
                }
                if local.ioc_strings.suspicious_string_hits.is_empty()
                    && local.ioc_strings.external_urls.is_empty()
                    && local.ioc_strings.external_ips.is_empty()
                {
                    ui.label(RichText::new("No suspicious URLs, IPs, or command strings found.").color(pal.muted));
                }
            });
        });
    }
}

pub(super) fn local_static_native_gauge(local: &LocalStaticReport) -> (f32, String, String, Color32, String) {
    let yara_hits = local.yarax.matches.len();
    let high_hits = local
        .yarax
        .matches
        .iter()
        .filter(|m| m.severity == "critical" || m.severity == "high")
        .count();
    if yara_hits > 0 {
        let col = if high_hits > 0 { tone::danger() } else { tone::warn() };
        (
            if high_hits > 0 { 0.85 } else { 0.45 },
            format!("{yara_hits} HITS"),
            "YARA-X".into(),
            col,
            format!("Local YARA-X matched {yara_hits} rules ({high_hits} high/critical)."),
        )
    } else {
        let ent = local.overall_entropy;
        let col = if ent >= 7.2 { tone::warn() } else { tone::good() };
        (
            (ent as f32 / 8.0).clamp(0.0, 1.0),
            format!("{ent:.2}"),
            "ENTROPY / 8".into(),
            col,
            format!(
                "YARA-X: {}. Overall Shannon entropy is {ent:.2}/8.0 (≥ 7.2 indicates packing/encryption).",
                local_yara_status(local).1.to_lowercase()
            ),
        )
    }
}
