//! API, scanner and display settings.

use super::*;

impl CyberScannerApp {
    pub(super) fn fetch_models_for_profile(&mut self, idx: usize, mode: ModelListMode) {
        self.sync_ai_ui_vecs();
        let Some(profile) = self.cfg.ai.profiles.get(idx).cloned() else {
            return;
        };
        if self.ai_model_states[idx].loading {
            return;
        }
        self.ai_model_states[idx].loading = true;
        self.ai_model_states[idx].error = None;
        let tx = self.tx.clone();
        let timeout_secs = self.cfg.ai.timeout_secs;
        self.rt.spawn(async move {
            let res = fetch_models_filtered(&profile, mode, timeout_secs)
                .await
                .map_err(|e| format!("{e:#}"));
            let _ = tx.send(GuiEvent::AiModelsLoaded(idx, mode, res));
        });
    }

    pub(super) fn test_ai_profile(&mut self, idx: usize) {
        self.sync_ai_ui_vecs();
        let Some(profile) = self.cfg.ai.profiles.get(idx).cloned() else {
            return;
        };
        if self.ai_test_states[idx].testing {
            return;
        }
        self.ai_test_states[idx].testing = true;
        self.ai_test_states[idx].ok = None;
        self.ai_test_states[idx].message = "Testing live AI response...".into();
        let tx = self.tx.clone();
        let timeout_secs = self.cfg.ai.timeout_secs;
        self.rt.spawn(async move {
            let res = test_ai_api_profile(&profile, timeout_secs).await;
            let _ = tx.send(GuiEvent::AiApiTested(idx, res));
        });
    }

    pub(super) fn test_all_ai_profiles(&mut self) {
        self.sync_ai_ui_vecs();
        for idx in 0..self.cfg.ai.profiles.len() {
            if self.cfg.ai.profiles[idx].enabled {
                self.test_ai_profile(idx);
            }
        }
    }

    pub(super) fn test_scanner_profile(&mut self, idx: usize, provider: ScannerProvider) {
        if idx >= self.scanner_test_states.len() || self.scanner_test_states[idx].testing {
            return;
        }
        self.scanner_test_states[idx].testing = true;
        self.scanner_test_states[idx].ok = None;
        self.scanner_test_states[idx].message = "Testing connection...".into();
        let profile = self.cfg.scanners.get(provider).clone();
        let fallback_mb_key = shared_abusech_key(&self.cfg);
        let tx = self.tx.clone();
        self.rt.spawn(async move {
            let res = test_scanner_api(provider, &profile, &fallback_mb_key).await;
            let _ = tx.send(GuiEvent::ScannerApiTested(idx, res));
        });
    }

    pub(super) fn test_all_enabled_scanners(&mut self) {
        for (idx, provider) in ScannerProvider::ALL.into_iter().enumerate() {
            if self.cfg.scanners.get(provider).enabled {
                self.test_scanner_profile(idx, provider);
            }
        }
    }

    /// True when the scanner can run right now: offline, no key needed, or a usable key is stored.
    pub(super) fn scanner_is_ready(&self, provider: ScannerProvider) -> bool {
        provider.is_local_only()
            || !provider.requires_api_key()
            || !self.cfg.scanners.get(provider).api_key.trim().is_empty()
            || (matches!(provider, ScannerProvider::Malwarebazaar | ScannerProvider::Threatfox)
                && !shared_abusech_key(&self.cfg).is_empty())
    }

    pub(super) fn apply_scan_preset(&mut self, preset: &str) {
        let hash_only_note = if self.opt_no_upload { " · hash-only, no uploads" } else { "" };
        match preset {
            "quick" => {
                let mut enabled = Vec::new();
                for p in ScannerProvider::ALL {
                    let on = matches!(
                        p,
                        ScannerProvider::Virustotal
                            | ScannerProvider::Malwarebazaar
                            | ScannerProvider::Threatfox
                            | ScannerProvider::WindowsDefender
                            | ScannerProvider::Die
                    ) && self.scanner_is_ready(p);
                    self.cfg.scanners.get_mut(p).enabled = on;
                    if on {
                        enabled.push(p.short_label());
                    }
                }
                self.cfg.preferences.enable_local_pe_yarax = true;
                self.cfg_dirty = Some(Instant::now());
                self.set_toast(
                    format!("Preset QUICK: {} + Local PE/YARA{hash_only_note}", enabled.join(" + ")),
                    tone::info(),
                );
            }
            "deep" => {
                for p in ScannerProvider::ALL {
                    self.cfg.scanners.get_mut(p).enabled = self.scanner_is_ready(p);
                }
                self.cfg.preferences.enable_local_pe_yarax = true;
                self.cfg_dirty = Some(Instant::now());
                self.set_toast(
                    format!("Preset DEEP: every configured cloud + offline scanner{hash_only_note}"),
                    tone::purple(),
                );
            }
            "offline" => {
                for p in ScannerProvider::ALL {
                    self.cfg.scanners.get_mut(p).enabled = p.is_local_only();
                }
                self.cfg.preferences.enable_local_pe_yarax = true;
                self.opt_no_upload = true;
                self.cfg.preferences.allow_upload_by_default = false;
                self.cfg_dirty = Some(Instant::now());
                self.set_toast("Preset OFFLINE (Zero Upload): Defender + DIE + capa + FLOSS + YARA-X", tone::good());
            }
            _ => {}
        }
    }

    /// Clean 2-Column Multi-Scanner Grid + AI Analyst Config Panel.
    pub(super) fn ui_api_config(&mut self, ui: &mut egui::Ui) {
        let theme_col = theme_accent(&self.cfg.ui.accent_theme);
        let mut api_changed = false;
        let mut trigger_test_all_scanners = false;
        ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                section_heading(
                    ui,
                    "MULTI-SCANNER API PROFILES (12 SCANNERS — CLICK ANY NAME TO OPEN ITS SITE)",
                    theme_col,
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let any_testing = self.scanner_test_states.iter().any(|s| s.testing);
                    let btn = egui::Button::new(
                        RichText::new(if any_testing {
                            "⏳ TESTING SCANNERS..."
                        } else {
                            "⚡ TEST ENABLED SCANNERS"
                        })
                        .font(FontId::monospace(10.8))
                        .color(if any_testing { tone::muted() } else { tone::ink() })
                        .strong(),
                    )
                    .fill(if any_testing { tone::card_alt() } else { theme_col });
                    if ui
                        .add_enabled(!any_testing, btn)
                        .on_hover_text("Test API connectivity & keys for all enabled cloud scanners and verify local offline tools.")
                        .clicked()
                    {
                        trigger_test_all_scanners = true;
                    }
                });
            });
            ui.add_space(4.0);

            let all = ScannerProvider::ALL;
            let mut idx = 0usize;
            while idx < all.len() {
                if idx + 1 < all.len() {
                    let left = all[idx];
                    let right = all[idx + 1];
                    styles::text_columns(ui, 2, |cols| {
                        api_changed |= self.ui_scanner_profile_card(&mut cols[0], left, idx);
                        api_changed |= self.ui_scanner_profile_card(&mut cols[1], right, idx + 1);
                    });
                    idx += 2;
                } else {
                    let single = all[idx];
                    styles::text_columns(ui, 2, |cols| {
                        api_changed |= self.ui_scanner_profile_card(&mut cols[0], single, idx);
                    });
                    idx += 1;
                }
                ui.add_space(10.0);
            }

            ui.add_space(4.0);

            // Multi-AI Analyst Failover Chain Card
            self.sync_ai_ui_vecs();
            let mut move_up_idx: Option<usize> = None;
            let mut move_down_idx: Option<usize> = None;
            let mut remove_idx: Option<usize> = None;
            let mut fetch_models_req: Option<(usize, ModelListMode)> = None;
            let mut test_ai_idx: Option<usize> = None;
            let mut test_all_ai = false;
            let presets: &[(&str, AiProvider, &str, &str, Option<&str>)] = &[
                ("Gemini Auto", AiProvider::Gemini, "", "", None),
                ("OpenAI", AiProvider::OpenaiCompatible, "https://api.openai.com/v1", "", None),
                ("OpenRouter", AiProvider::OpenaiCompatible, "https://openrouter.ai/api/v1", "", None),
                ("Groq", AiProvider::OpenaiCompatible, "https://api.groq.com/openai/v1", "", None),
                ("DeepSeek", AiProvider::OpenaiCompatible, "https://api.deepseek.com/v1", "", None),
                ("LM Studio", AiProvider::OpenaiCompatible, "http://127.0.0.1:1234/v1", "", Some("lm-studio")),
                ("Ollama", AiProvider::OpenaiCompatible, "http://127.0.0.1:11434/v1", "", Some("ollama")),
                ("Claude", AiProvider::Anthropic, "", "", None),
            ];

            cyber_card(ui, tone::purple(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    section_heading(
                        ui,
                        &format!(
                            "AI ANALYST CONFIGURATION — MULTI-API FAILOVER CHAIN ({} CONFIGURED)",
                            self.cfg.ai.profiles.len()
                        ),
                        tone::purple(),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let any_ai_testing = self.ai_test_states.iter().any(|s| s.testing);
                        let btn = egui::Button::new(
                            RichText::new(if any_ai_testing {
                                "⏳ TESTING AI APIs..."
                            } else {
                                "⚡ TEST ALL AI APIs"
                            })
                            .font(FontId::monospace(10.8))
                            .color(if any_ai_testing { tone::muted() } else { tone::ink() })
                            .strong(),
                        )
                        .fill(if any_ai_testing { tone::card_alt() } else { tone::good() });
                        if ui
                            .add_enabled(!any_ai_testing, btn)
                            .on_hover_text("Send a minimal live probe to every enabled AI API to verify keys, credits/quota, and model access.")
                            .clicked()
                        {
                            test_all_ai = true;
                        }
                    });
                });
                ui.label(
                    RichText::new(
                        "Add multiple AI APIs in priority order. Whenever an API hits rate limit, quota, billing, or auth error (HTTP 429/403/5xx), CrackOrTrap automatically continues to the next enabled API.",
                    )
                    .size(11.5)
                    .color(tone::muted()),
                );
                ui.add_space(6.0);

                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Add Backup AI API:")
                            .font(FontId::monospace(10.5))
                            .color(tone::good())
                            .strong(),
                    );
                    for &(label, ref prov, url, model, opt_key) in presets {
                        if ui
                            .button(
                                RichText::new(format!("+ {label}"))
                                    .font(FontId::monospace(10.5))
                                    .color(theme_col),
                            )
                            .on_hover_text(format!("Append a new '{label}' AI API profile to the failover chain."))
                            .clicked()
                        {
                            self.cfg.ai.profiles.push(AiApiProfile::new(
                                label,
                                prov.clone(),
                                opt_key.unwrap_or(""),
                                url,
                                model,
                            ));
                            self.show_ai_keys.push(false);
                            self.ai_model_states.push(AiModelFetchState::default());
                            self.ai_test_states.push(ApiTestUiState::default());
                            api_changed = true;
                            self.set_toast(
                                format!("Added '{label}' as AI API #{} in failover chain", self.cfg.ai.profiles.len()),
                                tone::good(),
                            );
                        }
                    }
                });

                ui.add_space(8.0);

                let total_profiles = self.cfg.ai.profiles.len();
                for idx in 0..total_profiles {
                    let is_enabled = self.cfg.ai.profiles[idx].enabled;
                    let is_ready = self.cfg.ai.profiles[idx].has_credentials_or_local();
                    let card_accent = if !is_enabled {
                        tone::border()
                    } else if is_ready {
                        tone::good()
                    } else {
                        tone::warn()
                    };
                    let role_badge = if idx == 0 {
                        "#1 PRIMARY".to_string()
                    } else {
                        format!("#{} BACKUP", idx + 1)
                    };
                    let pal = styles::current(ui);

                    Frame::new()
                        .fill(pal.card_alt)
                        .stroke(Stroke::new(1.0_f32, card_accent))
                        .corner_radius(CornerRadius::same(pal.control_radius))
                        .inner_margin(Margin::same(10))
                        .show(ui, |ui| {
                            // Profile Header Row: Enable + Priority + Name + Quick Preset + Test API + Up/Down/Delete
                            ui.horizontal_wrapped(|ui| {
                                if ui.checkbox(&mut self.cfg.ai.profiles[idx].enabled, "").changed() {
                                    api_changed = true;
                                }
                                neon_badge(ui, &role_badge, if idx == 0 { tone::purple() } else { theme_col });
                                ui.add(
                                    TextEdit::singleline(&mut self.cfg.ai.profiles[idx].name).margin(styles::INPUT_MARGIN)
                                        .hint_text(styles::hint("Profile Name (e.g. Gemini Primary)"))
                                        .desired_width(175.0)
                                        .font(FontId::monospace(11.0)),
                                )
                                .changed()
                                .then(|| api_changed = true);

                                egui::ComboBox::from_id_salt(format!("ai_preset_slot_{idx}"))
                                    .width(120.0)
                                    .selected_text("Apply Preset…")
                                    .show_ui(ui, |ui| {
                                        for &(label, ref prov, url, model, opt_key) in presets {
                                            if ui.selectable_label(false, label).clicked() {
                                                let p = &mut self.cfg.ai.profiles[idx];
                                                p.name = label.to_string();
                                                p.provider = prov.clone();
                                                p.base_url = url.to_string();
                                                p.model = model.to_string();
                                                p.cached_free_models.clear();
                                                p.cached_available_models.clear();
                                                // Local servers accept any key; never keep that placeholder
                                                // for (or send a real key to) a different service.
                                                match opt_key {
                                                    Some(k) => p.api_key = k.to_string(),
                                                    None if matches!(p.api_key.as_str(), "lm-studio" | "ollama") => {
                                                        p.api_key.clear();
                                                    }
                                                    None => {}
                                                }
                                                self.ai_model_states[idx] = AiModelFetchState::default();
                                                self.ai_test_states[idx] = ApiTestUiState::default();
                                                api_changed = true;
                                            }
                                        }
                                    });

                                if self.cfg.ai.profiles[idx].free_only {
                                    let active_pill = egui::Button::new(
                                        RichText::new("✔ FREE ONLY")
                                            .font(FontId::monospace(9.8))
                                            .color(tone::ink())
                                            .strong(),
                                    )
                                    .fill(tone::good())
                                    .small().min_size(styles::SMALL_BUTTON);
                                    if ui
                                        .add(active_pill)
                                        .on_hover_text("FREE ONLY mode is ACTIVE: scans, retries, summaries, and chat on this API use free ($0) models only. Click to disable.")
                                        .clicked()
                                    {
                                        self.cfg.ai.profiles[idx].free_only = false;
                                        api_changed = true;
                                        self.set_toast(
                                            format!(
                                                "FREE ONLY disabled for '{}' — all available models allowed.",
                                                self.cfg.ai.profiles[idx].display_label(idx)
                                            ),
                                            tone::warn(),
                                        );
                                    }
                                }

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if total_profiles > 1
                                        && ui
                                            .add(styles::small_button(RichText::new("✖").color(tone::danger())))
                                            .on_hover_text("Remove this AI API profile")
                                            .clicked()
                                    {
                                        remove_idx = Some(idx);
                                    }
                                    if idx + 1 < total_profiles
                                        && ui
                                            .add(styles::small_button(RichText::new("↓").font(FontId::monospace(11.5)).color(tone::muted()).strong()))
                                            .on_hover_text("Move lower in failover priority")
                                            .clicked()
                                    {
                                        move_down_idx = Some(idx);
                                    }
                                    if idx > 0
                                        && ui
                                            .add(styles::small_button(RichText::new("↑").font(FontId::monospace(11.5)).color(theme_col).strong()))
                                            .on_hover_text("Move higher in failover priority")
                                            .clicked()
                                    {
                                        move_up_idx = Some(idx);
                                    }
                                    let testing = self.ai_test_states[idx].testing;
                                    let test_btn = egui::Button::new(
                                        RichText::new(if testing {
                                            "⏳ TESTING..."
                                        } else {
                                            "⚡ TEST API"
                                        })
                                        .font(FontId::monospace(10.0))
                                        .color(if testing { tone::muted() } else { tone::good() })
                                        .strong(),
                                    )
                                    .small().min_size(styles::SMALL_BUTTON);
                                    if ui
                                        .add_enabled(!testing, test_btn)
                                        .on_hover_text("Send a tiny live generation probe to verify key, quota/credits, URL, and model.")
                                        .clicked()
                                    {
                                        test_ai_idx = Some(idx);
                                    }
                                });
                            });

                            // Inline live AI API Test Result Banner
                            let tst = &self.ai_test_states[idx];
                            if tst.testing || tst.ok.is_some() {
                                ui.add_space(3.0);
                                let (col, txt) = if tst.testing {
                                    (tone::info(), format!("⏳ {}", tst.message))
                                } else if tst.ok == Some(true) {
                                    (tone::good(), format!("✔ {} ({}ms)", tst.message, tst.elapsed_ms))
                                } else {
                                    (tone::danger(), format!("✖ {} ({}ms)", tst.message, tst.elapsed_ms))
                                };
                                ui.label(RichText::new(txt).font(FontId::monospace(10.0)).color(col));
                            }

                            ui.add_space(6.0);
                            styles::text_columns(ui, 2, |cols| {
                                // Left Column: Provider + Base URL
                                cols[0].label(
                                    RichText::new("AI Provider")
                                        .font(FontId::monospace(10.0))
                                        .color(tone::muted()),
                                );
                                egui::ComboBox::from_id_salt(format!("ai_prov_cb_{idx}"))
                                    .width(cols[0].available_width() - 8.0)
                                    .truncate()
                                    .selected_text(self.cfg.ai.profiles[idx].provider.display_name())
                                    .show_ui(&mut cols[0], |ui| {
                                        for p in [
                                            AiProvider::Gemini,
                                            AiProvider::OpenaiCompatible,
                                            AiProvider::Anthropic,
                                        ] {
                                            if ui
                                                .selectable_value(
                                                    &mut self.cfg.ai.profiles[idx].provider,
                                                    p.clone(),
                                                    p.display_name(),
                                                )
                                                .changed()
                                            {
                                                self.cfg.ai.profiles[idx].base_url.clear();
                                                self.cfg.ai.profiles[idx].model.clear();
                                                self.cfg.ai.profiles[idx].cached_free_models.clear();
                                                self.cfg.ai.profiles[idx].cached_available_models.clear();
                                                self.ai_model_states[idx] = AiModelFetchState::default();
                                                self.ai_test_states[idx] = ApiTestUiState::default();
                                                api_changed = true;
                                            }
                                        }
                                    });
                                cols[0].add_space(6.0);
                                let def_url = self.cfg.ai.profiles[idx].provider.default_base_url();
                                cols[0].label(
                                    RichText::new("Custom Base URL (blank = official)")
                                        .font(FontId::monospace(9.8))
                                        .color(tone::muted()),
                                );
                                if cols[0]
                                    .add(
                                        TextEdit::singleline(&mut self.cfg.ai.profiles[idx].base_url).margin(styles::INPUT_MARGIN)
                                            .hint_text(styles::hint(def_url))
                                            .desired_width(f32::INFINITY)
                                            .font(FontId::monospace(10.8)),
                                    )
                                    .changed()
                                {
                                    api_changed = true;
                                }

                                // Right Column: API Key + Model ID + Load Available / Load Free Models!
                                cols[1].horizontal(|ui| {
                                    ui.label(
                                        RichText::new("AI API Key")
                                            .font(FontId::monospace(10.0))
                                            .color(tone::muted()),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.checkbox(
                                            &mut self.show_ai_keys[idx],
                                            RichText::new("Show").font(FontId::monospace(9.8)),
                                        );
                                    });
                                });
                                if cols[1]
                                    .add(
                                        TextEdit::singleline(&mut self.cfg.ai.profiles[idx].api_key).margin(styles::INPUT_MARGIN)
                                            .password(!self.show_ai_keys[idx])
                                            .desired_width(f32::INFINITY)
                                            .font(FontId::monospace(10.8)),
                                    )
                                    .changed()
                                {
                                    api_changed = true;
                                }
                                cols[1].add_space(6.0);
                                let def_model = self.cfg.ai.profiles[idx].default_fallback_hint();
                                let prof_free_only = self.cfg.ai.profiles[idx].free_only;
                                cols[1].horizontal(|ui| {
                                    ui.label(
                                        RichText::new("Model ID (blank = auto)")
                                            .font(FontId::monospace(9.8))
                                            .color(tone::muted()),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let loading = self.ai_model_states[idx].loading;
                                        let free_btn = egui::Button::new(
                                            RichText::new(if loading {
                                                "⏳..."
                                            } else if prof_free_only {
                                                "✔ FREE ONLY"
                                            } else {
                                                "$0 FREE ONLY"
                                            })
                                            .font(FontId::monospace(9.6))
                                            .color(if loading {
                                                tone::muted()
                                            } else if prof_free_only {
                                                tone::ink()
                                            } else {
                                                tone::good()
                                            })
                                            .strong(),
                                        )
                                        .fill(if prof_free_only && !loading {
                                            tone::good()
                                        } else {
                                            pal.card_alt
                                        })
                                        .stroke(Stroke::new(
                                            1.0_f32,
                                            if prof_free_only { tone::good() } else { tone::border() },
                                        ))
                                        .small().min_size(styles::SMALL_BUTTON);
                                        if ui
                                            .add_enabled(!loading, free_btn)
                                            .on_hover_text(
                                                "Activate FREE ONLY mode for this API: loads ONLY free ($0 / :free) models AND guarantees all scans, retries, summaries, and chat use free models only.",
                                            )
                                            .clicked()
                                        {
                                            let p = &mut self.cfg.ai.profiles[idx];
                                            p.free_only = true;
                                            if !p.model.trim().is_empty()
                                                && !is_model_allowed_in_free_mode(p, &p.model)
                                            {
                                                p.model.clear();
                                            }
                                            api_changed = true;
                                            fetch_models_req = Some((idx, ModelListMode::FreeOnly));
                                        }

                                        let avail_active = !prof_free_only;
                                        let avail_btn = egui::Button::new(
                                            RichText::new(if loading {
                                                "⏳ LOADING..."
                                            } else {
                                                "↻ AVAILABLE"
                                            })
                                            .font(FontId::monospace(9.6))
                                            .color(if loading {
                                                tone::muted()
                                            } else if avail_active {
                                                theme_col
                                            } else {
                                                tone::muted()
                                            })
                                            .strong(),
                                        )
                                        .small().min_size(styles::SMALL_BUTTON);
                                        if ui
                                            .add_enabled(!loading, avail_btn)
                                            .on_hover_text(
                                                "Load all usable available chat models from this API (disables FREE ONLY restriction and hides embeddings, TTS, Whisper, image/video, and inactive models).",
                                            )
                                            .clicked()
                                        {
                                            self.cfg.ai.profiles[idx].free_only = false;
                                            api_changed = true;
                                            fetch_models_req = Some((idx, ModelListMode::AvailableOnly));
                                        }
                                    });
                                });
                                if cols[1]
                                    .add(
                                        TextEdit::singleline(&mut self.cfg.ai.profiles[idx].model).margin(styles::INPUT_MARGIN)
                                            .hint_text(styles::hint(def_model))
                                            .desired_width(f32::INFINITY)
                                            .font(FontId::monospace(10.8)),
                                    )
                                    .changed()
                                {
                                    api_changed = true;
                                }

                                // Loaded Models Selector (populated by clicking ↻ AVAILABLE or $0 FREE ONLY)
                                if let Some(ref err) = self.ai_model_states[idx].error {
                                    cols[1].add_space(3.0);
                                    cols[1].label(
                                        RichText::new(format!("⚠ {err}"))
                                            .font(FontId::monospace(9.8))
                                            .color(tone::warn()),
                                    );
                                } else if !self.ai_model_states[idx].models.is_empty() {
                                    cols[1].add_space(4.0);
                                    let total_m = self.ai_model_states[idx].models.len();
                                    let is_free_mode = self.cfg.ai.profiles[idx].free_only
                                        || self.ai_model_states[idx].loaded_mode
                                            == Some(ModelListMode::FreeOnly);
                                    if total_m > 12 {
                                        cols[1].add(
                                            TextEdit::singleline(&mut self.ai_model_states[idx].filter).margin(styles::INPUT_MARGIN)
                                                .hint_text(styles::hint(format!("Filter {total_m} loaded models...")))
                                                .desired_width(f32::INFINITY)
                                                .font(FontId::monospace(10.0)),
                                        );
                                        cols[1].add_space(3.0);
                                    }
                                    let filter_low = self.ai_model_states[idx].filter.trim().to_lowercase();
                                    let filtered_models: Vec<String> = self.ai_model_states[idx]
                                        .models
                                        .iter()
                                        .filter(|m| filter_low.is_empty() || m.to_lowercase().contains(&filter_low))
                                        .take(150)
                                        .cloned()
                                        .collect();
                                    let fallback_opt_lbl = if is_free_mode {
                                        "(auto fallback — free models only)"
                                    } else {
                                        "(auto fallback)"
                                    };
                                    let current_sel = if self.cfg.ai.profiles[idx].model.trim().is_empty() {
                                        fallback_opt_lbl.to_string()
                                    } else {
                                        self.cfg.ai.profiles[idx].model.clone()
                                    };
                                    cols[1].horizontal(|ui| {
                                        let (badge_txt, badge_col) = if is_free_mode {
                                            (format!("{total_m} FREE"), tone::good())
                                        } else {
                                            (format!("{total_m} AVAIL"), theme_col)
                                        };
                                        neon_badge(ui, &badge_txt, badge_col);
                                        egui::ComboBox::from_id_salt(format!("ai_loaded_models_cb_{idx}"))
                                            .width((ui.available_width() - 4.0).max(150.0))
                                            .truncate()
                                            .selected_text(current_sel)
                                            .show_ui(ui, |ui| {
                                                if ui
                                                    .selectable_label(
                                                        self.cfg.ai.profiles[idx].model.trim().is_empty(),
                                                        fallback_opt_lbl,
                                                    )
                                                    .clicked()
                                                {
                                                    self.cfg.ai.profiles[idx].model.clear();
                                                    api_changed = true;
                                                }
                                                for m in &filtered_models {
                                                    if ui
                                                        .selectable_value(
                                                            &mut self.cfg.ai.profiles[idx].model,
                                                            m.clone(),
                                                            m,
                                                        )
                                                        .changed()
                                                    {
                                                        api_changed = true;
                                                    }
                                                }
                                            });
                                    });
                                }
                            });
                        });
                    ui.add_space(6.0);
                }
            });

            // Replies of running tests are matched by position, so the order must not change meanwhile.
            let waiting = self.ai_test_states.iter().any(|s| s.testing)
                || self.ai_model_states.iter().any(|s| s.loading);
            if waiting && (move_up_idx.is_some() || move_down_idx.is_some() || remove_idx.is_some()) {
                self.set_toast("Wait for the running AI API test to finish first.", tone::warn());
            } else if let Some(i) = move_up_idx {
                if i > 0 && i < self.cfg.ai.profiles.len() {
                    self.cfg.ai.profiles.swap(i, i - 1);
                    self.show_ai_keys.swap(i, i - 1);
                    self.ai_model_states.swap(i, i - 1);
                    self.ai_test_states.swap(i, i - 1);
                    if self.ai_mission_target == AiMissionTarget::Specific(i) {
                        self.ai_mission_target = AiMissionTarget::Specific(i - 1);
                    } else if self.ai_mission_target == AiMissionTarget::Specific(i - 1) {
                        self.ai_mission_target = AiMissionTarget::Specific(i);
                    }
                    api_changed = true;
                }
            } else if let Some(i) = move_down_idx {
                if i + 1 < self.cfg.ai.profiles.len() {
                    self.cfg.ai.profiles.swap(i, i + 1);
                    self.show_ai_keys.swap(i, i + 1);
                    self.ai_model_states.swap(i, i + 1);
                    self.ai_test_states.swap(i, i + 1);
                    if self.ai_mission_target == AiMissionTarget::Specific(i) {
                        self.ai_mission_target = AiMissionTarget::Specific(i + 1);
                    } else if self.ai_mission_target == AiMissionTarget::Specific(i + 1) {
                        self.ai_mission_target = AiMissionTarget::Specific(i);
                    }
                    api_changed = true;
                }
            } else if let Some(i) = remove_idx {
                if self.cfg.ai.profiles.len() > 1 && i < self.cfg.ai.profiles.len() {
                    self.cfg.ai.profiles.remove(i);
                    self.show_ai_keys.remove(i);
                    self.ai_model_states.remove(i);
                    self.ai_test_states.remove(i);
                    if let AiMissionTarget::Specific(sel) = self.ai_mission_target {
                        if sel == i {
                            self.ai_mission_target = AiMissionTarget::AutoFailover;
                        } else if sel > i {
                            self.ai_mission_target = AiMissionTarget::Specific(sel - 1);
                        }
                    }
                    api_changed = true;
                }
            }
            if api_changed {
                self.cfg.ai.sync_legacy_from_profiles();
            }
            if let Some((i, mode)) = fetch_models_req {
                self.fetch_models_for_profile(i, mode);
            }
            if test_all_ai {
                self.test_all_ai_profiles();
            } else if let Some(i) = test_ai_idx {
                self.test_ai_profile(i);
            }
            if trigger_test_all_scanners {
                self.test_all_enabled_scanners();
            }

            ui.add_space(10.0);

            // Preferences, Encrypted Backup & Save Bar
            cyber_card(ui, tone::good(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.checkbox(&mut self.cfg.preferences.auto_open_html, "Auto-open HTML report").changed() {
                        api_changed = true;
                    }
                    ui.add_space(10.0);
                    if ui.checkbox(&mut self.cfg.preferences.save_to_desktop, "Copy reports to Desktop").changed() {
                        api_changed = true;
                    }
                    ui.add_space(10.0);
                    if ui.checkbox(&mut self.cfg.preferences.allow_upload_by_default, "Allow file uploads").changed() {
                        self.opt_no_upload = !self.cfg.preferences.allow_upload_by_default;
                        api_changed = true;
                    }
                    ui.add_space(10.0);
                    if ui.checkbox(&mut self.cfg.preferences.deep_vt_relationships, "Deep VT Relationships").changed() {
                        self.opt_deep = self.cfg.preferences.deep_vt_relationships;
                        api_changed = true;
                    }
                });
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    neon_badge(ui, "● ENCRYPTED (config.enc)", tone::good());
                    let pal = styles::current(ui);
                    let theme_col = pal.accent;
                    let exp_btn = egui::Button::new(
                        RichText::new("  ⬆ EXPORT SETTINGS  ")
                            .font(FontId::monospace(11.5))
                            .color(theme_col)
                            .strong(),
                    )
                    .fill(pal.card_alt)
                    .stroke(Stroke::new(1.0_f32, theme_col));
                    if ui
                        .add(exp_btn)
                        .on_hover_text("Export ALL settings & API keys into a password-encrypted portable .cotbackup file.")
                        .clicked()
                    {
                        self.open_export_modal();
                    }

                    let imp_btn = egui::Button::new(
                        RichText::new("  ⬇ IMPORT SETTINGS  ")
                            .font(FontId::monospace(11.5))
                            .color(pal.purple)
                            .strong(),
                    )
                    .fill(pal.card_alt)
                    .stroke(Stroke::new(1.0_f32, pal.purple));
                    if ui
                        .add(imp_btn)
                        .on_hover_text("Import settings & API keys from an encrypted .cotbackup (or legacy .vtbackup / .toml) file.")
                        .clicked()
                    {
                        self.trigger_import_picker(ui.ctx());
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let save_btn = egui::Button::new(
                            RichText::new("  ✔ SAVE ALL SETTINGS  ")
                                .font(FontId::monospace(12.0))
                                .color(tone::ink())
                                .strong(),
                        )
                        .fill(pal.good);
                        if ui
                            .add_sized([210.0, 32.0], save_btn)
                            .on_hover_text("Encrypt & save all Scanner API keys, AI provider settings, and preferences to config.enc.")
                            .clicked()
                        {
                            self.opt_no_upload = !self.cfg.preferences.allow_upload_by_default;
                            self.opt_deep = self.cfg.preferences.deep_vt_relationships;
                            api_changed = false;
                            match self.write_config_explicitly() {
                                Ok(_) => self.set_toast("Encrypted & saved all settings to config.enc", tone::good()),
                                Err(e) => self.set_toast(format!("Save failed: {e}"), tone::danger()),
                            }
                        }
                    });
                });
            });
        });
        if api_changed {
            self.cfg_dirty = Some(Instant::now());
        }
    }

    pub(super) fn ui_scanner_profile_card(&mut self, ui: &mut egui::Ui, provider: ScannerProvider, idx: usize) -> bool {
        let mut changed = false;
        let mut trigger_test = false;
        let theme_col = theme_accent(&self.cfg.ui.accent_theme);
        let test_state = self.scanner_test_states[idx].clone();
        let prof = self.cfg.scanners.get_mut(provider);
        let accent = if prof.enabled {
            if provider.is_local_only() {
                tone::purple()
            } else if provider.requires_api_key() && prof.api_key.trim().is_empty() {
                tone::warn()
            } else {
                tone::good()
            }
        } else {
            tone::border()
        };
        let (mode_badge, has_sandbox, mode_desc) = provider.scan_mode_info();
        let mode_col = if provider.is_local_only() || has_sandbox {
            tone::purple()
        } else if mode_badge.contains("HASH LOOKUP ONLY") {
            tone::good()
        } else {
            theme_col
        };
        let portal_url = provider.api_portal_url();
        let tip = scanner_tooltip(provider);

        cyber_card_sized(ui, accent, Some(212.0), |ui| {
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    neon_badge(ui, if prof.enabled { "ON" } else { "OFF" }, if prof.enabled { accent } else { tone::muted() });
                    let test_lbl = if test_state.testing {
                        "⏳..."
                    } else if provider.is_local_only() {
                        "⚡ TEST TOOL"
                    } else {
                        "⚡ TEST API"
                    };
                    let test_btn = egui::Button::new(
                        RichText::new(test_lbl)
                            .font(FontId::monospace(9.8))
                            .color(if test_state.testing { tone::muted() } else { tone::good() })
                            .strong(),
                    )
                    .small().min_size(styles::SMALL_BUTTON);
                    if ui
                        .add_enabled(!test_state.testing, test_btn)
                        .on_hover_text(if provider.is_local_only() {
                            "Check whether this offline scanner binary is available locally."
                        } else {
                            "Send a lightweight read-only request to test API connectivity and key validity."
                        })
                        .clicked()
                    {
                        trigger_test = true;
                    }
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        if ui.checkbox(&mut prof.enabled, "").on_hover_text(&tip).changed() {
                            changed = true;
                        }
                        let title_str = if portal_url.is_some() {
                            format!("{} ↗", provider.display_name())
                        } else {
                            provider.display_name().to_string()
                        };
                        let pal = styles::current(ui);
                        let mut name_resp = ui.add(
                            egui::Label::new(
                                RichText::new(title_str)
                                    .font(FontId::monospace(12.0))
                                    .color(if portal_url.is_some() {
                                        if prof.enabled { theme_col } else { pal.text }
                                    } else if prof.enabled {
                                        pal.text_strong
                                    } else {
                                        pal.muted
                                    })
                                    .strong(),
                            )
                            .truncate()
                            .sense(if portal_url.is_some() { Sense::click() } else { Sense::hover() }),
                        );
                        if portal_url.is_some() {
                            name_resp = name_resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                        }
                        let name_resp = name_resp.on_hover_text(&tip);
                        if let Some(url) = portal_url {
                            if name_resp.clicked() {
                                let _ = open::that(url);
                            }
                        }
                    });
                });
            });

            if test_state.testing || test_state.ok.is_some() {
                let (col, txt) = if test_state.testing {
                    (tone::info(), format!("⏳ {}", test_state.message))
                } else if test_state.ok == Some(true) {
                    (tone::good(), format!("✔ {} ({}ms)", test_state.message, test_state.elapsed_ms))
                } else {
                    (tone::danger(), format!("✖ {} ({}ms)", test_state.message, test_state.elapsed_ms))
                };
                ui.label(RichText::new(txt).font(FontId::monospace(9.8)).color(col));
            }

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                neon_badge(ui, mode_badge, mode_col);
                if has_sandbox {
                    neon_badge(ui, "VIRTUAL ENV", theme_col);
                }
                if let Some(url) = portal_url {
                    let link_lbl = if provider.is_local_only() { "GitHub Docs ↗" } else { "Get API Key ↗" };
                    if ui
                        .add(styles::small_button(RichText::new(link_lbl).font(FontId::monospace(10.0)).color(theme_col)))
                        .on_hover_text(format!("Open {url} in your browser"))
                        .clicked()
                    {
                        let _ = open::that(url);
                    }
                }
            });
            ui.add_space(3.0);
            ui.label(RichText::new(mode_desc).size(11.5).color(tone::muted()));

            ui.add_space(5.0);
            if provider.is_local_only() {
                ui.label(
                    RichText::new("No API key or URL required — ready immediately.")
                        .font(FontId::monospace(10.5))
                        .color(tone::good()),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Analysis Timeout")
                        .font(FontId::monospace(10.2))
                        .color(tone::muted()),
                );
                ui.horizontal_wrapped(|ui| {
                    let def_lbl = provider.default_offline_timeout_label();
                    if ui
                        .selectable_label(
                            prof.offline_timeout_mode == OfflineTimeoutMode::Default,
                            def_lbl,
                        )
                        .on_hover_text("Use the built-in default timeout for this offline scanner.")
                        .clicked()
                    {
                        prof.offline_timeout_mode = OfflineTimeoutMode::Default;
                        changed = true;
                    }
                    if ui
                        .selectable_label(
                            prof.offline_timeout_mode == OfflineTimeoutMode::Unlimited,
                            "0 (Unlimited)",
                        )
                        .on_hover_text("No time limit — run until finished or until you click Skip / Cancel.")
                        .clicked()
                    {
                        prof.offline_timeout_mode = OfflineTimeoutMode::Unlimited;
                        changed = true;
                    }
                    if ui
                        .selectable_label(
                            prof.offline_timeout_mode == OfflineTimeoutMode::Custom,
                            "Custom",
                        )
                        .on_hover_text("Set any custom timeout in seconds (0 = unlimited).")
                        .clicked()
                    {
                        if prof.offline_timeout_secs == 0 {
                            prof.offline_timeout_secs = provider.default_custom_timeout_secs();
                        }
                        prof.offline_timeout_mode = OfflineTimeoutMode::Custom;
                        changed = true;
                    }
                    if prof.offline_timeout_mode == OfflineTimeoutMode::Custom {
                        if ui
                            .add(
                                egui::DragValue::new(&mut prof.offline_timeout_secs)
                                    .range(0..=u64::MAX)
                                    .suffix("s"),
                            )
                            .on_hover_text("Custom timeout in seconds (0 = unlimited).")
                            .changed()
                        {
                            changed = true;
                        }
                        if prof.offline_timeout_secs == 0 {
                            ui.label(
                                RichText::new("(unlimited)")
                                    .font(FontId::monospace(10.0))
                                    .color(tone::info()),
                            );
                        }
                    }
                });
                return;
            }

            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(if provider == ScannerProvider::Threatfox {
                        "Auth-Key (blank = MalwareBazaar key)"
                    } else if provider.requires_api_key() {
                        "API Key (required)"
                    } else {
                        "Auth-Key (optional)"
                    })
                    .font(FontId::monospace(10.2))
                    .color(tone::muted()),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.checkbox(&mut self.show_keys[idx], RichText::new("Show").font(FontId::monospace(10.0)));
                });
            });
            if ui
                .add(
                    TextEdit::singleline(&mut prof.api_key).margin(styles::INPUT_MARGIN)
                        .password(!self.show_keys[idx])
                        .desired_width(f32::INFINITY)
                        .font(FontId::monospace(11.0)),
                )
                .changed()
            {
                changed = true;
            }

            ui.add_space(4.0);
            ui.label(RichText::new("Custom Base URL (blank = official)").font(FontId::monospace(10.0)).color(tone::muted()));
            if ui
                .add(
                    TextEdit::singleline(&mut prof.base_url).margin(styles::INPUT_MARGIN)
                        .hint_text(styles::hint(provider.default_base_url()))
                        .desired_width(f32::INFINITY)
                        .font(FontId::monospace(10.5)),
                )
                .changed()
            {
                changed = true;
            }
        });
        if trigger_test {
            self.test_scanner_profile(idx, provider);
        }
        changed
    }

    /// Dedicated Display, DPI Zoom, Font Size, Theme & App Preferences page — auto-saves + explicit Save button!
    pub(super) fn ui_display_settings(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let mut live_changed = false;
        let mut pref_changed = false;
        let pal = styles::current(ui);
        let active_accent = pal.accent;
        let active_style = styles::UiStyle::from_id(&self.cfg.ui.accent_theme);

        ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
            section_heading(ui, "UI DISPLAY, DPI SCALING, STYLES & APP SETTINGS", active_accent);
            ui.add_space(4.0);

            // Full-width visual UI Style Gallery (4 Dark + 1 Light)
            cyber_card(ui, active_accent, |ui| {
                section_heading(ui, "UI STYLES (4 DARK + 1 LIGHT)", active_accent);
                ui.label(
                    RichText::new("Each style changes the entire layout chrome, card architecture, typography, background pattern, and palette.")
                        .small()
                        .color(pal.muted),
                );
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    for style in styles::UiStyle::ALL {
                        let is_sel = active_style == style;
                        let resp = styles::style_picker_card(ui, style, is_sel)
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text(style.description());
                        if resp.clicked() {
                            self.cfg.ui.accent_theme = style.id().to_string();
                            live_changed = true;
                        }
                    }
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Accent color:").color(pal.text));
                    let chosen = styles::split_theme_id(&self.cfg.ui.accent_theme).1.map(str::to_string);
                    if styles::accent_swatch(ui, active_style.palette().accent, chosen.is_none())
                        .on_hover_text("Style default")
                        .clicked()
                    {
                        self.cfg.ui.accent_theme = active_style.id().to_string();
                        live_changed = true;
                    }
                    for accent in &styles::Accent::ALL {
                        let selected = chosen.as_deref() == Some(accent.id);
                        if styles::accent_swatch(ui, accent.color(pal.is_light), selected)
                            .on_hover_text(accent.name)
                            .clicked()
                        {
                            self.cfg.ui.accent_theme = format!("{}+{}", active_style.id(), accent.id);
                            live_changed = true;
                        }
                    }
                });
            });
            ui.add_space(10.0);

            styles::text_columns(ui, 2, |cols| {
                // LEFT CARD: Display, DPI, Font Size
                cyber_card(&mut cols[0], active_accent, |ui| {
                    section_heading(ui, "DISPLAY, DPI & FONT SCALING", active_accent);

                    ui.label(
                        RichText::new(format!("DPI / UI Zoom Scale:  {:.0}%", self.cfg.ui.ui_scale * 100.0))
                            .font(FontId::monospace(12.0))
                            .color(pal.text_strong)
                            .strong(),
                    );
                    let zoom = ui.add(
                        egui::Slider::new(&mut self.cfg.ui.ui_scale, 0.75..=1.75)
                            .step_by(0.05)
                            .custom_formatter(|n, _| format!("{:.0}%", n * 100.0))
                            .custom_parser(|text| {
                                text.trim_end_matches('%').trim().parse::<f64>().ok().map(|n| n / 100.0)
                            }),
                    );
                    // Zooming mid-drag would move the slider away from under the pointer.
                    if zoom.drag_stopped() || (zoom.changed() && !zoom.dragged()) {
                        live_changed = true;
                    }
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Presets:").font(FontId::monospace(10.5)).color(pal.muted));
                        for (lbl, val) in [("85%", 0.85_f32), ("100%", 1.0), ("115%", 1.15), ("125%", 1.25), ("150%", 1.50)] {
                            let sel = (self.cfg.ui.ui_scale - val).abs() < 0.01;
                            if ui.selectable_label(sel, RichText::new(lbl).font(FontId::monospace(11.0))).clicked() {
                                self.cfg.ui.ui_scale = val;
                                live_changed = true;
                            }
                        }
                    });

                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(8.0);

                    ui.label(
                        RichText::new(format!("Base Font Size:  {:.1} px", self.cfg.ui.font_size))
                            .font(FontId::monospace(12.0))
                            .color(pal.text_strong)
                            .strong(),
                    );
                    if ui
                        .add(egui::Slider::new(&mut self.cfg.ui.font_size, 10.0..=18.0).step_by(0.5).suffix(" px"))
                        .changed()
                    {
                        live_changed = true;
                    }
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("Presets:").font(FontId::monospace(10.5)).color(pal.muted));
                        for (lbl, val) in [("Small (11)", 11.0_f32), ("Normal (13)", 13.0), ("Large (15)", 15.0), ("XL (17)", 17.0)] {
                            let sel = (self.cfg.ui.font_size - val).abs() < 0.1;
                            if ui.selectable_label(sel, RichText::new(lbl).font(FontId::monospace(11.0))).clicked() {
                                self.cfg.ui.font_size = val;
                                live_changed = true;
                            }
                        }
                    });

                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(8.0);
                    section_heading(ui, "KEYBOARD SHORTCUTS", active_accent);
                    for (keys, action) in [
                        ("Ctrl+O", "Scan one or more files"),
                        ("Ctrl+Shift+O", "Audit a folder"),
                        ("F5", "Rescan the shown file"),
                        ("Ctrl+1 … 5", "Dashboard, AI, History, API, Settings"),
                    ] {
                        mono_kv(ui, keys, action);
                    }
                });

                // RIGHT CARD: Layout, Sidebar Width & App Behavior
                cyber_card(&mut cols[1], pal.purple, |ui| {
                    section_heading(ui, "LAYOUT & APP BEHAVIOR", pal.purple);

                    if ui.checkbox(&mut self.cfg.ui.show_cyber_grid, "Show background texture / grid").changed() {
                        live_changed = true;
                    }
                    ui.add_space(3.0);
                    if ui.checkbox(&mut self.cfg.ui.compact_mode, "Compact layout spacing").changed() {
                        live_changed = true;
                    }
                    ui.add_space(3.0);
                    if ui.checkbox(&mut self.cfg.ui.expand_technical_by_default, "Expand Deep Technical Synthesis by default").changed() {
                        pref_changed = true;
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Left Sidebar Width:").font(FontId::monospace(11.0)).color(styles::current(ui).text));
                        if ui
                            .add(egui::Slider::new(&mut self.cfg.ui.sidebar_width, 190.0..=420.0).step_by(5.0).suffix(" px"))
                            .on_hover_text("You can also drag the right edge of the left sidebar directly!")
                            .changed()
                        {
                            pref_changed = true;
                        }
                    });

                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(8.0);

                    section_heading(ui, "SCANNER & REPORT DEFAULTS", tone::good());
                    if ui.checkbox(&mut self.cfg.preferences.auto_open_html, "Auto-open HTML report in browser after scan").changed() {
                        pref_changed = true;
                    }
                    ui.add_space(3.0);
                    if ui.checkbox(&mut self.cfg.preferences.save_to_desktop, "Also save report copies to Desktop").changed() {
                        pref_changed = true;
                    }
                    ui.add_space(3.0);
                    if ui.checkbox(&mut self.cfg.preferences.allow_upload_by_default, "Allow file uploads to cloud scanners by default").changed() {
                        self.opt_no_upload = !self.cfg.preferences.allow_upload_by_default;
                        pref_changed = true;
                    }
                    if self.cfg.preferences.upload_consent
                        && ui.small_button("Ask again before the next upload").clicked()
                    {
                        self.cfg.preferences.upload_consent = false;
                        pref_changed = true;
                    }
                    ui.add_space(3.0);
                    if ui.checkbox(&mut self.cfg.preferences.deep_vt_relationships, "Fetch Deep VirusTotal Relationships by default").changed() {
                        self.opt_deep = self.cfg.preferences.deep_vt_relationships;
                        pref_changed = true;
                    }
                    ui.add_space(3.0);
                    if ui.checkbox(&mut self.cfg.preferences.enable_local_pe_yarax, "Run offline Local PE & YARA-X engine on every scan").changed() {
                        pref_changed = true;
                    }
                    ui.add_space(3.0);
                    if ui
                        .checkbox(&mut self.cfg.preferences.notify_when_done, "Flash the taskbar and play a sound when a scan ends")
                        .on_hover_text("Only while another window is in front.")
                        .changed()
                    {
                        pref_changed = true;
                    }
                    ui.add_space(3.0);
                    if ui
                        .checkbox(&mut self.cfg.preferences.watch_downloads, "Check new files in my Downloads folder")
                        .on_hover_text(
                            "While CrackOrTrap is open, every new program, script or archive in Downloads is checked:\n\
                             its hash at VirusTotal, MalwareBazaar and ThreatFox (where a key is set), plus the local engine.\n\
                             Files are never uploaded and no AI is used.",
                        )
                        .changed()
                    {
                        self.sync_download_watcher();
                        pref_changed = true;
                    }
                    ui.add_space(3.0);
                    ui.horizontal(|ui| {
                        if ui
                            .checkbox(&mut self.cfg.preferences.check_updates, "Look for updates once a day")
                            .on_hover_text("Asks GitHub for the newest CrackOrTrap and YARA-Forge versions. Nothing is installed by itself.")
                            .changed()
                        {
                            pref_changed = true;
                        }
                        if ui.small_button("Check now").clicked() {
                            self.check_for_updates(true);
                        }
                    });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("AI Request Timeout:").font(FontId::monospace(11.0)).color(styles::current(ui).text));
                        if ui.add(egui::DragValue::new(&mut self.cfg.ai.timeout_secs).range(20..=180).suffix(" sec")).changed() {
                            pref_changed = true;
                        }
                    });
                });
            });

            if live_changed {
                apply_cyber_theme(ctx, &self.cfg.ui);
                self.cfg_dirty = Some(Instant::now());
            } else if pref_changed {
                self.cfg_dirty = Some(Instant::now());
            }

            ui.add_space(10.0);

            // Bottom Action Bar: Reset Defaults + Encrypted Export/Import + Explicit Save Button
            cyber_card(ui, tone::good(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .button(RichText::new("↺ RESET UI DEFAULTS").font(FontId::monospace(11.5)).color(tone::warn()))
                        .on_hover_text("Restore zoom, font size, sidebar width and theme to their defaults.")
                        .clicked()
                    {
                        let (w, h, max) = (
                            self.cfg.ui.window_width,
                            self.cfg.ui.window_height,
                            self.cfg.ui.window_maximized,
                        );
                        self.cfg.ui = crate::config::UiSettings {
                            window_width: w,
                            window_height: h,
                            window_maximized: max,
                            ..crate::config::UiSettings::default()
                        };
                        apply_cyber_theme(ctx, &self.cfg.ui);
                        self.cfg_dirty = Some(Instant::now());
                        self.set_toast("Reset UI defaults & saved to encrypted config.enc", tone::warn());
                    }
                    let theme_col = theme_accent(&self.cfg.ui.accent_theme);
                    let exp_btn = egui::Button::new(
                        RichText::new("  ⬆ EXPORT SETTINGS  ")
                            .font(FontId::monospace(11.5))
                            .color(theme_col)
                            .strong(),
                    )
                    .fill(styles::current(ui).card_alt)
                    .stroke(Stroke::new(1.0_f32, theme_col));
                    if ui
                        .add(exp_btn)
                        .on_hover_text("Export ALL settings & API keys into a password-encrypted portable .cotbackup file.")
                        .clicked()
                    {
                        self.open_export_modal();
                    }
                    let imp_btn = egui::Button::new(
                        RichText::new("  ⬇ IMPORT SETTINGS  ")
                            .font(FontId::monospace(11.5))
                            .color(tone::purple())
                            .strong(),
                    )
                    .fill(styles::current(ui).card_alt)
                    .stroke(Stroke::new(1.0_f32, tone::purple()));
                    if ui
                        .add(imp_btn)
                        .on_hover_text("Import settings & API keys from an encrypted .cotbackup (or legacy .vtbackup / .toml) file.")
                        .clicked()
                    {
                        self.trigger_import_picker(ctx);
                    }
                    neon_badge(ui, "● ENCRYPTED (config.enc)", tone::good());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let save_btn = egui::Button::new(
                            RichText::new("  ✔ SAVE SETTINGS  ")
                                .font(FontId::monospace(12.0))
                                .color(tone::ink())
                                .strong(),
                        )
                        .fill(tone::good());
                        if ui
                            .add_sized([190.0, 32.0], save_btn)
                            .on_hover_text("Encrypt & save all display, theme, sidebar, API keys, and app settings to config.enc.")
                            .clicked()
                        {
                            self.opt_no_upload = !self.cfg.preferences.allow_upload_by_default;
                            self.opt_deep = self.cfg.preferences.deep_vt_relationships;
                            match self.write_config_explicitly() {
                                Ok(_) => self.set_toast("Encrypted & saved all settings to config.enc!", tone::good()),
                                Err(e) => self.set_toast(format!("Save failed: {e}"), tone::danger()),
                            }
                        }
                    });
                });
            });
        });
    }

    pub(super) fn open_export_modal(&mut self) {
        self.backup_pass.clear();
        self.backup_pass_confirm.clear();
        self.backup_show_pass = false;
        self.backup_error = None;
        self.backup_modal = Some(BackupModalMode::Export);
    }

    pub(super) fn trigger_import_picker(&mut self, ctx: &egui::Context) {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Import Encrypted Settings Backup")
            .add_filter("CrackOrTrap Backup", &["cotbackup", "vtbackup", "enc", "toml"])
            .pick_file()
        {
            if is_encrypted_backup_file(&path) {
                self.backup_pass.clear();
                self.backup_pass_confirm.clear();
                self.backup_show_pass = false;
                self.backup_error = None;
                self.backup_modal = Some(BackupModalMode::Import(path));
            } else {
                match import_encrypted_config(&path, "") {
                    Ok(new_cfg) => {
                        self.cfg = new_cfg;
                        self.sync_ai_ui_vecs();
                        self.opt_no_upload = !self.cfg.preferences.allow_upload_by_default;
                        self.opt_deep = self.cfg.preferences.deep_vt_relationships;
                        apply_cyber_theme(ctx, &self.cfg.ui);
                        self.saved_cfg = None;
                        self.cfg_dirty = Some(Instant::now());
                        self.set_toast("Imported settings & saved to encrypted config.enc!", tone::good());
                    }
                    Err(e) => {
                        self.set_toast(format!("Import failed: {e:#}"), tone::danger());
                    }
                }
            }
        }
    }

    pub(super) fn ui_backup_modal(&mut self, ctx: &egui::Context) {
        let Some(mode) = self.backup_modal.clone() else {
            return;
        };
        let theme_col = theme_accent(&self.cfg.ui.accent_theme);
        let is_export = matches!(mode, BackupModalMode::Export);
        let title = if is_export {
            "⬆ EXPORT ENCRYPTED SETTINGS (.cotbackup)"
        } else {
            "⬇ IMPORT ENCRYPTED SETTINGS"
        };

        let mut close_modal = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .default_width(430.0)
            .max_width(430.0)
            .frame(
                Frame::new()
                    .fill(styles::palette_for(&self.cfg.ui.accent_theme).card)
                    .stroke(Stroke::new(1.5_f32, theme_col))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(16)),
            )
            .show(ctx, |ui| {
                if is_export {
                    ui.label(
                        RichText::new(
                            "Set a passphrase to encrypt ALL settings & API keys (PBKDF2-HMAC-SHA256 + Encrypt-then-MAC).\n\
                             You can safely move this .cotbackup file to another PC.",
                        )
                        .size(12.0)
                        .color(styles::current(ui).text),
                    );
                } else if let BackupModalMode::Import(ref p) = mode {
                    let fname = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                    ui.label(
                        RichText::new(format!("Enter the passphrase to decrypt '{fname}':"))
                            .size(12.0)
                            .color(styles::current(ui).text),
                    );
                }

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Passphrase").font(FontId::monospace(11.0)).color(tone::muted()));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.checkbox(&mut self.backup_show_pass, RichText::new("Show").font(FontId::monospace(10.5)));
                    });
                });
                ui.add(
                    TextEdit::singleline(&mut self.backup_pass).margin(styles::INPUT_MARGIN)
                        .password(!self.backup_show_pass)
                        .hint_text(styles::hint(if is_export { "At least 8 characters..." } else { "Backup passphrase..." }))
                        .desired_width(f32::INFINITY)
                        .font(FontId::monospace(12.0)),
                );

                if is_export {
                    ui.add_space(6.0);
                    ui.label(RichText::new("Confirm Passphrase").font(FontId::monospace(11.0)).color(tone::muted()));
                    ui.add(
                        TextEdit::singleline(&mut self.backup_pass_confirm).margin(styles::INPUT_MARGIN)
                            .password(!self.backup_show_pass)
                            .hint_text(styles::hint("Re-enter passphrase..."))
                            .desired_width(f32::INFINITY)
                            .font(FontId::monospace(12.0)),
                    );
                }

                if let Some(ref err) = self.backup_error {
                    ui.add_space(6.0);
                    ui.label(RichText::new(format!("✖ {err}")).font(FontId::monospace(11.0)).color(tone::danger()));
                }

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui
                        .button(RichText::new("  CANCEL  ").font(FontId::monospace(11.5)).color(tone::muted()))
                        .clicked()
                    {
                        close_modal = true;
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let ok_lbl = if is_export {
                            "  ✔ CHOOSE FILE & EXPORT  "
                        } else {
                            "  ✔ DECRYPT & IMPORT  "
                        };
                        let ok_btn = egui::Button::new(
                            RichText::new(ok_lbl)
                                .font(FontId::monospace(11.5))
                                .color(tone::ink())
                                .strong(),
                        )
                        .fill(if is_export { tone::good() } else { theme_col });

                        if ui.add(ok_btn).clicked() {
                            if is_export {
                                if self.backup_pass.chars().count() < MIN_BACKUP_PASSPHRASE {
                                    self.backup_error = Some(format!(
                                        "Passphrase must be at least {MIN_BACKUP_PASSPHRASE} characters."
                                    ));
                                } else if self.backup_pass != self.backup_pass_confirm {
                                    self.backup_error = Some("Passphrases do not match.".into());
                                } else if let Some(dest) = rfd::FileDialog::new()
                                    .set_title("Save Encrypted Settings Backup")
                                    .set_file_name("crackortrap_backup.cotbackup")
                                    .add_filter("CrackOrTrap Encrypted Backup", &["cotbackup"])
                                    .save_file()
                                {
                                    match export_encrypted_config(&dest, &self.cfg, &self.backup_pass) {
                                        Ok(_) => {
                                            self.set_toast(
                                                format!("Exported encrypted backup to {}", dest.display()),
                                                tone::good(),
                                            );
                                            close_modal = true;
                                        }
                                        Err(e) => {
                                            self.backup_error = Some(format!("{e:#}"));
                                        }
                                    }
                                }
                            } else if let BackupModalMode::Import(ref src) = mode {
                                if self.backup_pass.is_empty() {
                                    self.backup_error = Some("Enter the backup passphrase.".into());
                                } else {
                                    match import_encrypted_config(src, &self.backup_pass) {
                                        Ok(new_cfg) => {
                                            self.cfg = new_cfg;
                                            self.sync_ai_ui_vecs();
                                            self.opt_no_upload = !self.cfg.preferences.allow_upload_by_default;
                                            self.opt_deep = self.cfg.preferences.deep_vt_relationships;
                                            apply_cyber_theme(ctx, &self.cfg.ui);
                                            self.saved_cfg = None;
                                            self.sync_download_watcher();
                                            self.cfg_dirty = Some(Instant::now());
                                            self.set_toast(
                                                "Decrypted & imported ALL settings + API keys into config.enc!",
                                                tone::good(),
                                            );
                                            close_modal = true;
                                        }
                                        Err(e) => {
                                            self.backup_error = Some(format!("{e:#}"));
                                        }
                                    }
                                }
                            }
                        }
                    });
                });
            });

        if close_modal {
            self.backup_modal = None;
            self.backup_pass.clear();
            self.backup_pass_confirm.clear();
            self.backup_error = None;
        }
    }
}
