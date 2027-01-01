//! Questions to the AI about the open scan.

use super::*;

impl CyberScannerApp {
    /// Abandon a question that is still waiting for its answer and return it.
    pub(super) fn stop_chat_request(&mut self) -> Option<String> {
        if let Some(task) = self.chat_task.take() {
            task.abort();
        }
        self.chat_waiting = false;
        self.chat_status.clear();
        self.chat_pending_question.take()
    }

    pub(super) fn send_chat_question(&mut self, question: String) {
        let q = question.trim().to_string();
        if q.is_empty() || self.chat_waiting {
            return;
        }
        let Some(ref cur) = self.current else {
            return;
        };
        self.chat_waiting = true;
        self.chat_last_error = None;
        self.chat_failed_question = None;
        self.chat_pending_question = Some(q.clone());
        self.chat_status.clear();
        self.chat_input.clear();

        let tx = self.tx.clone();
        let cfg = self.cfg_for_ai_mission();
        let compact = cur.compact_telemetry.clone();
        let init_analysis = cur.analysis.clone();
        let hist = self.chat_history.clone();
        let view = self.view_seq;

        let task = self.rt.spawn(async move {
            match AiAnalyst::new(cfg.ai.timeout_secs) {
                Ok(mut analyst) => {
                    let progress_tx = tx.clone();
                    let mut on_status = move |status: &str| {
                        let _ = progress_tx.send(GuiEvent::ChatProgress {
                            view,
                            status: status.to_string(),
                        });
                    };
                    match analyst
                        .ask_followup(&cfg, &q, &compact, &init_analysis, &hist, &mut on_status)
                        .await
                    {
                        Ok(reply) => {
                            let prov = if analyst.active_provider_label.is_empty() {
                                cfg.ai.primary_profile().display_label(0)
                            } else {
                                analyst.active_provider_label.clone()
                            };
                            let _ = tx.send(GuiEvent::ChatReply {
                                view,
                                question: q,
                                answer: reply,
                                engine: format!("{prov} / {}", analyst.active_model),
                            });
                        }
                        Err(e) => {
                            let _ = tx.send(GuiEvent::ChatFailed {
                                view,
                                question: q,
                                error: format!("{e:#}"),
                            });
                        }
                    }
                }
                Err(e) => {
                    let _ = tx.send(GuiEvent::ChatFailed {
                                view,
                                question: q,
                                error: format!("{e:#}"),
                            });
                }
            }
        });
        self.chat_task = Some(task.abort_handle());
    }

    pub(super) fn ui_ai_chat(&mut self, ui: &mut egui::Ui) {
        let Some(cur) = self.current.clone() else {
            cyber_card(ui, tone::purple(), |ui| {
                ui.label(
                    RichText::new("Scan a file (or load one from History) to start an AI forensic Q&A session.")
                        .font(FontId::monospace(13.0))
                        .color(tone::muted()),
                );
            });
            return;
        };

        let active_chain = self.cfg.ai.active_chain();
        let active_primary = self.cfg.ai.primary_profile();
        let active_engine_summary = if let Some(ref eng) = self.chat_last_engine {
            format!("Last reply: {eng}")
        } else if active_chain.len() > 1 {
            format!(
                "Active AI: {} (+{} backup APIs)",
                active_primary.display_label(0),
                active_chain.len() - 1
            )
        } else {
            format!(
                "Active AI: {} / {}",
                active_primary.display_label(0),
                if active_primary.model.trim().is_empty() {
                    active_primary.provider.default_model()
                } else {
                    active_primary.model.trim()
                }
            )
        };

        cyber_card(ui, tone::purple(), |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("⚡ AI FORENSIC CHAT :: {}", cur.local.file_name))
                        .font(FontId::monospace(14.0))
                        .color(tone::purple())
                        .strong(),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    self.ui_ai_mission_picker(ui, "ai_chat_mission_picker", 210.0);
                    ui.label(
                        RichText::new("Use AI:")
                            .font(FontId::monospace(10.5))
                            .color(tone::purple())
                            .strong(),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(&active_engine_summary)
                            .font(FontId::monospace(10.5))
                            .color(tone::muted()),
                    );
                });
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                for prompt in [
                    "Compare what each scanner found",
                    "Any non-crack stealer or C2 signs?",
                    "Is it safe if blocked in Firewall?",
                    "Summarize sandbox & comments",
                ] {
                    if ui
                        .add_enabled(
                            !self.chat_waiting,
                            egui::Button::new(RichText::new(prompt).font(FontId::monospace(11.0)).color(tone::info())),
                        )
                        .clicked()
                    {
                        self.send_chat_question(prompt.to_string());
                    }
                }
            });
        });

        if let Some(err) = self.chat_last_error.clone() {
            ui.add_space(8.0);
            let mut retry_q: Option<String> = None;
            cyber_card(ui, tone::danger(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("✖ AI CHAT ERROR")
                            .font(FontId::monospace(12.0))
                            .color(tone::danger())
                            .strong(),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(styles::small_button("DISMISS")).clicked() {
                            self.chat_last_error = None;
                        }
                        if ui.add(styles::small_button("⚙ API & SCANNERS")).clicked() {
                            self.page = SidebarPage::ApiConfig;
                        }
                        if let Some(ref fq) = self.chat_failed_question {
                            let btn = egui::Button::new(
                                RichText::new("↻ RETRY QUESTION")
                                    .font(FontId::monospace(10.5))
                                    .color(tone::ink())
                                    .strong(),
                            )
                            .fill(tone::good())
                            .small().min_size(styles::SMALL_BUTTON);
                            if ui.add_enabled(!self.chat_waiting, btn).clicked() {
                                retry_q = Some(fq.clone());
                            }
                            self.ui_ai_mission_picker(ui, "chat_err_ai_picker", 180.0);
                        }
                    });
                });
                ui.add_space(3.0);
                ui.label(RichText::new(err).font(FontId::monospace(11.2)));
            });
            if let Some(q) = retry_q {
                self.send_chat_question(q);
            }
        }

        ui.add_space(10.0);

        let chat_h = (ui.available_height() - 62.0).max(160.0);
        Frame::new()
            .fill(tone::canvas())
            .stroke(Stroke::new(1.0_f32, tone::border()))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ScrollArea::vertical()
                    .max_height(chat_h)
                    .auto_shrink([false; 2])
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        if self.chat_history.is_empty() && !self.chat_waiting {
                            ui.label(
                                RichText::new("▸ Ask any follow-up question grounded in all scanner & local static telemetry...")
                                    .font(FontId::monospace(12.0))
                                    .color(tone::muted()),
                            );
                        }
                        for (q, a) in &self.chat_history {
                            chat_question_bubble(ui, q);
                            ui.add_space(4.0);
                            Frame::new()
                                .fill(styles::current(ui).card)
                                .stroke(Stroke::new(1.0_f32, styles::current(ui).purple))
                                .corner_radius(CornerRadius::same(styles::current(ui).control_radius))
                                .inner_margin(Margin::same(10))
                                .show(ui, |ui| {
                                    ui.label(RichText::new("AI ANALYST").font(FontId::monospace(10.5)).color(styles::current(ui).purple).strong());
                                    markdown::show(ui, a, 13.0);
                                });
                            ui.add_space(10.0);
                        }
                        if self.chat_waiting {
                            if let Some(q) = &self.chat_pending_question {
                                chat_question_bubble(ui, q);
                                ui.add_space(4.0);
                            }
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(
                                    RichText::new(if self.chat_status.is_empty() {
                                        "Thinking..."
                                    } else {
                                        &self.chat_status
                                    })
                                    .font(FontId::monospace(12.0))
                                    .color(tone::info()),
                                );
                            });
                        }
                    });
            });

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let input_resp = ui.add_sized(
                [ui.available_width() - 115.0, 34.0],
                TextEdit::singleline(&mut self.chat_input).margin(styles::INPUT_MARGIN)
                    .hint_text(styles::hint("Type a question and press Enter..."))
                    .vertical_align(Align::Center)
                    .font(FontId::monospace(12.5)),
            );
            let enter_hit = input_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if self.chat_waiting {
                let stop_btn = egui::Button::new(
                    RichText::new("  ■ STOP  ")
                        .font(FontId::monospace(12.5))
                        .color(tone::danger())
                        .strong(),
                )
                .stroke(Stroke::new(1.0_f32, tone::danger()));
                if ui
                    .add(stop_btn)
                    .on_hover_text("Stop waiting and put the question back in the input box.")
                    .clicked()
                {
                    let question = self.stop_chat_request();
                    if self.chat_input.trim().is_empty() {
                        self.chat_input = question.unwrap_or_default();
                    }
                }
                return;
            }
            let send_btn = egui::Button::new(
                RichText::new("  SEND ▸  ")
                    .font(FontId::monospace(12.5))
                    .color(tone::ink())
                    .strong(),
            )
            .fill(tone::purple());
            if (ui.add(send_btn).clicked() || enter_hit)
                && !self.chat_input.trim().is_empty()
            {
                let q = self.chat_input.clone();
                self.send_chat_question(q);
                input_resp.request_focus();
            }
        });
    }
}

pub(super) fn chat_question_bubble(ui: &mut egui::Ui, question: &str) {
    let pal = styles::current(ui);
    Frame::new()
        .fill(pal.card_alt)
        .stroke(Stroke::new(1.0_f32, pal.accent))
        .corner_radius(CornerRadius::same(pal.control_radius))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.label(RichText::new("YOU").font(FontId::monospace(10.5)).color(pal.accent).strong());
            ui.label(RichText::new(question).size(13.0));
        });
}
