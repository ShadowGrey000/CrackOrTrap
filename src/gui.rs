//! Organized Cyber-SOC Desktop GUI — Left Sidebar + Summary Tab + Per-Scanner Tabs + Multi-API Config.

use crate::ai_analyst::{
    build_compact_telemetry, build_incomplete_analysis, fetch_models_filtered,
    is_model_allowed_in_free_mode, test_ai_api_profile, AiAnalyst, AiApiTestResult, ModelListMode,
    ScannerAiSummary, ThreatAnalysisResult,
};
use crate::config::{
    export_encrypted_config, import_encrypted_config, is_encrypted_backup_file, save_config, MIN_BACKUP_PASSPHRASE,
    AiApiProfile, AiProvider, AppConfig, AppPaths, OfflineTimeoutMode, ScannerProvider,
    SingleScanLimitChoice,
};
use crate::reporter::{
    allocate_batch_dir, allocate_report_dir, comparison_text, generate_external_ai_bundle, generate_markdown_report,
    local_yara_status, origin_text, save_batch_audit, save_reports_with_status, scanner_status,
    BatchItemPersistedStatus, ResultTone, SavedBatchAudit,
    SavedBatchItem, ScanRecordStatus, ScanResumeState,
};
use crate::scan_control::{ScanControl, ScanOutcome, ScanState, ScanTarget};
use crate::scanner::{
    collect_selected_scan_intelligence, find_bundled_tool, pivot_iocs_for_bundle, run_one_scanner,
    shared_abusech_key, test_scanner_api, DetectionEntry, MultiScanBundle, ScannerApiTestResult, ScannerRunResult,
    SingleScanTimeout, SCANNER_CANCELLED,
};
use crate::targets::{collect_folder_targets, MAX_FOLDER_FILES};
use crate::payload::ExtractError;
use crate::quarantine::QuarantinedFile;
use crate::static_types::FileComparison;
use crate::updates::Updates;
use crate::static_analyzer::{
    compute_fast_sha256_and_size, format_size, run_local_static_analysis_controlled, IocStrings,
    LocalStaticReport, YaraScanReport,
};
use chrono::Local;
use eframe::egui::{
    self, Align, Color32, CornerRadius, FontFamily, FontId, Frame, Layout, Margin, Pos2, Rect,
    RichText, ScrollArea, Sense, Stroke, StrokeKind, TextEdit, Vec2,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::f32::consts::TAU;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod batch;
mod chat;
mod dashboard;
mod events;
mod guard;
mod history;
mod markdown;
mod prompts;
mod scan_flow;
mod scanner_tab;
mod settings;
mod shell;
mod signal;
mod static_tab;
mod styles;
mod summary_tab;
mod widgets;

use scanner_tab::*;
use widgets::*;
use shell::scanner_tooltip;
use guard::Notice;
use prompts::Prompt;
use styles::tone;

type ActiveScanners = [(ScanTarget, tokio::sync::watch::Sender<bool>)];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidebarPage {
    Dashboard,
    AiChat,
    ApiConfig,
    UiSettings,
    History,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ResultTab {
    ScanStatus,
    Summary,
    Scanner(usize),
    LocalStatic,
}

#[derive(Clone)]
pub(super) struct CompletedScan {
    filepath: Option<PathBuf>,
    local: LocalStaticReport,
    local_enabled: bool,
    local_elapsed_ms: u64,
    bundle: MultiScanBundle,
    analysis: ThreatAnalysisResult,
    ai_provider: String,
    model_used: String,
    compact_telemetry: Value,
    report_dir: PathBuf,
    html_path: PathBuf,
    pub(super) scan_status: ScanRecordStatus,
    pub(super) resume_state: Option<ScanResumeState>,
}

#[derive(Clone)]
struct ResumeSeed {
    report_dir: PathBuf,
    existing_local: Option<(LocalStaticReport, u64)>,
    existing_results: Vec<ScannerRunResult>,
    planned_providers: Vec<ScannerProvider>,
    planned_local_enabled: bool,
    allow_upload: bool,
    deep: bool,
    /// Hash the saved results belong to. Results of two different files must never be merged.
    expected_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HistoryFilter {
    All,
    Folders,
    Completed,
    Incomplete,
    Failed,
}

#[derive(Clone)]
enum HistoryKind {
    FileScan {
        html_path: PathBuf,
        verdict: String,
        risk_score: u8,
        scan_status: ScanRecordStatus,
        completed_scanners: usize,
        total_scanners: usize,
        failure_reason: Option<String>,
        source_filepath: Option<PathBuf>,
    },
    FolderAudit {
        audit: SavedBatchAudit,
    },
}

#[derive(Clone)]
struct HistoryEntry {
    folder_name: String,
    dir: PathBuf,
    display_name: String,
    scanners_label: String,
    generated_at: String,
    sort_key: String,
    /// Empty for folder audits.
    sha256: String,
    size_bytes: u64,
    /// Modification time and size of the parsed record, to skip re-reading unchanged reports.
    stamp: Option<(std::time::SystemTime, u64)>,
    kind: HistoryKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum AiMissionTarget {
    #[default]
    AutoFailover,
    Specific(usize),
}

#[derive(Clone, Default)]
struct AiModelFetchState {
    loading: bool,
    loaded_mode: Option<ModelListMode>,
    models: Vec<String>,
    filter: String,
    error: Option<String>,
}

#[derive(Clone, Default)]
struct ApiTestUiState {
    testing: bool,
    ok: Option<bool>,
    elapsed_ms: u64,
    message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BackupModalMode {
    Export,
    Import(PathBuf),
}

#[derive(Clone)]
enum BatchItemStatus {
    Queued,
    /// What the file is waiting for right now; empty until the first scanner reports.
    Scanning(String),
    Cancelled,
    Skipped,
    Done(Arc<CompletedScan>),
    AiFailed(Arc<CompletedScan>, String),
    Failed(String, Option<PathBuf>),
}

#[derive(Clone)]
struct BatchItem {
    path: PathBuf,
    rel_label: String,
    status: BatchItemStatus,
}

enum GuiEvent {
    Phase(u8, String),
    Log(String),
    LiveLocalDone(Box<LocalStaticReport>, bool, u64),
    LiveScannerDone(Box<ScannerRunResult>),
    /// The leading number is the `view_seq` the request was made for (see `CyberScannerApp`).
    LiveScannerAiDone(u64, ScanTarget, Box<ScannerAiSummary>),
    ScannerAiFailed(u64, ScanTarget, String),
    ScanDone(Arc<CompletedScan>),
    ScanPartialSaved(Arc<CompletedScan>, Option<String>),
    ScanFailed(String, Option<PathBuf>, Option<PathBuf>),
    ScanStopped(String),
    AiRetryDone(Arc<CompletedScan>),
    AiRetryFailed(String),
    AiModelsLoaded(usize, ModelListMode, Result<Vec<String>, String>),
    AiApiTested(usize, AiApiTestResult),
    ScannerApiTested(usize, ScannerApiTestResult),
    SingleStatus(String),
    /// Scanner label, updated scan, and the AI error when the summary could not be refreshed.
    SingleScanDone(String, Arc<CompletedScan>, Option<String>),
    SingleScanFailed(String),
    BatchItemStarted(usize),
    BatchItemProgress(usize, String),
    BatchItemDone(usize, Arc<CompletedScan>),
    BatchItemAiFailed(usize, Arc<CompletedScan>, String),
    BatchItemFailed(usize, String, Option<PathBuf>),
    BatchItemSkipped(usize),
    BatchAllDone,
    ChatProgress {
        view: u64,
        status: String,
    },
    ChatReply {
        view: u64,
        question: String,
        answer: String,
        engine: String,
    },
    ChatFailed {
        view: u64,
        question: String,
        error: String,
    },
    HistoryLoaded(u64, Vec<HistoryEntry>),
    /// The archive and the folder it was unpacked into.
    ArchiveExtracted(PathBuf, Result<PathBuf, ExtractError>),
    /// Hash of a file about to be scanned; empty when it could not be read.
    FileHashed(PathBuf, String),
    DownloadFound(PathBuf),
    DownloadChecked(Result<Arc<CompletedScan>, String>),
    /// Hash of the scanned file, and how it differs from the original.
    Compared(String, Result<Box<FileComparison>, String>),
    /// Message for the user and the file that was removed from its place, if any.
    QuarantineDone(Result<(String, Option<PathBuf>), String>),
    UpdatesChecked {
        by_hand: bool,
        result: Result<Updates, String>,
    },
}

/// Runs everything that must not block the window.
struct Background(Option<tokio::runtime::Runtime>);

impl std::ops::Deref for Background {
    type Target = tokio::runtime::Runtime;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("only taken when the app closes")
    }
}

impl Background {
    /// Stop all tasks. Waits for threads that are in the middle of something, but not longer than
    /// `limit`: starting a large tool from a slow drive can block one of them for half a minute.
    fn stop(&mut self, limit: Duration) {
        if let Some(rt) = self.0.take() {
            rt.shutdown_timeout(limit);
        }
    }
}

pub struct CyberScannerApp {
    rt: Background,
    paths: AppPaths,
    cfg: AppConfig,

    page: SidebarPage,
    result_tab: ResultTab,

    opt_deep: bool,
    opt_no_upload: bool,

    scanning: bool,
    ai_retrying: bool,
    single_scanning: Option<(usize, String, Instant)>,
    scan_phase: u8,
    scan_status: String,
    scan_started_at: Option<Instant>,
    target_path_label: String,
    signal_scan: signal::ScanDetails,
    live_local: Option<(LocalStaticReport, bool, u64)>,
    live_results: Vec<ScannerRunResult>,
    live_scanner_ai: HashMap<ScanTarget, ScannerAiSummary>,
    ai_summarizing_targets: HashSet<ScanTarget>,
    live_finish_order: Vec<ScanTarget>,
    live_inspect: Option<ScanTarget>,
    live_logs: Vec<String>,
    last_scan_elapsed_secs: u64,
    last_error: Option<String>,
    last_failed_target: Option<PathBuf>,
    last_failed_report_dir: Option<PathBuf>,
    toast: Option<(String, Color32, Instant)>,

    // Drop-a-Folder Multi-File Batch Audit Queue
    batch_dir: Option<PathBuf>,
    batch_folder_name: Option<String>,
    batch_folder_path: Option<PathBuf>,
    batch_started_at_iso: String,
    batch_allow_upload: bool,
    batch_deep: bool,
    batch_items: Vec<BatchItem>,
    batch_running: bool,
    batch_started_at: Option<Instant>,
    batch_active_idx: Option<usize>,
    batch_status: String,
    scan_control: Option<ScanControl>,

    current: Option<Arc<CompletedScan>>,
    /// Changes whenever another scan is shown. Background AI replies carry the number they were
    /// requested for, so a late reply can never land in a different file's report or chat.
    view_seq: u64,
    extracting_archive: bool,
    /// Question that waits for an answer.
    prompt: Option<Prompt>,
    /// File that is looked up in the history before its scan starts.
    checking_file: Option<PathBuf>,
    comparing: bool,
    quarantine_items: Vec<QuarantinedFile>,
    quarantine_busy: bool,
    /// Action whose button was clicked once and waits for the second click.
    confirm_action: Option<String>,
    notices: Vec<Notice>,
    /// A background scan ended. `true` when it found something dangerous.
    attention: Option<bool>,
    download_watcher: Option<tokio::task::AbortHandle>,
    download_turn: Arc<tokio::sync::Mutex<()>>,
    av_filter: String,

    chat_input: String,
    chat_waiting: bool,
    chat_history: Vec<(String, String)>,
    chat_last_error: Option<String>,
    chat_failed_question: Option<String>,
    chat_pending_question: Option<String>,
    chat_status: String,
    chat_task: Option<tokio::task::AbortHandle>,
    chat_last_engine: Option<String>,

    show_keys: [bool; 12],
    show_ai_keys: Vec<bool>,
    ai_model_states: Vec<AiModelFetchState>,
    ai_test_states: Vec<ApiTestUiState>,
    scanner_test_states: [ApiTestUiState; 12],
    ai_mission_target: AiMissionTarget,

    // Encrypted Export / Import Settings modal state
    backup_modal: Option<BackupModalMode>,
    backup_pass: String,
    backup_pass_confirm: String,
    backup_show_pass: bool,
    backup_error: Option<String>,

    history_items: Vec<HistoryEntry>,
    history_seq: u64,
    history_loading: bool,
    history_confirm_delete: Option<PathBuf>,
    history_filter: HistoryFilter,
    history_search: String,

    startup_frames: u8,
    pending_startup_maximize: bool,

    /// Set when settings changed; written to disk once the user stops dragging or typing.
    cfg_dirty: Option<Instant>,
    /// Settings as saved on disk when command-line options override them for this run only.
    saved_cfg: Option<AppConfig>,

    tx: Sender<GuiEvent>,
    rx: Receiver<GuiEvent>,
}

const APP_ICON_64_RGBA: &[u8] = include_bytes!("../assets/icon_64.rgba");

pub struct LaunchOptions {
    pub targets: Vec<PathBuf>,
    pub open_config_first: bool,
    pub deep: bool,
    pub no_upload: bool,
    pub rescan: bool,
    /// Stored settings, when command-line options override them for this run only.
    pub saved_cfg: Option<AppConfig>,
    /// Problem to report once the window is open.
    pub notice: Option<String>,
}

pub fn launch_gui(cfg: AppConfig, paths: AppPaths, launch: LaunchOptions) -> eframe::Result<()> {
    let app_icon = Arc::new(egui::IconData {
        rgba: APP_ICON_64_RGBA.to_vec(),
        width: 64,
        height: 64,
    });
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        persist_window: false,
        viewport: egui::ViewportBuilder::default()
            .with_title("CrackOrTrap — Malware vs. Crack Analyzer")
            .with_icon(app_icon)
            .with_inner_size([
                cfg.ui.window_width.clamp(960.0, 7680.0),
                cfg.ui.window_height.clamp(620.0, 4320.0),
            ])
            .with_min_inner_size([960.0, 620.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };

    eframe::run_native(
        "CrackOrTrap",
        options,
        Box::new(move |cc| {
            configure_ui_fonts(&cc.egui_ctx);
            apply_cyber_theme(&cc.egui_ctx, &cfg.ui);
            let mut app = CyberScannerApp::new(
                cfg,
                paths,
                launch.open_config_first,
                launch.deep,
                launch.no_upload,
            );
            app.saved_cfg = launch.saved_cfg;
            app.start_background_features();
            app.start_targets(launch.targets, launch.rescan);
            if let Some(notice) = launch.notice {
                app.set_toast(notice, tone::warn());
            }
            Ok(Box::new(app))
        }),
    )
}

/// Ensure Proportional text falls back to egui's bundled `Hack` font for geometric/arrow UI symbols
/// (`↑`, `↓`, `→`, `◆`, `▸`, `▾`, `●`, `≡`, etc.) so no UI icon ever renders as a missing-glyph box.
pub(super) fn configure_ui_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional) {
        if !prop.iter().any(|name| name == "Hack") {
            let insert_at = prop.len().min(1);
            prop.insert(insert_at, "Hack".to_string());
        }
    }
    ctx.set_fonts(fonts);
}

fn format_elapsed_timer(elapsed: Duration) -> String {
    let total_secs = elapsed.as_secs();
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    if hours > 0 {
        format!("{hours:02}:{mins:02}:{secs:02}")
    } else {
        format!("{mins:02}:{secs:02}")
    }
}

fn theme_accent(name: &str) -> Color32 {
    styles::palette_for(name).accent
}

fn apply_cyber_theme(ctx: &egui::Context, ui_cfg: &crate::config::UiSettings) {
    let pal = styles::palette_for(&ui_cfg.accent_theme);
    styles::apply_style_visuals(ctx, pal, ui_cfg);
}

impl CyberScannerApp {
    fn new(
        mut cfg: AppConfig,
        paths: AppPaths,
        open_config_first: bool,
        deep: bool,
        no_upload: bool,
    ) -> Self {
        cfg.ai.ensure_profiles();
        let profile_count = cfg.ai.profiles.len();
        let rt = Background(Some(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime"),
        ));
        let (tx, rx) = mpsc::channel();

        let effective_deep = deep || cfg.preferences.deep_vt_relationships;
        let pending_startup_maximize = cfg.ui.window_maximized;

        let mut app = Self {
            rt,
            paths,
            opt_no_upload: no_upload || !cfg.preferences.allow_upload_by_default,
            cfg,
            page: if open_config_first {
                SidebarPage::ApiConfig
            } else {
                SidebarPage::Dashboard
            },
            result_tab: ResultTab::Summary,
            opt_deep: effective_deep,
            scanning: false,
            ai_retrying: false,
            single_scanning: None,
            scan_phase: 0,
            scan_status: String::new(),
            scan_started_at: None,
            target_path_label: String::new(),
            signal_scan: signal::ScanDetails::default(),
            live_local: None,
            live_results: Vec::new(),
            live_scanner_ai: HashMap::new(),
            ai_summarizing_targets: HashSet::new(),
            live_finish_order: Vec::new(),
            live_inspect: None,
            live_logs: Vec::new(),
            last_scan_elapsed_secs: 0,
            last_error: None,
            last_failed_target: None,
            last_failed_report_dir: None,
            toast: None,
            batch_dir: None,
            batch_folder_name: None,
            batch_folder_path: None,
            batch_started_at_iso: String::new(),
            batch_allow_upload: true,
            batch_deep: false,
            batch_items: Vec::new(),
            batch_running: false,
            batch_started_at: None,
            batch_active_idx: None,
            batch_status: String::new(),
            scan_control: None,
            current: None,
            view_seq: 0,
            extracting_archive: false,
            prompt: None,
            checking_file: None,
            comparing: false,
            quarantine_items: Vec::new(),
            quarantine_busy: false,
            confirm_action: None,
            notices: Vec::new(),
            attention: None,
            download_watcher: None,
            download_turn: Arc::default(),
            av_filter: String::new(),
            chat_input: String::new(),
            chat_waiting: false,
            chat_history: Vec::new(),
            chat_last_error: None,
            chat_failed_question: None,
            chat_pending_question: None,
            chat_status: String::new(),
            chat_task: None,
            chat_last_engine: None,
            show_keys: [false; 12],
            show_ai_keys: vec![false; profile_count],
            ai_model_states: vec![AiModelFetchState::default(); profile_count],
            ai_test_states: vec![ApiTestUiState::default(); profile_count],
            scanner_test_states: std::array::from_fn(|_| ApiTestUiState::default()),
            ai_mission_target: AiMissionTarget::AutoFailover,
            backup_modal: None,
            backup_pass: String::new(),
            backup_pass_confirm: String::new(),
            backup_show_pass: false,
            backup_error: None,
            history_items: Vec::new(),
            history_seq: 0,
            history_loading: false,
            history_confirm_delete: None,
            history_filter: HistoryFilter::All,
            history_search: String::new(),
            startup_frames: 0,
            pending_startup_maximize,
            cfg_dirty: None,
            saved_cfg: None,
            tx,
            rx,
        };
        app.refresh_history();
        app.refresh_quarantine();
        app
    }

    /// Show another scan. Everything tied to the previous one (chat, pending AI replies, live log)
    /// is reset so nothing leaks between files.
    fn set_current_view(&mut self, scan: Option<Arc<CompletedScan>>) {
        self.reset_view_state();
        self.live_logs.clear();
        self.last_scan_elapsed_secs = 0;
        self.signal_scan = signal::ScanDetails::default();
        self.current = scan;
    }

    fn reset_view_state(&mut self) {
        self.view_seq += 1;
        self.ai_summarizing_targets.clear();
        self.chat_history.clear();
        self.chat_last_error = None;
        self.stop_chat_request();
        self.chat_failed_question = None;
        self.chat_last_engine = None;
    }

    /// Save settings now. Options given on the command line apply to this run only, so the stored
    /// scanner selection and AI setup are kept.
    fn write_config(&mut self) -> anyhow::Result<()> {
        self.cfg_dirty = None;
        match &self.saved_cfg {
            None => save_config(&self.paths.config_path, &self.cfg),
            Some(saved) => {
                let mut cfg = self.cfg.clone();
                cfg.ai = saved.ai.clone();
                for p in ScannerProvider::ALL {
                    cfg.scanners.get_mut(p).enabled = saved.scanners.get(p).enabled;
                }
                save_config(&self.paths.config_path, &cfg)
            }
        }
    }

    /// An explicit SAVE or import stores exactly what is on screen.
    fn write_config_explicitly(&mut self) -> anyhow::Result<()> {
        self.saved_cfg = None;
        self.write_config()
    }

    fn flush_config(&mut self, ctx: &egui::Context) {
        const QUIET: Duration = Duration::from_millis(500);
        let Some(changed_at) = self.cfg_dirty else {
            return;
        };
        if changed_at.elapsed() < QUIET || ctx.input(|i| i.pointer.any_down()) {
            ctx.request_repaint_after(QUIET);
            return;
        }
        if let Err(e) = self.write_config() {
            self.set_toast(format!("Settings could not be saved: {e:#}"), tone::danger());
        }
    }

    fn sync_ai_ui_vecs(&mut self) {
        self.cfg.ai.ensure_profiles();
        let n = self.cfg.ai.profiles.len();
        self.show_ai_keys.resize(n, false);
        self.ai_model_states.resize_with(n, AiModelFetchState::default);
        self.ai_test_states.resize_with(n, ApiTestUiState::default);
        for (i, p) in self.cfg.ai.profiles.iter().enumerate() {
            if self.ai_model_states[i].models.is_empty() && !self.ai_model_states[i].loading {
                if p.free_only && !p.cached_free_models.is_empty() {
                    self.ai_model_states[i].models = p.cached_free_models.clone();
                    self.ai_model_states[i].loaded_mode = Some(ModelListMode::FreeOnly);
                } else if !p.free_only && !p.cached_available_models.is_empty() {
                    self.ai_model_states[i].models = p.cached_available_models.clone();
                    self.ai_model_states[i].loaded_mode = Some(ModelListMode::AvailableOnly);
                }
            }
        }
        if let AiMissionTarget::Specific(idx) = self.ai_mission_target {
            if idx >= n {
                self.ai_mission_target = AiMissionTarget::AutoFailover;
            }
        }
    }

    /// Build an `AppConfig` scoped to the currently chosen AI mission target
    /// (`AutoFailover` across all enabled profiles, or a single specific AI API profile).
    pub(super) fn cfg_for_ai_mission(&self) -> AppConfig {
        let mut cfg = self.cfg.clone();
        cfg.ai.ensure_profiles();
        if let AiMissionTarget::Specific(idx) = self.ai_mission_target {
            if let Some(mut chosen) = cfg.ai.profiles.get(idx).cloned() {
                chosen.enabled = true;
                cfg.ai.profiles = vec![chosen];
                cfg.ai.sync_legacy_from_profiles();
            }
        }
        cfg
    }

    pub(super) fn ai_mission_label(&self) -> String {
        match self.ai_mission_target {
            AiMissionTarget::AutoFailover => {
                let chain = self.cfg.ai.active_chain();
                let n = chain.len();
                let all_free = !chain.is_empty() && chain.iter().all(|p| p.free_only);
                if n > 1 {
                    if all_free {
                        format!("Auto Failover ({n} FREE)")
                    } else {
                        format!("Auto Failover ({n} APIs)")
                    }
                } else {
                    let p = self.cfg.ai.primary_profile();
                    let free_tag = if p.free_only { " [FREE]" } else { "" };
                    format!("Auto: {}{free_tag}", p.display_label(0))
                }
            }
            AiMissionTarget::Specific(idx) => {
                if let Some(p) = self.cfg.ai.profiles.get(idx) {
                    let m = if p.model.trim().is_empty() {
                        "auto fallback"
                    } else {
                        p.model.trim()
                    };
                    let free_tag = if p.free_only { " [FREE]" } else { "" };
                    format!("#{} {}{free_tag} ({m})", idx + 1, p.display_label(idx))
                } else {
                    "Auto Failover".into()
                }
            }
        }
    }

    /// Reusable dropdown letting the user choose WHICH AI API runs the next AI mission
    /// (Auto Failover across all enabled APIs, or any individual configured AI API).
    pub(super) fn ui_ai_mission_picker(&mut self, ui: &mut egui::Ui, id_salt: &str, width: f32) {
        self.sync_ai_ui_vecs();
        let selected = self.ai_mission_label();
        let enabled_cnt = self.cfg.ai.active_chain().len();
        let auto_lbl = if enabled_cnt > 1 {
            format!("⚡ Auto Failover (All {enabled_cnt} Enabled APIs)")
        } else {
            "⚡ Auto Failover (Default Chain)".into()
        };
        let profiles_snap: Vec<(usize, String, String, bool, bool)> = self
            .cfg
            .ai
            .profiles
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let lbl = p.display_label(i);
                let mdl = if p.model.trim().is_empty() {
                    "auto fallback".to_string()
                } else {
                    p.model.trim().to_string()
                };
                (i, lbl, mdl, p.has_credentials_or_local(), p.free_only)
            })
            .collect();

        egui::ComboBox::from_id_salt(id_salt)
            .width(width)
            .selected_text(RichText::new(selected).font(FontId::monospace(10.5)))
            .show_ui(ui, |ui| {
                ui.selectable_value(
                    &mut self.ai_mission_target,
                    AiMissionTarget::AutoFailover,
                    auto_lbl,
                );
                ui.separator();
                for (i, lbl, mdl, ready, free_only) in profiles_snap {
                    let free_tag = if free_only { " [FREE ONLY]" } else { "" };
                    let key_tag = if ready { "" } else { " [no key]" };
                    let text = format!("#{} {}{} — {}{}", i + 1, lbl, free_tag, mdl, key_tag);
                    ui.selectable_value(
                        &mut self.ai_mission_target,
                        AiMissionTarget::Specific(i),
                        text,
                    );
                }
            })
            .response
            .on_hover_text(
                "Choose which AI API to use for this AI mission.\n\
                 • Auto Failover: tries all enabled AI APIs in priority order.\n\
                 • Specific API (#1, #2, …): runs ONLY that chosen AI API for this task.",
            );
    }

    fn set_toast(&mut self, msg: impl Into<String>, color: Color32) {
        self.toast = Some((msg.into(), color, Instant::now()));
    }
}

// ── Reusable Cyber HUD Helpers ────────────────────────────────────────────────

/// Most recent records shown in History.
const MAX_HISTORY_ENTRIES: usize = 500;

