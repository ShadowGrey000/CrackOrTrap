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
    allocate_batch_dir, allocate_report_dir, generate_external_ai_bundle, generate_markdown_report,
    local_yara_status, save_batch_audit, save_reports_with_status, scanner_status,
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

mod markdown;
mod signal;
mod styles;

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

fn resolve_single_scan_timeout(choice: SingleScanLimitChoice, custom_secs: u64) -> SingleScanTimeout {
    match choice {
        SingleScanLimitChoice::Unlimited => SingleScanTimeout::Unlimited,
        SingleScanLimitChoice::Custom => SingleScanTimeout::Seconds(custom_secs.max(10)),
        other => SingleScanTimeout::Seconds(other.minutes().unwrap_or(5) * 60),
    }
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

fn minimal_local_report(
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
    }
}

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

async fn scan_local(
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
    ArchiveExtracted(Result<PathBuf, String>),
}

pub struct CyberScannerApp {
    rt: Arc<tokio::runtime::Runtime>,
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
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime"),
        );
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
        app
    }

    /// Re-read the reports folder in the background; large histories must not freeze the window.
    fn refresh_history(&mut self) {
        self.history_seq += 1;
        self.history_loading = true;
        let seq = self.history_seq;
        let previous = self.history_items.clone();
        let reports_dir = self.paths.reports_dir.clone();
        let tx = self.tx.clone();
        self.rt.spawn_blocking(move || {
            let _ = tx.send(GuiEvent::HistoryLoaded(
                seq,
                load_scan_history(&reports_dir, &previous),
            ));
        });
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

    /// Write the shown scan back into its report folder.
    fn save_current_report(&mut self) {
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

    /// Keep the folder-audit row of a re-scanned file in step with its new result.
    fn sync_batch_item(&mut self, scan: &Arc<CompletedScan>) {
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

    fn fetch_models_for_profile(&mut self, idx: usize, mode: ModelListMode) {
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

    fn test_ai_profile(&mut self, idx: usize) {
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

    fn test_all_ai_profiles(&mut self) {
        self.sync_ai_ui_vecs();
        for idx in 0..self.cfg.ai.profiles.len() {
            if self.cfg.ai.profiles[idx].enabled {
                self.test_ai_profile(idx);
            }
        }
    }

    fn test_scanner_profile(&mut self, idx: usize, provider: ScannerProvider) {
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

    fn test_all_enabled_scanners(&mut self) {
        for (idx, provider) in ScannerProvider::ALL.into_iter().enumerate() {
            if self.cfg.scanners.get(provider).enabled {
                self.test_scanner_profile(idx, provider);
            }
        }
    }

    fn set_toast(&mut self, msg: impl Into<String>, color: Color32) {
        self.toast = Some((msg.into(), color, Instant::now()));
    }

    fn begin_scan_control(&mut self) -> ScanControl {
        let control = ScanControl::new();
        self.scan_control = Some(control.clone());
        control
    }

    /// Scan whatever was dropped or passed on the command line: one file, one folder, or a mix.
    fn start_targets(&mut self, targets: Vec<PathBuf>, force_rescan: bool) {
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
        self.start_or_resume_scan(filepath, force_rescan, None);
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

    fn start_or_resume_scan(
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

    /// Abandon a question that is still waiting for its answer and return it.
    fn stop_chat_request(&mut self) -> Option<String> {
        if let Some(task) = self.chat_task.take() {
            task.abort();
        }
        self.chat_waiting = false;
        self.chat_status.clear();
        self.chat_pending_question.take()
    }

    fn send_chat_question(&mut self, question: String) {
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

    fn push_log(&mut self, msg: String) {
        let ts = Local::now().format("%H:%M:%S");
        self.live_logs.push(format!("[{ts}] {msg}"));
        if self.live_logs.len() > 100 {
            self.live_logs.remove(0);
        }
    }

    /// While an audit runs, its status line names the files being scanned right now.
    fn refresh_running_batch_status(&mut self) {
        let running: Vec<&str> = self
            .batch_items
            .iter()
            .filter(|i| matches!(i.status, BatchItemStatus::Scanning(_)))
            .map(|i| i.rel_label.as_str())
            .collect();
        if !running.is_empty() {
            self.batch_status = format!("Scanning {}", running.join(", "));
        }
    }

    fn drain_events(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                GuiEvent::Phase(p, msg) => {
                    if p != self.scan_phase || msg != self.scan_status {
                        self.scan_phase = p;
                        self.scan_status = msg.clone();
                        self.push_log(format!("PHASE {p}/3 :: {msg}"));
                    }
                }
                GuiEvent::Log(m) => self.push_log(m),
                GuiEvent::LiveLocalDone(local, enabled, elapsed_ms) => {
                    self.live_local = Some((*local, enabled, elapsed_ms));
                    if enabled && !self.live_finish_order.contains(&ScanTarget::LocalStatic) {
                        self.live_finish_order.push(ScanTarget::LocalStatic);
                    }
                }
                GuiEvent::LiveScannerDone(run) => {
                    let run = *run;
                    let target = ScanTarget::Provider(run.provider);
                    let skipped = run.was_skipped();
                    if let Some(slot) = self.live_results.iter_mut().find(|r| r.provider == run.provider) {
                        *slot = run;
                    } else {
                        self.live_results.push(run);
                    }
                    if !skipped && !self.live_finish_order.contains(&target) {
                        self.live_finish_order.push(target);
                    }
                }
                GuiEvent::LiveScannerAiDone(view, target, summary) => {
                    if view != self.view_seq {
                        continue;
                    }
                    self.ai_summarizing_targets.remove(&target);
                    if self.scanning {
                        // Merged into the report when this scan finishes.
                        self.live_scanner_ai.insert(target, *summary);
                    } else if let Some(cur) = self.current.as_mut() {
                        let one = HashMap::from([(target, *summary)]);
                        merge_live_scanner_summaries(&mut Arc::make_mut(cur).analysis, &one);
                        self.save_current_report();
                    }
                    self.set_toast(format!("AI Summary ready for {}", target.label()), tone::good());
                }
                GuiEvent::ScannerAiFailed(view, target, err) => {
                    if view != self.view_seq {
                        continue;
                    }
                    self.ai_summarizing_targets.remove(&target);
                    self.push_log(format!("AI ERROR ({}) :: {err}", target.label()));
                    self.set_toast(format!("AI Summary failed for {}: {err}", target.label()), tone::warn());
                }
                GuiEvent::ScanDone(mut done) => {
                    if let Some(started) = self.scan_started_at {
                        self.last_scan_elapsed_secs = started.elapsed().as_secs();
                    }
                    let live_summaries = std::mem::take(&mut self.live_scanner_ai);
                    if !live_summaries.is_empty() {
                        merge_live_scanner_summaries(&mut Arc::make_mut(&mut done).analysis, &live_summaries);
                    }
                    self.scanning = false;
                    self.ai_retrying = false;
                    self.scan_control = None;
                    self.scan_phase = 3;
                    self.live_local = None;
                    self.live_results.clear();
                    self.live_scanner_ai.clear();
                    self.live_finish_order.clear();
                    self.live_inspect = None;
                    self.last_error = None;
                    self.last_failed_target = None;
                    self.last_failed_report_dir = None;
                    self.sync_batch_item(&done);
                    self.current = Some(done);
                    if !live_summaries.is_empty() {
                        self.save_current_report();
                    }
                    self.result_tab = ResultTab::Summary;
                    self.refresh_history();
                    self.set_toast("Scan complete — summary ready", tone::good());
                }
                GuiEvent::ScanPartialSaved(partial, banner_err) => {
                    if let Some(started) = self.scan_started_at {
                        self.last_scan_elapsed_secs = started.elapsed().as_secs();
                    }
                    let status = partial.scan_status;
                    self.scanning = false;
                    self.ai_retrying = false;
                    self.scan_control = None;
                    self.live_local = None;
                    self.live_results.clear();
                    self.live_finish_order.clear();
                    self.live_scanner_ai.clear();
                    self.ai_summarizing_targets.clear();
                    self.live_inspect = None;
                    self.last_failed_target = partial.filepath.clone();
                    self.last_failed_report_dir = Some(partial.report_dir.clone());
                    self.last_error = banner_err.clone();
                    self.sync_batch_item(&partial);
                    let stopped_msg = partial
                        .resume_state
                        .as_ref()
                        .and_then(|r| r.failure_reason.clone())
                        .unwrap_or_else(|| "Scan stopped — partial results were saved.".into());
                    self.current = Some(partial);
                    self.result_tab = if status == ScanRecordStatus::Cancelled {
                        ResultTab::ScanStatus
                    } else {
                        ResultTab::Summary
                    };
                    self.refresh_history();
                    if let Some(ref err) = banner_err {
                        self.push_log(format!("ERROR :: {err}"));
                        self.set_toast(
                            "SCAN SAVED WITH ERROR — VIEW RESULTS OR CLICK RETRY",
                            tone::danger(),
                        );
                    } else {
                        self.set_toast(stopped_msg, tone::warn());
                    }
                }
                GuiEvent::ScanFailed(err, target_fp, report_dir) => {
                    self.scanning = false;
                    self.ai_retrying = false;
                    self.scan_control = None;
                    self.live_local = None;
                    self.live_results.clear();
                    self.live_finish_order.clear();
                    self.live_scanner_ai.clear();
                    self.ai_summarizing_targets.clear();
                    self.live_inspect = None;
                    self.last_error = Some(err.clone());
                    self.last_failed_target = target_fp;
                    self.last_failed_report_dir = report_dir;
                    self.refresh_history();
                    self.push_log(format!("ERROR :: {err}"));
                    self.set_toast("SCAN FAILED — CLICK RETRY OR CHECK API CONFIG", tone::danger());
                }
                GuiEvent::ScanStopped(message) => {
                    self.scanning = false;
                    self.ai_retrying = false;
                    self.single_scanning = None;
                    self.scan_control = None;
                    self.live_local = None;
                    self.live_results.clear();
                    self.live_finish_order.clear();
                    self.live_scanner_ai.clear();
                    self.ai_summarizing_targets.clear();
                    self.live_inspect = None;
                    self.set_toast(message, tone::warn());
                }
                GuiEvent::AiRetryDone(updated) => {
                    self.ai_retrying = false;
                    self.scan_control = None;
                    self.last_error = None;
                    self.sync_batch_item(&updated);
                    self.current = Some(updated);
                    self.refresh_history();
                    self.result_tab = ResultTab::Summary;
                    self.set_toast("AI analysis complete — Summary updated!", tone::good());
                }
                GuiEvent::AiRetryFailed(err) => {
                    self.ai_retrying = false;
                    self.scan_control = None;
                    self.last_error = Some(err.clone());
                    if let Some(cur) = self.current.as_mut().filter(|c| !c.scan_status.is_complete()) {
                        let cur = Arc::make_mut(cur);
                        cur.scan_status = ScanRecordStatus::AiFailed;
                        if let Some(ref mut rs) = cur.resume_state {
                            rs.failure_reason = Some(err);
                        }
                    }
                    self.refresh_history();
                    self.set_toast("AI retry failed — check the error or add a backup AI API", tone::danger());
                }
                GuiEvent::AiModelsLoaded(idx, mode, res) => {
                    self.sync_ai_ui_vecs();
                    if let Some(st) = self.ai_model_states.get_mut(idx) {
                        st.loading = false;
                        match res {
                            Ok(models) => {
                                let count = models.len();
                                st.models = models.clone();
                                st.loaded_mode = Some(mode);
                                st.error = None;
                                if let Some(prof) = self.cfg.ai.profiles.get_mut(idx) {
                                    match mode {
                                        ModelListMode::FreeOnly => {
                                            prof.cached_free_models = models;
                                            if prof.free_only
                                                && !prof.model.trim().is_empty()
                                                && !is_model_allowed_in_free_mode(prof, &prof.model)
                                            {
                                                prof.model.clear();
                                            }
                                        }
                                        ModelListMode::AvailableOnly => {
                                            prof.cached_available_models = models;
                                        }
                                    }
                                    self.cfg.ai.sync_legacy_from_profiles();
                                    self.cfg_dirty = Some(Instant::now());
                                }
                                let mode_lbl = match mode {
                                    ModelListMode::AvailableOnly => "available",
                                    ModelListMode::FreeOnly => "free ($0)",
                                };
                                self.set_toast(
                                    format!(
                                        "Loaded {count} {mode_lbl} models for AI API #{}",
                                        idx + 1
                                    ),
                                    tone::good(),
                                );
                            }
                            Err(e) => {
                                st.error = Some(e.clone());
                                self.set_toast(format!("Failed loading models: {e}"), tone::danger());
                            }
                        }
                    }
                }
                GuiEvent::AiApiTested(idx, res) => {
                    self.sync_ai_ui_vecs();
                    let label = self
                        .cfg
                        .ai
                        .profiles
                        .get(idx)
                        .map(|p| p.display_label(idx))
                        .unwrap_or_else(|| format!("AI API #{}", idx + 1));
                    if let Some(st) = self.ai_test_states.get_mut(idx) {
                        st.testing = false;
                        st.ok = Some(res.ok);
                        st.elapsed_ms = res.elapsed_ms;
                        st.message = res.message.clone();
                    }
                    if res.ok {
                        self.set_toast(
                            format!("✔ {label} OK ({}ms) — {}", res.elapsed_ms, res.model_tested),
                            tone::good(),
                        );
                    } else {
                        self.set_toast(format!("✖ {label} test failed: {}", res.message), tone::danger());
                    }
                }
                GuiEvent::ScannerApiTested(idx, res) => {
                    if let Some(st) = self.scanner_test_states.get_mut(idx) {
                        st.testing = false;
                        st.ok = Some(res.ok);
                        st.elapsed_ms = res.elapsed_ms;
                        st.message = res.message.clone();
                    }
                    let label = ScannerProvider::ALL
                        .get(idx)
                        .map(|p| p.short_label())
                        .unwrap_or("Scanner");
                    if res.ok {
                        self.set_toast(
                            format!("✔ {label} OK ({}ms) — {}", res.elapsed_ms, res.message),
                            tone::good(),
                        );
                    } else {
                        self.set_toast(format!("✖ {label} test failed: {}", res.message), tone::danger());
                    }
                }
                GuiEvent::SingleStatus(msg) => {
                    if let Some((idx, _, started_at)) = self.single_scanning {
                        self.single_scanning = Some((idx, msg, started_at));
                    }
                }
                GuiEvent::SingleScanDone(label, updated, ai_error) => {
                    self.single_scanning = None;
                    self.scan_control = None;
                    self.sync_batch_item(&updated);
                    self.current = Some(updated);
                    self.refresh_history();
                    match ai_error {
                        None => self.set_toast(format!("{label} scan complete & Summary updated!"), tone::good()),
                        Some(e) => self.set_toast(
                            format!("{label} scan saved, but the AI summary was not refreshed: {e}"),
                            tone::warn(),
                        ),
                    }
                }
                GuiEvent::SingleScanFailed(err) => {
                    self.single_scanning = None;
                    self.scan_control = None;
                    self.set_toast(format!("Single scanner error: {err}"), tone::danger());
                }
                GuiEvent::BatchItemStarted(idx) => {
                    if let Some(item) = self.batch_items.get_mut(idx) {
                        item.status = BatchItemStatus::Scanning(String::new());
                    }
                    self.refresh_running_batch_status();
                }
                GuiEvent::BatchItemProgress(idx, msg) => {
                    if let Some(BatchItemStatus::Scanning(progress)) =
                        self.batch_items.get_mut(idx).map(|item| &mut item.status)
                    {
                        *progress = msg;
                    }
                }
                GuiEvent::BatchItemDone(idx, done) => {
                    if let Some(item) = self.batch_items.get_mut(idx) {
                        item.status = BatchItemStatus::Done(done.clone());
                    }
                    self.refresh_running_batch_status();
                    if self.current.is_none() || self.batch_active_idx == Some(idx) {
                        self.set_current_view(Some(done));
                        self.batch_active_idx = Some(idx);
                        self.result_tab = ResultTab::Summary;
                    }
                    self.persist_current_batch_audit();
                    self.refresh_history();
                }
                GuiEvent::BatchItemAiFailed(idx, partial, err) => {
                    if let Some(item) = self.batch_items.get_mut(idx) {
                        item.status = BatchItemStatus::AiFailed(partial.clone(), err);
                    }
                    self.refresh_running_batch_status();
                    if self.current.is_none() || self.batch_active_idx == Some(idx) {
                        self.set_current_view(Some(partial));
                        self.batch_active_idx = Some(idx);
                    }
                    self.persist_current_batch_audit();
                    self.refresh_history();
                }
                GuiEvent::BatchItemFailed(idx, err, report_dir) => {
                    if let Some(item) = self.batch_items.get_mut(idx) {
                        item.status = BatchItemStatus::Failed(err, report_dir);
                    }
                    self.refresh_running_batch_status();
                    self.persist_current_batch_audit();
                    self.refresh_history();
                }
                GuiEvent::BatchItemSkipped(idx) => {
                    if let Some(item) = self.batch_items.get_mut(idx) {
                        item.status = BatchItemStatus::Skipped;
                    }
                    self.refresh_running_batch_status();
                    self.persist_current_batch_audit();
                }
                GuiEvent::BatchAllDone => {
                    self.batch_running = false;
                    let cancelled = self.scan_control.take().is_some_and(|control| {
                        control.state() == ScanState::Cancelled
                    });
                    if cancelled {
                        for item in &mut self.batch_items {
                            if matches!(item.status, BatchItemStatus::Queued | BatchItemStatus::Scanning(_)) {
                                item.status = BatchItemStatus::Cancelled;
                            }
                        }
                    }
                    let done_n = self
                        .batch_items
                        .iter()
                        .filter(|i| matches!(i.status, BatchItemStatus::Done(_)))
                        .count();
                    let failed_n = self
                        .batch_items
                        .iter()
                        .filter(|i| matches!(i.status, BatchItemStatus::Failed(_, _) | BatchItemStatus::AiFailed(_, _)))
                        .count();
                    let outcome = if cancelled {
                        "cancelled — click Resume Audit to continue"
                    } else if failed_n > 0 {
                        "finished with errors — click Retry Failed"
                    } else {
                        "complete"
                    };
                    self.batch_status = format!(
                        "Folder audit {outcome} ({done_n}/{} done{})",
                        self.batch_items.len(),
                        if failed_n > 0 { format!(", {failed_n} failed") } else { String::new() }
                    );
                    self.persist_current_batch_audit();
                    self.refresh_history();
                    self.set_toast(
                        self.batch_status.clone(),
                        if cancelled || failed_n > 0 { tone::warn() } else { tone::good() },
                    );
                }
                GuiEvent::ChatProgress { view, status } => {
                    if view == self.view_seq && self.chat_waiting {
                        self.chat_status = status;
                    }
                }
                GuiEvent::ChatReply { view, question, answer, engine } => {
                    if view != self.view_seq {
                        continue;
                    }
                    self.chat_waiting = false;
                    self.chat_last_error = None;
                    self.chat_failed_question = None;
                    self.chat_pending_question = None;
                    self.chat_last_engine = Some(engine);
                    self.chat_history.push((question, answer));
                }
                GuiEvent::ChatFailed { view, question, error } => {
                    if view != self.view_seq {
                        continue;
                    }
                    self.chat_waiting = false;
                    self.set_toast(format!("AI Chat error: {error}"), tone::danger());
                    self.chat_last_error = Some(error);
                    self.chat_pending_question = None;
                    self.chat_failed_question = Some(question);
                }
                GuiEvent::HistoryLoaded(seq, items) => {
                    if seq == self.history_seq {
                        self.history_items = items;
                        self.history_loading = false;
                    }
                }
                GuiEvent::ArchiveExtracted(result) => {
                    self.extracting_archive = false;
                    match result {
                        Ok(out_dir) => self.audit_extracted_folder(out_dir),
                        Err(e) => self.set_toast(format!("Archive extract failed: {e}"), tone::warn()),
                    }
                }
            }
        }
    }

    /// True when the scanner can run right now: offline, no key needed, or a usable key is stored.
    fn scanner_is_ready(&self, provider: ScannerProvider) -> bool {
        provider.is_local_only()
            || !provider.requires_api_key()
            || !self.cfg.scanners.get(provider).api_key.trim().is_empty()
            || (matches!(provider, ScannerProvider::Malwarebazaar | ScannerProvider::Threatfox)
                && !shared_abusech_key(&self.cfg).is_empty())
    }

    fn apply_scan_preset(&mut self, preset: &str) {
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

    fn extract_and_audit_archive(&mut self, archive_path: PathBuf) {
        if self.scan_control.is_some() || self.extracting_archive {
            self.set_toast("Wait for the current scan to finish before extracting.", tone::warn());
            return;
        }
        self.extracting_archive = true;
        self.set_toast("Extracting archive (nothing inside is executed)...", tone::info());
        let reports_dir = self.paths.reports_dir.clone();
        let tx = self.tx.clone();
        self.rt.spawn_blocking(move || {
            let result = extract_archive_for_audit(&archive_path, &reports_dir);
            let _ = tx.send(GuiEvent::ArchiveExtracted(result.map_err(|e| format!("{e:#}"))));
        });
    }

    fn audit_extracted_folder(&mut self, out_dir: PathBuf) {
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
            files = collect_all_extracted_files(&out_dir, 10);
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

    fn persist_current_batch_audit(&self) {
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

    fn start_folder_scan(&mut self, folder: PathBuf) {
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
    fn start_multi_scan(&mut self, paths: Vec<PathBuf>) {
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

    fn start_batch(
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

    fn resume_folder_audit(&mut self) {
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

    fn retry_failed_batch_items(&mut self) {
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

    fn retry_single_batch_item(&mut self, idx: usize) {
        if idx < self.batch_items.len() {
            self.run_batch_indices(vec![idx]);
        }
    }

    fn run_batch_indices(&mut self, indices: Vec<usize>) {
        if self.scan_control.is_some() {
            self.set_toast("A scan or folder audit is already running...", tone::warn());
            return;
        }
        if indices.is_empty() {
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

    fn load_file_report_from_dir(dir: &Path) -> Option<CompletedScan> {
        let json_path = dir.join("vt_full_report.json");
        let html_path = dir.join("report.html");
        let raw = fs::read_to_string(&json_path).ok()?;
        let v: Value = serde_json::from_str(&raw).ok()?;

        let local = v
            .get("local_static")
            .and_then(|x| serde_json::from_value::<LocalStaticReport>(x.clone()).ok())?;
        let bundle = v
            .get("multi_scanner")
            .and_then(|x| serde_json::from_value::<MultiScanBundle>(x.clone()).ok())
            .or_else(|| {
                let single = v.get("cloud_scanner").and_then(|x| {
                    serde_json::from_value::<crate::scanner::ScanIntelligence>(x.clone()).ok()
                })?;
                Some(MultiScanBundle {
                    sha256: single.sha256.clone(),
                    results: vec![ScannerRunResult {
                        provider: ScannerProvider::Virustotal,
                        provider_name: single.provider.clone(),
                        short_label: single.provider.clone(),
                        intel: Some(single),
                        error: None,
                        elapsed_ms: 0,
                    }],
                })
            })?;

        let mut scan_status: ScanRecordStatus = v
            .get("scan_status")
            .and_then(|x| serde_json::from_value(x.clone()).ok())
            .unwrap_or(ScanRecordStatus::Completed);
        if scan_status == ScanRecordStatus::InProgress {
            scan_status = ScanRecordStatus::Incomplete;
        }
        let resume_state: Option<ScanResumeState> = v
            .get("resume_state")
            .and_then(|x| serde_json::from_value(x.clone()).ok());

        let analysis = v
            .get("ai_analysis")
            .and_then(|x| serde_json::from_value::<ThreatAnalysisResult>(x.clone()).ok())
            .unwrap_or_else(|| {
                let reason = resume_state
                    .as_ref()
                    .and_then(|r| r.failure_reason.as_deref())
                    .unwrap_or("Saved without completed AI analysis.");
                build_incomplete_analysis(&local, &bundle, "incomplete", reason)
            });

        let ai_provider = v
            .get("ai_provider")
            .and_then(|x| x.as_str())
            .unwrap_or("gemini")
            .to_string();
        let model_used = v
            .get("ai_model")
            .and_then(|x| x.as_str())
            .unwrap_or("unknown")
            .to_string();
        let compact_telemetry = build_compact_telemetry(&local, &bundle);
        let fp = resume_state
            .as_ref()
            .map(|r| PathBuf::from(&r.filepath))
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| PathBuf::from(&local.file_path));
        let local_enabled = resume_state
            .as_ref()
            .map(|r| r.planned_local_enabled)
            .unwrap_or_else(|| local.yarax.available || local.pe_analysis.is_some());

        Some(CompletedScan {
            filepath: if fp.is_file() { Some(fp) } else { None },
            local,
            local_enabled,
            local_elapsed_ms: 0,
            bundle,
            analysis,
            ai_provider,
            model_used,
            compact_telemetry,
            report_dir: dir.to_path_buf(),
            html_path,
            scan_status,
            resume_state,
        })
    }

    fn load_history_file_into_hud(&mut self, dir: &Path, html_path: &Path, label: &str) -> Option<Arc<CompletedScan>> {
        if self.scan_control.is_some() && !self.batch_running {
            self.set_toast("Finish or cancel the current scan before opening a saved result", tone::warn());
            return None;
        }
        match Self::load_file_report_from_dir(dir) {
            Some(scan) => {
                let scan = Arc::new(scan);
                let status = scan.scan_status;
                self.last_error = if status.is_failed() {
                    scan.resume_state
                        .as_ref()
                        .and_then(|rs| rs.failure_reason.clone())
                } else {
                    None
                };
                self.last_failed_target = scan.filepath.clone();
                self.last_failed_report_dir = Some(scan.report_dir.clone());
                self.set_current_view(Some(scan.clone()));
                self.batch_active_idx = self.batch_items.iter().position(|item| {
                    matches!(
                        &item.status,
                        BatchItemStatus::Done(s) | BatchItemStatus::AiFailed(s, _)
                            if s.report_dir == scan.report_dir
                    )
                });
                self.page = SidebarPage::Dashboard;
                self.result_tab = if status.can_resume() {
                    ResultTab::ScanStatus
                } else {
                    ResultTab::Summary
                };
                self.set_toast(format!("Loaded {label} ({})", status.badge_label()), tone::info());
                Some(scan)
            }
            None => {
                if html_path.is_file() {
                    self.set_toast("Opening legacy HTML report", tone::warn());
                    let _ = open::that(html_path);
                } else {
                    self.set_toast("Failed to read report JSON", tone::danger());
                }
                None
            }
        }
    }

    fn load_folder_audit_from_history(
        &mut self,
        dir: &Path,
        audit: &SavedBatchAudit,
        auto_action: Option<&str>,
    ) {
        if self.scan_control.is_some() {
            self.set_toast("Finish or cancel the active scan before opening a folder audit", tone::warn());
            return;
        }
        self.batch_dir = Some(dir.to_path_buf());
        self.batch_folder_name = Some(audit.folder_name.clone());
        self.batch_folder_path = (!audit.folder_path.is_empty()).then(|| PathBuf::from(&audit.folder_path));
        self.batch_started_at_iso = audit.started_at.clone();
        self.batch_allow_upload = audit.allow_upload;
        self.batch_deep = audit.deep_vt;
        self.batch_running = false;
        self.batch_active_idx = None;
        self.last_error = None;

        let mut loaded_items = Vec::with_capacity(audit.items.len());
        let mut first_viewable: Option<(usize, Arc<CompletedScan>)> = None;

        for (idx, si) in audit.items.iter().enumerate() {
            let resolve_report_dir = |rd: &str| -> PathBuf {
                let p = PathBuf::from(rd);
                if p.is_dir() {
                    p
                } else {
                    self.paths.reports_dir.join(rd)
                }
            };
            let status = match si.status {
                BatchItemPersistedStatus::Done => {
                    if let Some(ref rd) = si.report_dir {
                        let rdir = resolve_report_dir(rd);
                        if let Some(comp) = Self::load_file_report_from_dir(&rdir).map(Arc::new) {
                            if first_viewable.is_none() {
                                first_viewable = Some((idx, comp.clone()));
                            }
                            BatchItemStatus::Done(comp)
                        } else {
                            BatchItemStatus::Failed("Saved report folder no longer exists".into(), None)
                        }
                    } else {
                        BatchItemStatus::Failed("Missing report link".into(), None)
                    }
                }
                BatchItemPersistedStatus::AiFailed => {
                    let err = si.error.clone().unwrap_or_else(|| "AI analysis failed".into());
                    if let Some(ref rd) = si.report_dir {
                        let rdir = resolve_report_dir(rd);
                        if let Some(comp) = Self::load_file_report_from_dir(&rdir).map(Arc::new) {
                            if first_viewable.is_none() {
                                first_viewable = Some((idx, comp.clone()));
                            }
                            BatchItemStatus::AiFailed(comp, err)
                        } else {
                            BatchItemStatus::Failed(err, Some(rdir))
                        }
                    } else {
                        BatchItemStatus::Failed(err, None)
                    }
                }
                BatchItemPersistedStatus::Failed => {
                    let err = si.error.clone().unwrap_or_else(|| "Scan failed".into());
                    let rdir = si.report_dir.as_deref().map(resolve_report_dir);
                    BatchItemStatus::Failed(err, rdir)
                }
                BatchItemPersistedStatus::Skipped => BatchItemStatus::Skipped,
                BatchItemPersistedStatus::Cancelled
                | BatchItemPersistedStatus::Queued
                | BatchItemPersistedStatus::Scanning => BatchItemStatus::Cancelled,
            };
            loaded_items.push(BatchItem {
                path: PathBuf::from(&si.path),
                rel_label: si.rel_label.clone(),
                status,
            });
        }

        self.batch_items = loaded_items;
        if let Some((i, comp)) = first_viewable {
            self.set_current_view(Some(comp));
            self.batch_active_idx = Some(i);
            self.result_tab = ResultTab::Summary;
        } else {
            self.set_current_view(None);
        }
        self.batch_status = format!(
            "Loaded folder audit '{}' ({})",
            audit.folder_name,
            audit.status.badge_label()
        );
        self.page = SidebarPage::Dashboard;

        match auto_action {
            Some("resume") => self.resume_folder_audit(),
            Some("retry_failed") => self.retry_failed_batch_items(),
            _ => self.set_toast(self.batch_status.clone(), tone::info()),
        }
    }
}

impl eframe::App for CyberScannerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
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
            || !self.ai_summarizing_targets.is_empty()
            || self.ai_model_states.iter().any(|s| s.loading)
            || self.ai_test_states.iter().any(|s| s.testing)
            || self.scanner_test_states.iter().any(|s| s.testing)
        {
            ctx.request_repaint_after(Duration::from_millis(50));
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
    }
}

impl CyberScannerApp {
    fn pick_files_to_scan(&mut self) {
        if let Some(files) = rfd::FileDialog::new()
            .set_title("Choose one or more files to scan")
            .pick_files()
        {
            self.start_targets(files, false);
        }
    }

    fn pick_folder_to_audit(&mut self) {
        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
            self.start_folder_scan(dir);
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        use egui::{Key, Modifiers};
        if self.backup_modal.is_some() {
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

    /// Two-click delete button. Returns true once the user confirmed.
    fn history_delete_button(&mut self, ui: &mut egui::Ui, dir: &Path, hover: &str) -> bool {
        let armed = self.history_confirm_delete.as_deref() == Some(dir);
        let label = if armed { "CONFIRM DELETE" } else { "DELETE" };
        let color = if armed { tone::danger() } else { tone::muted() };
        let clicked = ui
            .add_enabled(
                self.scan_control.is_none(),
                egui::Button::new(RichText::new(label).color(color)),
            )
            .on_hover_text(hover)
            .clicked();
        if clicked {
            self.history_confirm_delete = (!armed).then(|| dir.to_path_buf());
        }
        clicked && armed
    }

    fn delete_history_entry(&mut self, dir: &Path) {
        // Only ever remove a direct child of the reports folder.
        if dir.parent() != Some(self.paths.reports_dir.as_path()) {
            self.set_toast("This record is outside the reports folder and was not deleted.", tone::danger());
            return;
        }
        match fs::remove_dir_all(dir) {
            Ok(()) => {
                if self.current.as_ref().is_some_and(|c| c.report_dir == dir) {
                    self.set_current_view(None);
                    self.last_error = None;
                }
                if self.batch_dir.as_deref() == Some(dir) {
                    self.batch_dir = None;
                    self.batch_items.clear();
                    self.batch_active_idx = None;
                }
                self.set_toast("Report deleted", tone::good());
            }
            Err(e) => self.set_toast(format!("Could not delete the report: {e}"), tone::danger()),
        }
        self.refresh_history();
    }

    fn ui_dashboard(&mut self, ui: &mut egui::Ui) {
        // The incomplete-scan banner below already shows the reason saved with the scan.
        let shown_in_banner = |scan: &CompletedScan, err: &str| {
            !scan.scan_status.is_complete()
                && scan.resume_state.as_ref().and_then(|r| r.failure_reason.as_deref()) == Some(err)
        };
        let separate_error = self
            .last_error
            .clone()
            .filter(|err| !self.current.as_ref().is_some_and(|c| shown_in_banner(c, err)));
        if let Some(err) = separate_error {
            let can_retry_ai = self
                .current
                .as_ref()
                .is_some_and(|c| c.scan_status == ScanRecordStatus::AiFailed)
                && self.scan_control.is_none();
            let retry_fp = self
                .last_failed_target
                .clone()
                .or_else(|| self.current.as_ref().and_then(|c| c.filepath.clone()))
                .filter(|p| p.is_file());
            let retry_dir = self.last_failed_report_dir.clone();

            let mut do_retry_ai = false;
            let mut do_retry_full = false;
            cyber_card(ui, tone::danger(), |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("✖ SCAN ERROR")
                            .font(FontId::monospace(13.5))
                            .color(tone::danger())
                            .strong(),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("OPEN API & SCANNERS").clicked() {
                            self.page = SidebarPage::ApiConfig;
                        }
                        if ui.button("DISMISS").clicked() {
                            self.last_error = None;
                        }
                        if retry_fp.is_some() {
                            let busy = self.scan_control.is_some();
                            let btn = egui::Button::new(
                                RichText::new("↻ RETRY SCAN")
                                    .font(FontId::monospace(11.0))
                                    .color(if busy { tone::muted() } else { tone::warn() })
                                    .strong(),
                            );
                            if ui.add_enabled(!busy, btn).clicked() {
                                do_retry_full = true;
                            }
                        }
                        if can_retry_ai {
                            let btn = egui::Button::new(
                                RichText::new(if self.ai_retrying {
                                    "⏳ RETRYING AI..."
                                } else {
                                    "↻ RETRY AI ONLY"
                                })
                                .font(FontId::monospace(11.0))
                                .color(tone::ink())
                                .strong(),
                            )
                            .fill(tone::good());
                            if ui
                                .add_enabled(!self.ai_retrying, btn)
                                .on_hover_text(
                                    "Re-run ONLY AI analysis on the preserved scanner telemetry using the selected AI API.",
                                )
                                .clicked()
                            {
                                do_retry_ai = true;
                            }
                            self.ui_ai_mission_picker(ui, "err_banner_ai_picker", 190.0);
                        }
                    });
                });
                ui.add_space(4.0);
                ScrollArea::vertical()
                    .id_salt("scan_error_scroll")
                    .max_height(150.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.label(RichText::new(err).font(FontId::monospace(11.8)));
                    });
            });
            ui.add_space(12.0);
            if do_retry_ai {
                self.retry_ai_analysis();
            } else if do_retry_full {
                if let Some(fp) = retry_fp {
                    self.retry_failed_scan(fp, retry_dir);
                }
            }
        }

        // ── DROP-A-FOLDER MULTI-FILE AUDIT QUEUE TABLE (shown whenever a folder audit is active or completed) ──
        if !self.batch_items.is_empty() {
            self.ui_batch_queue_card(ui);
            ui.add_space(10.0);
        }

        let Some(cur) = self.current.clone() else {
            if !self.batch_items.is_empty() {
                cyber_card(ui, tone::info(), |ui| {
                    ui.label(
                        RichText::new(if self.batch_running {
                            "◆ The first finished file opens here. Click any finished file above to see its report."
                        } else {
                            "◆ Click any scanned file above to see its report."
                        })
                            .font(FontId::monospace(12.0))
                            .color(tone::info()),
                    );
                });
            } else if styles::UiStyle::from_id(&self.cfg.ui.accent_theme) != styles::UiStyle::CyberHud {
                self.ui_signal_start(ui);
            } else {
                self.ui_empty_dropzone(ui);
                self.ui_recent_scans(ui);
            }
            return;
        };

        // ── INCOMPLETE / CANCELLED / FAILED SCAN ACTION BANNER ──
        if !cur.scan_status.is_complete() {
            let busy = self.scan_control.is_some();
            let banner_col = if cur.scan_status.is_failed() {
                tone::danger()
            } else {
                tone::warn()
            };
            let finished_cnt = cur
                .bundle
                .results
                .iter()
                .filter(|r| r.intel.is_some() || r.was_skipped())
                .count()
                + usize::from(
                    cur.resume_state
                        .as_ref()
                        .map(|rs| rs.local_completed)
                        .unwrap_or(cur.local.yarax.available || cur.local.pe_analysis.is_some()),
                );
            let total_cnt = cur.bundle.results.len() + usize::from(cur.local_enabled);
            let mut action: Option<&str> = None;

            cyber_card(ui, banner_col, |ui| {
                ui.horizontal_wrapped(|ui| {
                    neon_badge(ui, cur.scan_status.badge_label(), banner_col);
                    let msg = match cur.scan_status {
                        ScanRecordStatus::Cancelled | ScanRecordStatus::Incomplete | ScanRecordStatus::InProgress => {
                            format!(
                                "Viewing incomplete scan ({finished_cnt}/{total_cnt} scanners finished). Resume it, or open the finished tabs below."
                            )
                        }
                        ScanRecordStatus::AiFailed => {
                            format!(
                                "Scanners finished ({finished_cnt}/{total_cnt}), but the AI summary failed. The scanner tabs below are complete."
                            )
                        }
                        ScanRecordStatus::Failed => {
                            let reason = cur
                                .resume_state
                                .as_ref()
                                .and_then(|r| r.failure_reason.as_deref())
                                .unwrap_or("Scan failed.");
                            format!("Scan failed: {reason}")
                        }
                        ScanRecordStatus::Completed => String::new(),
                    };
                    ui.label(RichText::new(msg).font(FontId::monospace(11.5)).color(tone::text()));
                });
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if let Some(ref fp) = cur.filepath {
                            if fp.is_file()
                                && ui
                                    .add_enabled(
                                        !busy,
                                        egui::Button::new(
                                            RichText::new("↻ RETRY FULL SCAN")
                                                .font(FontId::monospace(10.8))
                                                .color(tone::warn()),
                                        ),
                                    )
                                    .clicked()
                            {
                                action = Some("retry_full");
                            }
                        }
                        if cur.scan_status == ScanRecordStatus::AiFailed {
                            let btn = egui::Button::new(
                                RichText::new(if self.ai_retrying {
                                    "⏳ RETRYING AI..."
                                } else {
                                    "↻ RETRY AI ONLY"
                                })
                                .font(FontId::monospace(10.8))
                                .color(tone::ink())
                                .strong(),
                            )
                            .fill(tone::good());
                            if ui.add_enabled(!busy, btn).clicked() {
                                action = Some("retry_ai");
                            }
                        }
                        if cur.scan_status.can_resume() {
                            let btn = egui::Button::new(
                                RichText::new("▶ RESUME SCAN")
                                    .font(FontId::monospace(10.8))
                                    .color(tone::ink())
                                    .strong(),
                            )
                            .fill(tone::info());
                            if ui
                                .add_enabled(!busy, btn)
                                .on_hover_text("Continue from where this scan stopped — keeps all already-completed scanners.")
                                .clicked()
                            {
                                action = Some("resume");
                            }
                        }
                        if cur.scan_status.is_failed() && ui.button("API & SCANNERS").clicked() {
                            self.page = SidebarPage::ApiConfig;
                        }
                        self.ui_ai_mission_picker(ui, "incomplete_banner_ai_picker", 185.0);
                    });
                });
                if cur.scan_status == ScanRecordStatus::AiFailed {
                    if let Some(reason) = cur.resume_state.as_ref().and_then(|r| r.failure_reason.as_deref()) {
                        ScrollArea::vertical()
                            .id_salt("ai_failed_reason")
                            .max_height(110.0)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                ui.label(RichText::new(reason).font(FontId::monospace(11.0)).color(tone::muted()));
                            });
                    }
                }
            });
            ui.add_space(8.0);

            match action {
                Some("resume") => {
                    self.resume_scan(&cur);
                    return;
                }
                Some("retry_ai") => {
                    self.retry_ai_analysis();
                }
                Some("retry_full") => {
                    if let Some(fp) = cur.filepath.clone() {
                        self.retry_failed_scan(fp, Some(cur.report_dir.clone()));
                        return;
                    }
                }
                _ => {}
            }
        }

        // ── ORGANIZED TOP RESULT TAB STRIP: [SUMMARY] + [EACH SCANNER] + [LOCAL PE & YARA-X] ──
        let tab_pal = styles::current(ui);
        Frame::new()
            .fill(tab_pal.card)
            .stroke(Stroke::new(1.0_f32, tab_pal.border))
            .corner_radius(CornerRadius::same(tab_pal.card_radius.min(8)))
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let total_scanners = cur.bundle.results.len() + if cur.local_enabled { 1 } else { 0 };
                    let done_scanners = cur
                        .bundle
                        .results
                        .iter()
                        .filter(|r| !r.was_cancelled())
                        .count()
                        + usize::from(
                            cur.local_enabled
                                && cur
                                    .resume_state
                                    .as_ref()
                                    .map(|rs| rs.local_completed)
                                    .unwrap_or(true),
                        );
                    result_tab_btn(
                        ui,
                        &format!("◆ SCAN STATUS ({done_scanners}/{total_scanners})"),
                        if cur.scan_status.is_complete() { tone::info() } else { tone::warn() },
                        self.result_tab == ResultTab::ScanStatus,
                        "View the scanning status page (timings, scan modes, log, resume/retry, and per-scanner AI buttons).",
                        &mut self.result_tab,
                        ResultTab::ScanStatus,
                    );

                    let sum_col = summary_tab_color(&cur.analysis);
                    result_tab_btn(
                        ui,
                        "◆ SUMMARY (ALL)",
                        sum_col,
                        self.result_tab == ResultTab::Summary,
                        "Unified overview combining all scanners, local checks, Plain-English summary, and Crack-vs-Malware verdict.",
                        &mut self.result_tab,
                        ResultTab::Summary,
                    );

                    for (idx, sr) in cur.bundle.results.iter().enumerate() {
                        let ai_sum = cur.analysis.summary_for_provider(sr.provider);
                        let (tab_label, tab_col) = scanner_tab_badge(sr, ai_sum);
                        result_tab_btn(
                            ui,
                            &tab_label,
                            tab_col,
                            self.result_tab == ResultTab::Scanner(idx),
                            &format!("View detailed results returned specifically by {}.", sr.provider_name),
                            &mut self.result_tab,
                            ResultTab::Scanner(idx),
                        );
                    }

                    if cur.local_enabled {
                        let yara_hits = cur.local.yarax.matches.len();
                        let local_ai = cur.analysis.summary_for_local_static();
                        let local_col = local_static_tab_color(&cur.local, local_ai);
                        result_tab_btn(
                            ui,
                            &format!("LOCAL PE & YARA-X ({yara_hits})"),
                            local_col,
                            self.result_tab == ResultTab::LocalStatic,
                            "Offline inspection: file hashes, digital signature, PE structure/entropy, YARA-X matches, and IOCs.",
                            &mut self.result_tab,
                            ResultTab::LocalStatic,
                        );
                    }
                });
            });

        ui.add_space(12.0);

        ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| match self.result_tab {
            ResultTab::ScanStatus => self.ui_completed_scan_status(ui, &cur),
            ResultTab::Summary => self.ui_summary_tab(ui, &cur),
            ResultTab::Scanner(idx) => {
                if let Some(sr) = cur.bundle.results.get(idx) {
                    self.ui_individual_scanner_tab(ui, idx, sr);
                }
            }
            ResultTab::LocalStatic => self.ui_local_static_tab(ui, &cur),
        });
    }

    /// Drop-a-Folder Multi-File Verdict Table — click any completed/partial row to open its full multi-scanner tabs,
    /// resume cancelled files, or retry failed items!
    fn ui_batch_queue_card(&mut self, ui: &mut egui::Ui) {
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

    /// Main Tab: Clean, uniform report.html-style Summary of ALL scanners.
    fn ui_summary_tab(&mut self, ui: &mut egui::Ui, cur: &CompletedScan) {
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
                                "Safely extract inner files (read-only via 7z/tar, NEVER executed) into reports/_extracted/ and automatically audit the extracted payload(s).",
                            )
                            .clicked()
                        {
                            self.extract_and_audit_archive(fp.clone());
                        }
                    }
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

    /// Launch the corresponding local offline tool directly on the currently scanned file!
    fn launch_local_tool(&mut self, provider: ScannerProvider) {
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

    /// Dedicated Offline Static, PE, Authenticode, Local YARA-X & IOC Tab — uniform 2-column layout!
    fn ui_local_static_tab(&mut self, ui: &mut egui::Ui, cur: &CompletedScan) {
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

    fn ui_empty_dropzone(&mut self, ui: &mut egui::Ui) {
        let avail = ui.available_size();
        ui.vertical_centered(|ui| {
            ui.add_space((avail.y * 0.14).max(20.0));
            let w = (avail.x * 0.72).clamp(480.0, 740.0);
            ui.allocate_ui(Vec2::new(w, 320.0), |ui| {
                cyber_card(ui, tone::info(), |ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(18.0);
                        ui.label(
                            RichText::new("◆ MULTI-SCANNER CYBER THREAT ANALYZER ◆")
                                .font(FontId::new(17.5, FontFamily::Monospace))
                                .color(tone::info())
                                .strong(),
                        );
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new("DRAG & DROP ANY FILE OR FOLDER HERE TO RUN ALL SELECTED SCANNERS")
                                .font(FontId::monospace(12.0))
                                .color(styles::current(ui).text),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Use 1-Click Presets (QUICK / DEEP / OFFLINE) in the left sidebar • Drop a whole crack folder for batch audit")
                                .size(12.5)
                                .color(tone::muted()),
                        );
                        ui.add_space(22.0);
                        ui.horizontal(|ui| {
                            ui.add_space((ui.available_width() - 500.0).max(0.0) / 2.0);
                            let btn = egui::Button::new(
                                RichText::new("  + SELECT FILE  ")
                                    .font(FontId::monospace(12.0))
                                    .color(tone::ink())
                                    .strong(),
                            )
                            .fill(tone::info());
                            if ui.add_sized([155.0, 38.0], btn).clicked() {
                                self.pick_files_to_scan();
                            }
                            ui.add_space(10.0);
                            let fld_btn = egui::Button::new(
                                RichText::new("  + AUDIT FOLDER  ")
                                    .font(FontId::monospace(12.0))
                                    .color(tone::info())
                                    .strong(),
                            )
                            .fill(styles::current(ui).card_alt)
                            .stroke(Stroke::new(1.2_f32, tone::info()));
                            if ui.add_sized([165.0, 38.0], fld_btn).clicked() {
                                self.pick_folder_to_audit();
                            }
                            ui.add_space(10.0);
                            let cfg_btn = egui::Button::new(
                                RichText::new("  ⚙ API & SCANNERS  ")
                                    .font(FontId::monospace(12.0))
                                    .color(tone::purple())
                                    .strong(),
                            )
                            .fill(styles::current(ui).card_alt)
                            .stroke(Stroke::new(1.2_f32, tone::purple()));
                            if ui.add_sized([160.0, 38.0], cfg_btn).clicked() {
                                self.page = SidebarPage::ApiConfig;
                            }
                        });
                        ui.add_space(16.0);
                        ui.horizontal(|ui| {
                            ui.add_space((ui.available_width() - 320.0).max(0.0) / 2.0);
                            ui.label(
                                RichText::new("AI FOR THIS SCAN:")
                                    .font(FontId::monospace(10.5))
                                    .color(tone::purple())
                                    .strong(),
                            );
                            self.ui_ai_mission_picker(ui, "empty_dropzone_ai_picker", 210.0);
                        });
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(format!(
                                "ENABLED SCANNERS: {}",
                                self.cfg.enabled_scanner_summary()
                            ))
                            .font(FontId::monospace(11.5))
                            .color(tone::good()),
                        );
                        ui.add_space(14.0);
                    });
                });
            });
        });
    }

    fn ui_ai_chat(&mut self, ui: &mut egui::Ui) {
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

    /// Clean 2-Column Multi-Scanner Grid + AI Analyst Config Panel.
    fn ui_api_config(&mut self, ui: &mut egui::Ui) {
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

    fn ui_scanner_profile_card(&mut self, ui: &mut egui::Ui, provider: ScannerProvider, idx: usize) -> bool {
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
    fn ui_display_settings(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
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
                    ui.add_space(3.0);
                    if ui.checkbox(&mut self.cfg.preferences.deep_vt_relationships, "Fetch Deep VirusTotal Relationships by default").changed() {
                        self.opt_deep = self.cfg.preferences.deep_vt_relationships;
                        pref_changed = true;
                    }
                    ui.add_space(3.0);
                    if ui.checkbox(&mut self.cfg.preferences.enable_local_pe_yarax, "Run offline Local PE & YARA-X engine on every scan").changed() {
                        pref_changed = true;
                    }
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

    fn open_export_modal(&mut self) {
        self.backup_pass.clear();
        self.backup_pass_confirm.clear();
        self.backup_show_pass = false;
        self.backup_error = None;
        self.backup_modal = Some(BackupModalMode::Export);
    }

    fn trigger_import_picker(&mut self, ctx: &egui::Context) {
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

    fn ui_backup_modal(&mut self, ctx: &egui::Context) {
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

    fn ui_history(&mut self, ui: &mut egui::Ui) {
        let theme_col = theme_accent(&self.cfg.ui.accent_theme);
        let all_count = self.history_items.len();
        let folders_count = self
            .history_items
            .iter()
            .filter(|i| matches!(i.kind, HistoryKind::FolderAudit { .. }))
            .count();
        let completed_count = self
            .history_items
            .iter()
            .filter(|i| match &i.kind {
                HistoryKind::FileScan { scan_status, .. } => scan_status.is_complete(),
                HistoryKind::FolderAudit { audit } => audit.status.is_complete(),
            })
            .count();
        let incomplete_count = self
            .history_items
            .iter()
            .filter(|i| match &i.kind {
                HistoryKind::FileScan { scan_status, .. } => scan_status.can_resume(),
                HistoryKind::FolderAudit { audit } => audit.status.can_resume(),
            })
            .count();
        let failed_count = self
            .history_items
            .iter()
            .filter(|i| match &i.kind {
                HistoryKind::FileScan { scan_status, .. } => scan_status.is_failed(),
                HistoryKind::FolderAudit { audit } => {
                    audit.status.is_failed()
                        || audit.items.iter().any(|x| {
                            matches!(
                                x.status,
                                BatchItemPersistedStatus::Failed | BatchItemPersistedStatus::AiFailed
                            )
                        })
                }
            })
            .count();

        ui.horizontal_wrapped(|ui| {
            section_heading(ui, &format!("SCAN HISTORY ({all_count})"), theme_col);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("↻ REFRESH").clicked() {
                    self.refresh_history();
                }
                if ui.button("▤ OPEN FOLDER").clicked() {
                    let _ = open::that(&self.paths.reports_dir);
                }
            });
        });
        ui.add_space(6.0);

        // Filter strip + search bar
        ui.horizontal_wrapped(|ui| {
            for (filt, lbl, col) in [
                (HistoryFilter::All, format!("ALL ({all_count})"), theme_col),
                (HistoryFilter::Folders, format!("FOLDERS ({folders_count})"), tone::purple()),
                (HistoryFilter::Completed, format!("COMPLETED ({completed_count})"), tone::good()),
                (
                    HistoryFilter::Incomplete,
                    format!("INCOMPLETE / CANCELLED ({incomplete_count})"),
                    tone::warn(),
                ),
                (HistoryFilter::Failed, format!("FAILED ({failed_count})"), tone::danger()),
            ] {
                if styled_tab_btn(
                    ui,
                    &lbl,
                    col,
                    self.history_filter == filt,
                    "Filter scan history entries by type or completion state.",
                ) {
                    self.history_filter = filt;
                }
            }
            ui.add_space(6.0);
            ui.add(
                TextEdit::singleline(&mut self.history_search).margin(styles::INPUT_MARGIN)
                    .hint_text(styles::hint("Search file or folder name..."))
                    .desired_width(210.0)
                    .font(FontId::monospace(11.0)),
            );
        });
        ui.add_space(8.0);

        let search_low = self.history_search.trim().to_lowercase();
        let items: Vec<HistoryEntry> = self
            .history_items
            .iter()
            .filter(|i| {
                let match_filter = match self.history_filter {
                    HistoryFilter::All => true,
                    HistoryFilter::Folders => matches!(i.kind, HistoryKind::FolderAudit { .. }),
                    HistoryFilter::Completed => match &i.kind {
                        HistoryKind::FileScan { scan_status, .. } => scan_status.is_complete(),
                        HistoryKind::FolderAudit { audit } => audit.status.is_complete(),
                    },
                    HistoryFilter::Incomplete => match &i.kind {
                        HistoryKind::FileScan { scan_status, .. } => scan_status.can_resume(),
                        HistoryKind::FolderAudit { audit } => audit.status.can_resume(),
                    },
                    HistoryFilter::Failed => match &i.kind {
                        HistoryKind::FileScan { scan_status, .. } => scan_status.is_failed(),
                        HistoryKind::FolderAudit { audit } => {
                            audit.status.is_failed()
                                || audit.items.iter().any(|x| {
                                    matches!(
                                        x.status,
                                        BatchItemPersistedStatus::Failed | BatchItemPersistedStatus::AiFailed
                                    )
                                })
                        }
                    },
                };
                let match_search = search_low.is_empty()
                    || i.display_name.to_lowercase().contains(&search_low)
                    || i.scanners_label.to_lowercase().contains(&search_low);
                match_filter && match_search
            })
            .cloned()
            .collect();

        let busy = self.scan_control.is_some();

        ScrollArea::vertical().auto_shrink([false; 2]).show(ui, |ui| {
            if items.is_empty() {
                cyber_card(ui, tone::border(), |ui| {
                    ui.label(
                        RichText::new("No matching scan reports or folder audits found.")
                            .color(tone::muted()),
                    );
                });
                return;
            }
            for item in &items {
                match &item.kind {
                    HistoryKind::FolderAudit { audit } => {
                        let done_n = audit
                            .items
                            .iter()
                            .filter(|x| x.status == BatchItemPersistedStatus::Done)
                            .count();
                        let fail_n = audit
                            .items
                            .iter()
                            .filter(|x| {
                                matches!(
                                    x.status,
                                    BatchItemPersistedStatus::Failed | BatchItemPersistedStatus::AiFailed
                                )
                            })
                            .count();
                        let stop_n = audit
                            .items
                            .iter()
                            .filter(|x| {
                                matches!(
                                    x.status,
                                    BatchItemPersistedStatus::Cancelled
                                        | BatchItemPersistedStatus::Queued
                                        | BatchItemPersistedStatus::Scanning
                                )
                            })
                            .count();
                        let status_col = if audit.status.is_complete() {
                            tone::good()
                        } else if audit.status.is_failed() {
                            tone::danger()
                        } else {
                            tone::warn()
                        };
                        let mut open_action: Option<&str> = None;

                        cyber_card(ui, tone::purple(), |ui| {
                            ui.horizontal_wrapped(|ui| {
                                neon_badge(ui, "FOLDER AUDIT", tone::purple());
                                neon_badge(ui, audit.status.badge_label(), status_col);
                                ui.label(
                                    RichText::new(&item.display_name)
                                        .font(FontId::monospace(12.5))
                                        .color(styles::current(ui).text_strong)
                                        .strong(),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "{done_n}/{} done{}{}",
                                        audit.items.len(),
                                        if fail_n > 0 { format!(" · {fail_n} failed") } else { String::new() },
                                        if stop_n > 0 { format!(" · {stop_n} stopped") } else { String::new() },
                                    ))
                                    .font(FontId::monospace(10.8))
                                    .color(status_col),
                                );
                                ui.label(
                                    RichText::new(&item.generated_at)
                                        .font(FontId::monospace(10.2))
                                        .color(tone::muted()),
                                );

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if self.history_delete_button(
                                        ui,
                                        &item.dir,
                                        "Delete this folder audit record. The reports of its files are kept.",
                                    ) {
                                        open_action = Some("delete");
                                    }
                                    if ui.button("FOLDER").clicked() {
                                        let _ = open::that(&item.dir);
                                    }
                                    if ui
                                        .add_enabled(
                                            !busy,
                                            egui::Button::new(
                                                RichText::new("VIEW AUDIT").color(theme_col),
                                            ),
                                        )
                                        .clicked()
                                    {
                                        open_action = Some("view");
                                    }
                                    if fail_n > 0
                                        && ui
                                            .add_enabled(
                                                !busy,
                                                egui::Button::new(
                                                    RichText::new("↻ RETRY FAILED")
                                                        .color(tone::warn())
                                                        .strong(),
                                                ),
                                            )
                                            .clicked()
                                    {
                                        open_action = Some("retry_failed");
                                    }
                                    if stop_n > 0
                                        && ui
                                            .add_enabled(
                                                !busy,
                                                egui::Button::new(
                                                    RichText::new("▶ RESUME")
                                                        .color(tone::ink())
                                                        .strong(),
                                                )
                                                .fill(tone::info()),
                                            )
                                            .clicked()
                                    {
                                        open_action = Some("resume");
                                    }
                                });
                            });
                        });
                        if open_action == Some("delete") {
                            self.delete_history_entry(&item.dir);
                        } else if let Some(act) = open_action {
                            let auto = if act == "view" { None } else { Some(act) };
                            self.load_folder_audit_from_history(&item.dir, audit, auto);
                        }
                    }
                    HistoryKind::FileScan {
                        html_path,
                        verdict,
                        risk_score,
                        scan_status,
                        completed_scanners,
                        total_scanners,
                        failure_reason,
                        source_filepath,
                        ..
                    } => {
                        let col = if scan_status.is_complete() {
                            verdict_color_title(verdict).0
                        } else if scan_status.is_failed() {
                            tone::danger()
                        } else {
                            tone::warn()
                        };
                        let mut file_action: Option<&str> = None;

                        cyber_card(ui, col, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                if scan_status.is_complete() {
                                    neon_badge(ui, verdict_badge(verdict), col);
                                    ui.label(
                                        RichText::new(format!("{risk_score}/100"))
                                            .font(FontId::monospace(11.5))
                                            .color(col)
                                            .strong(),
                                    );
                                } else {
                                    neon_badge(ui, scan_status.badge_label(), col);
                                    if *total_scanners > 0 {
                                        ui.label(
                                            RichText::new(format!("{completed_scanners}/{total_scanners} scanners"))
                                                .font(FontId::monospace(10.5))
                                                .color(col)
                                                .strong(),
                                        );
                                    }
                                }
                                ui.label(
                                    RichText::new(&item.display_name)
                                        .font(FontId::monospace(12.5))
                                        .color(styles::current(ui).text_strong)
                                        .strong(),
                                );
                                let progress_shown = !scan_status.is_complete() && *total_scanners > 0;
                                if !item.scanners_label.is_empty() && !progress_shown {
                                    let count = item.scanners_label.split(" + ").count();
                                    let short = if count > 2 {
                                        format!("{count} scanners")
                                    } else {
                                        item.scanners_label.clone()
                                    };
                                    ui.label(
                                        RichText::new(short)
                                            .font(FontId::monospace(10.2))
                                            .color(theme_col),
                                    )
                                    .on_hover_text(&item.scanners_label);
                                }
                                ui.label(
                                    RichText::new(&item.generated_at)
                                        .font(FontId::monospace(10.2))
                                        .color(tone::muted()),
                                );

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if self.history_delete_button(
                                        ui,
                                        &item.dir,
                                        "Permanently delete this saved report. The scanned file is not touched.",
                                    ) {
                                        file_action = Some("delete");
                                    }
                                    if ui.button("FOLDER").clicked() {
                                        let _ = open::that(&item.dir);
                                    }
                                    if html_path.is_file() && ui.button("HTML").clicked() {
                                        let _ = open::that(html_path);
                                    }
                                    let view_lbl = if scan_status.is_complete() {
                                        "OPEN"
                                    } else {
                                        "VIEW"
                                    };
                                    if ui
                                        .button(RichText::new(view_lbl).color(theme_col))
                                        .clicked()
                                    {
                                        file_action = Some("view");
                                    }
                                    if *scan_status == ScanRecordStatus::AiFailed
                                        && ui
                                            .add_enabled(
                                                !busy,
                                                egui::Button::new(
                                                    RichText::new("↻ RETRY AI")
                                                        .color(tone::ink())
                                                        .strong(),
                                                )
                                                .fill(tone::good()),
                                            )
                                            .clicked()
                                    {
                                        file_action = Some("retry_ai");
                                    }
                                    if scan_status.is_failed()
                                        && source_filepath.as_ref().is_some_and(|p| p.is_file())
                                        && ui
                                            .add_enabled(
                                                !busy,
                                                egui::Button::new(
                                                    RichText::new("↻ RETRY")
                                                        .color(tone::warn())
                                                        .strong(),
                                                ),
                                            )
                                            .clicked()
                                    {
                                        file_action = Some("retry_full");
                                    }
                                    if scan_status.can_resume()
                                        && ui
                                            .add_enabled(
                                                !busy,
                                                egui::Button::new(
                                                    RichText::new("▶ RESUME")
                                                        .color(tone::ink())
                                                        .strong(),
                                                )
                                                .fill(tone::info()),
                                            )
                                            .clicked()
                                    {
                                        file_action = Some("resume");
                                    }
                                });
                            });
                            if let Some(ref reason) = failure_reason {
                                if !scan_status.is_complete() && !reason.trim().is_empty() {
                                    ui.label(
                                        RichText::new(format!(
                                            "↳ {}",
                                            reason.chars().take(160).collect::<String>()
                                        ))
                                        .font(FontId::monospace(10.0))
                                        .color(tone::warn()),
                                    )
                                    .on_hover_text(reason);
                                }
                            }
                        });

                        match file_action {
                            Some("delete") => self.delete_history_entry(&item.dir),
                            Some("view") => {
                                self.load_history_file_into_hud(&item.dir, html_path, &item.display_name);
                            }
                            Some("resume") => {
                                if let Some(scan) = self.load_history_file_into_hud(
                                    &item.dir,
                                    html_path,
                                    &item.display_name,
                                ) {
                                    self.resume_scan(&scan);
                                }
                            }
                            Some("retry_ai") => {
                                if self
                                    .load_history_file_into_hud(&item.dir, html_path, &item.display_name)
                                    .is_some()
                                {
                                    self.retry_ai_analysis();
                                }
                            }
                            Some("retry_full") => {
                                if let Some(fp) = source_filepath.clone() {
                                    self.retry_failed_scan(fp, Some(item.dir.clone()));
                                }
                            }
                            _ => {}
                        }
                    }
                }
                ui.add_space(6.0);
            }
        });
    }
}

// ── Reusable Cyber HUD Helpers ────────────────────────────────────────────────

pub(super) fn summary_tab_color(analysis: &ThreatAnalysisResult) -> Color32 {
    if analysis.verdict == "MALICIOUS_NON_CRACK" || analysis.risk_score >= 70 {
        tone::danger()
    } else if analysis.verdict == "SUSPICIOUS_CAUTION" || analysis.risk_score >= 40 {
        tone::warn()
    } else if analysis.verdict == "BENIGN_CRACK_OR_TOOL" {
        tone::info()
    } else if analysis.verdict == "CLEAN" {
        tone::good()
    } else {
        tone::muted()
    }
}

pub(super) fn scanner_ai_tab_color(sum: &ScannerAiSummary) -> Color32 {
    let score = sum.effective_risk_score();
    if sum.verdict == "MALICIOUS_NON_CRACK" || score >= 70 {
        tone::danger()
    } else if sum.verdict == "SUSPICIOUS_CAUTION" || score >= 40 {
        tone::warn()
    } else if sum.verdict == "BENIGN_CRACK_OR_TOOL" {
        tone::info()
    } else if sum.verdict == "CLEAN" {
        tone::good()
    } else {
        tone::muted()
    }
}

pub(super) fn local_static_tab_color(
    local: &LocalStaticReport,
    ai_sum: Option<&ScannerAiSummary>,
) -> Color32 {
    if let Some(sum) = ai_sum {
        if !(sum.verdict == "INCONCLUSIVE" && sum.effective_risk_score() == 0) {
            return scanner_ai_tab_color(sum);
        }
    }
    if local
        .yarax
        .matches
        .iter()
        .any(|m| m.severity == "critical" || m.severity == "high")
    {
        tone::danger()
    } else if !local.yarax.matches.is_empty() || !local.yarax.errors.is_empty() {
        tone::warn()
    } else if !local.yarax.available {
        tone::muted()
    } else {
        tone::good()
    }
}

fn summary_matches_provider(s: &ScannerAiSummary, provider: ScannerProvider) -> bool {
    let id = provider.as_str();
    let short = provider.short_label().to_lowercase();
    let disp = provider.display_name().to_lowercase();
    let sid = s.scanner_id.trim().to_lowercase();
    let sname = s.scanner_name.trim().to_lowercase();
    sid == id
        || sid.replace('-', "_") == id
        || sid == short
        || sname == short
        || sname == disp
        || (!sname.is_empty() && (sname.contains(&short) || short.contains(&sname)))
}

fn summary_matches_local_static(s: &ScannerAiSummary) -> bool {
    let sid = s.scanner_id.trim().to_lowercase();
    let sname = s.scanner_name.trim().to_lowercase();
    sid == "local_static"
        || sid == "local_pe_yarax"
        || sid == "local_pe"
        || sid.contains("yara")
        || sname.contains("local pe")
        || sname.contains("yara-x")
}

fn merge_live_scanner_summaries(
    analysis: &mut ThreatAnalysisResult,
    live_map: &HashMap<ScanTarget, ScannerAiSummary>,
) {
    for (target, sum) in live_map {
        match target {
            ScanTarget::Provider(p) => {
                analysis
                    .scanner_summaries
                    .retain(|existing| !summary_matches_provider(existing, *p));
            }
            ScanTarget::LocalStatic => {
                analysis
                    .scanner_summaries
                    .retain(|existing| !summary_matches_local_static(existing));
            }
        }
        analysis.scanner_summaries.push(sum.clone());
    }
}

pub(super) fn scanner_tab_badge(
    sr: &ScannerRunResult,
    ai_sum: Option<&ScannerAiSummary>,
) -> (String, Color32) {
    if sr.was_skipped() {
        return (format!("{} · SKIPPED", sr.short_label.to_uppercase()), tone::muted());
    }
    if sr.was_cancelled() {
        return (format!("{} · CANCELLED", sr.short_label.to_uppercase()), tone::warn());
    }
    if sr.error.is_some() {
        return (format!("{} · ERR", sr.short_label.to_uppercase()), tone::warn());
    }
    if sr.analysis_limit().is_some() {
        return (format!("{} · LIMITED", sr.short_label.to_uppercase()), tone::warn());
    }
    if let Some(ref intel) = sr.intel {
        let (label, raw_col) = if sr.provider == ScannerProvider::Die {
            if intel.stats.suspicious > 0 {
                (
                    format!("{} · {} PACKER", sr.short_label.to_uppercase(), intel.stats.suspicious),
                    tone::purple(),
                )
            } else {
                let total_d = intel
                    .provider_raw_summary
                    .get("total_detections")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                (
                    format!("{} · {total_d} SIG{}", sr.short_label.to_uppercase(), if total_d == 1 { "" } else { "S" }),
                    tone::info(),
                )
            }
        } else if sr.provider == ScannerProvider::Capa {
            if !intel.found_in_db {
                (format!("{} · N/A", sr.short_label.to_uppercase()), tone::muted())
            } else {
                let total_c = intel
                    .provider_raw_summary
                    .get("total_capabilities")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let col = if intel.stats.malicious > 0 {
                    tone::danger()
                } else if intel.stats.suspicious > 0 {
                    tone::warn()
                } else {
                    tone::good()
                };
                (format!("{} · {total_c} CAP{}", sr.short_label.to_uppercase(), if total_c == 1 { "" } else { "S" }), col)
            }
        } else if sr.provider == ScannerProvider::Floss {
            if !intel.found_in_db {
                (format!("{} · N/A", sr.short_label.to_uppercase()), tone::muted())
            } else {
                let fl = intel.provider_raw_summary.get("floss_results");
                let dec = fl.and_then(|f| f.get("decoded_count")).and_then(|v| v.as_u64()).unwrap_or(0);
                let stk = fl.and_then(|f| f.get("stack_count")).and_then(|v| v.as_u64()).unwrap_or(0);
                let tgt = fl.and_then(|f| f.get("tight_count")).and_then(|v| v.as_u64()).unwrap_or(0);
                let stc = fl.and_then(|f| f.get("static_count")).and_then(|v| v.as_u64()).unwrap_or(0);
                let total_s = dec + stk + tgt + stc;
                if intel.stats.malicious > 0 {
                    (
                        format!("{} · {} IOCs", sr.short_label.to_uppercase(), intel.stats.malicious),
                        tone::danger(),
                    )
                } else {
                    (
                        format!("{} · {} STR", sr.short_label.to_uppercase(), total_s),
                        if intel.stats.suspicious > 0 { tone::warn() } else { tone::good() },
                    )
                }
            }
        } else if intel.stats.total() == 0 {
            let state = if intel.found_in_db { "NO VERDICT" } else { "N/A" };
            (format!("{} · {state}", sr.short_label.to_uppercase()), tone::muted())
        } else {
            let high_sev = intel
                .categorized_detections
                .counts_by_bucket
                .get("high_severity_malware")
                .copied()
                .unwrap_or(0);
            let crack_cnt = intel
                .categorized_detections
                .counts_by_bucket
                .get("crack_hacktool_pua")
                .copied()
                .unwrap_or(0);
            let gen_cnt = intel
                .categorized_detections
                .counts_by_bucket
                .get("generic_heuristic_ai")
                .copied()
                .unwrap_or(0);
            let lbl_upper = intel
                .popular_threat_label
                .as_deref()
                .unwrap_or("")
                .to_uppercase();
            let native_red = matches!(
                sr.provider,
                ScannerProvider::HybridAnalysis | ScannerProvider::Filescan
            ) && intel.reputation.is_some_and(|s| s >= 70)
                || (sr.provider == ScannerProvider::Triage
                    && intel.reputation.is_some_and(|s| s >= 7))
                || (sr.provider == ScannerProvider::Filescan
                    && (lbl_upper.contains("MALICIOUS") || lbl_upper.contains("HIGH RISK")));
            let native_amber = matches!(
                sr.provider,
                ScannerProvider::HybridAnalysis | ScannerProvider::Filescan
            ) && intel.reputation.is_some_and(|s| s >= 35)
                || (sr.provider == ScannerProvider::Triage
                    && intel.reputation.is_some_and(|s| s >= 4));

            let col = if high_sev > 0 || native_red {
                tone::danger()
            } else if native_amber {
                tone::warn()
            } else if intel.stats.malicious == 0 && intel.stats.suspicious == 0 {
                tone::good()
            } else if crack_cnt > 0 && gen_cnt == 0 {
                tone::info()
            } else {
                tone::warn()
            };
            (
                format!(
                    "{} · {}/{}",
                    sr.short_label.to_uppercase(),
                    // Same number as the CLI and reports: suspicious hits when nothing is malicious.
                    if intel.stats.malicious > 0 { intel.stats.malicious } else { intel.stats.suspicious },
                    intel.stats.total()
                ),
                col,
            )
        };

        // Once the scanner's AI Risk Score & Verdict is ready, align tab/card color with AI verdict & score!
        let final_col = if let Some(sum) = ai_sum {
            let sc = sum.effective_risk_score();
            if sum.verdict == "INCONCLUSIVE" && sc == 0 {
                if !intel.found_in_db && intel.stats.malicious == 0 {
                    raw_col
                } else {
                    tone::muted()
                }
            } else {
                scanner_ai_tab_color(sum)
            }
        } else {
            raw_col
        };
        return (label, final_col);
    }
    (sr.short_label.to_uppercase(), tone::muted())
}

fn scanner_tooltip(p: ScannerProvider) -> String {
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

fn sidebar_nav_btn(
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

pub(super) fn styled_tab_btn(
    ui: &mut egui::Ui,
    label: &str,
    accent: Color32,
    is_active: bool,
    tooltip: &str,
) -> bool {
    let pal = styles::current(ui);
    let eff = accent;
    let active_ink = tone::ink();
    let btn = egui::Button::new(
        RichText::new(format!(" {label} "))
            .font(FontId::monospace(11.5))
            .color(if is_active { active_ink } else { eff })
            .strong(),
    )
    .fill(if is_active { eff } else { pal.card_alt })
    .stroke(Stroke::new(1.0_f32, if is_active { eff } else { pal.border }))
    .corner_radius(CornerRadius::same(pal.control_radius));
    ui.add(btn).on_hover_text(tooltip).clicked()
}

fn result_tab_btn(
    ui: &mut egui::Ui,
    label: &str,
    accent: Color32,
    is_active: bool,
    tooltip: &str,
    active: &mut ResultTab,
    target: ResultTab,
) {
    if styled_tab_btn(ui, label, accent, is_active, tooltip) {
        *active = target;
    }
}

fn scan_controls(ui: &mut egui::Ui, control: &ScanControl, active: &ActiveScanners, signal: bool) {
    let pal = styles::current(ui);
    let is_term = pal.style == styles::UiStyle::Terminal;
    ui.horizontal_wrapped(|ui| {
        let state = control.state();
        if state == ScanState::Cancelled {
            if !signal {
                ui.label(RichText::new("Cancelling…").color(pal.warn));
            }
            return;
        }
        let paused = state == ScanState::Paused;
        let pause_label = match (paused, is_term) {
            (true, true) => "[RESUME]",
            (false, true) => "[PAUSE]",
            (true, false) => "Resume scan",
            (false, false) => "Pause scan",
        };
        let pause = egui::Button::new(RichText::new(pause_label).strong().color(pal.accent_ink))
            .fill(pal.accent);
        if ui
            .add(pause)
            .on_hover_text("Pause progress in CrackOrTrap. Work already started by a scanner may keep running.")
            .clicked()
        {
            control.toggle_pause();
        }
        let cancel_label = if is_term { "[CANCEL]" } else { "Cancel scan" };
        if ui
            .button(RichText::new(cancel_label).color(pal.danger))
            .on_hover_text("Stop this scan and any queued files. Submitted cloud scans may continue remotely.")
            .clicked()
        {
            control.cancel();
            return;
        }
        if paused && !signal {
            ui.label(RichText::new("Paused").color(pal.warn));
        }
        for (target, skip) in active {
            let label = match target {
                ScanTarget::Provider(ScannerProvider::Capa) => "capa",
                ScanTarget::Provider(ScannerProvider::Floss) => "FLOSS",
                _ => target.label(),
            };
            if ui
                .button(format!("Skip {label}"))
                .on_hover_text("Skip this scanner for the current file.")
                .clicked()
            {
                skip.send_replace(true);
            }
        }
    });
}

fn paint_cyber_grid(ui: &egui::Ui, _signal: bool) {
    styles::paint_background(ui, styles::current(ui));
}

fn cyber_card(ui: &mut egui::Ui, accent: Color32, add_contents: impl FnOnce(&mut egui::Ui)) {
    cyber_card_sized(ui, accent, None, add_contents);
}

fn cyber_card_sized(
    ui: &mut egui::Ui,
    accent: Color32,
    min_height: Option<f32>,
    add_contents: impl FnOnce(&mut egui::Ui),
) -> f32 {
    styles::render_card_sized(ui, accent, min_height, add_contents)
}

fn chat_question_bubble(ui: &mut egui::Ui, question: &str) {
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

fn neon_badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    let pal = styles::current(ui);
    let col = color;
    let font_id = FontId::monospace(10.5);
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), font_id, col);
    let pad = Vec2::new(14.0, 5.0);
    let desired = galley.size() + pad;
    let (rect, _) = ui.allocate_exact_size(desired, Sense::hover());
    let cr = CornerRadius::same(pal.control_radius.min(5));
    let p = ui.painter();
    p.rect_filled(
        rect,
        cr,
        Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), if pal.is_light { 24 } else { 28 }),
    );
    p.rect_stroke(
        rect,
        cr,
        Stroke::new(1.0_f32, col),
        StrokeKind::Inside,
    );
    let text_pos = Pos2::new(
        rect.min.x + pad.x * 0.5,
        rect.center().y - galley.size().y * 0.5,
    );
    p.galley(text_pos, galley, col);
}

fn phase_pill(ui: &mut egui::Ui, text: &str, active: bool, done: bool) {
    let pal = styles::current(ui);
    let col = if done {
        pal.good
    } else if active {
        pal.accent
    } else {
        pal.muted
    };
    let prefix = if done { "✔ " } else if active { "▸ " } else { "○ " };
    neon_badge(ui, &format!("{prefix}{text}"), col);
}

fn section_heading(ui: &mut egui::Ui, title: &str, color: Color32) {
    let pal = styles::current(ui);
    let col = color;
    let formatted = match pal.style {
        styles::UiStyle::Terminal => format!("[ {title} ]"),
        styles::UiStyle::CyberHud => format!("// {title}"),
        _ => title.to_string(),
    };
    let font = if pal.mono_ui {
        FontId::monospace(12.0)
    } else {
        FontId::proportional(12.5)
    };
    ui.label(RichText::new(formatted).font(font).color(col).strong());
    ui.add_space(4.0);
}

fn kv_block(ui: &mut egui::Ui, title: &str, body: &str) {
    let pal = styles::current(ui);
    ui.label(
        RichText::new(title.to_uppercase())
            .font(FontId::monospace(11.0))
            .color(pal.accent)
            .strong(),
    );
    ui.label(RichText::new(body).size(12.8).color(pal.text));
    ui.add_space(6.0);
}

fn mono_kv(ui: &mut egui::Ui, k: &str, v: &str) {
    let pal = styles::current(ui);
    styles::text_row(ui, |ui| {
        ui.label(
            RichText::new(format!("{k:<14}:"))
                .font(FontId::monospace(11.0))
                .color(pal.muted),
        );
        ui.label(RichText::new(v).font(FontId::monospace(11.0)).color(pal.text_strong));
    });
}

fn av_row(ui: &mut egui::Ui, d: &DetectionEntry) {
    let pal = styles::current(ui);
    let col = match d.bucket.as_str() {
        "high_severity_malware" => pal.danger,
        "crack_hacktool_pua" => pal.info,
        "packer_obfuscator" => pal.purple,
        _ => pal.warn,
    };
    styles::text_row(ui, |ui| {
        ui.label(
            RichText::new(format!("{}{:<18}", if d.tier1 { "★ " } else { "  " }, d.engine))
                .font(FontId::monospace(11.5))
                .color(if d.tier1 { pal.text_strong } else { pal.text })
                .strong(),
        );
        neon_badge(ui, &d.bucket, col);
        ui.label(RichText::new(&d.result).font(FontId::monospace(11.5)).color(pal.muted));
    });
}

fn draw_cyber_gauge(
    ui: &mut egui::Ui,
    fraction: f32,
    center_val: &str,
    sub_label: &str,
    accent: Color32,
    size: f32,
    tooltip: &str,
) {
    let pal = styles::current(ui);
    let eff_accent = accent;
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    resp.on_hover_text(tooltip);
    let p = ui.painter();
    let c = rect.center();
    let r = size * 0.42;

    p.circle_stroke(c, r, Stroke::new(7.0_f32, pal.border));
    let sweep = fraction.clamp(0.0, 1.0) * TAU;
    if sweep > 0.02 {
        draw_arc(p, c, r, -TAU / 4.0, sweep, Stroke::new(7.0_f32, eff_accent));
    }
    p.text(
        Pos2::new(c.x, c.y - 6.0),
        egui::Align2::CENTER_CENTER,
        center_val,
        FontId::new(16.5, FontFamily::Monospace),
        pal.text_strong,
    );
    p.text(
        Pos2::new(c.x, c.y + 13.0),
        egui::Align2::CENTER_CENTER,
        sub_label,
        FontId::new(8.5, FontFamily::Monospace),
        pal.muted,
    );
}

fn draw_arc(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    start_angle: f32,
    sweep: f32,
    stroke: Stroke,
) {
    let segs = 36usize;
    let pts: Vec<Pos2> = (0..=segs)
        .map(|i| {
            let a = start_angle + sweep * (i as f32 / segs as f32);
            Pos2::new(center.x + radius * a.cos(), center.y + radius * a.sin())
        })
        .collect();
    for pair in pts.windows(2) {
        painter.line_segment([pair[0], pair[1]], stroke);
    }
}

fn draw_intent_bar(ui: &mut egui::Ui, hi: usize, cr: usize, pk: usize, gn: usize) {
    let pal = styles::current(ui);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 12.0), Sense::hover());
    let p = ui.painter();
    let track = pal.card_alt;
    p.rect_filled(rect, CornerRadius::same(pal.control_radius.min(4)), track);
    let total = hi + cr + pk + gn;
    if total == 0 {
        p.rect_filled(
            rect,
            CornerRadius::same(pal.control_radius.min(4)),
            Color32::from_rgba_unmultiplied(pal.good.r(), pal.good.g(), pal.good.b(), 95),
        );
        return;
    }
    let mut x = rect.min.x;
    for (count, col) in [(hi, pal.danger), (cr, pal.info), (pk, pal.purple), (gn, pal.warn)] {
        if count > 0 {
            let w = rect.width() * (count as f32 / total as f32);
            p.rect_filled(
                Rect::from_min_size(Pos2::new(x, rect.min.y), Vec2::new(w, rect.height())),
                CornerRadius::same(2),
                col,
            );
            x += w;
        }
    }
}

/// Short verdict name for badges.
pub(super) fn verdict_badge(verdict: &str) -> &'static str {
    match verdict {
        "CLEAN" => "CLEAN",
        "BENIGN_CRACK_OR_TOOL" => "CRACK / TOOL",
        "MALICIOUS_NON_CRACK" => "MALICIOUS",
        "INCONCLUSIVE" => "INCONCLUSIVE",
        _ => "CAUTION",
    }
}

pub(super) fn verdict_color_title(verdict: &str) -> (Color32, &'static str) {
    match verdict {
        "CLEAN" => (tone::good(), "CLEAN / SAFE"),
        "BENIGN_CRACK_OR_TOOL" => (tone::info(), "LIKELY BENIGN CRACK / HACKTOOL"),
        "MALICIOUS_NON_CRACK" => (tone::danger(), "MALICIOUS — NON-CRACK BEHAVIOR"),
        "INCONCLUSIVE" => (tone::muted(), "INCONCLUSIVE / NO DATA"),
        _ => (tone::warn(), "SUSPICIOUS / UNVERIFIED"),
    }
}

fn scanner_native_gauge(sr: &ScannerRunResult) -> Option<(f32, String, String, Color32, String)> {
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

fn local_static_native_gauge(local: &LocalStaticReport) -> (f32, String, String, Color32, String) {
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

fn ui_scanner_ai_summary_card(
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

/// Most recent records shown in History.
const MAX_HISTORY_ENTRIES: usize = 500;

fn load_scan_history(reports_dir: &Path, previous: &[HistoryEntry]) -> Vec<HistoryEntry> {
    let known: HashMap<&Path, &HistoryEntry> =
        previous.iter().map(|e| (e.dir.as_path(), e)).collect();
    let stamp_of = |file: &Path| {
        let meta = fs::metadata(file).ok()?;
        Some((meta.modified().ok()?, meta.len()))
    };
    let readable_time = |iso: &str| iso.chars().take(19).collect::<String>().replace('T', "  ");
    let mut entries = Vec::new();
    let Ok(rd) = fs::read_dir(reports_dir) else {
        return entries;
    };
    for ent in rd.flatten() {
        let dir = ent.path();
        if !dir.is_dir() {
            continue;
        }
        let folder_name = ent.file_name().to_string_lossy().to_string();

        let batch_path = dir.join("batch_audit.json");
        let stamp = stamp_of(&batch_path).or_else(|| stamp_of(&dir.join("vt_full_report.json")));
        if let Some(entry) = known.get(dir.as_path()).filter(|e| stamp.is_some() && e.stamp == stamp) {
            entries.push((*entry).clone());
            continue;
        }

        // 1. Folder Audit record (batch_audit.json)
        if batch_path.is_file() {
            if let Ok(raw) = fs::read_to_string(&batch_path) {
                if let Ok(mut audit) = serde_json::from_str::<SavedBatchAudit>(&raw) {
                    if audit.status == ScanRecordStatus::InProgress {
                        audit.status = ScanRecordStatus::Incomplete;
                    }
                    let generated_at: String = readable_time(&audit.updated_at);
                    let sort_key = if !audit.updated_at.is_empty() {
                        audit.updated_at.clone()
                    } else {
                        folder_name.clone()
                    };
                    entries.push(HistoryEntry {
                        folder_name,
                        dir,
                        display_name: audit.folder_name.clone(),
                        scanners_label: audit.scanners_label.clone(),
                        generated_at,
                        sort_key,
                        stamp,
                        kind: HistoryKind::FolderAudit { audit },
                    });
                }
            }
            continue;
        }

        // 2. File Scan record (vt_full_report.json — completed, cancelled, incomplete, AI failed, or failed)
        let json_path = dir.join("vt_full_report.json");
        let html_path = dir.join("report.html");
        if !json_path.is_file() {
            continue;
        }
        let mut file_name = folder_name.clone();
        let mut verdict = "UNKNOWN".to_string();
        let mut risk_score = 0u8;
        let mut scanners_label = String::new();
        let mut generated_at = String::new();
        let mut sort_key = folder_name.clone();
        let mut scan_status = ScanRecordStatus::Completed;
        let mut completed_scanners = 0usize;
        let mut total_scanners = 0usize;
        let mut failure_reason = None;
        let mut source_filepath = None;

        if let Ok(raw) = fs::read_to_string(&json_path) {
            if let Ok(v) = serde_json::from_str::<Value>(&raw) {
                if let Some(n) = v.pointer("/local_static/file_name").and_then(|x| x.as_str()) {
                    file_name = n.to_string();
                }
                if let Some(vd) = v.pointer("/ai_analysis/verdict").and_then(|x| x.as_str()) {
                    verdict = vd.to_string();
                }
                if let Some(rs) = v.pointer("/ai_analysis/risk_score").and_then(|x| x.as_u64()) {
                    risk_score = rs as u8;
                }
                if let Some(sp) = v
                    .get("scanner_providers")
                    .or_else(|| v.get("scanner_provider"))
                    .and_then(|x| x.as_str())
                {
                    scanners_label = sp.to_string();
                }
                if let Some(ga) = v.get("generated_at").and_then(|x| x.as_str()) {
                    generated_at = readable_time(ga);
                    sort_key = ga.to_string();
                }
                if let Some(st) = v
                    .get("scan_status")
                    .and_then(|x| serde_json::from_value::<ScanRecordStatus>(x.clone()).ok())
                {
                    scan_status = if st == ScanRecordStatus::InProgress {
                        ScanRecordStatus::Incomplete
                    } else {
                        st
                    };
                }
                if let Some(rs) = v
                    .get("resume_state")
                    .and_then(|x| serde_json::from_value::<ScanResumeState>(x.clone()).ok())
                {
                    failure_reason = rs.failure_reason.clone();
                    if !rs.filepath.is_empty() {
                        source_filepath = Some(PathBuf::from(&rs.filepath));
                    }
                    total_scanners = rs.planned_providers.len() + usize::from(rs.planned_local_enabled);
                    if rs.local_completed {
                        completed_scanners += 1;
                    }
                }
                if source_filepath.is_none() {
                    if let Some(fp) = v.pointer("/local_static/file_path").and_then(|x| x.as_str()) {
                        if !fp.is_empty() {
                            source_filepath = Some(PathBuf::from(fp));
                        }
                    }
                }
                if let Some(results) = v.pointer("/multi_scanner/results").and_then(|x| x.as_array()) {
                    if total_scanners == 0 {
                        total_scanners = results.len();
                    }
                    let done_cloud = results
                        .iter()
                        .filter(|r| {
                            r.get("intel").is_some_and(|i| !i.is_null())
                                || r.get("error").and_then(|e| e.as_str()) == Some("Skipped by user")
                        })
                        .count();
                    completed_scanners += done_cloud;
                }
            }
        }

        entries.push(HistoryEntry {
            folder_name,
            dir,
            display_name: file_name,
            scanners_label,
            generated_at,
            sort_key,
            stamp,
            kind: HistoryKind::FileScan {
                html_path,
                verdict,
                risk_score,
                scan_status,
                completed_scanners,
                total_scanners,
                failure_reason,
                source_filepath,
            },
        });
    }
    entries.sort_by(|a, b| b.sort_key.cmp(&a.sort_key).then_with(|| b.folder_name.cmp(&a.folder_name)));
    entries.truncate(MAX_HISTORY_ENTRIES);
    entries
}

fn is_extractable_archive_or_sfx(local: &LocalStaticReport, bundle: &MultiScanBundle) -> bool {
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

fn find_7z_binary() -> Option<PathBuf> {
    if let Some(p) = find_bundled_tool("7z.exe").or_else(|| find_bundled_tool("7za.exe")) {
        return Some(p);
    }
    for candidate in [
        r"C:\Program Files\7-Zip\7z.exe",
        r"C:\Program Files (x86)\7-Zip\7z.exe",
    ] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    let mut cmd = std::process::Command::new("7z");
    cmd.arg("-h");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    if cmd.output().is_ok() {
        return Some(PathBuf::from("7z"));
    }
    None
}

fn collect_all_extracted_files(root: &Path, max_files: usize) -> Vec<PathBuf> {
    fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>, max_files: usize) {
        if depth > 4 || out.len() >= max_files {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else { return };
        for ent in rd.flatten() {
            if out.len() >= max_files {
                break;
            }
            let p = ent.path();
            if p.is_dir() {
                walk(&p, depth + 1, out, max_files);
            } else if p.is_file() {
                out.push(p);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, 0, &mut out, max_files);
    out
}

/// Read-only extraction of an archive or SFX executable into `reports/_extracted/<stem>_<ts>/`.
/// Never executes any extracted file.
fn extract_archive_for_audit(archive_path: &Path, reports_dir: &Path) -> anyhow::Result<PathBuf> {
    anyhow::ensure!(archive_path.is_file(), "Source archive file no longer exists on disk.");
    let raw_stem = archive_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive".into());
    let safe_stem: String = raw_stem
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .take(36)
        .collect();
    let ts = Local::now().format("%Y%m%d_%H%M%S");
    let out_dir = reports_dir
        .join("_extracted")
        .join(format!("{safe_stem}_{ts}"));
    fs::create_dir_all(&out_dir)?;

    let has_files = |dir: &Path| {
        collect_all_extracted_files(dir, 20)
            .iter()
            .any(|p| p.metadata().is_ok_and(|m| m.len() > 0))
    };
    let mut last_err = String::new();
    let seven_z = find_7z_binary();

    if let Some(ref seven_z) = seven_z {
        // No password first, then the ones commonly used for malware samples and shared releases.
        for password in ["-", "infected", "123"] {
            let mut cmd = std::process::Command::new(seven_z);
            cmd.arg("x")
                .arg("-y")
                .arg(format!("-p{password}"))
                .arg(format!("-o{}", out_dir.display()))
                .arg("--")
                .arg(archive_path);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x08000000);
            }
            let out = match cmd.output() {
                Ok(out) => out,
                Err(e) => {
                    last_err = format!("7z launch error: {e}");
                    break;
                }
            };
            let stderr = String::from_utf8_lossy(&out.stderr);
            let text = format!("{stderr} {}", String::from_utf8_lossy(&out.stdout)).to_lowercase();
            let encrypted = text.contains("wrong password") || text.contains("encrypted archive");
            // A damaged archive may still yield usable files; a wrong password only yields garbage.
            if !encrypted && has_files(&out_dir) {
                return Ok(out_dir);
            }
            let _ = fs::remove_dir_all(&out_dir);
            if !encrypted {
                fs::create_dir_all(&out_dir)?;
                last_err = stderr.trim().chars().take(140).collect();
                break;
            }
            if password == "123" {
                anyhow::bail!(
                    "it is password-protected. Extract it yourself with its password, then drop the folder here."
                );
            }
            fs::create_dir_all(&out_dir)?;
        }
    }

    // Fallback: Windows built-in tar.exe (bsdtar handles .zip, .tar, .7z, .cab on Windows 10/11)
    let windir = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let mut tar_cmd = std::process::Command::new(Path::new(&windir).join("System32").join("tar.exe"));
    tar_cmd
        .arg("-xf")
        .arg(archive_path)
        .arg("-C")
        .arg(&out_dir);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        tar_cmd.creation_flags(0x08000000);
    }
    match tar_cmd.output() {
        Ok(out) => {
            if out.status.success() && has_files(&out_dir) {
                return Ok(out_dir);
            }
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !stderr.trim().is_empty() {
                last_err = stderr.trim().chars().take(140).collect();
            }
        }
        Err(e) => {
            if last_err.is_empty() {
                last_err = format!("tar.exe error: {e}");
            }
        }
    }

    let _ = fs::remove_dir_all(&out_dir);
    if seven_z.is_none() {
        anyhow::bail!(
            "Could not extract archive ({last_err}). Install 7-Zip (or place 7z.exe in tools/) to extract RAR/SFX/7z payloads."
        );
    }
    anyhow::bail!(
        "{}",
        if last_err.is_empty() {
            "No inner files could be extracted from this archive.".to_string()
        } else {
            last_err
        }
    )
}
