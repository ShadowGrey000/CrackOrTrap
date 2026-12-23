//! Native Rust Cyber-SOC Multi-Scanner — Parallel Cloud Scanners + YARA-X + Switchable AI.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]
// Scanner entry points take the client, settings, limits and progress hooks separately.
#![allow(clippy::too_many_arguments)]

mod ai_analyst;
mod config;
mod gui;
mod reporter;
mod rules_data;
mod scan_control;
mod scanner;
mod static_analyzer;
mod static_types;
mod targets;

use ai_analyst::{build_incomplete_analysis, AiAnalyst};
use anyhow::Result;
use clap::Parser;
use colored::Colorize;
use config::{
    load_config_or_default, run_settings_menu, AppConfig, AppPaths, ScannerProvider,
};
use indicatif::{ProgressBar, ProgressStyle};
use reporter::{
    generate_markdown_report, render_terminal_report, save_reports_with_status, ScanRecordStatus,
    ScanResumeState,
};
use scanner::collect_multi_scan_intelligence;
use static_analyzer::run_local_static_analysis_controlled;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use targets::{collect_folder_targets, MAX_FOLDER_FILES};

#[cfg(windows)]
extern "system" {
    fn AttachConsole(dw_process_id: u32) -> i32;
}

#[cfg(windows)]
fn attach_parent_console_if_cli() {
    let args: Vec<String> = std::env::args().collect();
    let wants_console = args.iter().any(|a| {
        matches!(
            a.as_str(),
            "--cli" | "--no-pause" | "-h" | "--help" | "-V" | "--version"
        )
    });
    if wants_console {
        unsafe {
            let _ = AttachConsole(0xFFFF_FFFF);
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "crackortrap",
    version,
    about = "Native Rust Cyber-SOC Multi-Scanner powered by VirusTotal, MetaDefender, Hybrid Analysis, MalwareBazaar, YARA-X & AI"
)]
struct Cli {
    /// File(s) or folder(s) to scan (passed automatically by Windows Send To)
    targets: Vec<PathBuf>,

    /// Launch in terminal CLI mode instead of the Cyber-SOC desktop GUI
    #[arg(long)]
    cli: bool,

    /// Open API & Scanners settings immediately
    #[arg(long, alias = "settings")]
    config: bool,

    /// Comma-separated scanners to enable for this run (virustotal, hybrid_analysis, malwarebazaar, threatfox, triage, filescan, otx, metadefender, defender, die, capa, floss)
    #[arg(long)]
    scanners: Option<String>,

    /// Override AI provider (gemini, openai, openrouter, groq, deepseek, lmstudio, ollama, anthropic)
    #[arg(long)]
    ai_provider: Option<String>,

    /// Override AI API key for this run
    #[arg(long)]
    ai_key: Option<String>,

    /// Override AI base URL for this run
    #[arg(long)]
    ai_url: Option<String>,

    /// Override AI model name for this run
    #[arg(long)]
    ai_model: Option<String>,

    /// Force a fresh cloud re-analysis even if cached
    #[arg(long)]
    rescan: bool,

    /// Wait politely across rate limits to fetch extra VirusTotal relationships
    #[arg(long)]
    deep: bool,

    /// Hash lookup + local static/YARA-X only (never upload unknown files)
    #[arg(long)]
    no_upload: bool,

    /// Automatically open the generated HTML dashboard in your browser
    #[arg(long)]
    open_html: bool,

    /// Run headless in CLI mode and exit immediately when done
    #[arg(long)]
    no_pause: bool,
}

/// Spinner on a terminal, plain timestamped lines when the output goes to a file or pipe.
#[derive(Clone)]
struct Progress {
    spinner: Option<ProgressBar>,
    started: Instant,
}

impl Progress {
    fn new(msg: &str) -> Self {
        let spinner = io::stderr().is_terminal().then(|| {
            let pb = ProgressBar::new_spinner();
            pb.set_style(
                ProgressStyle::with_template("{spinner:.cyan} {msg}")
                    .unwrap()
                    .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏", "✔"]),
            );
            pb.enable_steady_tick(Duration::from_millis(90));
            pb
        });
        let progress = Self { spinner, started: Instant::now() };
        progress.set_message(msg);
        progress
    }

    fn set_message(&self, msg: impl Into<String>) {
        let msg = msg.into();
        match &self.spinner {
            Some(pb) => pb.set_message(msg),
            None => eprintln!("  [{:>5.1}s] {msg}", self.started.elapsed().as_secs_f32()),
        }
    }

    fn finish_and_clear(&self) {
        if let Some(pb) = &self.spinner {
            pb.finish_and_clear();
        }
    }
}

fn prompt_line(prompt: &str) -> String {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut buf = String::new();
    let _ = io::stdin().read_line(&mut buf);
    buf.trim().to_string()
}

fn expand_targets(raw: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for p in raw {
        // The offline engines run in their own folders, so relative paths would not resolve there.
        let p = std::path::absolute(p).unwrap_or_else(|_| p.clone());
        if p.is_file() {
            out.push(p);
        } else if p.is_dir() {
            let folder = collect_folder_targets(&p, MAX_FOLDER_FILES);
            if folder.total_found > folder.files.len() {
                println!(
                    "{} {}: scanning the first {} of {} auditable files",
                    "[!]".yellow().bold(),
                    p.display(),
                    folder.files.len(),
                    folder.total_found
                );
            }
            out.extend(folder.files.into_iter().map(|(path, _)| path));
        } else {
            println!("{} Path not found: {}", "[!]".red().bold(), p.display());
        }
    }
    out
}

/// Apply per-run command line overrides. Returns true when anything was overridden.
fn apply_cli_overrides(cfg: &mut AppConfig, cli: &Cli) -> Result<bool> {
    let mut overridden = false;
    if let Some(ref list) = cli.scanners {
        let wanted = list
            .split(',')
            .map(str::trim)
            .filter(|tok| !tok.is_empty())
            .map(|tok| {
                ScannerProvider::from_str_loose(tok)
                    .ok_or_else(|| {
                        let names = ScannerProvider::ALL.map(|p| p.as_str()).join(", ");
                        anyhow::anyhow!("Unknown scanner '{tok}' in --scanners. Use any of: {names} (the local PE & YARA-X engine is switched in Settings)")
                    })
            })
            .collect::<Result<Vec<_>>>()?;
        for p in ScannerProvider::ALL {
            cfg.scanners.get_mut(p).enabled = wanted.contains(&p);
        }
        overridden = true;
    }
    if [&cli.ai_provider, &cli.ai_key, &cli.ai_url, &cli.ai_model]
        .iter()
        .any(|o| o.is_some())
    {
        cfg.ai.override_primary(
            cli.ai_provider.as_deref(),
            cli.ai_key.as_deref(),
            cli.ai_url.as_deref(),
            cli.ai_model.as_deref(),
        )?;
        overridden = true;
    }
    Ok(overridden)
}

#[derive(Clone, Copy)]
struct CliScanOptions {
    force_rescan: bool,
    allow_upload: bool,
    deep_relationships: bool,
    open_html: bool,
    interactive: bool,
}

async fn scan_single_file_cli(
    filepath: &Path,
    cfg: &mut AppConfig,
    paths: &AppPaths,
    opts: CliScanOptions,
) -> Result<()> {
    let CliScanOptions {
        force_rescan,
        allow_upload,
        deep_relationships,
        open_html,
        interactive,
    } = opts;
    let fname = filepath
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| filepath.display().to_string());

    println!();
    println!(
        "{}  |  Scanners: {}  |  AI: {}",
        format!("CrackOrTrap v{}", env!("CARGO_PKG_VERSION"))
            .bright_cyan()
            .bold(),
        cfg.enabled_scanner_summary().yellow(),
        cfg.ai.primary_profile().display_label(0).magenta()
    );
    println!("Target: {}", fname.bright_white().bold());

    let sp1 = Progress::new(&format!(
        "Phase 1/2: Running local analysis + {} in parallel...",
        cfg.enabled_scanner_summary()
    ));
    let fp_hash = filepath.to_path_buf();
    let (sha256, size_bytes) = tokio::task::spawn_blocking(move || {
        static_analyzer::compute_fast_sha256_and_size(&fp_hash)
    })
    .await??;

    let fp_owned = filepath.to_path_buf();
    let rules_owned = paths.rules_dir.clone();
    let local_enabled = cfg.preferences.enable_local_pe_yarax;
    let local_fut = tokio::task::spawn_blocking(move || {
        run_local_static_analysis_controlled(&fp_owned, &rules_owned, local_enabled, || Ok(true))
    });

    let sp1_c = sp1.clone();
    let multi_fut = async {
        if cfg.scanners.enabled_providers().is_empty() {
            Ok(scanner::MultiScanBundle {
                sha256: sha256.clone(),
                results: vec![],
            })
        } else {
            collect_multi_scan_intelligence(
                cfg,
                filepath,
                &sha256,
                size_bytes,
                force_rescan,
                allow_upload,
                deep_relationships,
                Arc::new(move |msg: String| {
                    sp1_c.set_message(format!("Parallel scan: {msg}"));
                }),
                None,
                None,
            )
            .await
        }
    };

    let (local_join, bundle_res) = tokio::join!(local_fut, multi_fut);
    let (local, local_completed) = local_join??;
    let mut bundle = bundle_res?;
    let sp1_piv = sp1.clone();
    let _ = scanner::pivot_iocs_for_bundle(cfg, &local, &mut bundle, |msg| {
        sp1_piv.set_message(format!("IOC Pivot: {msg}"));
    })
    .await;
    sp1.finish_and_clear();
    let comb = bundle.combined_stats();
    println!(
        "{} Local triage complete | Size: {} | SHA-256: {}... | YARA-X hits: {}",
        "[+]".green().bold(),
        local.size_human.bold(),
        local.sha256.get(..16).unwrap_or(&local.sha256),
        local.yarax.matches.len()
    );
    println!(
        "{} Multi-scanner complete ({}/{} succeeded) | Combined: {}/{} malicious",
        "[+]".green().bold(),
        bundle.successful_count(),
        bundle.results.len(),
        comb.malicious,
        comb.total()
    );

    let sp3 = Progress::new("Phase 2/2: Writing overall & per-scanner AI summaries...");
    let mut analyst = AiAnalyst::new(cfg.ai.timeout_secs)?;
    let ai_result = analyst
        .analyze(cfg, &local, &bundle, |msg| {
            sp3.set_message(format!("Phase 2/2 (AI): {msg}"));
        })
        .await;
    sp3.finish_and_clear();

    let ai_label = if analyst.active_provider_label.is_empty() {
        cfg.ai.primary_profile().display_label(0)
    } else {
        analyst.active_provider_label.clone()
    };
    let mut resume = ScanResumeState {
        filepath: filepath.display().to_string(),
        planned_providers: cfg.scanners.enabled_providers(),
        planned_local_enabled: local_enabled,
        local_completed,
        allow_upload,
        deep_vt: deep_relationships,
        force_rescan,
        failure_reason: None,
        ai_completed: true,
        batch_id: None,
    };
    let (analysis, model_used, compact_telemetry) = match ai_result {
        Ok(done) => done,
        Err(err) => {
            // Keep the finished scanner results: the GUI can retry only the AI step later.
            let reason = format!("AI analysis error: {err:#}");
            let analysis = build_incomplete_analysis(&local, &bundle, "ai_failed", &reason);
            resume.ai_completed = false;
            resume.failure_reason = Some(reason.clone());
            let saved = save_reports_with_status(
                None,
                &paths.reports_dir,
                &local,
                &bundle,
                &analysis,
                &ai_label,
                "failed",
                false,
                ScanRecordStatus::AiFailed,
                Some(&resume),
            )?;
            render_terminal_report(&local, &bundle, &analysis, &ai_label, "failed");
            anyhow::bail!(
                "{reason}\nScanner results were saved to {} (open History in the app to retry the AI step)",
                saved.dir.display()
            );
        }
    };
    render_terminal_report(&local, &bundle, &analysis, &ai_label, &model_used);

    let saved = save_reports_with_status(
        None,
        &paths.reports_dir,
        &local,
        &bundle,
        &analysis,
        &ai_label,
        &model_used,
        cfg.preferences.save_to_desktop,
        ScanRecordStatus::Completed,
        Some(&resume),
    )?;

    println!(
        "\n{} Reports saved to: {}",
        "[+]".green().bold(),
        saved.dir.display().to_string().cyan()
    );

    if open_html || cfg.preferences.auto_open_html {
        let _ = open::that(&saved.html);
    }

    if interactive {
        let mut history: Vec<(String, String)> = Vec::new();
        loop {
            println!(
                "\n{} [H] HTML  [V] Web  [F] Folder  [C] Copy  [A] Ask AI  [S] Settings  [Enter/Q] Exit",
                "Actions:".bright_cyan().bold()
            );
            let choice = prompt_line("  > ");
            if choice.is_empty() || choice.eq_ignore_ascii_case("q") {
                break;
            }
            match choice.to_lowercase().as_str() {
                "h" => { let _ = open::that(&saved.html); }
                "v" => { let _ = open::that(bundle.primary_web_url()); }
                "f" => { let _ = open::that(&saved.dir); }
                "c" => {
                    let md = generate_markdown_report(&local, &bundle, &analysis, &ai_label, &model_used);
                    match arboard::Clipboard::new().and_then(|mut cb| cb.set_text(md)) {
                        Ok(()) => println!("  Copied Markdown summary."),
                        Err(e) => println!("  {} Clipboard error: {e}", "[!]".red().bold()),
                    }
                }
                "s" => {
                    if let Err(e) = run_settings_menu(cfg, &paths.config_path) {
                        println!("  {} Settings were not saved: {e:#}", "[!]".red().bold());
                    }
                }
                _ => {
                    let q = if choice.eq_ignore_ascii_case("a") {
                        prompt_line("  Ask AI > ")
                    } else {
                        choice.clone()
                    };
                    if !q.is_empty() {
                        let progress = Progress::new("Thinking...");
                        let answer = analyst
                            .ask_followup(cfg, &q, &compact_telemetry, &analysis, &history, &mut |status| {
                                progress.set_message(status)
                            })
                            .await;
                        progress.finish_and_clear();
                        match answer {
                            Ok(reply) => {
                                println!("\n{reply}\n");
                                history.push((q, reply));
                            }
                            Err(e) => println!("  {} AI error: {e:#}", "[!]".red().bold()),
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

fn run_cli_mode(cli: Cli, mut cfg: AppConfig, paths: AppPaths) {
    #[cfg(windows)]
    {
        let _ = colored::control::set_virtual_terminal(true);
    }

    if cli.config {
        if let Err(e) = run_settings_menu(&mut cfg, &paths.config_path) {
            eprintln!("{} Settings were not saved: {e:#}", "[!]".red().bold());
            std::process::exit(1);
        }
        return;
    }

    let targets = cli.targets.clone();
    let files = expand_targets(&targets);
    if files.is_empty() {
        eprintln!("{} No valid target file provided.", "[!]".red().bold());
        std::process::exit(1);
    }

    let allow_upload = if cli.no_upload {
        false
    } else {
        cfg.preferences.allow_upload_by_default
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let mut had_err = false;
    for (idx, file) in files.iter().enumerate() {
        let is_last = idx + 1 == files.len();
        let deep_vt = cli.deep || cfg.preferences.deep_vt_relationships;
        if let Err(e) = rt.block_on(scan_single_file_cli(
            file,
            &mut cfg,
            &paths,
            CliScanOptions {
                force_rescan: cli.rescan,
                allow_upload,
                deep_relationships: deep_vt,
                open_html: cli.open_html,
                interactive: !cli.no_pause && is_last,
            },
        )) {
            had_err = true;
            eprintln!("\n{} Scan failed: {e:#}", "[!]".red().bold());
        }
    }

    if had_err {
        std::process::exit(1);
    }
}

fn main() {
    #[cfg(windows)]
    attach_parent_console_if_cli();

    let cli = Cli::parse();
    let paths = AppPaths::resolve();
    let (mut cfg, notice) = load_config_or_default(&paths);
    let stored_cfg = cfg.clone();
    let has_overrides = match apply_cli_overrides(&mut cfg, &cli) {
        Ok(changed) => changed,
        Err(e) => {
            #[cfg(windows)]
            unsafe {
                let _ = AttachConsole(0xFFFF_FFFF);
            }
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

    if cli.cli || cli.no_pause {
        if let Some(notice) = notice {
            eprintln!("{} {notice}", "[!]".yellow().bold());
        }
        run_cli_mode(cli, cfg, paths);
        return;
    }

    let options = gui::LaunchOptions {
        targets: cli
            .targets
            .into_iter()
            .map(|p| std::path::absolute(&p).unwrap_or(p))
            .collect(),
        open_config_first: cli.config,
        deep: cli.deep,
        no_upload: cli.no_upload,
        rescan: cli.rescan,
        saved_cfg: has_overrides.then_some(stored_cfg),
        notice,
    };
    if let Err(e) = gui::launch_gui(cfg, paths, options) {
        eprintln!("GUI failed to launch: {e}");
        std::process::exit(1);
    }
}
