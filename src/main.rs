//! Native Rust Cyber-SOC Multi-Scanner — Parallel Cloud Scanners + YARA-X + Switchable AI.
#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

mod ai_analyst;
mod config;
mod gui;
mod reporter;
mod rules_data;
mod scan_control;
mod scanner;
mod static_analyzer;
mod static_types;

use ai_analyst::AiAnalyst;
use anyhow::Result;
use clap::Parser;
use colored::Colorize;
use config::{
    load_config, run_settings_menu, AiProvider, AppConfig, AppPaths, ScannerProvider,
};
use indicatif::{ProgressBar, ProgressStyle};
use reporter::{generate_markdown_report, render_terminal_report, save_reports};
use scanner::collect_multi_scan_intelligence;
use static_analyzer::run_local_static_analysis;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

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

    /// Comma-separated scanners to enable for this run (e.g. virustotal,malwarebazaar,metadefender)
    #[arg(long)]
    scanners: Option<String>,

    /// Override AI provider (gemini, openai_compatible, anthropic)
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

const FOLDER_EXTS: &[&str] = &[
    "exe", "dll", "msi", "scr", "sys", "bat", "cmd", "ps1", "vbs", "js", "hta", "lnk", "jar",
    "zip", "7z", "rar",
];

fn make_spinner(msg: &str) -> ProgressBar {
    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::with_template("{spinner:.cyan} {msg}")
            .unwrap()
            .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏", "✔"]),
    );
    pb.set_message(msg.to_string());
    pb.enable_steady_tick(Duration::from_millis(90));
    pb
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
        if p.is_file() {
            out.push(p.clone());
        } else if p.is_dir() {
            let mut found = Vec::new();
            if let Ok(rd) = std::fs::read_dir(p) {
                for entry in rd.flatten() {
                    let ep = entry.path();
                    if ep.is_file() {
                        let ext = ep
                            .extension()
                            .and_then(|e| e.to_str())
                            .map(|s| s.to_lowercase())
                            .unwrap_or_default();
                        if FOLDER_EXTS.contains(&ext.as_str()) {
                            found.push(ep);
                        }
                    }
                }
            }
            found.sort();
            out.extend(found.into_iter().take(10));
        } else {
            println!("{} Path not found: {}", "[!]".red().bold(), p.display());
        }
    }
    out
}

fn apply_cli_overrides(cfg: &mut AppConfig, cli: &Cli) {
    if let Some(ref list) = cli.scanners {
        for p in ScannerProvider::ALL {
            cfg.scanners.get_mut(p).enabled = false;
        }
        for tok in list.split(',') {
            if let Some(p) = ScannerProvider::from_str_loose(tok) {
                cfg.scanners.get_mut(p).enabled = true;
            }
        }
    }
    let mut ai_overridden = false;
    if let Some(ref p) = cli.ai_provider {
        if let Some(parsed) = AiProvider::from_str_loose(p) {
            cfg.ai.provider = parsed;
            ai_overridden = true;
        }
    }
    if let Some(ref k) = cli.ai_key {
        cfg.ai.api_key = k.trim().to_string();
        ai_overridden = true;
    }
    if let Some(ref u) = cli.ai_url {
        cfg.ai.base_url = u.trim().to_string();
        ai_overridden = true;
    }
    if let Some(ref m) = cli.ai_model {
        cfg.ai.model = m.trim().to_string();
        ai_overridden = true;
    }
    if ai_overridden {
        cfg.ai.ensure_profiles();
        if let Some(first) = cfg.ai.profiles.first_mut() {
            first.enabled = true;
            first.provider = cfg.ai.provider.clone();
            first.api_key = cfg.ai.api_key.clone();
            first.base_url = cfg.ai.base_url.clone();
            first.model = cfg.ai.model.clone();
        }
    }
}

async fn scan_single_file_cli(
    filepath: &Path,
    cfg: &mut AppConfig,
    paths: &AppPaths,
    force_rescan: bool,
    allow_upload: bool,
    deep_relationships: bool,
    open_html: bool,
    interactive: bool,
) -> Result<()> {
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
        cfg.ai.provider.as_str().magenta()
    );
    println!("Target: {}", fname.bright_white().bold());

    let sp1 = make_spinner(&format!(
        "Phase 1/2: Running Local PE/YARA-X + {} ALL in parallel...",
        cfg.enabled_scanner_summary()
    ));
    let fp_hash = filepath.to_path_buf();
    let (sha256, size_bytes) = tokio::task::spawn_blocking(move || {
        static_analyzer::compute_fast_sha256_and_size(&fp_hash)
    })
    .await??;

    let fp_owned = filepath.to_path_buf();
    let rules_owned = paths.rules_dir.clone();
    let local_fut = tokio::task::spawn_blocking(move || run_local_static_analysis(&fp_owned, &rules_owned));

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
    let local = local_join??;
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
        &local.sha256[..16],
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

    let sp3 = make_spinner("Phase 2/2: Synthesizing overall & per-scanner AI summaries...");
    let mut analyst = AiAnalyst::new(cfg.ai.timeout_secs)?;
    let (analysis, model_used, compact_telemetry) = analyst
        .analyze(cfg, &local, &bundle, |msg| {
            sp3.set_message(format!("Phase 3/3 (AI): {msg}"));
        })
        .await?;
    sp3.finish_and_clear();

    let ai_label = if analyst.active_provider_label.is_empty() {
        cfg.ai.provider.as_str().to_string()
    } else {
        analyst.active_provider_label.clone()
    };
    render_terminal_report(&local, &bundle, &analysis, &ai_label, &model_used);

    let saved = save_reports(
        &paths.reports_dir,
        &local,
        &bundle,
        &analysis,
        &ai_label,
        &model_used,
        cfg.preferences.save_to_desktop,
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
                    let _ = arboard::Clipboard::new().and_then(|mut cb| cb.set_text(md));
                }
                "s" => { let _ = run_settings_menu(cfg, &paths.config_path); }
                _ => {
                    let q = if choice.eq_ignore_ascii_case("a") {
                        prompt_line("  Ask AI > ")
                    } else {
                        choice.clone()
                    };
                    if !q.is_empty() {
                        if let Ok(reply) = analyst
                            .ask_followup(cfg, &q, &compact_telemetry, &analysis, &history)
                            .await
                        {
                            println!("\n{reply}\n");
                            history.push((q, reply));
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
        let _ = run_settings_menu(&mut cfg, &paths.config_path);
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
            cli.rescan,
            allow_upload,
            deep_vt,
            cli.open_html,
            !cli.no_pause && is_last,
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
    let mut cfg = load_config(&paths).unwrap_or_default();
    apply_cli_overrides(&mut cfg, &cli);

    if cli.cli || cli.no_pause || cli.targets.len() > 1 {
        run_cli_mode(cli, cfg, paths);
        return;
    }

    let initial_target = cli.targets.into_iter().next().filter(|p| p.is_file());
    if let Err(e) = gui::launch_gui(
        cfg,
        paths,
        initial_target,
        cli.config,
        cli.deep,
        cli.no_upload,
    ) {
        eprintln!("GUI failed to launch: {e}");
        std::process::exit(1);
    }
}
