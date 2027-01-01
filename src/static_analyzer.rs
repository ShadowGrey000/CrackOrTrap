//! Lightweight static-triage coordinator for the `CrackOrTrap` UI & CLI binary.
//! Delegates heavy offline PE, Archive, LNK, Authenticode, IOC, and YARA-X analysis
//! to the standalone `tools/crackortrap-static.exe` worker so the UI executable stays
//! small and free of `yara-x`/JIT/PE-parser code.

pub use crate::static_types::*;

use crate::scanner::{find_bundled_tool, ScannerChild};
use anyhow::{anyhow, Context, Result};
use std::ffi::OsStr;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

/// Run the worker and decode its JSON reply. `None` when the user skipped it.
fn run_static_worker<T: serde::de::DeserializeOwned>(
    worker_exe: &Path,
    args: &[&OsStr],
    checkpoint: &impl Fn() -> Result<bool>,
) -> Result<Option<T>> {
    let mut cmd = Command::new(worker_exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }

    let mut proc = ScannerChild::spawn(cmd, worker_exe)?;

    let mut stdout_pipe = proc
        .child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("Failed capturing static worker stdout"))?;
    let mut stderr_pipe = proc
        .child
        .stderr
        .take()
        .ok_or_else(|| anyhow!("Failed capturing static worker stderr"))?;

    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_pipe.read_to_end(&mut buf);
        buf
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf);
        buf
    });

    let status = loop {
        if !checkpoint()? {
            drop(proc);
            let _ = out_handle.join();
            let _ = err_handle.join();
            return Ok(None);
        }
        if let Some(status) = proc.child.try_wait()? {
            break status;
        }
        thread::sleep(Duration::from_millis(60));
    };

    drop(proc);
    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();

    if !checkpoint()? {
        return Ok(None);
    }
    if !status.success() {
        let msg = String::from_utf8_lossy(&stderr).trim().to_string();
        return Err(anyhow!(
            "Static worker exited with {}: {}",
            status,
            if msg.is_empty() { "unknown error" } else { &msg }
        ));
    }

    serde_json::from_slice(&stdout)
        .map(Some)
        .context("Failed decoding JSON output from crackortrap-static worker")
}

/// Compare a file with the clean original it is said to be based on. Both are only read.
pub fn compare_with_original(filepath: &Path, original: &Path, rules_dir: &Path) -> Result<FileComparison> {
    let worker = find_bundled_tool("crackortrap-static.exe")
        .context("tools/crackortrap-static.exe is missing, so files cannot be compared")?;
    let args = ["--rules-dir".as_ref(), rules_dir.as_os_str(), "--compare".as_ref(), original.as_os_str(), filepath.as_os_str()];
    run_static_worker(&worker, &args, &|| Ok(true))?.context("The comparison was stopped")
}

pub fn run_local_static_analysis_controlled(
    filepath: &Path,
    rules_dir: &Path,
    deep_pe_yarax: bool,
    checkpoint: impl Fn() -> Result<bool>,
) -> Result<(LocalStaticReport, bool)> {
    let (mut report, completed) = analyze(filepath, rules_dir, deep_pe_yarax, checkpoint)?;
    report.origin = crate::origin::read(filepath);
    Ok((report, completed))
}

fn analyze(
    filepath: &Path,
    rules_dir: &Path,
    deep_pe_yarax: bool,
    checkpoint: impl Fn() -> Result<bool>,
) -> Result<(LocalStaticReport, bool)> {
    if deep_pe_yarax && checkpoint()? {
        if let Some(worker_exe) = find_bundled_tool("crackortrap-static.exe") {
            match run_static_worker(&worker_exe, &["--rules-dir".as_ref(), rules_dir.as_os_str(), filepath.as_os_str()], &checkpoint) {
                Ok(Some(report)) => return Ok((report, true)),
                Err(err) => {
                    // Propagate cancellation, but never let a crashed worker sink the whole scan:
                    // the cloud scanners only need the hashes.
                    checkpoint()?;
                    let metrics = compute_basic_metrics(filepath, &checkpoint)?;
                    return Ok((
                        build_hash_only_report(
                            metrics,
                            "Unavailable (local analysis failed)",
                            "yara-x (failed)",
                            Some(format!("Local PE & YARA-X analysis failed: {err:#}")),
                        ),
                        false,
                    ));
                }
                Ok(None) => {
                    // User skipped deep local analysis — still compute hashes for cloud scanners.
                    let metrics = compute_basic_metrics(filepath, &checkpoint)?;
                    return Ok((
                        build_hash_only_report(
                            metrics,
                            "Skipped by user",
                            "yara-x (skipped)",
                            None,
                        ),
                        false,
                    ));
                }
            }
        } else {
            // Standalone CrackOrTrap.exe without tools/crackortrap-static.exe — degrade cleanly to hash-only.
            let metrics = compute_basic_metrics(filepath, &checkpoint)?;
            return Ok((
                build_hash_only_report(
                    metrics,
                    "Skipped (tools/crackortrap-static.exe not found)",
                    "yara-x (worker not found)",
                    Some(
                        "tools/crackortrap-static.exe not found next to CrackOrTrap.exe — running hash-only triage."
                            .into(),
                    ),
                ),
                false,
            ));
        }
    }

    let metrics = compute_basic_metrics(filepath, &checkpoint)?;
    let status = if deep_pe_yarax {
        "Skipped by user"
    } else {
        "Skipped (Local PE & YARA-X disabled)"
    };
    Ok((
        build_hash_only_report(metrics, status, "yara-x (skipped)", None),
        false,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::fs;

    #[test]
    fn skipped_local_analysis_still_hashes_the_file() {
        let project = Path::new(env!("CARGO_MANIFEST_DIR"));
        let filepath = project.join("Cargo.toml");
        let (report, analyzed) =
            run_local_static_analysis_controlled(&filepath, &project.join("rules"), true, || {
                Ok(false)
            })
            .unwrap();
        assert!(!analyzed);
        assert_eq!(report.authenticode["Status"], "Skipped by user");
        assert_eq!(
            report.sha256,
            hex::encode(Sha256::digest(fs::read(filepath).unwrap()))
        );
    }
}
