//! Folder expansion shared by the desktop GUI and the CLI, so both audit exactly the same files.

use std::fs;
use std::path::{Path, PathBuf};

/// Maximum number of files queued from a single folder audit.
pub const MAX_FOLDER_FILES: usize = 50;

const MAX_DEPTH: usize = 6;
const MAX_CANDIDATES: usize = 5_000;

const HIGH_PRIORITY: &[&str] = &[
    "exe", "msi", "msp", "lnk", "bat", "cmd", "ps1", "vbs", "hta", "scr",
];
const MEDIUM_PRIORITY: &[&str] = &[
    "dll", "ocx", "sys", "cpl", "js", "jse", "vbe", "wsf", "reg", "jar", "com", "pif", "zip", "7z",
    "rar", "iso", "img", "cab",
];
const SKIPPED_DIRS: &[&str] = &[".git", "node_modules", "target", "__pycache__"];

pub struct FolderTargets {
    /// `(absolute path, path relative to the audited folder)`, most dangerous file types first.
    pub files: Vec<(PathBuf, String)>,
    /// How many auditable files exist in total (may be larger than `files.len()`).
    pub total_found: usize,
}

fn priority(path: &Path) -> Option<u8> {
    let ext = path.extension()?.to_string_lossy().to_lowercase();
    if HIGH_PRIORITY.contains(&ext.as_str()) {
        Some(0)
    } else if MEDIUM_PRIORITY.contains(&ext.as_str()) {
        Some(1)
    } else {
        None
    }
}

/// True for file types that can carry malware: programs, scripts, shortcuts, installers, archives.
pub fn is_auditable(path: &Path) -> bool {
    priority(path).is_some()
}

/// Recursively collect auditable files (executables, shortcuts, scripts, installers, archives).
pub fn collect_folder_targets(root: &Path, max_files: usize) -> FolderTargets {
    fn walk(base: &Path, dir: &Path, depth: usize, out: &mut Vec<(u8, String, PathBuf)>) {
        if depth > MAX_DEPTH || out.len() >= MAX_CANDIDATES {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                let name = entry.file_name().to_string_lossy().to_lowercase();
                if !SKIPPED_DIRS.contains(&name.as_str()) {
                    walk(base, &path, depth + 1, out);
                }
                continue;
            }
            let Some(priority) = priority(&path) else { continue };
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .to_string();
            out.push((priority, rel, path));
        }
    }

    let mut found = Vec::new();
    walk(root, root, 0, &mut found);
    found.sort_by_cached_key(|(priority, rel, _)| (*priority, rel.to_lowercase()));
    let total_found = found.len();
    FolderTargets {
        files: found
            .into_iter()
            .take(max_files)
            .map(|(_, rel, path)| (path, rel))
            .collect(),
        total_found,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_targets_are_recursive_prioritized_and_report_the_full_count() {
        let root = std::env::temp_dir().join(format!("cot_targets_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::create_dir_all(root.join("node_modules")).unwrap();
        for file in ["lib.dll", "a/b/Setup.EXE", "notes.txt", "run.bat", "node_modules/x.exe"] {
            fs::write(root.join(file), b"x").unwrap();
        }
        let targets = collect_folder_targets(&root, 2);
        let _ = fs::remove_dir_all(&root);
        assert_eq!(targets.total_found, 3);
        assert_eq!(targets.files.len(), 2);
        assert!(targets.files[0].1.ends_with("Setup.EXE"));
        assert_eq!(targets.files[1].1, "run.bat");
    }
}
