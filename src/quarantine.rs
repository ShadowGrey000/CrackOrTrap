//! Moves dangerous files out of the way. The stored copy is scrambled, so it can neither run by
//! accident nor trip an antivirus, and can be put back.

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const KEY: &[u8] = b"CrackOrTrap quarantine, not encryption";
const INFO_FILE: &str = "info.json";
const DATA_FILE: &str = "file.quarantined";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantinedFile {
    /// Name of its folder inside the quarantine.
    pub id: String,
    pub original_path: PathBuf,
    pub sha256: String,
    pub size_bytes: u64,
    pub quarantined_at: String,
    pub verdict: String,
}

impl QuarantinedFile {
    pub fn file_name(&self) -> String {
        self.original_path.file_name().unwrap_or_default().to_string_lossy().to_string()
    }
}

/// Copy `from` to the new file `to`, scrambling or unscrambling it. Returns the SHA-256 of the
/// unscrambled content and the size.
fn copy_scrambled(from: &Path, to: &Path, hash_input: bool) -> Result<(String, u64)> {
    let mut input = File::open(from).with_context(|| format!("Cannot read {}", from.display()))?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(to)
        .with_context(|| format!("Cannot create {}", to.display()))?;
    let mut hash = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut size = 0usize;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &mut buf[..n];
        if hash_input {
            hash.update(&*chunk);
        }
        for (i, byte) in chunk.iter_mut().enumerate() {
            *byte ^= KEY[(size + i) % KEY.len()];
        }
        if !hash_input {
            hash.update(&*chunk);
        }
        output.write_all(chunk)?;
        size += n;
    }
    output.sync_all()?;
    Ok((hex::encode(hash.finalize()), size as u64))
}

/// Move `file` into the quarantine. It must still be the file that was scanned.
pub fn add(root: &Path, file: &Path, expected_sha256: &str, verdict: &str) -> Result<QuarantinedFile> {
    ensure!(
        fs::symlink_metadata(file).is_ok_and(|m| m.is_file()),
        "The file is no longer at {}",
        file.display()
    );
    let now = chrono::Local::now();
    let id = format!("{}_{}", now.format("%Y%m%d_%H%M%S%3f"), expected_sha256.get(..12).unwrap_or("file"));
    let dir = root.join(&id);
    fs::create_dir_all(root)?;
    fs::create_dir(&dir).context("Cannot create the quarantine folder")?;
    let store = || -> Result<QuarantinedFile> {
        let (sha256, size_bytes) = copy_scrambled(file, &dir.join(DATA_FILE), true)?;
        ensure!(
            sha256.eq_ignore_ascii_case(expected_sha256),
            "The file changed since it was scanned. Scan it again first."
        );
        let entry = QuarantinedFile {
            id,
            original_path: file.to_path_buf(),
            sha256,
            size_bytes,
            quarantined_at: now.to_rfc3339(),
            verdict: verdict.into(),
        };
        fs::write(dir.join(INFO_FILE), serde_json::to_string_pretty(&entry)?)?;
        fs::remove_file(file).context("The file cannot be removed. Close the program that uses it and try again")?;
        Ok(entry)
    };
    store().inspect_err(|_| {
        // Nothing was removed yet, so the original is intact.
        let _ = fs::remove_dir_all(&dir);
    })
}

/// Everything in the quarantine, newest first.
pub fn list(root: &Path) -> Vec<QuarantinedFile> {
    let Ok(dirs) = fs::read_dir(root) else { return Vec::new() };
    let mut items: Vec<QuarantinedFile> = dirs
        .flatten()
        .filter_map(|d| {
            let info = fs::read(d.path().join(INFO_FILE)).ok()?;
            let entry: QuarantinedFile = serde_json::from_slice(&info).ok()?;
            // The id is used as a path, so it has to be the folder it was found in.
            (d.file_name().to_string_lossy() == entry.id).then_some(entry)
        })
        .collect();
    items.sort_by(|a, b| b.id.cmp(&a.id));
    items
}

/// Put a file back where it was. Never overwrites anything.
pub fn restore(root: &Path, entry: &QuarantinedFile) -> Result<()> {
    let target = &entry.original_path;
    ensure!(!target.exists(), "There is already a file at {}", target.display());
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let dir = root.join(&entry.id);
    let (sha256, _) = copy_scrambled(&dir.join(DATA_FILE), target, false)?;
    if sha256 != entry.sha256 {
        let _ = fs::remove_file(target);
        anyhow::bail!("The quarantined copy is damaged, so it was not restored.");
    }
    fs::remove_dir_all(dir).context("The file was restored, but its quarantine copy could not be removed")
}

pub fn delete(root: &Path, entry: &QuarantinedFile) -> Result<()> {
    fs::remove_dir_all(root.join(&entry.id)).context("Cannot delete the quarantined file")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_go_in_scrambled_and_come_back_unchanged() {
        let base = std::env::temp_dir().join(format!("cot_quarantine_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let (root, file) = (base.join("q"), base.join("bad.exe"));
        let content: Vec<u8> = b"MZ".iter().copied().chain((0..3_000_000u32).map(|i| i as u8)).collect();
        fs::write(&file, &content).unwrap();
        let sha = hex::encode(Sha256::digest(&content));

        assert!(add(&root, &file, &"0".repeat(64), "x").is_err());
        assert!(file.exists() && list(&root).is_empty(), "a changed file must stay where it is");

        let entry = add(&root, &file, &sha, "MALICIOUS_NON_CRACK").unwrap();
        assert!(!file.exists());
        assert!(!fs::read(root.join(&entry.id).join(DATA_FILE)).unwrap().starts_with(b"MZ"));
        assert_eq!(list(&root).len(), 1);

        fs::write(&file, b"something else").unwrap();
        assert!(restore(&root, &entry).is_err(), "must not overwrite");
        fs::remove_file(&file).unwrap();
        restore(&root, &entry).unwrap();
        assert_eq!(fs::read(&file).unwrap(), content);
        assert!(list(&root).is_empty());

        let entry = add(&root, &file, &sha, "x").unwrap();
        delete(&root, &entry).unwrap();
        assert!(list(&root).is_empty() && !file.exists());
        fs::remove_dir_all(base).unwrap();
    }
}
