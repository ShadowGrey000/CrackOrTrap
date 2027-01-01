//! Finds new files in the Downloads folder once they are complete.

use crate::targets::is_auditable;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub const POLL_SECS: u64 = 4;

type Stamp = (u64, Option<SystemTime>);

enum Seen {
    /// Reported already, or there before watching started.
    Known(Stamp),
    /// New or changed since the last look. It may still be downloading.
    Growing(Stamp),
}

pub struct DownloadWatcher {
    dir: PathBuf,
    seen: HashMap<PathBuf, Seen>,
}

fn scan(dir: &Path) -> Vec<(PathBuf, Stamp)> {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let (path, meta) = (e.path(), e.metadata().ok()?);
            // Browsers use names such as .crdownload and .part until a download is complete.
            (meta.is_file() && meta.len() > 0 && is_auditable(&path)).then(|| (path, (meta.len(), meta.modified().ok())))
        })
        .collect()
}

impl DownloadWatcher {
    /// Files that are already there are not reported.
    pub fn new(dir: PathBuf) -> Self {
        let seen = scan(&dir).into_iter().map(|(path, stamp)| (path, Seen::Known(stamp))).collect();
        Self { dir, seen }
    }

    /// New files that did not change since the last call.
    pub fn poll(&mut self) -> Vec<PathBuf> {
        let now = scan(&self.dir);
        let mut ready = Vec::new();
        let mut seen = HashMap::with_capacity(now.len());
        for (path, stamp) in now {
            let state = match self.seen.get(&path) {
                Some(Seen::Known(old)) if *old == stamp => Seen::Known(stamp),
                Some(Seen::Growing(old)) if *old == stamp => {
                    ready.push(path.clone());
                    Seen::Known(stamp)
                }
                _ => Seen::Growing(stamp),
            };
            seen.insert(path, state);
        }
        self.seen = seen;
        ready
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_download_is_reported_once_and_only_when_complete() {
        let dir = std::env::temp_dir().join(format!("cot_downloads_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("old.exe"), "old").unwrap();
        let mut watcher = DownloadWatcher::new(dir.clone());
        assert!(watcher.poll().is_empty());

        fs::write(dir.join("new.exe.crdownload"), "part").unwrap();
        fs::write(dir.join("photo.jpg"), "picture").unwrap();
        let new = dir.join("new.exe");
        fs::write(&new, "first part").unwrap();
        assert!(watcher.poll().is_empty());
        fs::write(&new, "first part and more").unwrap();
        assert!(watcher.poll().is_empty(), "still growing");
        assert_eq!(watcher.poll(), [new]);
        assert!(watcher.poll().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }
}
