//! Unpacks archives for an audit. Nothing inside is ever run, and a hostile archive cannot fill the
//! drive, run forever, or place links that lead out of its folder.

use crate::scanner::{find_bundled_tool, ScannerChild};
use crate::win::free_disk_space;
use anyhow::{anyhow, Context, Result};
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub bytes: u64,
    pub files: usize,
    pub time: Duration,
    /// Free space that must stay on the drive.
    pub keep_free: u64,
}

pub const LIMITS: Limits = Limits {
    bytes: 8 << 30,
    files: 50_000,
    time: Duration::from_secs(15 * 60),
    keep_free: 2 << 30,
};

#[derive(Debug)]
pub enum ExtractError {
    /// None of the known passwords opens it. `tried` is true when the user's own password failed.
    NeedsPassword { tried: bool },
    Other(anyhow::Error),
}

impl From<anyhow::Error> for ExtractError {
    fn from(e: anyhow::Error) -> Self {
        Self::Other(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unpacker {
    SevenZip,
    /// Comes with WinRAR.
    UnRar,
    /// Part of Windows. Opens .zip (also with a password), and .tar, .7z, .rar and .cab without one.
    Tar,
}

impl Unpacker {
    fn find(self) -> Option<PathBuf> {
        let (bundled, installed): (&[&str], &str) = match self {
            Self::SevenZip => (&["7z.exe", "7za.exe"], r"7-Zip\7z.exe"),
            Self::UnRar => (&["UnRAR.exe"], r"WinRAR\UnRAR.exe"),
            Self::Tar => {
                let windir = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
                return Some(Path::new(&windir).join("System32").join("tar.exe"));
            }
        };
        bundled.iter().copied().find_map(find_bundled_tool).or_else(|| {
            [r"C:\Program Files", r"C:\Program Files (x86)"]
                .into_iter()
                .map(|dir| Path::new(dir).join(installed))
                .find(|p| p.is_file())
        })
    }

    fn args(self, archive: &Path, out_dir: &Path, password: Option<&str>) -> Vec<OsString> {
        let joined = |prefix: &str, dir: &Path, suffix: &str| {
            let mut arg = OsString::from(prefix);
            arg.push(dir);
            arg.push(suffix);
            arg
        };
        // "-p-" keeps both programs from waiting for somebody to type a password.
        let password_switch = || OsString::from(format!("-p{}", password.unwrap_or("-")));
        match self {
            Self::SevenZip => {
                vec!["x".into(), "-y".into(), password_switch(), joined("-o", out_dir, ""), "--".into(), archive.into()]
            }
            // -ol-: do not create links.
            Self::UnRar => vec![
                "x".into(),
                "-y".into(),
                "-ol-".into(),
                password_switch(),
                "--".into(),
                archive.into(),
                joined("", out_dir, "\\"),
            ],
            Self::Tar => {
                let mut args = Vec::new();
                if let Some(password) = password {
                    args.extend(["--passphrase".into(), password.into()]);
                }
                args.extend(["-xf".into(), archive.into(), "-C".into(), out_dir.into()]);
                args
            }
        }
    }

    fn needs_password(self, output: &ToolOutput) -> bool {
        let text = output.text.to_lowercase();
        match self {
            Self::SevenZip => text.contains("wrong password") || text.contains("encrypted archive"),
            // 11 is UnRAR's own code for a wrong password; its messages are translated.
            Self::UnRar => output.code == Some(11),
            Self::Tar => text.contains("passphrase"),
        }
    }
}

fn is_rar(archive: &Path) -> bool {
    let mut magic = [0u8; 4];
    fs::File::open(archive).and_then(|mut f| f.read_exact(&mut magic)).is_ok() && &magic == b"Rar!"
}

/// Visit everything below `dir` without following links.
fn walk(dir: &Path, visit: &mut impl FnMut(&fs::DirEntry, &fs::Metadata)) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        // Metadata of the entry itself, not of what a link points to.
        let Ok(meta) = entry.metadata() else { continue };
        visit(&entry, &meta);
        if meta.is_dir() {
            walk(&entry.path(), visit);
        }
    }
}

/// The files unpacked into `root`, up to `max`.
pub fn extracted_files(root: &Path, max: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    walk(root, &mut |entry, meta| {
        if meta.is_file() && out.len() < max {
            out.push(entry.path());
        }
    });
    out
}

fn has_content(dir: &Path) -> bool {
    let mut found = false;
    walk(dir, &mut |_, meta| found |= meta.is_file() && meta.len() > 0);
    found
}

fn remove_links(dir: &Path) {
    let mut links = Vec::new();
    walk(dir, &mut |entry, meta| {
        if meta.file_type().is_symlink() {
            links.push(entry.path());
        }
    });
    for link in links {
        // Directory links and junctions are removed as directories; neither touches the target.
        let _ = fs::remove_file(&link).or_else(|_| fs::remove_dir(&link));
    }
}

fn over_limit(out_dir: &Path, limits: &Limits) -> Option<String> {
    let (mut bytes, mut files) = (0u64, 0usize);
    walk(out_dir, &mut |_, meta| {
        bytes += meta.len();
        files += 1;
    });
    if bytes > limits.bytes {
        Some(format!("it unpacks to more than {}", crate::static_analyzer::format_size(limits.bytes)))
    } else if files > limits.files {
        Some(format!("it holds more than {} files", limits.files))
    } else if free_disk_space(out_dir).is_some_and(|free| free < limits.keep_free) {
        Some("the drive is almost full".into())
    } else {
        None
    }
}

struct ToolOutput {
    code: Option<i32>,
    text: String,
}

/// Run an unpacker in a job object and stop it, with all its children, at the first broken limit.
fn run_limited(exe: &Path, args: Vec<OsString>, out_dir: &Path, limits: &Limits) -> Result<ToolOutput> {
    let mut cmd = Command::new(exe);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut proc = ScannerChild::spawn(cmd, exe)?;
    let read = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            // Keep the start of the output and drain the rest, so the tool never blocks on a full pipe.
            let mut text = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.by_ref().take(256 * 1024).read_to_end(&mut text);
                let _ = std::io::copy(&mut pipe, &mut std::io::sink());
            }
            text
        })
    };
    let stdout = read(proc.child.stdout.take().map(|p| Box::new(p) as _));
    let stderr = read(proc.child.stderr.take().map(|p| Box::new(p) as _));

    let started = Instant::now();
    let status = loop {
        if let Some(status) = proc.child.try_wait()? {
            break status;
        }
        let checked = Instant::now();
        let broken = if started.elapsed() > limits.time {
            Some(format!("it takes longer than {} minutes", limits.time.as_secs() / 60))
        } else {
            over_limit(out_dir, limits)
        };
        if let Some(reason) = broken {
            drop(proc);
            return Err(anyhow!("Stopped unpacking because {reason}. This can be an archive bomb."));
        }
        // Counting many files takes a while itself; spend at most half the time on it.
        std::thread::sleep(checked.elapsed().max(Duration::from_millis(100)));
    };
    drop(proc);
    let mut text = stderr.join().unwrap_or_default();
    text.push(b' ');
    text.extend(stdout.join().unwrap_or_default());
    // A small bomb can finish between two checks.
    if let Some(reason) = over_limit(out_dir, limits) {
        return Err(anyhow!("Unpacked files were removed because {reason}. This can be an archive bomb."));
    }
    Ok(ToolOutput { code: status.code(), text: String::from_utf8_lossy(&text).into_owned() })
}

/// Unpack an archive or self-extracting program into a new folder below `reports_dir/_extracted`.
pub fn extract(
    archive: &Path,
    reports_dir: &Path,
    password: Option<&str>,
    limits: &Limits,
) -> Result<PathBuf, ExtractError> {
    if !archive.is_file() {
        return Err(anyhow!("The archive no longer exists.").into());
    }
    let stem: String = archive
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') { c } else { '_' })
        .take(36)
        .collect();
    let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S_%3f");
    let out_dir = reports_dir.join("_extracted").join(format!("{stem}_{stamp}"));
    let result = extract_into(archive, &out_dir, password, limits);
    if result.is_ok() {
        remove_links(&out_dir);
    } else {
        let _ = fs::remove_dir_all(&out_dir);
    }
    result.map(|()| out_dir)
}

fn extract_into(archive: &Path, out_dir: &Path, password: Option<&str>, limits: &Limits) -> Result<(), ExtractError> {
    let fresh_dir = || -> Result<()> {
        let _ = fs::remove_dir_all(out_dir);
        fs::create_dir_all(out_dir).context("Cannot create the folder for the unpacked files")
    };
    let first_line = |text: &str| -> String {
        let line = text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or_default();
        line.chars().take(140).collect()
    };
    // Without a password from the user: none, then those common for malware samples and releases.
    let passwords = match password {
        Some(own) => vec![Some(own)],
        None => vec![None, Some("infected"), Some("123")],
    };
    let mut last_error = String::new();
    let mut full_tool = false;

    for unpacker in [Unpacker::SevenZip, Unpacker::UnRar, Unpacker::Tar] {
        if unpacker == Unpacker::UnRar && !is_rar(archive) {
            continue;
        }
        let Some(exe) = unpacker.find() else { continue };
        full_tool |= unpacker != Unpacker::Tar;
        let mut locked = false;
        for candidate in &passwords {
            fresh_dir()?;
            let output = run_limited(&exe, unpacker.args(archive, out_dir, *candidate), out_dir, limits)?;
            locked = unpacker.needs_password(&output);
            // A damaged archive may still give usable files; a wrong password only gives garbage.
            if !locked {
                if has_content(out_dir) && (output.code == Some(0) || unpacker != Unpacker::Tar) {
                    return Ok(());
                }
                if last_error.is_empty() {
                    last_error = first_line(&output.text);
                }
                break;
            }
        }
        if locked {
            return Err(ExtractError::NeedsPassword { tried: password.is_some() });
        }
    }
    if !full_tool {
        return Err(anyhow!(
            "Could not unpack it ({last_error}). Install 7-Zip, or put 7z.exe in the tools folder, to open protected RAR and 7z archives."
        )
        .into());
    }
    Err(if last_error.is_empty() { anyhow!("There are no files in this archive.") } else { anyhow!("{last_error}") }.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn work_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cot_payload_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("in")).unwrap();
        dir
    }

    fn tar(dir: &Path, archive: &Path) {
        let windir = std::env::var_os("SystemRoot").unwrap();
        let tar = Path::new(&windir).join("System32/tar.exe");
        let status = Command::new(tar).args(["-a", "-cf"]).arg(archive).arg("-C").arg(dir).arg(".").status();
        assert!(status.unwrap().success());
    }

    #[test]
    fn an_archive_bomb_is_stopped_and_leaves_nothing_behind() {
        let dir = work_dir("bomb");
        fs::write(dir.join("in/zeros.bin"), vec![0u8; 40 << 20]).unwrap();
        let zip = dir.join("bomb.zip");
        tar(&dir.join("in"), &zip);
        let small = Limits { bytes: 4 << 20, ..LIMITS };
        let Err(ExtractError::Other(e)) = extract(&zip, &dir, None, &small) else { panic!("not stopped") };
        assert!(e.to_string().contains("archive bomb"), "{e}");
        assert_eq!(fs::read_dir(dir.join("_extracted")).unwrap().count(), 0);

        let out = extract(&zip, &dir, None, &LIMITS).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(extracted_files(&out, 10).len(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    /// Every kind of locked archive that the programs on this PC can make.
    #[test]
    fn a_protected_archive_asks_for_its_password() {
        let dir = work_dir("password");
        let text = dir.join("in/a.txt");
        fs::write(&text, "hello").unwrap();
        let tar = Unpacker::Tar.find().unwrap();
        let make = |exe: &Path, args: &[&str], name: &str| {
            let archive = dir.join(name);
            let out = Command::new(exe).current_dir(dir.join("in")).args(args).arg(&archive).arg("a.txt").output().unwrap();
            assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
            archive
        };
        let zip_args =
            |kind| ["-a", "--options", kind, "--passphrase", "my site.com", "-cf"];
        let mut archives = vec![
            make(&tar, &zip_args("zip:encryption=aes256"), "aes.zip"),
            make(&tar, &zip_args("zip:encryption=zipcrypt"), "old.zip"),
        ];
        if let Some(exe) = Unpacker::SevenZip.find() {
            archives.push(make(&exe, &["a", "-pmy site.com", "-mhe=on"], "locked.7z"));
        }
        if let Some(rar) = Unpacker::UnRar.find().map(|p| p.with_file_name("Rar.exe")).filter(|p| p.is_file()) {
            archives.push(make(&rar, &["a", "-pmy site.com"], "files.rar"));
            archives.push(make(&rar, &["a", "-hpmy site.com"], "names.rar"));
        }
        for archive in archives {
            let attempt = |password| extract(&archive, &dir, password, &LIMITS);
            let first = attempt(None);
            assert!(matches!(first, Err(ExtractError::NeedsPassword { tried: false })), "{archive:?} {first:?}");
            let wrong = attempt(Some("no"));
            assert!(matches!(wrong, Err(ExtractError::NeedsPassword { tried: true })), "{archive:?} {wrong:?}");
            let out = attempt(Some("my site.com")).unwrap_or_else(|e| panic!("{archive:?} {e:?}"));
            assert_eq!(fs::read_to_string(out.join("a.txt")).unwrap(), "hello");
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
