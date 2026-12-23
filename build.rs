use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/icon.ico");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }

    let Some(rc_exe) = find_rc_exe() else {
        println!("cargo:warning=Windows SDK rc.exe not found; skipping EXE icon resource embedding.");
        return;
    };

    // (cargo binary, shipped file name, description shown in Explorer)
    for (bin, exe_name, description) in [
        (
            "crackortrap",
            "CrackOrTrap.exe",
            "CrackOrTrap - Malware vs. Crack Analyzer",
        ),
        (
            "crackortrap-static",
            "crackortrap-static.exe",
            "CrackOrTrap - Local PE & YARA-X Worker",
        ),
    ] {
        let res_file = compile_resource(&rc_exe, bin, exe_name, description);
        println!("cargo:rustc-link-arg-bin={bin}={}", res_file.display());
    }
}

/// The version comes from Cargo.toml, so the file properties always match the release.
fn compile_resource(rc_exe: &Path, bin: &str, exe_name: &str, description: &str) -> PathBuf {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let icon = manifest_dir
        .join("assets")
        .join("icon.ico")
        .to_string_lossy()
        .replace('\\', "\\\\");
    let part = |name: &str| env::var(format!("CARGO_PKG_VERSION_{name}")).expect("package version");
    let (major, minor, patch) = (part("MAJOR"), part("MINOR"), part("PATCH"));

    let script = format!(
        r#"#pragma code_page(65001)
1 ICON "{icon}"

1 VERSIONINFO
FILEVERSION {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName", "CrackOrTrap"
            VALUE "FileDescription", "{description}"
            VALUE "FileVersion", "{major}.{minor}.{patch}.0"
            VALUE "InternalName", "{bin}"
            VALUE "OriginalFilename", "{exe_name}"
            VALUE "ProductName", "CrackOrTrap"
            VALUE "ProductVersion", "{major}.{minor}.{patch}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#
    );

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let rc_file = out_dir.join(format!("{bin}.rc"));
    let res_file = out_dir.join(format!("{bin}.res"));
    fs::write(&rc_file, script).expect("Failed to write the resource script");

    let status = Command::new(rc_exe)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_file)
        .arg(&rc_file)
        .status()
        .expect("Failed to invoke Windows SDK rc.exe");
    assert!(status.success(), "rc.exe failed to compile the resources of {bin}");
    res_file
}

fn find_rc_exe() -> Option<PathBuf> {
    if let Ok(rc) = env::var("RC") {
        let p = PathBuf::from(rc);
        if p.is_file() {
            return Some(p);
        }
    }

    if Command::new("rc.exe").arg("/?").output().is_ok() {
        return Some(PathBuf::from("rc.exe"));
    }

    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86") => "x86",
        _ => "x64",
    };

    let mut roots = Vec::new();
    if let Ok(pf86) = env::var("ProgramFiles(x86)") {
        roots.push(PathBuf::from(pf86).join("Windows Kits").join("10").join("bin"));
    }
    roots.push(PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin"));

    for bin_root in roots {
        if let Some(found) = latest_kit_rc(&bin_root, arch) {
            return Some(found);
        }
    }
    None
}

fn latest_kit_rc(bin_root: &Path, arch: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(bin_root).ok()?;
    let mut versions: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    for ver_dir in versions.into_iter().rev() {
        let candidate = ver_dir.join(arch).join("rc.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
        let fallback_x64 = ver_dir.join("x64").join("rc.exe");
        if fallback_x64.is_file() {
            return Some(fallback_x64);
        }
    }
    None
}
