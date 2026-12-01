# CrackOrTrap

A fast, standalone, native **Windows Rust** desktop security triage & multi-scanner HUD built with `eframe`/`egui` and `tokio`.

Designed to separate **real non-crack malware** (infostealers, RATs, C2, persistence, Defender tampering, crypto clippers) from **expected crack/patcher/packer false positives** by combining **12 parallel cloud & offline security engines**, **5,091 native Rust YARA-X rules**, and a switchable **AI Forensic Analyst**.

> **100% Read-Only:** Scanned files are **never executed** locally. All child processes run silently with `CREATE_NO_WINDOW`.

---

## Screenshots

![Main scanner window](pics/Main.png)

![Scan results](pics/Scan%20results.png)

![Scanner and API settings](pics/Modification.png)

---

## Key Features

- **12 Parallel Scanners (Cloud + 100% Offline)**
  - **Cloud Threat Intel & Sandboxes:** VirusTotal v3, Hybrid Analysis (Falcon Sandbox), MalwareBazaar, ThreatFox, Hatching Tria.ge, FileScan.io, AlienVault OTX, OPSWAT MetaDefender v4.
  - **Offline Local Engines (Zero Upload):** Microsoft Windows Defender (`MpCmdRun.exe -DisableRemediation`), **Detect It Easy** (`diec.exe` packer/protector/compiler ID), **Mandiant FLARE `capa`** (binary capabilities & MITRE ATT&CK), **Mandiant FLARE `FLOSS`** (decoded, stack, tight & static strings), and **Built-in Local PE & YARA-X**.
- **Native Rust YARA-X + YARA-Forge Core (5,091 Rules)**
  - Compiles custom crack-vs-stealer rules (`rules/threat_and_crack.yar`) + **YARA-Forge Core** (`5,081` curated rules) natively in Rust with in-memory `OnceLock` caching for millisecond rescans.
- **Deep Local Static Triage**
  - Windows PE structure, section entropy bars, RWX/packer hints, Authenticode signature verification, suspicious Windows API imports, native **`.lnk` Windows Shortcut** trap parser (exposes hidden PowerShell / `mshta` / `cmd /c` / padded-argument tricks), and **`.zip` / `.7z` / `.rar` / `.iso` / `.msi`** archive & installer inspection.
- **Switchable AI Forensic Analyst & Per-Scanner Q&A**
  - Supports **Google Gemini**, **OpenAI-Compatible** (OpenAI, OpenRouter, Groq, DeepSeek, local LM Studio / Ollama), and **Anthropic Claude**.
  - Plain-English verdict summary + technical breakdown + **`◆ ASK AI FOR <SCANNER>`** button on every tab.
- **1-Click Scan Presets & Drop-a-Folder Audit Queue**
  - Sidebar presets: **`QUICK`** (~5s), **`DEEP`** (all configured cloud + offline engines), and **`OFFLINE`** (zero upload).
  - Drag & drop an entire folder (or right-click → **Send To**) to audit up to 20 executables/DLLs/shortcuts/scripts/archives sequentially with a live **Folder Audit Verdict Table**.
- **Unified Top Search Bar & Local Tool Launchers**
  - Live-filter across all detections, strings, capabilities, signatures, MITRE techniques, and IOCs right from the top header of any tab.
  - Launch local tools directly from their tabs: **`↗ OPEN DIE GUI`**, **`↗ OPEN IN TERMINAL`** (`capa -vv` / `floss`), **`↗ OPEN WIN SECURITY`**, **`↗ RULES FOLDER`**, and **`↗ REPORT FOLDER`**.
- **Encrypted Settings Storage & Portable Backups**
  - All API keys and settings are encrypted at rest in `config.enc` using **Windows DPAPI** (`CryptProtectData`).
  - Built-in **`⬆ EXPORT SETTINGS`** and **`⬇ IMPORT SETTINGS`** buttons create/restore portable password-protected `.cotbackup` files encrypted with **PBKDF2-HMAC-SHA256** (`200,000` iterations) + **Encrypt-then-MAC** (`HMAC-SHA256`). Existing `.vtbackup` files can still be imported.

---

## Quick Start (Windows)

### 1. Prerequisites
- [Rust toolchain](https://rustup.rs/) (`stable-x86_64-pc-windows-msvc`)
- [Visual Studio Build Tools](https://visualstudio.microsoft.com/downloads/#build-tools-for-visual-studio) with **Desktop development with C++** and a Windows SDK
- PowerShell 5.1+ (built into Windows 10/11) for optional tool setup

### 2. Build the Release Binary
Run this from Command Prompt in the project folder, or double-click `build.cmd`.

```cmd
build.cmd
```

Cargo downloads the Rust libraries specified in `Cargo.lock` as needed. The script places `CrackOrTrap.exe` in the project folder. Use `build.cmd --with-tools` to build and download the optional offline tools and rules in one command.

### 3. Download Offline Engines & YARA-Forge Core *(Optional, Recommended)*
```powershell
.\scripts\download_tools.ps1
```
This automatically downloads the official Windows releases of **Detect It Easy**, **Mandiant `capa`**, **Mandiant `FLOSS`**, and the **YARA-Forge Core** ruleset into `tools/` and `rules/`.

### 4. Add to Windows Explorer "Send To" Menu *(Optional)*
```powershell
.\scripts\install_sendto.ps1
```
Now you can right-click **any file or folder** in Windows Explorer → **Send to** → **CrackOrTrap**.

### 5. Configure API Keys
Launch `CrackOrTrap.exe`, open **⚙ API & Scanners**, paste your free API keys (VirusTotal, Gemini/OpenAI/Claude, etc.), and click **✔ SAVE ALL SETTINGS**. Keys are immediately encrypted into `config.enc`.

---

## Repository Structure

```text
.
├── Cargo.toml                 # Rust package manifest
├── Cargo.lock                 # Reproducible dependency lockfile
├── LICENSE                    # MIT License
├── THIRD_PARTY_LICENSES.md    # Attributions for offline engines & crates
├── config.example.toml        # Example configuration template (no secrets)
├── rules/
│   └── threat_and_crack.yar   # Built-in crack-vs-stealer YARA-X rules
├── scripts/
│   ├── download_tools.ps1     # Downloads DIE, capa, FLOSS & YARA-Forge Core
│   └── install_sendto.ps1     # Installs Windows Explorer SendTo shortcut
├── src/
│   ├── main.rs                # CLI & GUI entry point
│   ├── config.rs              # Encrypted config.enc (DPAPI) & .cotbackup Export/Import
│   ├── static_analyzer.rs     # Native PE, Authenticode, YARA-X, .lnk & Archive triage
│   ├── scanner.rs             # 12 parallel cloud & offline scanner integrations
│   ├── ai_analyst.rs          # Multi-provider AI forensic synthesis & Q&A
│   ├── reporter.rs            # Terminal, Markdown, JSON & Cyber-SOC HTML reports
│   └── gui.rs                 # Native eframe/egui Cyber-SOC desktop HUD
└── tools/
    └── README.md              # Documentation for optional offline binaries
```

---

## Running Tests

```powershell
cargo test --release
```

---

## Security & Privacy
- **Local Config Encryption:** Stored in `config.enc` via Windows DPAPI (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN`), tied to your Windows user account.
- **Portable Backup Encryption:** `.cotbackup` files use random 128-bit salts & nonces (`BCryptGenRandom`), `200,000`-iteration PBKDF2-HMAC-SHA256 key derivation, and Encrypt-then-MAC (`HMAC-SHA256`) with constant-time verification.
- **Offline / Hash-Only Modes:** Use the **`OFFLINE`** sidebar preset or check **`Hash-Only (No Upload)`** whenever scanning private or sensitive files.

---

## License
Licensed under the **MIT License** — see [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
