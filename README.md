# CrackOrTrap

A fast, standalone, native **Windows Rust** desktop security triage & multi-scanner HUD built with `eframe`/`egui` and `tokio`.

Designed to separate **real non-crack malware** (infostealers, RATs, C2, persistence, Defender tampering, crypto clippers) from **expected crack/patcher/packer false positives** by combining **12 parallel cloud & offline security engines**, **5,091 native Rust YARA-X rules**, and a switchable **AI Forensic Analyst**.

> **100% Read-Only:** Scanned files are **never executed** locally. All child processes run silently with `CREATE_NO_WINDOW` inside Windows Job Objects so skipping, cancelling, or closing the app never leaves background processes running.
>
> **Note on False Positives & Self-Scanning:** `CrackOrTrap.exe` is separated from the offline PE/YARA-X worker (`tools/crackortrap-static.exe`) and keeps all detection wordlists and AI prompts external in `rules/`, so both binaries self-scan at **0/5,091 YARA hits and 0 IOC hits**. Static heuristic scanners (such as FileScan.io) may still flag unsigned binaries for normal GUI/crypto/network imports. CrackOrTrap intentionally does **not** whitelist itself. [Read the full explanation →](#false-positive--self-scan-disclaimer)

---

## Screenshots

![Main scanner workspace](pics/Main.png)

<p align="center">
  <a href="pics/Scan%20results.png"><img src="pics/Scan%20results.png" alt="Scan results" width="19%" /></a>
  <a href="pics/Ai%20Chat.png"><img src="pics/Ai%20Chat.png" alt="AI Analyst chat" width="19%" /></a>
  <a href="pics/History.png"><img src="pics/History.png" alt="Scan history" width="19%" /></a>
  <a href="pics/Modification.png"><img src="pics/Modification.png" alt="API & Scanners" width="19%" /></a>
  <a href="pics/Settings.png"><img src="pics/Settings.png" alt="UI Styles & Settings" width="19%" /></a>
</p>
<p align="center"><sub>Click any preview to view full size: Scan Results · AI Analyst · History · API &amp; Scanners · UI &amp; Settings</sub></p>

---

## Key Features

- **5 Distinct UI Styles (4 Dark + 1 Light)**
  - Switch in **≡ UI & Settings** using visual preview cards — each style changes card geometry, typography, background pattern, sidebar chrome, and scan layout:
    - **Signal** *(Dark)* — Slate & mint with soft rounded cards and a 2-column live scan workspace.
    - **Cyber HUD** *(Dark)* — Deep void & neon tactical HUD with glowing top-bar frames and live phase pills.
    - **Terminal** *(Dark)* — CRT black & phosphor green with `0px` square bracketed boxes, horizontal scanlines, and monospace console controls.
    - **Obsidian** *(Dark)* — Warm carbon & champagne gold with left-stripe plush cards and a top 3-KPI strip.
    - **Daylight** *(Light)* — Crisp paper canvas with shadowed white cards, royal cobalt accent, and light-adapted contrast across every page.
- **Live Mid-Scan Inspection & Inline Scan Controls**
  - Per-scanner results stream live as soon as each engine finishes — click **`View`** on any completed scanner row to inspect its full details while slower scanners keep running.
  - Inline **`Skip`** beside `• Scanning` on every active scanner row, **`Pause`** / **`Resume`** / **`Cancel`** controls, and a live scrollable **`Scan log`** card underneath **Scan details**.
  - Split **`↻ SCAN ONLY WITH <SCANNER> (∞) | ▾`** button on every scanner tab to re-run a single engine with a configurable time limit (`Unlimited`, `2m`–`60m`, or `Custom` seconds).
- **12 Parallel Scanners (Cloud + 100% Offline)**
  - **Cloud Threat Intel & Sandboxes:** VirusTotal v3, Hybrid Analysis (Falcon Sandbox), MalwareBazaar, ThreatFox, Hatching Tria.ge, FileScan.io, AlienVault OTX, OPSWAT MetaDefender v4.
  - **Offline Local Engines (Zero Upload):** Microsoft Windows Defender (`MpCmdRun.exe -DisableRemediation`), **Detect It Easy** (`diec.exe` packer/protector/compiler ID), **Mandiant FLARE `capa`** (binary capabilities & MITRE ATT&CK), **Mandiant FLARE `FLOSS`** (decoded, stack, tight & static strings), and **Standalone Local PE & YARA-X Worker** (`tools/crackortrap-static.exe`).
- **Lean UI + Split Static/YARA-X Architecture & External Rules**
  - `CrackOrTrap.exe` (~13.8 MB) handles only the UI, cloud queries, and AI orchestration, while heavy PE, archive, LNK, Authenticode, and **YARA-X + YARA-Forge Core (5,091 rules)** analysis runs in `tools/crackortrap-static.exe`.
  - All malware/IOC keyword lists, regexes, and AI instructions are loaded externally from `rules/indicators.toml`, `rules/ai_system_prompt.txt`, and `rules/*.yar` instead of being hardcoded into the executables.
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

### 2. Build the Release Binaries
Run this from Command Prompt in the project folder, or double-click `build.cmd`.

```cmd
build.cmd
```

Cargo downloads the Rust libraries specified in `Cargo.lock` as needed. The script builds both the lean UI binary (`CrackOrTrap.exe`) and the standalone local PE/YARA-X worker (`tools\crackortrap-static.exe`).
- Use `build.cmd --with-tools` to also download the optional offline tools and YARA-Forge Core rules in one command.
- Use `build.cmd --sign` to Authenticode-sign both executables via `scripts\sign_release.ps1` (requires `CRACKORTRAP_SIGN_THUMBPRINT` or `CRACKORTRAP_SIGN_PFX`).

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
├── Cargo.toml                        # Rust manifest (gui & static-engine features + 2 binaries)
├── Cargo.lock                        # Reproducible dependency lockfile
├── build.cmd                         # Windows release build (+ optional --with-tools / --sign)
├── LICENSE                           # MIT License
├── THIRD_PARTY_LICENSES.md           # Attributions for offline engines & crates
├── config.example.toml               # Example configuration template (no secrets)
├── rules/
│   ├── threat_and_crack.yar          # Built-in crack-vs-stealer YARA-X rules
│   ├── indicators.toml               # External AV/PE/LNK/FLOSS/IOC keyword & regex tables
│   └── ai_system_prompt.txt          # External AI forensic analyst system instruction
├── scripts/
│   ├── download_tools.ps1            # Downloads DIE, capa, FLOSS & YARA-Forge Core
│   ├── install_sendto.ps1            # Installs Windows Explorer SendTo shortcut
│   └── sign_release.ps1              # Optional Authenticode signing helper (signtool)
├── src/
│   ├── main.rs                       # CLI & GUI entry point (crackortrap)
│   ├── bin/
│   │   └── crackortrap_static.rs     # Standalone local PE, Authenticode, LNK, Archive & YARA-X worker
│   ├── config.rs                     # Encrypted config.enc (DPAPI) & .cotbackup Export/Import
│   ├── rules_data.rs                 # Runtime loader for rules/indicators.toml & ai_system_prompt.txt
│   ├── static_types.rs               # Shared static report structs & lightweight hashing
│   ├── static_analyzer.rs            # Coordinates tools/crackortrap-static.exe with Job Object cleanup
│   ├── scan_control.rs               # Pause, Resume, Cancel & per-scanner Skip state machine
│   ├── scanner.rs                    # 12 parallel cloud & offline scanner integrations
│   ├── ai_analyst.rs                 # Multi-provider AI forensic synthesis & Q&A
│   ├── reporter.rs                   # Terminal, Markdown, JSON & Cyber-SOC HTML reports
│   ├── gui.rs                        # Native eframe/egui desktop application
│   └── gui/
│       ├── signal.rs                 # Live scan workspace, inline Skip & mid-scan View inspection
│       └── styles.rs                 # 5 UI styles (Signal, Cyber HUD, Terminal, Obsidian, Daylight)
└── tools/
    └── README.md                     # Documentation for optional offline binaries
```

---

## Running Tests

```powershell
cargo test --locked --no-default-features --features gui --bin crackortrap
cargo test --locked --no-default-features --features static-engine --bin crackortrap-static
```

---

## Security & Privacy
- **Local Config Encryption:** Stored in `config.enc` via Windows DPAPI (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN`), tied to your Windows user account.
- **Portable Backup Encryption:** `.cotbackup` files use random 128-bit salts & nonces (`BCryptGenRandom`), `200,000`-iteration PBKDF2-HMAC-SHA256 key derivation, and Encrypt-then-MAC (`HMAC-SHA256`) with constant-time verification.
- **Offline / Hash-Only Modes:** Use the **`OFFLINE`** sidebar preset or check **`Hash-Only (No Upload)`** whenever scanning private or sensitive files.

---

## False-Positive & Self-Scan Disclaimer

### Quick Summary
CrackOrTrap keeps all malware/IOC wordlists and AI prompt text external in `rules/` and separates the heavy `yara-x` / `wasmtime` engine into `tools/crackortrap-static.exe`. As a result, both `CrackOrTrap.exe` and `tools/crackortrap-static.exe` self-scan at **0/5,091 YARA hits and 0 IOC hits**.

Even so, if you upload an **unsigned** build of `CrackOrTrap.exe` to static heuristic scorers (such as FileScan.io) or freshly compiled builds to ML-only AV engines, you may still see occasional generic warnings for two benign reasons:

1. **Standard Rust libraries look suspicious to static import scorers:** The GUI (`eframe`/`winit`), clipboard (`arboard`), and TLS/DPAPI (`reqwest`/`rustls`/Windows DPAPI) crates import normal Windows APIs (keyboard state, clipboard, DPAPI encryption, sockets) that static PE scorers routinely flag on unsigned binaries.
2. **Unsigned binaries lack publisher reputation:** Unless signed with a trusted Authenticode certificate (supported via `build.cmd --sign`), newly compiled Windows executables can still attract 1–2 generic ML heuristics until signed or cleared.
3. **No self-whitelisting by design:** CrackOrTrap deliberately does **not** whitelist its own executable or hash — every binary is analyzed under the exact same rules. You are encouraged to audit the source code and compile (and optionally sign) your own binaries with `build.cmd`.

<details>
<summary><strong>Detailed Technical Breakdown (Click to Expand)</strong></summary>

#### 1. Why external heuristic scanners (e.g., FileScan.io) may still flag unsigned builds
Static PE-import scorers evaluate Windows API imports without executing the app and can flag standard libraries used by CrackOrTrap:

| Imported Windows API(s) | Binary / Component | Why CrackOrTrap uses it | Common Heuristic False Positive |
|---|---|---|---|
| `GetAsyncKeyState`, `GetKeyState`, `GetKeyboardState`, `GetForegroundWindow`, `GetDC` | `CrackOrTrap.exe` (`eframe` / `winit`) | Standard desktop GUI keyboard input, focus handling, and rendering | Tagged as `keylogger` / surveillance |
| `OpenClipboard`, `GetClipboardData`, `SetClipboardData` | `CrackOrTrap.exe` (`egui` / `arboard`) | Copy/paste in text fields and "Copy Report / Hash" buttons | Tagged as clipboard hijacking |
| `CryptProtectData`, `CryptUnprotectData` (`crypt32.dll`), `bcrypt.dll` | `CrackOrTrap.exe` (`src/config.rs`, `rustls`) | Encrypting/decrypting your own local `config.enc` API keys via Windows DPAPI and HTTPS/TLS | Tagged as credential/vault theft |
| `WSAStartup`, `connect`, `send`, `recv` (`ws2_32.dll`) | `CrackOrTrap.exe` (`reqwest` / `tokio`) | Querying configured cloud scanner and AI APIs | Tagged as C2 / network activity |
| `VirtualProtect` | `tools/crackortrap-static.exe` (`yara-x` / `wasmtime`) | Executing compiled YARA-X rules safely in memory (isolated from `CrackOrTrap.exe`) | Tagged as evasion / code injection |

#### 2. How CrackOrTrap minimizes false positives cleanly
- **Externalized indicator & prompt data:** All detection keywords, IOC regexes, and AI instructions live in `rules/indicators.toml` and `rules/ai_system_prompt.txt` instead of inside the executables.
- **Separated static worker:** `tools/crackortrap-static.exe` isolates `yara-x`, `goblin`, `zip`, `regex`, and Authenticode checks with zero networking, DPAPI, or GUI imports — while `CrackOrTrap.exe` has zero embedded JIT or PE-parsing code.
- **No self-whitelist & no string obfuscation:** Hardcoding exceptions or obfuscating strings would undermine transparency and trigger real AV engines.

#### 3. How to verify (and optionally sign) CrackOrTrap yourself
1. **Audit the source:** All UI, scanner, config encryption, and static analysis code lives in plain Rust under `src/`.
2. **Build from source:** Run `build.cmd` locally (or `build.cmd --sign` with your Authenticode certificate configured in `CRACKORTRAP_SIGN_THUMBPRINT` / `CRACKORTRAP_SIGN_PFX`).
3. **Check with multiple engines:** Verify binary SHA-256 hashes on VirusTotal and scan locally with Windows Defender (`MpCmdRun.exe`).

</details>

---

## License
Licensed under the **MIT License** — see [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
