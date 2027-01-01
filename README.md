# CrackOrTrap

A fast, standalone, native **Windows Rust** desktop security triage & multi-scanner HUD built with `eframe`/`egui` and `tokio`.

Designed to separate **real non-crack malware** (infostealers, RATs, C2, persistence, Defender tampering, crypto clippers) from **expected crack/patcher/packer false positives** by combining **12 parallel cloud & offline security engines**, **5,091 native Rust YARA-X rules**, and a switchable **AI Forensic Analyst**.

> **100% Read-Only:** Scanned files are **never executed** locally. All child processes run silently with `CREATE_NO_WINDOW` inside Windows Job Objects so skipping, cancelling, or closing the app never leaves background processes running.
>
> **Note on False Positives & Self-Scanning:** `CrackOrTrap.exe` is separated from the offline PE/YARA-X worker (`tools/crackortrap-static.exe`) and keeps all detection wordlists and AI prompts external in `rules/`, so both binaries self-scan at **0/5,091 YARA hits and 0 IOC hits**. Static heuristic scanners (such as FileScan.io) may still flag unsigned binaries for normal GUI/crypto/network imports. CrackOrTrap intentionally does **not** whitelist itself. [Read the full explanation →](#false-positive--self-scan-disclaimer)

---

## Install (Windows x64)

Paste this into PowerShell:

```powershell
irm https://raw.githubusercontent.com/ShadowGrey000/CrackOrTrap/main/install.ps1 | iex
```

It downloads the latest release, checks its SHA-256 hash, installs it in `%LOCALAPPDATA%\Programs\CrackOrTrap` and adds a Start menu entry. No administrator access is needed. It asks if you want CrackOrTrap in the **Send to** menu of files.

Run it again to update. Your settings, API keys and reports are kept, also when you uninstall.

**Uninstall** on Windows:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/ShadowGrey000/CrackOrTrap/main/install.ps1))) -Uninstall
```

Without a command: download the ZIP from the [latest release](https://github.com/ShadowGrey000/CrackOrTrap/releases/latest), extract all of it and keep the files together.

## Screenshots

![Main scanner workspace](pics/Main.png)

<p align="center">
  <a href="pics/Scan%20results.png"><img src="pics/Scan%20results.png" alt="Scan results" width="16%" /></a>
  <a href="pics/Ai%20Chat.png"><img src="pics/Ai%20Chat.png" alt="AI Analyst chat" width="16%" /></a>
  <a href="pics/History.png"><img src="pics/History.png" alt="Scan history" width="16%" /></a>
  <a href="pics/Modification.png"><img src="pics/Modification.png" alt="API & Scanners" width="16%" /></a>
  <a href="pics/Settings.png"><img src="pics/Settings.png" alt="UI Styles & Settings" width="16%" /></a>
  <a href="pics/Offline%20verdict.png"><img src="pics/Offline%20verdict.png" alt="Offline verdict without AI" width="16%" /></a>
</p>
<p align="center"><sub>Click any preview to view full size: Scan Results · AI Analyst · History · API &amp; Scanners · UI &amp; Settings · Offline verdict without AI</sub></p>

---

## Key Features

- **Verdict Without AI, and Protection Against Fooled AI**
  - Built-in rules give a free, offline verdict when no AI is set up or every AI fails.
  - The same rules set a lowest risk score: an AI cannot call a file harmless when strong evidence says otherwise.
  - Text from scanned files is passed to the AI as untrusted data. Text that tries to talk an AI into a clean verdict counts as a warning sign.
- **Everyday Safety**
  - **Upload question:** asks once before the first file is uploaded. **Hash only** keeps files on your PC.
  - **Already scanned:** the same file, even under another name, offers its saved result instead of a new scan.
  - **Quarantine:** moves a file into a scrambled copy that cannot run. Restore it or delete it for good on the History page.
  - **Compare with the original:** choose the clean original program and see which bytes, sections, functions and addresses a crack changed.
  - **Downloads check** *(off by default)*: checks new files in Downloads while the app is open, by hash and local analysis. Never uploads, never uses AI.
  - Shows **where a file came from**, flashes the taskbar when a scan ends in the background, and tells you about new app and YARA-Forge versions.
- **5 Distinct UI Styles (4 Dark + 1 Light)**
  - Switch in **≡ UI & Settings** using visual preview cards — each style changes card geometry, typography, background pattern, sidebar chrome, and scan layout:
    - **Signal** *(Dark)* — Slate & mint with soft rounded cards and a 2-column live scan workspace.
    - **Cyber HUD** *(Dark)* — Deep void & neon tactical HUD with glowing top-bar frames and live phase pills.
    - **Terminal** *(Dark)* — CRT black & phosphor green with `0px` square bracketed boxes, horizontal scanlines, and monospace console controls.
    - **Obsidian** *(Dark)* — Warm carbon & champagne gold with left-stripe plush cards and a top 3-KPI strip.
    - **Daylight** *(Light)* — Crisp paper canvas with shadowed white cards, royal cobalt accent, and light-adapted contrast across every page.
  - Combine any style with one of **8 accent colors**, and adjust zoom, font size, spacing, and sidebar width.
- **Live Scan Status, Risk-Colored Tabs, Resume & Retry Controls**
  - **All-Parallel Execution:** Local PE & YARA-X launches concurrently with all 12 cloud & offline scanners right after a fast (~20ms) SHA-256 hash pass.
  - **Live Mid-Scan Inspection:** Per-scanner tabs pop in at the top as each engine finishes, showing full mode badges (`HASH · UPLOAD · VM`, `HASH · UPLOAD`, `HASH · IOC`, `HASH`, `LOCAL`), completion times (`in 5.5s`), the current step in the status bar, inline **`Skip`**, **`View`**, **`↻ Retry`**, and on-demand **`⚡ AI`** buttons, plus a height-matched **`Scan log`**.
  - **Persistent Scan Status Tab:** When scanning finishes, **`◆ SUMMARY (ALL)`** opens beside **`◆ SCAN STATUS (N/N)`** without closing your scan log or timings.
  - **Inspect & Resume Cancelled or Incomplete Scans:** Cancelling a scan (or hitting an AI/scanner error) automatically preserves every already-completed scanner tab on disk so you can inspect partial results immediately and click **`▶ RESUME SCAN`** later to run only the remaining unfinished engines.
  - **Granular Retry Controls:** Re-run only the failed part with **`↻ RETRY AI ONLY`** (keeps all captured scanner telemetry when only AI fails), **`↻ RETRY SCAN`**, **`↻ RETRY FAILED`** (for folder audits), or per-scanner **`↻ Retry`** buttons.
  - **Verdict & Risk Color-Coded Tabs:** **`◆ SUMMARY (ALL)`**, every scanner tab, **Local PE & YARA-X**, and every Overview card are colored by their AI risk score & verdict (**Red** malicious ≥70, **Amber** caution 40–69, **Cyan** benign crack/tool, **Green** clean, **Gray** inconclusive).
  - Split **`↻ SCAN ONLY WITH <SCANNER> (∞) | ▾`** button on every scanner tab to re-run a single engine with a configurable time limit (`Unlimited`, `2m`–`60m`, or `Custom` seconds).
- **12 Parallel Scanners + Multi-Sandbox Parity & IOC Pivoting**
  - **Cloud Threat Intel & Sandboxes:**
    - **VirusTotal v3** — Merges all cloud sandboxes (`/behaviours` + `behaviour_mitre_trees`: Zenbox, CAPE Sandbox, VirusTotal Jujubox, C2AE, CAPA), fresh-upload sandbox polling, and a dedicated **File Details & Packaging** panel (`TrID`, `DetectItEasy`, `Vhash`, `Imphash`, `Authentihash`, `SSDEEP`, `TLSH`).
    - **Hybrid Analysis (Falcon Sandbox)** — Full VM sandbox submission + Quick Scan fallback, severity-sorted signatures, CrowdStrike ML confidence, and Risk Assessment grouping.
    - **FileScan.io** — Latest-flow selection, YARA matches, extracted files/resources, IOCs, and auto-expanded `HIGH RISK` / `LIKELY_MALICIOUS` threat indicators.
    - **AlienVault OTX** — Queries both `/general` pulses and `/analysis` cached AV/YARA/Cuckoo sandbox plugins.
    - **MalwareBazaar, ThreatFox, Hatching Tria.ge, and OPSWAT MetaDefender v4** (reflecting sandbox `Infected`/`Suspicious` verdicts alongside multi-AV counts).
  - **Automated IOC Pivoting:** Filters private/benign hosts and automatically pivots discovered contacted/extracted IPs, domains, and URLs across **ThreatFox (`search_ioc`)**, **Abuse.ch URLhaus (`host/` & `url/`)**, and **AlienVault OTX (`IPv4`/`domain`)**.
  - **Offline Local Engines (Zero Upload):** Microsoft Windows Defender (`MpCmdRun.exe -DisableRemediation`), **Detect It Easy** (`diec.exe`), **Mandiant FLARE `capa`**, **Mandiant FLARE `FLOSS`**, and **Standalone Local PE & YARA-X Worker** (`tools/crackortrap-static.exe`) with 3-mode offline timeout controls (`Default`, `Unlimited`, `Custom`).
- **Lean UI + Split Static/YARA-X Architecture & External Rules**
  - `CrackOrTrap.exe` handles only the UI, cloud queries, and AI orchestration, while heavy PE, archive, LNK, Authenticode, and **YARA-X + YARA-Forge Core (5,091 rules)** analysis runs in `tools/crackortrap-static.exe`.
  - All malware/IOC keyword lists, regexes, and AI instructions are loaded externally from `rules/indicators.toml`, `rules/ai_system_prompt.txt`, and `rules/*.yar` instead of being hardcoded into the executables.
- **Deep Local Static Triage & 1-Click Archive Payload Audit**
  - Windows PE structure, section entropy bars, RWX/packer hints, Authenticode signature verification, suspicious Windows API imports, native **`.lnk` Windows Shortcut** trap parser, and **`.zip` / `.7z` / `.rar` / `.iso` / `.msi` / SFX** inspection.
  - **`📦 EXTRACT & AUDIT PAYLOADS`** extracts inner archive/SFX files with 7-Zip, WinRAR or Windows' own `tar.exe` into `reports/_extracted/` without ever executing anything, asks for the password of protected archives, and immediately audits the extracted payload(s). It stops at 8 GB, 50,000 files, 15 minutes or an almost full drive. Protected 7z files need 7-Zip, protected RAR files 7-Zip or WinRAR.
- **Multi-AI Failover Chain, Universal `(auto fallback)`, `FREE ONLY` Mode & Live API Testing**
  - **Multi-API Failover Chain:** Configure multiple AI APIs in priority order (`#1 PRIMARY`, `#2 BACKUP`, …) across **Google Gemini**, **OpenAI-Compatible** (**OpenRouter**, **OpenAI**, **Groq**, **DeepSeek**, local **LM Studio** / **Ollama**), and **Anthropic Claude**. Whenever an API hits rate limits, quota/credits, billing, or auth errors (`HTTP 429/403/401/5xx`), CrackOrTrap automatically continues to the next enabled API.
  - **Universal `(auto fallback)` on Every Provider:** Leaving Model ID blank (or choosing `(auto fallback)` in the dropdown) automatically rotates through provider model fallback chains — including OpenRouter's `openrouter/free` auto-router, Gemini's Flash chain (newest Flash first, then Flash-Lite with visible **`⚠ LITE FALLBACK`** badges), Groq/OpenAI/DeepSeek/Claude chains, and live `/models` discovery for local servers. A model that is overloaded or times out is moved to the back of the queue for 3 minutes.
  - **Live Model Loader & Active `FREE ONLY` Mode:** Load only usable chat models (**`↻ AVAILABLE`**) or activate persisted **`$0 FREE ONLY`** / **`✔ FREE ONLY`** mode per API, which caches free (`$0` / `:free`) models and strictly enforces free-only models across all scans, retries, per-scanner summaries, AI chat, and API tests.
  - **Per-Mission AI Selector:** Pick **`⚡ Auto Failover`** or pin any specific configured AI API for each mission right from the sidebar (**AI FOR NEXT MISSION**), scan workspace, folder audit queue, retry banners, individual scanner tabs, or AI Forensic Chat.
  - **1-Click Live API & Tool Testing:** Verify AI keys, quota/credits, and upstream provider health with **`⚡ TEST API`** / **`⚡ TEST ALL AI APIs`**, and check cloud scanner keys and local offline binaries (`MpCmdRun.exe`, `diec.exe`, `capa.exe`, `floss.exe`) with **`⚡ TEST API`** / **`⚡ TEST TOOL`** / **`⚡ TEST ENABLED SCANNERS`**.
  - **Deterministic Forensic Synthesis & 1-File AI Export:** Uses **1 unified AI call** at the end of the scan (at `temperature: 0.0` where the model accepts it) with objective cross-scanner evidence guardrails, circular `RISK / 100` + native score gauges on every tab, on-demand **`⚡ AI SUMMARY`** buttons, **`◆ ASK AI FOR <SCANNER>`** Q&A with live progress and **`■ STOP`**, and **`⬇ EXPORT ALL FOR AI`** (downloads all scanner reports + Local PE/YARA-X into one self-contained `.md` bundle for ChatGPT, Claude, Gemini Web, or DeepSeek).
- **1-Click Scan Presets, Folder Audits & Complete Scan History**
  - Sidebar presets: **`QUICK`** (~5s), **`DEEP`** (all configured cloud + offline engines), and **`OFFLINE`** (zero upload).
  - Drag & drop several files or an entire folder (or right-click → **Send To**) to audit up to 50 executables/DLLs/shortcuts/scripts/archives (up to 3 at once) with a live **Folder Audit Verdict Table** that shows what each file is waiting for, **`▶ RESUME AUDIT`**, and **`↻ RETRY FAILED`** controls.
  - **History** persists and displays **Folder Audits**, **Completed**, **Cancelled**, **Incomplete**, **AI Failed**, and **Failed** scans with status filters and one-click **`OPEN →`**, **`▶ RESUME`**, **`↻ RETRY AI`**, **`↻ RETRY FAILED`**, and two-click **`DELETE`** actions. The start page lists the most recent scans.
  - Keyboard shortcuts: `Ctrl+O` scan files, `Ctrl+Shift+O` audit a folder, `F5` rescan, `Ctrl+1`…`Ctrl+5` switch pages.
- **Unified Top Search Bar & Local Tool Launchers**
  - Live-filter across all detections, strings, capabilities, signatures, MITRE techniques, and IOCs right from the top header of any tab.
  - Launch local tools directly from their tabs: **`↗ OPEN DIE GUI`**, **`↗ OPEN IN TERMINAL`** (`capa -vv` / `floss`), **`↗ OPEN WIN SECURITY`**, **`↗ RULES FOLDER`**, and **`↗ REPORT FOLDER`**.
- **Encrypted Settings Storage & Portable Backups**
  - All API keys and settings are encrypted at rest in `config.enc` using **Windows DPAPI** (`CryptProtectData`).
  - Built-in **`⬆ EXPORT SETTINGS`** and **`⬇ IMPORT SETTINGS`** buttons create/restore portable password-protected `.cotbackup` files encrypted with **PBKDF2-HMAC-SHA256** (`200,000` iterations) + **Encrypt-then-MAC** (`HMAC-SHA256`), with a passphrase of at least 8 characters. Existing `.vtbackup` files can still be imported.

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
- Use `build.cmd --zip` to package a clean distributable `CrackOrTrap-<version>-windows-x64.zip` release archive via `scripts\package_release.ps1`.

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
Launch `CrackOrTrap.exe`, open **⚙ API & Scanners**, paste your scanner & AI API keys (optionally adding multiple backup AI APIs, toggling **`$0 FREE ONLY`**, loading models, and clicking **`⚡ TEST API`** / **`⚡ TEST ENABLED SCANNERS`**), and click **✔ SAVE ALL SETTINGS**. Keys are immediately encrypted into `config.enc`.

---

## Command Line

```powershell
.\CrackOrTrap.exe --json --no-upload "C:\path\file.exe" | Out-String
```

`--cli` prints a readable report, `--json` prints one JSON object and never asks anything. Unknown files are only uploaded after you agreed in the app or with `--allow-upload`. Run `--help` for all options.

| Exit code | Meaning |
|---|---|
| `0` | Clean, or a crack/tool without malware signs |
| `1` | A scan failed or a file was not found |
| `2` | Wrong options |
| `10` | Suspicious |
| `20` | Malicious |
| `30` | Not enough information |

With several files the worst result counts. Windows does not wait for desktop apps by itself: pipe the output as above and read `$LASTEXITCODE`, or use `start /wait` in Command Prompt.

---

## Repository Structure

```text
.
├── Cargo.toml                        # Rust manifest (gui & static-engine features + 2 binaries)
├── Cargo.lock                        # Reproducible dependency lockfile
├── build.rs                          # Embeds custom Windows EXE icon & version metadata
├── build.cmd                         # Windows release build (+ optional --with-tools / --sign / --zip)
├── CHANGELOG.md                      # What changed in each version
├── SECURITY.md                       # What the app can do & how to report a problem
├── LICENSE                           # Personal use terms
├── THIRD_PARTY_LICENSES.md           # Attributions for offline engines & crates
├── config.example.toml               # Example configuration template (no secrets)
├── assets/                           # App icon assets (ICO + embedded RGBA)
├── packaging/                        # START HERE.txt & license texts for the release ZIP
├── rules/
│   ├── threat_and_crack.yar          # Built-in crack-vs-stealer YARA-X rules
│   ├── indicators.toml               # External AV/PE/LNK/FLOSS/IOC keyword & regex tables
│   └── ai_system_prompt.txt          # External AI forensic analyst system instruction
├── scripts/
│   ├── download_tools.ps1            # Downloads DIE, capa, FLOSS & YARA-Forge Core
│   ├── install_sendto.ps1            # Installs Windows Explorer SendTo shortcut
│   ├── package_release.ps1           # Packages clean distributable windows-x64 release ZIP
│   └── sign_release.ps1              # Optional Authenticode signing helper (signtool)
├── src/
│   ├── main.rs                       # CLI & GUI entry point (crackortrap)
│   ├── bin/
│   │   └── crackortrap_static.rs     # Standalone local PE, Authenticode, LNK, Archive & YARA-X worker
│   ├── config.rs                     # Encrypted config.enc (DPAPI), multi-AI failover profiles & .cotbackup
│   ├── rules_data.rs                 # Runtime loader for rules/indicators.toml & ai_system_prompt.txt
│   ├── static_types.rs               # Shared static report structs & lightweight hashing
│   ├── static_analyzer.rs            # Coordinates tools/crackortrap-static.exe with Job Object cleanup
│   ├── targets.rs                    # Picks the files to scan in a folder (shared by GUI & CLI)
│   ├── scan_control.rs               # Pause, Resume, Cancel & per-scanner Skip state machine
│   ├── scanner.rs                    # Runs the scanners in parallel, shared types & API tests
│   ├── scanner/                      # One file per provider, IOC pivoting, offline tools & child processes
│   ├── rule_verdict.rs               # Verdict without AI & the lowest risk score an AI may give
│   ├── prompt_data.rs                # Marks file data as untrusted for the AI & shortens it fairly
│   ├── payload.rs                    # Unpacks archives within limits
│   ├── quarantine.rs                 # Quarantine, restore & delete
│   ├── file_compare.rs               # Compares a file with its original (part of the static worker)
│   ├── downloads.rs                  # Finds finished files in the Downloads folder
│   ├── origin.rs                     # Reads where Windows says a file came from
│   ├── updates.rs                    # Looks for new app and YARA-Forge versions
│   ├── win.rs                        # Known folders, free disk space & sounds
│   ├── ai_analyst.rs                 # Multi-API failover, universal model fallback, FREE ONLY mode, API tests & Q&A
│   ├── reporter.rs                   # Terminal, Markdown, JSON, HTML, resumable scan/batch persistence & AI bundles
│   ├── gui.rs                        # Desktop app: state, start & AI mission picker
│   └── gui/                          # One file per page, plus:
│       ├── scan_flow.rs              # Starting, resuming & retrying scans
│       ├── events.rs                 # Applies background results to the window
│       ├── prompts.rs                # Upload, already-scanned & archive password questions
│       ├── guard.rs                  # Quarantine, comparing, Downloads check, updates & notifications
│       ├── markdown.rs               # Renders the Markdown in AI chat replies
│       ├── signal.rs                 # Live/Completed Scan Status workspace, mode badges & flush log
│       └── styles.rs                 # 5 UI styles (Signal, Cyber HUD, Terminal, Obsidian, Daylight)
├── testdata/                         # Sample scan data with known verdicts for the tests
└── tools/
    └── README.md                     # Documentation for optional offline binaries
```

---

## Running Tests

```powershell
cargo test --locked --no-default-features --features gui --bin crackortrap
cargo test --locked --no-default-features --features static-engine --bin crackortrap-static
```

The samples in [`testdata/verdicts`](testdata/verdicts/README.md) check that typical clean files, cracks and malware get the right verdict.

---

## Security & Privacy
- **Local Config Encryption:** Stored in `config.enc` via Windows DPAPI (`CryptProtectData` with `CRYPTPROTECT_UI_FORBIDDEN`), tied to your Windows user account.
- **Portable Backup Encryption:** `.cotbackup` files use random 128-bit salts & nonces (`BCryptGenRandom`), `200,000`-iteration PBKDF2-HMAC-SHA256 key derivation, and Encrypt-then-MAC (`HMAC-SHA256`) with constant-time verification.
- **Offline / Hash-Only Modes:** Use the **`OFFLINE`** sidebar preset or check **`Hash-Only (No Upload)`** whenever scanning private or sensitive files.
- **Uploads:** nothing is uploaded until you agree once. Scanner services can keep uploaded files and share them.
- **Update check:** once a day the app asks GitHub for the newest version numbers. Nothing is installed by itself. Turn it off in **UI & Settings**.
- **Download address:** the address a file came from is shown in reports without logins and tokens, and is not sent to the AI.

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

Copyright © 2026 ShadowGrey000. All Rights Reserved. Free for personal, non-commercial use. See [LICENSE](LICENSE) for details.

See [third-party licenses](THIRD_PARTY_LICENSES.md) for bundled components.
