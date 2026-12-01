# CrackOrTrap

A fast, standalone, native **Windows Rust** desktop security triage & multi-scanner HUD built with `eframe`/`egui` and `tokio`.

Designed to separate **real non-crack malware** (infostealers, RATs, C2, persistence, Defender tampering, crypto clippers) from **expected crack/patcher/packer false positives** by combining **12 parallel cloud & offline security engines**, **5,091 native Rust YARA-X rules**, and a switchable **AI Forensic Analyst**.

> **100% Read-Only:** Scanned files are **never executed** locally. All child processes run silently with `CREATE_NO_WINDOW`.
>
> **Note on False Positives & Self-Scanning:** Real antivirus engines (VirusTotal `0/64`, Windows Defender) report `CrackOrTrap.exe` as clean, but static heuristic scanners (such as FileScan.io) or scanning `CrackOrTrap.exe` *inside itself* can trigger false positives due to normal Rust GUI/crypto libraries and CrackOrTrap's own embedded detection strings. CrackOrTrap intentionally does **not** whitelist itself. [Read the full explanation →](#false-positive--self-scan-disclaimer)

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

## False-Positive & Self-Scan Disclaimer

### Quick Summary
If you scan `CrackOrTrap.exe` with an online heuristic sandbox or drop `CrackOrTrap.exe` into CrackOrTrap itself, you may see alarming warnings — even though standard antivirus engines (such as VirusTotal and Windows Defender) report it clean (`0` detections). This happens for two benign reasons:

1. **Standard Rust libraries look suspicious to static heuristics:** The GUI (`eframe`/`winit`), clipboard (`arboard`), TLS/DPAPI (`reqwest`/`rustls`/Windows DPAPI), and YARA-X (`wasmtime`) crates import normal Windows APIs (like keyboard state, clipboard, crypto, and memory protection) that automated heuristic scanners such as **FileScan.io** routinely misclassify as `keylogger`, `crypto`, or `anti-debug` on unsigned binaries.
2. **Scanning a malware scanner matches its own detection rules:** `CrackOrTrap.exe` contains the exact malware keywords, regexes, and AI analysis instructions it searches for in other files. When scanned against itself, its own static string scanner and YARA rules match those passive strings and confuse the AI analyst.
3. **No self-whitelisting by design:** CrackOrTrap deliberately does **not** whitelist its own executable or hash — every binary is analyzed under the exact same rules. You are encouraged to audit the source code and compile your own binary with `build.cmd`.

<details>
<summary><strong>Detailed Technical Breakdown (Click to Expand)</strong></summary>

#### 1. Why external heuristic scanners (e.g., FileScan.io) may flag `CrackOrTrap.exe`
Traditional signature-based AV engines (VirusTotal, Microsoft Defender, MalwareBazaar, ThreatFox, AlienVault OTX) do not flag `CrackOrTrap.exe`. However, static PE-import scorers like FileScan.io evaluate Windows API imports without executing the app and can flag standard libraries used by CrackOrTrap:

| Imported Windows API(s) | Library / Component | Why CrackOrTrap uses it | Common Heuristic False Positive |
|---|---|---|---|
| `GetAsyncKeyState`, `GetKeyState`, `GetKeyboardState`, `GetForegroundWindow`, `GetDC` | `eframe` / `egui` / `winit` | Standard desktop GUI keyboard input, focus handling, and rendering | Tagged as `keylogger` / surveillance |
| `OpenClipboard`, `GetClipboardData`, `SetClipboardData` | `egui` / `arboard` | Copy/paste in text fields and "Copy Report / Hash" buttons | Tagged as clipboard hijacking |
| `CryptProtectData`, `CryptUnprotectData` (`crypt32.dll`), `bcrypt.dll` | `src/config.rs`, `reqwest` / `rustls` | Encrypting/decrypting your own local `config.enc` API keys via Windows DPAPI and HTTPS/TLS connections | Tagged as credential/vault theft |
| `VirtualProtect` | `yara-x` (`wasmtime` runtime) | Executing compiled YARA-X rules safely in memory | Tagged as evasion / code injection |
| `WSAStartup`, `connect`, `send`, `recv` (`ws2_32.dll`) | `reqwest` / `tokio` | Querying configured cloud scanner and AI APIs | Tagged as C2 / network activity |

Because indie open-source builds are not signed with a commercial Authenticode code-signing certificate, newly built executables also lack publisher reputation, which amplifies static heuristic scores.

#### 2. Why scanning `CrackOrTrap.exe` inside CrackOrTrap produces a high-risk AI verdict
When you scan `CrackOrTrap.exe` with CrackOrTrap itself, the binary triggers its own detectors:

- **Embedded detection strings & regexes:** `src/static_analyzer.rs` and `src/ai_analyst.rs` store indicator patterns and prompt descriptions (such as `Add-MpPreference`, `Login Data`, `Local State`, `powershell -enc`, `-w hidden`, `downloadstring`, `SteamEmu`, and packer/stealer names) as read-only data so CrackOrTrap knows what to detect in *other* files.
- **YARA-X self-matching:** Scanning the compiled `.exe` against `rules/threat_and_crack.yar` matches those exact passive strings inside the binary's `.rdata` section.
- **AI synthesis without self-awareness:** The AI analyst receives those matched strings alongside the library imports above (`CryptUnprotectData`, `GetAsyncKeyState`), sees `0` AV detections on a freshly compiled unsigned file, and concludes it is looking at a newly compiled "FUD" infostealer — even mistaking CrackOrTrap's own OpenAI/Anthropic/Gemini API URLs for decoys.

#### 3. Why we don't hide or whitelist `CrackOrTrap.exe`
- **No self-whitelist:** Hardcoding an exception like *"if target == CrackOrTrap.exe, report CLEAN"* would undermine trust and transparency in a security tool.
- **No string obfuscation:** Encrypting or packing the app's strings to dodge static matches would look *more* suspicious and legitimately trigger real antivirus engines.

#### 4. How to verify `CrackOrTrap.exe` yourself
1. **Audit the source:** All local static analysis, API calls, and encryption logic live in plain Rust under `src/` (`src/static_analyzer.rs`, `src/scanner.rs`, `src/config.rs`, `src/ai_analyst.rs`).
2. **Build from source:** Run `build.cmd` (or `cargo build --release`) locally to produce a binary directly from the audited source code.
3. **Check with multiple engines:** Verify the binary's SHA-256 on VirusTotal and scan locally with Windows Defender (`MpCmdRun.exe`).

</details>

---

## License
Licensed under the **MIT License** — see [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
