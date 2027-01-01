# Changelog

## 5.3.0

**Verdicts**

- **Verdict without AI:** built-in rules give a free, offline verdict when no AI is set up or every AI fails.
- **The AI can't wave malware through:** the same rules set a lowest risk score. An AI can't call a file harmless when strong evidence says otherwise.
- **Files can't talk to the AI:** text from scanned files is passed on as untrusted data, and text that tries to talk an AI into a clean verdict counts as a warning sign.
- Every scanner gets a fair share of the space in the AI request, so one long report no longer pushes out the others.

**Safety**

- **Upload question:** CrackOrTrap asks once before the first file is uploaded. **Hash only** keeps files on your PC.
- **Quarantine:** moves a file into a scrambled copy that cannot run. Restore it or delete it for good on the History page.
- **Limits for archives:** unpacking stops at 8 GB, 50,000 files, 15 minutes or an almost full drive.
- **Protected archives:** asks for the password. ZIP works out of the box, RAR needs WinRAR or 7-Zip, 7z needs 7-Zip.

**New tools**

- **Compare with the original:** choose the clean original program and see which bytes, sections, functions and addresses a crack changed.
- **Already scanned:** the same file, even under another name, offers its saved result instead of a new scan.
- **Downloads check** (off by default): checks new files in Downloads while the app is open, by hash and local analysis. It never uploads and never uses AI.
- **Where a file came from**, if Windows saved it.
- The taskbar flashes when a scan ends in the background, and the app tells you about new CrackOrTrap and YARA-Forge versions. Nothing is installed by itself.

**Command line**

- `--json` prints one JSON object, and exit codes tell scripts the result: `0` clean, `10` suspicious, `20` malicious, `30` not enough information.
- **Changed:** unknown files are only uploaded after you agreed in the app or with `--allow-upload`. Scripts that relied on uploads need that option.

**Fixes**

- The app closes at once, also during a scan. Before, it could take up to half a minute.

## 5.2.2

- Updated license and documentation. The programs are the same as in 5.2.1.

## 5.2.1

- Updated the libraries that open ZIP files, run the YARA-X rules and handle JSON, which fixes published security advisories.
- ZIP entries whose name can't be decoded are listed in the report.
- `scripts\download_tools.ps1` compares every download with the SHA-256 that GitHub lists for it.

## Older versions

See the [release notes](https://github.com/ShadowGrey000/CrackOrTrap/releases).
