# Offline Security Tools Directory

This folder holds optional standalone offline binaries used by **CrackOrTrap** (ignored by Git to keep the repository lightweight):

- `tools/die/diec.exe` (+ `die.exe` and `db/`) — **Detect It Easy** (Packer / Protector / Compiler ID)
- `tools/capa.exe` — **Mandiant FLARE capa** (Binary Capability & MITRE ATT&CK Analyzer)
- `tools/floss.exe` — **Mandiant FLARE FLOSS** (Deobfuscated / Stack / Tight / Static String Extractor)

Run `scripts/download_tools.ps1` from the repository root to automatically download the latest official Windows releases of all three tools plus the **YARA-Forge Core** ruleset.
