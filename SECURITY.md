# Security

Only the latest version is maintained.

## What the app can do

- **Scanned files are never run.** Child processes are the scanners themselves (Windows Defender, Detect It Easy, capa, FLOSS, the local worker) and the unpacker for archives.
- **Uploads:** nothing is uploaded until you agree once. **Hash only** and the **OFFLINE** preset keep files on your PC. Scanner services can keep uploaded files and share them.
- **AI:** a remote AI provider receives the scan results, not the file. Without an AI, built-in rules give the verdict.
- **API keys and settings** are encrypted with Windows DPAPI in `config.enc` and only open in the same Windows account.
- **Update check:** once a day the app asks GitHub for the newest version numbers. Nothing is installed by itself, and you can turn it off.
- **The programs are not code-signed.** Each release has a `.sha256` file, and the install command checks it.

## Reporting a problem

Please do not open a public issue for a security vulnerability. Use [private security reporting](https://github.com/ShadowGrey000/CrackOrTrap/security/advisories/new) with the steps to reproduce it and your app version. Never attach live malware. A SHA-256 hash is enough.
