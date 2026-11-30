<#
.SYNOPSIS
    Installs the "CrackOrTrap" shortcut into the current user's Windows SendTo menu
    pointing directly to the native Rust Cyber-SOC GUI executable (zero cmd.exe flash!).
#>

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Split-Path -Parent $ScriptDir
$BinaryExe = Join-Path $ProjectDir "CrackOrTrap.exe"

if (-not (Test-Path $BinaryExe)) {
    $ReleaseExe = Join-Path $ProjectDir "target\release\crackortrap.exe"
    if (Test-Path $ReleaseExe) {
        Copy-Item -Force $ReleaseExe $BinaryExe
    } else {
        throw "Compiled executable not found. Build it first with: cargo build --release"
    }
}

$SendToDir = [Environment]::GetFolderPath("SendTo")
if ([string]::IsNullOrWhiteSpace($SendToDir)) {
    $SendToDir = Join-Path $env:APPDATA "Microsoft\Windows\SendTo"
}
if (-not (Test-Path $SendToDir)) {
    throw "Windows SendTo folder not found: $SendToDir"
}

$ShortcutPath = Join-Path $SendToDir "CrackOrTrap.lnk"
$WshShell = New-Object -ComObject WScript.Shell
$Shortcut = $WshShell.CreateShortcut($ShortcutPath)
$Shortcut.TargetPath = $BinaryExe
$Shortcut.WorkingDirectory = $ProjectDir
$Shortcut.Description = "CrackOrTrap - Malware vs. Crack Analyzer"
$Shortcut.IconLocation = "$env:SystemRoot\System32\imageres.dll,102"
$Shortcut.Save()

Write-Host "[+] Installed SendTo shortcut (direct GUI launch, zero console flash):" -ForegroundColor Green
Write-Host "    $ShortcutPath" -ForegroundColor Cyan
Write-Host "    -> $BinaryExe" -ForegroundColor Gray
Write-Host ""
Write-Host "Right-click any file or folder in Windows Explorer -> Send to -> CrackOrTrap" -ForegroundColor Yellow
