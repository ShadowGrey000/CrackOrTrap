<#
.SYNOPSIS
    Packages a clean distributable CrackOrTrap-<version>-windows-x64.zip archive.
    Contains both executables, packaging/ (START HERE.txt and license texts), the built-in rules
    and the offline tools found in tools/. Never includes config.enc, reports/, quarantine/, or personal/.
#>

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Split-Path -Parent $ScriptDir
$CargoToml = Join-Path $ProjectDir "Cargo.toml"

$versionLine = Select-String -Path $CargoToml -Pattern '^\s*version\s*=\s*"([^"]+)"' | Select-Object -First 1
if (-not $versionLine) {
    throw "Could not read package version from Cargo.toml"
}
$Version = $versionLine.Matches[0].Groups[1].Value
$ZipName = "CrackOrTrap-$Version-windows-x64.zip"
$ZipPath = Join-Path $ProjectDir $ZipName
$TmpZipPath = Join-Path $ProjectDir "$ZipName.tmp"
$StageRoot = Join-Path $ProjectDir "target\release_pkg"
$StageApp = Join-Path $StageRoot "CrackOrTrap"

if (-not (Test-Path (Join-Path $ProjectDir "CrackOrTrap.exe"))) {
    throw "CrackOrTrap.exe not found. Run build.cmd first."
}
if (-not (Test-Path (Join-Path $ProjectDir "tools\crackortrap-static.exe"))) {
    throw "tools\crackortrap-static.exe not found. Run build.cmd first."
}

if (Test-Path $StageRoot) { Remove-Item -Recurse -Force $StageRoot }
New-Item -ItemType Directory -Force -Path $StageApp | Out-Null

Add-Type -AssemblyName System.IO.Compression.FileSystem

# START HERE.txt (stamped with the current version) and third-party license texts
$PackagingDir = Join-Path $ProjectDir "packaging"
$startHere = [System.IO.File]::ReadAllText((Join-Path $PackagingDir "START HERE.txt"))
$startHere = [regex]::Replace($startHere, '^CrackOrTrap [0-9]+\.[0-9]+\.[0-9]+', "CrackOrTrap $Version")
[System.IO.File]::WriteAllText((Join-Path $StageApp "START HERE.txt"), $startHere)
Copy-Item -Recurse -Force (Join-Path $PackagingDir "licenses") (Join-Path $StageApp "licenses")

# Visual C++ runtime, so the app also starts on PCs without the redistributable
$sysVc = Join-Path $env:SystemRoot "System32\vcruntime140.dll"
if (-not (Test-Path $sysVc)) {
    throw "vcruntime140.dll not found in System32. Install the Visual C++ Redistributable (x64) first."
}
Copy-Item -Force $sysVc (Join-Path $StageApp "vcruntime140.dll")

# Fresh binaries & root documentation
Copy-Item -Force (Join-Path $ProjectDir "CrackOrTrap.exe") (Join-Path $StageApp "CrackOrTrap.exe")
foreach ($doc in @("LICENSE", "THIRD_PARTY_LICENSES.md")) {
    $src = Join-Path $ProjectDir $doc
    if (Test-Path $src) {
        Copy-Item -Force $src (Join-Path $StageApp $doc)
    }
}

# Distributable rules (explicitly exclude downloaded yara-forge-core.yar with mixed community licenses)
$StageRules = Join-Path $StageApp "rules"
New-Item -ItemType Directory -Force -Path $StageRules | Out-Null
foreach ($ruleFile in @("ai_system_prompt.txt", "indicators.toml", "threat_and_crack.yar")) {
    $src = Join-Path $ProjectDir "rules\$ruleFile"
    if (Test-Path $src) {
        Copy-Item -Force $src (Join-Path $StageRules $ruleFile)
    }
}

# Standalone static-engine worker + bundled offline tools
$StageTools = Join-Path $StageApp "tools"
New-Item -ItemType Directory -Force -Path $StageTools | Out-Null
foreach ($toolBin in @("crackortrap-static.exe", "capa.exe", "floss.exe")) {
    $src = Join-Path $ProjectDir "tools\$toolBin"
    if (Test-Path $src) {
        Copy-Item -Force $src (Join-Path $StageTools $toolBin)
    }
}
$dieSrc = Join-Path $ProjectDir "tools\die"
if (Test-Path $dieSrc) {
    Copy-Item -Recurse -Force $dieSrc (Join-Path $StageTools "die")
}

# Safety check: verify zero private files slipped into staging
foreach ($forbidden in @("config.enc", "config.toml", "reports", "quarantine", "personal")) {
    if (Test-Path (Join-Path $StageApp $forbidden)) {
        throw "Refusing to package private file/folder: $forbidden"
    }
}

if (Test-Path $TmpZipPath) { Remove-Item -Force $TmpZipPath }
Write-Host "Packaging $ZipName..." -ForegroundColor Cyan
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $StageApp,
    $TmpZipPath,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $true
)

Move-Item -Force $TmpZipPath $ZipPath
Remove-Item -Recurse -Force $StageRoot

$info = Get-Item $ZipPath
$checkZip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
$count = $checkZip.Entries.Count
$checkZip.Dispose()
Write-Host ("Packaged {0} ({1:N1} MiB, {2} files)" -f $ZipPath, ($info.Length / 1MB), $count) -ForegroundColor Green
