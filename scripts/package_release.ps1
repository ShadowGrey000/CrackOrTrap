<#
.SYNOPSIS
    Packages a clean distributable CrackOrTrap-<version>-windows-x64.zip archive.
    Preserves release-only bundle files (START HERE.txt, vcruntime140.dll, licenses/)
    from any existing archive while refreshing CrackOrTrap.exe, tools/crackortrap-static.exe,
    rules, licenses, and bundled offline tools. Never includes config.enc, reports/, or personal/.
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

# Preserve release-only extras (START HERE.txt, vcruntime140.dll, licenses/) from existing archive
$ExistingZip = if (Test-Path $ZipPath) {
    Get-Item $ZipPath
} else {
    Get-ChildItem -Path $ProjectDir -Filter "CrackOrTrap-*-windows-x64.zip" -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
}
if ($ExistingZip) {
    $existing = [System.IO.Compression.ZipFile]::OpenRead($ExistingZip.FullName)
    try {
        foreach ($entry in $existing.Entries) {
            if ([string]::IsNullOrEmpty($entry.Name)) { continue }
            $norm = $entry.FullName -replace '/', '\'
            $keep = ($norm -eq "CrackOrTrap\START HERE.txt") -or
                    ($norm -eq "CrackOrTrap\vcruntime140.dll") -or
                    ($norm -like "CrackOrTrap\licenses\*")
            if ($keep) {
                $dest = Join-Path $StageRoot $norm
                $destDir = Split-Path -Parent $dest
                if (-not (Test-Path $destDir)) {
                    New-Item -ItemType Directory -Force -Path $destDir | Out-Null
                }
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $dest, $true)
            }
        }
    } finally {
        $existing.Dispose()
    }
}

# Stamp current Cargo.toml version onto preserved START HERE.txt if present
$startHere = Join-Path $StageApp "START HERE.txt"
if (Test-Path $startHere) {
    $shText = Get-Content -Path $startHere -Raw
    $shText = [regex]::Replace($shText, '^CrackOrTrap [0-9]+\.[0-9]+\.[0-9]+', "CrackOrTrap $Version")
    [System.IO.File]::WriteAllText($startHere, $shText)
}

# Fallback vcruntime140.dll from Windows System32 if not already preserved
$vcDest = Join-Path $StageApp "vcruntime140.dll"
if (-not (Test-Path $vcDest)) {
    $sysVc = Join-Path $env:SystemRoot "System32\vcruntime140.dll"
    if (Test-Path $sysVc) {
        Copy-Item -Force $sysVc $vcDest
    }
}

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
foreach ($forbidden in @("config.enc", "config.toml", "reports", "personal")) {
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
