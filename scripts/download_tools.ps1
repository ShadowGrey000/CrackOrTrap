<#
.SYNOPSIS
    Downloads the official standalone offline tools & community YARA-Forge Core ruleset
    into tools/ and rules/ for CrackOrTrap:
      - Detect It Easy (diec.exe + die.exe)
      - Mandiant FLARE capa (capa.exe)
      - Mandiant FLARE FLOSS (floss.exe)
      - YARA-Forge Core Ruleset (rules/yara-forge-core.yar)
#>

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue" # the progress bar makes Windows PowerShell downloads very slow
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Split-Path -Parent $ScriptDir
$ToolsDir = Join-Path $ProjectDir "tools"
$RulesDir = Join-Path $ProjectDir "rules"

New-Item -ItemType Directory -Force -Path $ToolsDir, $RulesDir | Out-Null

function Get-LatestGitHubAsset($Repo, $Pattern) {
    $headers = @{ "User-Agent" = "CrackOrTrap-Setup" }
    $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers
    $asset = $rel.assets | Where-Object { $_.name -match $Pattern } | Select-Object -First 1
    if (-not $asset) {
        throw "No release asset matching '$Pattern' found in $Repo"
    }
    return $asset
}

# Downloads an asset and compares it with the SHA-256 GitHub recorded when it was uploaded.
function Save-GitHubAsset($Asset, $OutFile) {
    if ($Asset.digest -notmatch '^sha256:[0-9a-f]{64}$') { throw "GitHub lists no SHA-256 for $($Asset.name)" }
    Invoke-WebRequest -UseBasicParsing -Uri $Asset.browser_download_url -OutFile $OutFile
    if ("sha256:$((Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash)" -ne $Asset.digest) {
        throw "$OutFile does not match its SHA-256, so it was not used. Run this again."
    }
}

# 1. Detect It Easy (Windows x64)
Write-Host "[1/4] Fetching Detect It Easy (horsicq/DIE-engine)..." -ForegroundColor Cyan
$dieAsset = Get-LatestGitHubAsset "horsicq/DIE-engine" "die_win64_.*\.zip$"
$dieZip = Join-Path $ToolsDir $dieAsset.name
Save-GitHubAsset $dieAsset $dieZip
$dieDir = Join-Path $ToolsDir "die"
if (Test-Path $dieDir) { Remove-Item -Recurse -Force $dieDir }
Expand-Archive -Path $dieZip -DestinationPath $dieDir -Force
Remove-Item -Force $dieZip
Write-Host "      Installed -> $dieDir\diec.exe" -ForegroundColor Green

# 2. Mandiant FLARE capa (Windows standalone)
Write-Host "[2/4] Fetching Mandiant FLARE capa (mandiant/capa)..." -ForegroundColor Cyan
$capaAsset = Get-LatestGitHubAsset "mandiant/capa" "windows\.zip$"
$capaZip = Join-Path $ToolsDir $capaAsset.name
Save-GitHubAsset $capaAsset $capaZip
$capaTmp = Join-Path $ToolsDir "capa_tmp"
Expand-Archive -Path $capaZip -DestinationPath $capaTmp -Force
$capaExe = Get-ChildItem -Path $capaTmp -Filter "capa.exe" -Recurse | Select-Object -First 1
if (-not $capaExe) { throw "capa.exe is missing from the downloaded archive" }
Move-Item -Force $capaExe.FullName (Join-Path $ToolsDir "capa.exe")
Remove-Item -Recurse -Force $capaTmp, $capaZip
Write-Host "      Installed -> $ToolsDir\capa.exe" -ForegroundColor Green

# 3. Mandiant FLARE FLOSS (Windows standalone)
Write-Host "[3/4] Fetching Mandiant FLARE FLOSS (mandiant/flare-floss)..." -ForegroundColor Cyan
$flossAsset = Get-LatestGitHubAsset "mandiant/flare-floss" "windows\.zip$"
$flossZip = Join-Path $ToolsDir $flossAsset.name
Save-GitHubAsset $flossAsset $flossZip
$flossTmp = Join-Path $ToolsDir "floss_tmp"
Expand-Archive -Path $flossZip -DestinationPath $flossTmp -Force
$flossExe = Get-ChildItem -Path $flossTmp -Filter "floss.exe" -Recurse | Select-Object -First 1
if (-not $flossExe) { throw "floss.exe is missing from the downloaded archive" }
Move-Item -Force $flossExe.FullName (Join-Path $ToolsDir "floss.exe")
Remove-Item -Recurse -Force $flossTmp, $flossZip
Write-Host "      Installed -> $ToolsDir\floss.exe" -ForegroundColor Green

# 4. YARA-Forge Core Ruleset
Write-Host "[4/4] Fetching YARA-Forge Core Ruleset (YARAHQ/yara-forge)..." -ForegroundColor Cyan
$yfAsset = Get-LatestGitHubAsset "YARAHQ/yara-forge" "yara-forge-rules-core\.zip$"
$yfZip = Join-Path $RulesDir $yfAsset.name
Save-GitHubAsset $yfAsset $yfZip
$yfTmp = Join-Path $RulesDir "yara_forge_tmp"
Expand-Archive -Path $yfZip -DestinationPath $yfTmp -Force
$yarFile = Get-ChildItem -Path $yfTmp -Filter "*.yar" -Recurse | Select-Object -First 1
if (-not $yarFile) { throw "No .yar file in the downloaded YARA-Forge archive" }
Move-Item -Force $yarFile.FullName (Join-Path $RulesDir "yara-forge-core.yar")
Remove-Item -Recurse -Force $yfTmp, $yfZip
Write-Host "      Installed -> $RulesDir\yara-forge-core.yar" -ForegroundColor Green

Write-Host ""
Write-Host "[+] All offline tools and YARA-Forge Core rules installed successfully!" -ForegroundColor Green
