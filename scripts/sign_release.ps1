<#
.SYNOPSIS
    Authenticode-signs CrackOrTrap release executables (CrackOrTrap.exe and tools\crackortrap-static.exe).

.DESCRIPTION
    Supports two signing methods via environment variables or parameters:
      1. Windows Certificate Store / EV token / Azure Trusted Signing:
           $env:CRACKORTRAP_SIGN_THUMBPRINT = "<SHA1-thumbprint>"
      2. PKCS#12 (.pfx) certificate file:
           $env:CRACKORTRAP_SIGN_PFX = "C:\path\to\cert.pfx"
           $env:CRACKORTRAP_SIGN_PASSWORD = "..."

    After signing, submit any remaining false positives directly to vendors:
      - Microsoft Defender: https://www.microsoft.com/en-us/wdsi/filesubmission
      - VirusTotal FP list: https://docs.virustotal.com/docs/false-positive-contacts
#>
[CmdletBinding()]
param(
    [string[]]$Targets = @(
        (Join-Path $PSScriptRoot "..\CrackOrTrap.exe"),
        (Join-Path $PSScriptRoot "..\tools\crackortrap-static.exe")
    ),
    [string]$Thumbprint = $env:CRACKORTRAP_SIGN_THUMBPRINT,
    [string]$PfxPath = $env:CRACKORTRAP_SIGN_PFX,
    [string]$PfxPassword = $env:CRACKORTRAP_SIGN_PASSWORD,
    [string]$TimestampUrl = $(if ($env:CRACKORTRAP_TIMESTAMP_URL) { $env:CRACKORTRAP_TIMESTAMP_URL } else { "http://timestamp.digicert.com" })
)

$ErrorActionPreference = "Stop"

function Find-SignTool {
    $inPath = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($inPath) { return $inPath.Source }

    $roots = @(
        "${env:ProgramFiles(x86)}\Windows Kits\10\bin",
        "${env:ProgramFiles}\Windows Kits\10\bin"
    )
    foreach ($root in $roots) {
        if (-not (Test-Path $root)) { continue }
        $cand = Get-ChildItem -Path $root -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($cand) { return $cand.FullName }
    }
    return $null
}

if (-not $Thumbprint -and -not $PfxPath) {
    Write-Error @"
No code-signing certificate configured.
Set either:
  `$env:CRACKORTRAP_SIGN_THUMBPRINT = "<cert-thumbprint>"   (Windows Certificate Store / EV token)
or:
  `$env:CRACKORTRAP_SIGN_PFX = "C:\path\to\cert.pfx"
  `$env:CRACKORTRAP_SIGN_PASSWORD = "<password>"
"@
    exit 1
}

$signTool = Find-SignTool
if (-not $signTool) {
    Write-Error "signtool.exe not found. Install the Windows 10/11 SDK (Signing Tools for Desktop Apps)."
    exit 1
}

Write-Host "Using signtool: $signTool"

foreach ($rawTarget in $Targets) {
    $resolved = Resolve-Path -Path $rawTarget -ErrorAction SilentlyContinue
    if (-not $resolved) {
        Write-Warning "Skipping missing target: $rawTarget"
        continue
    }
    $file = $resolved.Path

    $signArgs = @("sign", "/fd", "SHA256", "/tr", $TimestampUrl, "/td", "SHA256")
    if ($Thumbprint) {
        $signArgs += @("/sha1", $Thumbprint)
    } else {
        $signArgs += @("/f", $PfxPath)
        if ($PfxPassword) {
            $signArgs += @("/p", $PfxPassword)
        }
    }
    $signArgs += $file

    Write-Host "Signing $file ..."
    & $signTool @signArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Error "signtool failed for $file (exit code $LASTEXITCODE)"
        exit $LASTEXITCODE
    }

    $sig = Get-AuthenticodeSignature -LiteralPath $file
    Write-Host ("  Signature status: {0} | Subject: {1}" -f $sig.Status, ($sig.SignerCertificate.Subject))
    if ($sig.Status -ne "Valid") {
        Write-Warning "Signature on $file is not Valid ($($sig.Status): $($sig.StatusMessage))."
    }
}

Write-Host ""
Write-Host "Signing complete."
Write-Host "If any AV vendor still flags a new build, submit the signed binary as a false positive:"
Write-Host "  Microsoft Defender: https://www.microsoft.com/en-us/wdsi/filesubmission"
Write-Host "  VirusTotal vendors: https://docs.virustotal.com/docs/false-positive-contacts"
