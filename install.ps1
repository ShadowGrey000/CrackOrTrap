<#
.SYNOPSIS
  Installs CrackOrTrap on Windows.
.DESCRIPTION
  irm https://raw.githubusercontent.com/ShadowGrey000/CrackOrTrap/main/install.ps1 | iex

  Installs for your user only, in %LOCALAPPDATA%\Programs\CrackOrTrap, and adds a Start menu entry.
  Running it again updates the app. Files you added or changed in its folder are kept.
.PARAMETER Yes
  Ask nothing.
.PARAMETER Uninstall
  Remove the app. Your settings, API keys and reports stay in its folder.
#>
[CmdletBinding()]
param([switch]$Yes, [switch]$Uninstall)
# A child scope, so running this through iex leaves the caller's session as it was.
& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $repo = 'ShadowGrey000/CrackOrTrap'
    $releases = "https://github.com/$repo/releases"
    # Whether each release file has a .sha256 file beside it.
    $hashFiles = $true
    $app = @{
        title = 'CrackOrTrap'
        folder = 'CrackOrTrap'
        exe = 'CrackOrTrap.exe'
        root = 'CrackOrTrap'
        asset = 'CrackOrTrap-{version}-windows-x64.zip'
        next = @('Open CrackOrTrap from the Start menu and drop in a file.', 'The offline scanners are included. API keys for the online ones go in API & Scanners.')
    }
    $appFolder = Join-Path $env:LOCALAPPDATA 'Programs\CrackOrTrap'
    $record = Join-Path $appFolder 'installed-files.txt'
    $appLink = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\CrackOrTrap.lnk'
    $accentColor = '255;140;66'; $selectedColor = '90;54;32'
    $shades = '255;192;151', '255;169;113', '255;149;81', '235;129;61', '194;106;50', '148;81;38'
    $logo = @(
        ' ######7######7  #####7  ######7##7  ##7'
        '##F====J##F==##7##F==##7##F====J##| ##FJ'
        '##|     ######FJ#######|##|     #####FJ'
        '##|     ##F==##7##F==##|##|     ##F=##7'
        'L######7##|  ##|##|  ##|L######7##|  ##7'
        ' L=====JL=J  L=JL=J  L=J L=====JL=J  L=J'
        ' ######7 ######7     ########7######7  #####7 ######7'
        '##F===##7##F==##7    L==##F==J##F==##7##F==##7##F==##7'
        '##|   ##|######FJ       ##|   ######FJ#######|######FJ'
        '##|   ##|##F==##7       ##|   ##F==##7##F==##|##F===J'
        'L######FJ##|  ##|       ##|   ##|  ##|##|  ##|##|'
        ' L=====J L=J  L=J       L=J   L=J  L=JL=J  L=JL=J'
    )
    # The logo and colors need a real console. Anything else, and -Yes, gets plain lines.
    $fancy = !$Yes -and !$env:NO_COLOR -and $Host.Name -eq 'ConsoleHost' -and $Host.UI.SupportsVirtualTerminal -and
        ![Console]::IsInputRedirected -and ![Console]::IsOutputRedirected -and [Console]::WindowWidth -ge 60
    # This file stays ASCII: Windows PowerShell misreads other characters in a script without a BOM.
    # The glyphs are ones Consolas has, for the classic console window.
    $esc = [string][char]27
    $dot = [char]0x25CF; $ring = [char]0x25CB; $arrow = [char]0x25BA
    $down = [char]0x2502; $across = [char]0x2500; $fork = [char]0x251C; $corner = [char]0x2514
    $full = [string][char]0x2588; $empty = [string][char]0x2591
    $ui = @{ open = $false }

    function Format-Color($text, $color) {
        $code = switch ($color) {
            'accent' { "38;2;$accentColor" }
            'dim' { '38;2;128;134;139' }
            'yellow' { '38;2;235;190;110' }
            'bold' { '1' }
            'selected' { "48;2;$selectedColor;38;2;245;248;250" }
            default { "38;2;$color" }
        }
        "$esc[${code}m$text$esc[0m"
    }
    # An open line is one in progress. The next line replaces it.
    function Write-Line($text, [switch]$Open) {
        $start = if ($ui.open) { "`r$esc[K" } else { '' }
        $ui.open = [bool]$Open
        Write-Host "$start$text" -NoNewline:$Open
    }
    function Write-Gap { if (!$ui.open) { Write-Line "  $(Format-Color $down accent)" } }
    function Split-Text([string]$text, [int]$width) {
        $line = ''
        foreach ($word in $text -split ' ') {
            if ($line -and $line.Length + 1 + $word.Length -gt $width) { $line; $line = $word }
            elseif ($line) { $line += " $word" }
            else { $line = $word }
        }
        $line
    }
    function Write-Title($text) {
        Write-Host ''
        if (!$fancy) { Write-Host $text -ForegroundColor Green; return }
        if ([Console]::WindowWidth -ge 78) {
            # Letters stand for the corners and lines of the box drawing font.
            $glyphs = @{ '#' = 0x2588; '=' = 0x2550; '|' = 0x2551; 'F' = 0x2554; '7' = 0x2557; 'L' = 0x255A; 'J' = 0x255D; ' ' = 0x20 }
            for ($i = 0; $i -lt $logo.Count; $i++) {
                $row = -join ($logo[$i].ToCharArray() | ForEach-Object { [char]$glyphs["$_"] })
                Write-Host "  $(Format-Color $row $shades[$i % $shades.Count])"
            }
            Write-Host ''
        }
        Write-Line "  $(Format-Color $dot accent)  $(Format-Color $text bold)"
    }
    function Write-Step($label, $detail) {
        if (!$fancy) { Write-Host "  ${label}: $detail"; return }
        Write-Gap
        # The download bar is colored already and fits.
        $lines = @(if ("$detail".Contains($esc)) { "$detail" } else { Split-Text "$detail" ([Console]::WindowWidth - 24) })
        Write-Line "  $(Format-Color "$fork$across$dot" accent)  $($label.PadRight(16))$(Format-Color $lines[0] dim)"
        foreach ($line in $lines | Select-Object -Skip 1) { Write-Line "  $(Format-Color $down accent)$(' ' * 20)$(Format-Color $line dim)" }
    }
    function Start-Step($label, $detail) {
        if (!$fancy) { return }
        Write-Gap
        Write-Line "  $(Format-Color "$fork$across" accent)$(Format-Color $ring dim)  $($label.PadRight(16))$(Format-Color $detail dim)" -Open
    }
    function Write-Note($text) {
        if (!$fancy) { Write-Host "  $text" -ForegroundColor Yellow; return }
        Write-Gap
        $mark = Format-Color '!' yellow
        foreach ($line in Split-Text $text ([Console]::WindowWidth - 9)) {
            Write-Line "  $(Format-Color $down accent) $mark  $(Format-Color $line yellow)"
            $mark = ' '
        }
    }
    function Write-End($text, [string[]]$next, $color = 'accent') {
        if ($fancy) {
            Write-Gap
            Write-Line "  $(Format-Color "$corner$across$arrow" accent)  $(Format-Color $text $color)"
        } else {
            Write-Host "  $text" -ForegroundColor $(if ($color -eq 'accent') { 'Green' } else { 'Yellow' })
        }
        for ($i = 0; $i -lt $next.Count; $i++) {
            if (!$fancy) { Write-Host "  $($i + 1). $($next[$i])"; continue }
            $lead = "$($i + 1)."
            foreach ($line in Split-Text $next[$i] ([Console]::WindowWidth - 12)) { Write-Host "       $lead $line"; $lead = '  ' }
        }
        Write-Host ''
    }

    function Read-Answer($question) {
        if (!$fancy) { return Read-Host "  $question" }
        Write-Gap
        $lines = @(Split-Text $question ([Console]::WindowWidth - 16))
        for ($i = 0; $i -lt $lines.Count; $i++) {
            $text = "  $(Format-Color $down accent) $(Format-Color $(if ($i) { ' ' } else { '?' }) accent)  $($lines[$i])"
            if ($i -lt $lines.Count - 1) { Write-Line $text } else { Write-Host "$text " -NoNewline }
        }
        Read-Host
    }
    function Confirm-Choice($question, $default) {
        if ($Yes) { return $default }
        $answer = Read-Answer "$question $(if ($default) { '[Y/n]' } else { '[y/N]' })"
        if (!"$answer".Trim()) { return $default }
        "$answer".Trim() -match '^y'
    }

    # The latest release redirects to its tag. A tag such as v1.2.0-r1 holds version 1.2.0.
    function Get-Latest {
        Start-Step 'Release' 'looking for the latest one'
        $response = [Net.WebRequest]::Create("$releases/latest").GetResponse()
        $tag = $response.ResponseUri.Segments[-1]
        $response.Close()
        if ($tag -notmatch '^v(\d+(\.\d+)+)(-r\d+)?$') { throw "No release found at $releases." }
        $tag
        $Matches[1]
    }
    function Get-Expected($name) {
        if ($hashFiles) {
            Invoke-WebRequest -UseBasicParsing -Uri "$releases/download/$tag/$name.sha256" -OutFile (Join-Path $work 'expected.txt')
            return ([IO.File]::ReadAllText((Join-Path $work 'expected.txt')) -split '\s')[0]
        }
        # GitHub keeps a hash of every file it serves.
        $data = Invoke-RestMethod -UseBasicParsing "https://api.github.com/repos/$repo/releases/tags/$tag"
        ("$(($data.assets | Where-Object { $_.name -eq $name }).digest)" -replace '^sha256:')
    }
    function Save-Release($name, $file) {
        Start-Step 'Download' 'connecting'
        $response = [Net.WebRequest]::Create("$releases/download/$tag/$name").GetResponse()
        try {
            $total = $response.ContentLength
            $in = $response.GetResponseStream()
            $out = [IO.File]::Create($file)
            try {
                $buffer = New-Object byte[] 262144
                $got = 0
                $clock = [Diagnostics.Stopwatch]::StartNew()
                $shown = -100
                do {
                    $read = $in.Read($buffer, 0, $buffer.Length)
                    $out.Write($buffer, 0, $read)
                    $got += $read
                    if (!$read -or $clock.ElapsedMilliseconds - $shown -ge 80) {
                        $shown = $clock.ElapsedMilliseconds
                        $size = if ($got -lt 1MB) { '{0:N0} KB' -f ($got / 1KB) } else { '{0:N1} MB' -f ($got / 1MB) }
                        if ($fancy -and $total -gt 0) {
                            $cells = [int][Math]::Floor(20 * $got / $total)
                            $size = "$(Format-Color ($full * $cells) accent)$(Format-Color ($empty * (20 - $cells)) dim) $('{0,3}' -f [int][Math]::Floor(100 * $got / $total))%  $size"
                        }
                        Start-Step 'Download' $size
                    }
                } while ($read)
            } finally { $out.Dispose() }
        } finally { $response.Dispose() }
        Write-Step 'Download' $size
        if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne (Get-Expected $name)) { throw 'The download does not match its checksum. Run this again.' }
        Write-Step 'Checksum' 'verified'
    }
    # Expand-Archive draws a progress banner over the logo in Windows PowerShell.
    function Expand-Release($zip, $to) {
        Start-Step 'Files' 'unpacking'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::ExtractToDirectory($zip, $to)
    }

    function Get-Hash($path) {
        $sha = [Security.Cryptography.SHA256]::Create()
        $stream = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
        try { [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') } finally { $stream.Dispose(); $sha.Dispose() }
    }
    # The version and file hashes of the last install. They tell the app's files from yours.
    function Read-Record {
        $lines = [IO.File]::ReadAllLines($record)
        $files = @{}
        foreach ($line in $lines | Select-Object -Skip 1) { $files[$line.Substring(66)] = $line.Substring(0, 64) }
        @{ version = $lines[0]; files = $files }
    }
    function Assert-AppFolder {
        if (!(Test-Path -LiteralPath $appFolder) -or (Test-Path -LiteralPath $record)) { return }
        if ((Get-Item -LiteralPath $appFolder -Force).LinkType -or (Get-ChildItem -LiteralPath $appFolder -Force)) {
            throw "$appFolder was not made by this installer, so it was left alone. Move or rename it, then run this again."
        }
    }
    function Stop-App {
        $running = @(Get-Process | Where-Object { $_.Path -and $_.Path.StartsWith("$appFolder\", 'OrdinalIgnoreCase') })
        if (!$running) { return }
        if (!(Confirm-Choice "$($app.title) is running. Close it now? Anything it is working on stops." $true) -or $Yes) {
            throw "Close $($app.title), then run this again. Nothing was changed."
        }
        $running | Stop-Process -Force
        $running | Wait-Process -Timeout 10 -ErrorAction SilentlyContinue
    }
    function Install-App {
        Assert-AppFolder
        $before = if (Test-Path -LiteralPath $record) { Read-Record } else { @{ version = ''; files = @{} } }
        Stop-App
        # On the same drive, so files can be moved into place.
        $work = "$appFolder.new-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
        New-Item -ItemType Directory -Path $work | Out-Null
        $done = New-Object Collections.Generic.List[object]
        $kept = 0
        try {
            $zip = Join-Path $work 'release.zip'
            Save-Release ($app.asset -replace '\{tag\}', $tag -replace '\{version\}', $version) $zip
            $new = Join-Path $work 'files'
            Expand-Release $zip $new
            if ($app.root) { $new = Join-Path $new $app.root }
            if (!(Test-Path -LiteralPath (Join-Path $new $app.exe))) { throw 'The download is not complete. Run this again.' }
            Start-Step 'Files' 'copying'
            $lines = New-Object Collections.Generic.List[string]
            $lines.Add($version)
            $names = @{}
            try {
                foreach ($path in [IO.Directory]::GetFiles($new, '*', 'AllDirectories')) {
                    $name = $path.Substring($new.Length + 1)
                    $names[$name] = $true
                    $hash = Get-Hash $path
                    $lines.Add("$hash  $name")
                    $target = Join-Path $appFolder $name
                    $backup = ''
                    if ([IO.File]::Exists($target)) {
                        $now = Get-Hash $target
                        if ($now -eq $hash) { continue }
                        # You changed this one, or the app did. The programs themselves are always replaced.
                        if ($now -ne $before.files[$name] -and $name -notmatch '^[^\\]+\.(exe|dll)$') { $kept++; continue }
                        $backup = Join-Path "$work\old" $name
                        $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($backup))
                        [IO.File]::Move($target, $backup)
                    }
                    $done.Add(@($target, $backup))
                    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
                    [IO.File]::Move($path, $target)
                }
                # Files the new version no longer has, unless you changed them.
                foreach ($name in $before.files.Keys) {
                    $target = Join-Path $appFolder $name
                    if ($names[$name] -or ![IO.File]::Exists($target) -or (Get-Hash $target) -ne $before.files[$name]) { continue }
                    $backup = Join-Path "$work\old" $name
                    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($backup))
                    [IO.File]::Move($target, $backup)
                    $done.Add(@($target, $backup))
                }
                [IO.File]::WriteAllLines($record, $lines)
            } catch {
                # Put everything back as it was.
                for ($i = $done.Count - 1; $i -ge 0; $i--) {
                    $target, $backup = $done[$i]
                    if ([IO.File]::Exists($target)) { [IO.File]::Delete($target) }
                    if ($backup) { [IO.File]::Move($backup, $target) }
                }
                throw
            }
        } finally {
            Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        }
        Write-Step 'Files' $appFolder
        if ($kept) { Write-Step 'Kept' "$kept $(if ($kept -eq 1) { 'file' } else { 'files' }) changed since the last install" }
        New-Item -ItemType Directory -Path (Split-Path $appLink) -Force | Out-Null
        Save-Shortcut $appLink
        Write-Step 'Start menu' $app.title
        if (Get-Command Add-Extras -ErrorAction SilentlyContinue) { Add-Extras }
        $was = if ($before.version -and $before.version -ne $version) { " It was $($before.version)." }
        Write-End "$($app.title) $version is ready.$was" $app.next
    }
    function Save-Shortcut($path) {
        $link = (New-Object -ComObject WScript.Shell).CreateShortcut($path)
        $link.TargetPath = Join-Path $appFolder $app.exe
        $link.WorkingDirectory = $appFolder
        $link.Save()
    }
    function Uninstall-App {
        if (!(Test-Path -LiteralPath $record)) { Write-Step $app.title "not installed in $appFolder"; return }
        Stop-App
        if (Get-Command Remove-Extras -ErrorAction SilentlyContinue) { Remove-Extras }
        $before = Read-Record
        foreach ($name in $before.files.Keys) {
            $path = Join-Path $appFolder $name
            if ([IO.File]::Exists($path) -and ($name -match '^[^\\]+\.(exe|dll)$' -or (Get-Hash $path) -eq $before.files[$name])) { [IO.File]::Delete($path) }
        }
        [IO.File]::Delete($record)
        # Deepest first. Folders with your files in them stay.
        foreach ($path in @([IO.Directory]::GetDirectories($appFolder, '*', 'AllDirectories') | Sort-Object Length -Descending) + $appFolder) {
            if (!(Get-ChildItem -LiteralPath $path -Force)) { [IO.Directory]::Delete($path) }
        }
        if (Test-Path -LiteralPath $appLink) { Remove-Item -LiteralPath $appLink -Force }
        Write-Step 'Removed' $app.title
        if (Test-Path -LiteralPath $appFolder) { Write-Step 'Kept' "your settings and files in $appFolder" }
    }
    function Get-SendTo { Join-Path $env:APPDATA 'Microsoft\Windows\SendTo\CrackOrTrap.lnk' }
    function Add-Extras {
        $link = Get-SendTo
        if (!(Test-Path -LiteralPath $link)) {
            if (!(Confirm-Choice 'Add CrackOrTrap to the Send to menu of files and folders?' $false)) { return }
            New-Item -ItemType Directory -Path (Split-Path $link) -Force | Out-Null
        }
        Save-Shortcut $link
        Write-Step 'Send to menu' 'right-click a file, Send to, CrackOrTrap'
    }
    function Remove-Extras {
        $link = Get-SendTo
        if (Test-Path -LiteralPath $link) { Remove-Item -LiteralPath $link -Force }
    }

    if (![Environment]::Is64BitOperatingSystem) { throw 'CrackOrTrap needs 64-bit Windows.' }

    try {
        if ($Uninstall) {
            Write-Title 'Removing CrackOrTrap'
            Uninstall-App
            Write-End 'Done.'
            return
        }
        Write-Title 'CrackOrTrap setup'
        $tag, $version = Get-Latest
        Write-Step 'Release' $tag
        Install-App
    } finally {
        # An error left a line in progress.
        if ($ui.open) { Write-Host '' }
    }
}
