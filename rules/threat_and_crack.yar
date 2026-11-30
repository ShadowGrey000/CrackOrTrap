/*
 * Advanced VirusTotal SendTo Scanner - Built-in YARA-X Ruleset
 * Designed to separate NON-CRACK malicious behaviors (infostealers, exfiltration,
 * persistence, Defender tampering, miners, RATs) from expected crack/loader/packer context.
 */

rule NonCrack_Browser_Credential_Theft
{
    meta:
        category = "non_crack_stealer"
        severity = "critical"
        description = "Targets Chromium/Gecko browser credential databases, cookies, or master encryption keys"
    strings:
        $c1 = "Login Data" ascii wide
        $c2 = "Local State" ascii wide
        $c3 = "Web Data" ascii wide
        $c4 = "encrypted_key" ascii wide
        $c5 = "os_crypt" ascii wide
        $p1 = "Google\\Chrome\\User Data" ascii wide nocase
        $p2 = "Microsoft\\Edge\\User Data" ascii wide nocase
        $p3 = "BraveSoftware\\Brave-Browser" ascii wide nocase
        $p4 = "Opera Software\\Opera" ascii wide nocase
        $p5 = "Mozilla\\Firefox\\Profiles" ascii wide nocase
        $f1 = "logins.json" ascii wide
        $f2 = "key4.db" ascii wide
        $f3 = "cookies.sqlite" ascii wide
        $api = "CryptUnprotectData" ascii wide
    condition:
        (2 of ($c*) and 1 of ($p*)) or
        (2 of ($f*) and $p5) or
        ($api and 2 of ($c*) and ($c4 or $c5))
}

rule NonCrack_Discord_Or_Telegram_Exfiltration
{
    meta:
        category = "non_crack_stealer"
        severity = "critical"
        description = "Contains Discord webhook/token exfiltration or Telegram Bot/tdata theft indicators"
    strings:
        $dw1 = "discord.com/api/webhooks/" ascii wide nocase
        $dw2 = "discordapp.com/api/webhooks/" ascii wide nocase
        $dt1 = "dQw4w9WgXcQ:" ascii wide
        $dt2 = "discord\\Local Storage\\leveldb" ascii wide nocase
        $dt3 = "discordcanary\\Local Storage\\leveldb" ascii wide nocase
        $tg1 = "api.telegram.org/bot" ascii wide nocase
        $tg2 = "Telegram Desktop\\tdata" ascii wide nocase
        $tg3 = "D877F783D5D3EF8C" ascii wide
    condition:
        any of ($dw1, $dw2, $dt1, $tg1) or
        (2 of ($dt2, $dt3, $tg2, $tg3))
}

rule NonCrack_Crypto_Wallet_Targeting
{
    meta:
        category = "non_crack_stealer"
        severity = "critical"
        description = "References multiple cryptocurrency wallets or browser wallet extension IDs"
    strings:
        $w1 = "Exodus\\exodus.wallet" ascii wide nocase
        $w2 = "Electrum\\wallets" ascii wide nocase
        $w3 = "atomic\\Local Storage" ascii wide nocase
        $w4 = "Coinomi\\Coinomi\\wallets" ascii wide nocase
        $w5 = "Guarda\\Local Storage" ascii wide nocase
        $ext1 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide // MetaMask
        $ext2 = "bfnaelmomeimhlpmgjnjophhpkkoljpa" ascii wide // Phantom
        $ext3 = "hnfanknocfeofbddgcijnmhnfnkdnaad" ascii wide // Coinbase Wallet
        $ext4 = "ejbalbakoplchlghecdalmeeeajnimhm" ascii wide // MetaMask Edge
        $ext5 = "fhbohimaelbohpjbbldcngcnapndodjp" ascii wide // Binance
        $ext6 = "egjidjbpglichdcondbcbdnbeeppgdph" ascii wide // Trust Wallet
    condition:
        2 of ($w*) or 2 of ($ext*) or (1 of ($w*) and 1 of ($ext*))
}

rule NonCrack_Defender_Tampering_Or_Ransom_Prep
{
    meta:
        category = "non_crack_evasion"
        severity = "critical"
        description = "Attempts to disable Windows Defender, add AV exclusions, or delete shadow copies"
    strings:
        $d1 = "Add-MpPreference" ascii wide nocase
        $d2 = "-ExclusionPath" ascii wide nocase
        $d3 = "Set-MpPreference" ascii wide nocase
        $d4 = "DisableRealtimeMonitoring" ascii wide nocase
        $d5 = "DisableAntiSpyware" ascii wide nocase
        $r1 = "vssadmin delete shadows" ascii wide nocase
        $r2 = "vssadmin.exe delete shadows" ascii wide nocase
        $r3 = "wmic shadowcopy delete" ascii wide nocase
        $r4 = "bcdedit /set {default} recoveryenabled no" ascii wide nocase
        $r5 = "wbadmin delete catalog" ascii wide nocase
    condition:
        ($d1 and $d2) or ($d3 and $d4) or $d5 or any of ($r*)
}

rule NonCrack_Suspicious_LOLBin_Execution
{
    meta:
        category = "non_crack_loader"
        severity = "high"
        description = "Embedded obfuscated PowerShell or LOLBin remote download/execution commands"
    strings:
        $ps1 = "powershell" ascii wide nocase
        $ps2 = "-EncodedCommand" ascii wide nocase
        $ps3 = " -enc " ascii wide nocase
        $ps4 = "-WindowStyle Hidden" ascii wide nocase
        $ps5 = "-w hidden" ascii wide nocase
        $ps6 = "DownloadString(" ascii wide nocase
        $ps7 = "DownloadFile(" ascii wide nocase
        $ps8 = "Invoke-Expression" ascii wide nocase
        $ps9 = "FromBase64String" ascii wide nocase
        $lol1 = "certutil -urlcache" ascii wide nocase
        $lol2 = "certutil.exe -urlcache" ascii wide nocase
        $lol3 = "mshta http" ascii wide nocase
        $lol4 = "bitsadmin /transfer" ascii wide nocase
    condition:
        ($ps1 and (any of ($ps2, $ps3) or (any of ($ps4, $ps5) and any of ($ps6, $ps7, $ps8, $ps9)))) or
        any of ($lol*)
}

rule NonCrack_Persistence_Mechanisms
{
    meta:
        category = "non_crack_persistence"
        severity = "high"
        description = "Contains startup persistence commands or autostart registry run keys with hidden execution"
    strings:
        $reg1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide nocase
        $reg2 = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" ascii wide nocase
        $sch1 = "schtasks /create" ascii wide nocase
        $sch2 = "schtasks.exe /create" ascii wide nocase
        $sch3 = "/sc onlogon" ascii wide nocase
        $sch4 = "/sc minute" ascii wide nocase
        $wmi1 = "__EventFilter" ascii wide
        $wmi2 = "CommandLineEventConsumer" ascii wide
    condition:
        ($sch1 or $sch2) or
        ($wmi1 and $wmi2) or
        (any of ($reg1, $reg2) and any of ($sch3, $sch4))
}

rule NonCrack_CryptoMiner_Indicators
{
    meta:
        category = "non_crack_miner"
        severity = "high"
        description = "Contains cryptocurrency miner strings or stratum mining pool protocols"
    strings:
        $m1 = "stratum+tcp://" ascii wide nocase
        $m2 = "stratum+ssl://" ascii wide nocase
        $m3 = "xmrig" ascii wide nocase
        $m4 = "randomx" ascii wide nocase
        $m5 = "mining.subscribe" ascii wide nocase
        $m6 = "mining.authorize" ascii wide nocase
        $m7 = "cryptonight" ascii wide nocase
    condition:
        any of ($m1, $m2) or 2 of ($m3, $m4, $m5, $m6, $m7)
}

rule NonCrack_Clipboard_Crypto_Hijacker
{
    meta:
        category = "non_crack_stealer"
        severity = "high"
        description = "Monitors clipboard alongside cryptocurrency address validation patterns"
    strings:
        $cb1 = "GetClipboardData" ascii wide
        $cb2 = "SetClipboardData" ascii wide
        $re1 = "^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}$" ascii wide
        $re2 = "^0x[a-fA-F0-9]{40}$" ascii wide
        $re3 = "^4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}$" ascii wide
        $re4 = "^T[A-Za-z1-9]{33}$" ascii wide
    condition:
        ($cb1 and $cb2) and any of ($re*)
}

rule Context_Crack_Or_SteamEmu_Markers
{
    meta:
        category = "crack_context"
        severity = "info"
        description = "Contains known game crack, Steam emulator, or DLC unlocker identifiers (common in benign cracks)"
    strings:
        $s1 = "Goldberg" ascii wide nocase
        $s2 = "SmartSteamEmu" ascii wide nocase
        $s3 = "CreamAPI" ascii wide nocase
        $s4 = "Koalageddon" ascii wide nocase
        $s5 = "OnlineFix" ascii wide nocase
        $s6 = "steam_settings" ascii wide nocase
        $s7 = "codex64.dll" ascii wide nocase
        $s8 = "rune64.dll" ascii wide nocase
        $s9 = "tenoke.ini" ascii wide nocase
        $s10 = "flt.ini" ascii wide nocase
        $s11 = "steam_emu.ini" ascii wide nocase
    condition:
        any of them
}

rule Context_Commercial_Packer_Or_Protector
{
    meta:
        category = "packer_context"
        severity = "info"
        description = "Detected common executable packer or commercial protector markers (used by both cracks and malware)"
    strings:
        $p1 = "UPX0" ascii
        $p2 = "UPX1" ascii
        $p3 = ".vmp0" ascii
        $p4 = ".vmp1" ascii
        $p5 = ".themida" ascii nocase
        $p6 = ".enigma1" ascii nocase
        $p7 = ".enigma2" ascii nocase
        $p8 = ".mpress1" ascii nocase
        $p9 = "Themida" ascii
        $p10 = "VMProtect" ascii
    condition:
        any of them
}
