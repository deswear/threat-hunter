# ScriptHunt.ps1 - JavaScript and Java malware hunt for Windows.
# Default is read-only: it never executes a sample and it does not change the system.
# -Remediate delegates to Remediate.ps1. That step is a dry run unless -Confirm:$false or -Force.
# No network calls (hashes stay on this machine). Outputs JSON + text findings.
# Usage: powershell -ExecutionPolicy Bypass -File ScriptHunt.ps1 [-OutDir <dir>] [-PassThru] [-Remediate] [-Confirm:$false] [-Force]
param(
    [string]$OutDir = (Join-Path $PSScriptRoot "script-scan-results"),
    [switch]$PassThru,
    [switch]$Remediate,
    [bool]$Confirm = $true,
    [switch]$Force,
    [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')]
    [string]$MinSeverity = 'High',
    [switch]$KillProcess,
    [switch]$IncludeSigned,
    [string]$AllowListPath = '',
    [string]$Restore = ''
)

$ErrorActionPreference = 'SilentlyContinue'
# Turkish locale breaks case-insensitive matching (I/ı). Force invariant culture.
[Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture
[Threading.Thread]::CurrentThread.CurrentUICulture = [Globalization.CultureInfo]::InvariantCulture

# Heuristic thresholds and patterns. Static string checks only; nothing here is executed.
# test_scripts.py reads these assignments and runs the same checks against harmless fixtures.
$EvalChainMinCount = 3
$LongLineMinChars = 500
$LongLineMinEvalCalls = 2
$EntropyWithMarkers = 5.5
$EntropyRaw = 6.5
$EntropyMinChars = 256
$ConfigBlobEntropy = 7.0
$ConfigBlobMinBytes = 64
$RecentDays = 30
$PerRootLimit = 200
$AppDataFileLimit = 800
$MaxContentBytes = 5MB
$MaxHashBytes = 100MB
$RxEvalCall = '(?i)\beval\s*\(|\bnew\s+Function\s*\(|\batob\s*\(|\bunescape\s*\(|\bString\.fromCharCode\s*\('
$RxWScriptShell = '(?i)WScript\.Shell'
$RxActiveXSpawn = '(?i)ActiveXObject\s*\(|\bCreateObject\s*\('
$RxPowerShellSpawn = '(?i)\b(?:powershell|pwsh)(?:\.exe)?\b'
$RxFetchClient = '(?i)MSXML2\.XMLHTTP|WinHttp\.WinHttpRequest|Microsoft\.XMLHTTP|Net\.WebClient|DownloadFile|DownloadString|Invoke-WebRequest|XMLHttpRequest|bitsadmin|certutil.{0,40}-urlcache'
$RxExecSink = '(?i)ADODB\.Stream|SaveToFile|WScript\.Shell|\.Run\s*\(|Start-Process|Invoke-Expression|ShellExecute|WScript\.Exec'
$RxWebhook = '(?i)https?://(?:discord(?:app)?\.com|canary\.discord\.com)/api/webhooks/[0-9]+/[A-Za-z0-9_\-]+|https?://api\.telegram\.org/bot[0-9]+:[A-Za-z0-9_\-]+'
$RxClipboard = '(?i)clipboardData|navigator\.clipboard|SetClipboardData|GetClipboardData|clipboard\.writeText|clipboard\.readText'
$RxWallet = '(?i)\b(?:bitcoin|ethereum|monero|metamask|electrum|wallet\.dat)\b|bc1q[a-z0-9]{6,}|0x[a-fA-F0-9]{40}'
$RxJavaExe = '(?i)(?:^|[^A-Za-z0-9_])javaw?(?:\.exe)?(?:[^A-Za-z0-9_]|$)'
$RxJarSwitch = '(?i)(?:^|[\s"])-jar(?:[\s"]|$)'
$RxUserWritable = '(?i)%(?:APPDATA|LOCALAPPDATA|TEMP|TMP|USERPROFILE|PUBLIC)%|\\(?:AppData|Temp|Users\\Public|ProgramData|Downloads|Desktop|Startup)\\'
$RxJarRatName = '(?i)(?:^|[^A-Za-z])(?:adwind|jrat|strrat|strigoi|qrat)(?:[^A-Za-z]|$)'
$RxConfigBlobName = '(?i)(?:^|[/\\])(?:config|settings|key|stub|plugin)\.(?:dat|bin|enc)$'
$RxRiskyPerm = '(?i)^(?:<all_urls>|\*:\/\/\*\/\*|webRequest|webRequestBlocking|cookies|clipboardRead|nativeMessaging)$'
$RxUserProfilePath = '(?i)[\\/]Users[\\/][^\\/:*?"<>|\r\n]+'
$RxScriptHost = '(?i)(?:^|[^A-Za-z0-9_])(?:wscript|cscript|mshta|node|javaw?)(?:\.exe)?(?:[^A-Za-z0-9_]|$)'
$RxScriptArg = '(?i)\.(?:js|jse|vbs|wsf|hta|jar|class)\b|(?:^|[\s"])-jar(?:[\s"]|$)|(?:^|\s)-e(?:\s|$)|\bvbscript:'
$RxCommandPath = '(?i)(?:"([^"]+\.(?:js|jse|vbs|wsf|hta|jar|class))"|([A-Za-z]:\\[^"\s]+\.(?:js|jse|vbs|wsf|hta|jar|class))|(%[^%\s]+%[^"\s]*\.(?:js|jse|vbs|wsf|hta|jar|class)))'
$RemediationHint = 'Report only. Do not run the file. If it is unexpected, remove the file and any Run key, scheduled task, or WMI subscription manually. This scan never executes, deletes, or quarantines anything.'

$script:mailMap = @{}
$script:seenFiles = @{}
$script:filesHashed = 0
$script:zipReady = $false
$script:ProfileKeep = @('Public', 'Default', 'Default User', 'All Users', 'defaultuser0')
$script:SkipDirNames = @(
    'node_modules', '.git', 'Cache', 'Code Cache', 'GPUCache', 'Crashpad', 'ShaderCache',
    'GrShaderCache', 'Service Worker', 'blob_storage', 'IndexedDB', 'Local Storage',
    'Session Storage', 'WebStorage', 'Extensions', 'BrowserMetrics', 'Crowd Deny',
    'optimization_guide_model_store', 'Shared Dictionary', 'File System', 'databases',
    'script-scan-results', 'scan-results', 'DawnCache', 'VideoDecodeStats', 'Safe Browsing',
    'User Data'
)

function Stop-UnsafePath([string]$Message) {
    $script:ErrorActionPreference = 'Stop'
    $ErrorActionPreference = 'Stop'
    throw $Message
}
function Assert-NotSymlink([string]$TargetPath, [string]$ParamName = 'Path') {
    if ([string]::IsNullOrWhiteSpace($TargetPath)) { return }
    $resolved = if (-not [IO.Path]::IsPathRooted($TargetPath) -and $PWD -and $PWD.Provider.Name -eq 'FileSystem') { Join-Path $PWD.ProviderPath $TargetPath } else { $TargetPath }
    try {
        $full = [IO.Path]::GetFullPath($resolved)
    } catch {
        Stop-UnsafePath "Invalid ${ParamName}: failed to resolve path ($TargetPath)."
    }
    if ([IO.File]::Exists($full) -or [IO.Directory]::Exists($full)) {
        $attrs = $null
        try {
            $attrs = [IO.File]::GetAttributes($full)
        } catch {
            Stop-UnsafePath "Invalid ${ParamName}: unable to inspect attributes ($full)."
        }
        if (($attrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-UnsafePath "Invalid ${ParamName}: symbolic links and reparse points are not allowed ($full)."
        }
    }
    $parent = Split-Path -Path $full -Parent
    if ($parent -and [IO.Directory]::Exists($parent)) {
        $parentAttrs = $null
        try {
            $parentAttrs = [IO.File]::GetAttributes($parent)
        } catch {
            Stop-UnsafePath "Invalid ${ParamName}: unable to inspect parent directory attributes ($parent)."
        }
        if (($parentAttrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-UnsafePath "Invalid ${ParamName}: parent directory cannot be a symbolic link or reparse point ($parent)."
        }
    }
}
function Test-SafePath([string]$PathValue, [string]$ParamName = 'Path', [switch]$AllowSymlink) {
    if ([string]::IsNullOrWhiteSpace($PathValue)) { Stop-UnsafePath "Invalid ${ParamName}: path cannot be empty." }
    if ($PathValue -match '[\x00-\x1f]') { Stop-UnsafePath "Invalid ${ParamName}: control characters are not allowed." }
    if ($PathValue -match '(^|[\\/])\.\.([\\/]|$)') { Stop-UnsafePath "Invalid ${ParamName}: path traversal ('..') is not allowed." }
    $trimmed = $PathValue.Trim()
    if ($trimmed -match '^\\\\[.?]\\') { Stop-UnsafePath "Invalid ${ParamName}: Windows device paths are not allowed." }
    if (-not $AllowSymlink) { Assert-NotSymlink $trimmed $ParamName }
    return $trimmed
}
function Get-SafeOutputPath([string]$BaseDir, [string]$RelativeName, [string]$ParamName = 'OutputPath') {
    $validatedBase = Test-SafePath $BaseDir 'OutDir'
    $resolvedBase = if (-not [IO.Path]::IsPathRooted($validatedBase) -and $PWD -and $PWD.Provider.Name -eq 'FileSystem') { Join-Path $PWD.ProviderPath $validatedBase } else { $validatedBase }
    try {
        $safeBase = [IO.Path]::GetFullPath($resolvedBase).TrimEnd('\', '/')
    } catch {
        Stop-UnsafePath "Invalid OutDir: failed to resolve base directory ($BaseDir)."
    }
    $basePrefix = $safeBase + [IO.Path]::DirectorySeparatorChar
    $safeRel = Test-SafePath $RelativeName $ParamName -AllowSymlink
    if ([IO.Path]::IsPathRooted($safeRel)) {
        Stop-UnsafePath "Invalid ${ParamName}: output path must be relative."
    }
    try {
        $candidate = [IO.Path]::GetFullPath((Join-Path $basePrefix $safeRel))
    } catch {
        Stop-UnsafePath "Invalid ${ParamName}: failed to resolve output path ($RelativeName)."
    }
    if (-not $candidate.StartsWith($basePrefix, [StringComparison]::OrdinalIgnoreCase)) {
        Stop-UnsafePath "Invalid ${ParamName}: resolved output path escapes base directory."
    }
    Assert-NotSymlink $candidate $ParamName
    if ([IO.Directory]::Exists($candidate)) {
        Stop-UnsafePath "Invalid ${ParamName}: expected a file path, got a directory ($candidate)."
    }
    return $candidate
}
function ConvertTo-SafeHtml([object]$Value) {
    if ($null -eq $Value) { return '' }
    $clean = ([string]$Value -replace '[\x00-\x08\x0b\x0c\x0e-\x1f]', '')
    $encoded = [System.Net.WebUtility]::HtmlEncode($clean)
    return ($encoded -replace "'", '&#39;')
}

$OutDir = Test-SafePath $OutDir 'OutDir'
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Assert-NotSymlink $OutDir 'OutDir'
$resolvedOut = if (-not [IO.Path]::IsPathRooted($OutDir) -and $PWD -and $PWD.Provider.Name -eq 'FileSystem') { Join-Path $PWD.ProviderPath $OutDir } else { $OutDir }
$script:OutFull = [IO.Path]::GetFullPath($resolvedOut)

$findings = New-Object System.Collections.ArrayList
$mitreMap = @{
    ScriptFile    = 'T1059.007'
    Autorun       = 'T1547.001'
    StartupFolder = 'T1547.001'
    ScheduledTask = 'T1053.005'
    WmiScript     = 'T1546.003'
    JavaFile      = 'T1059'
    JavaPersist   = 'T1547.001'
    JavaProcess   = 'T1059'
    NodeProcess   = 'T1059.007'
    NpmPackage    = 'T1195.002'
    BrowserExt    = 'T1176'
    Scan          = 'T1082'
}
function Get-MitreTechnique($cat) {
    if ($mitreMap.ContainsKey($cat)) { return $mitreMap[$cat] }
    return 'T1059'
}
function Cut-Text([string]$Text, [int]$Max) {
    if ([string]::IsNullOrEmpty($Text) -or $Text.Length -le $Max) { return $Text }
    return $Text.Substring(0, $Max) + '...'
}
function Redact-Text([string]$Text) {
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $s = [regex]::Replace([string]$Text, '[\w\.\-+]+@[\w\-]+\.[\w\.\-]+', {
        param($m)
        $key = [string]$m.Value
        if (-not $script:mailMap.ContainsKey($key)) {
            $script:mailMap[$key] = '<hesap-' + ($script:mailMap.Count + 1) + '>'
        }
        [string]$script:mailMap[$key]
    })
    $s = [regex]::Replace($s, $RxUserProfilePath, {
        param($m)
        $full = [string]$m.Value
        $leaf = [regex]::Replace($full, '(?i)^[\\/]Users[\\/]', '')
        $keep = $false
        foreach ($k in $script:ProfileKeep) {
            if ([string]::Equals($leaf, $k, [StringComparison]::OrdinalIgnoreCase)) { $keep = $true }
        }
        if ($keep) { $full }
        else {
            $slash = '\'
            if ($full.StartsWith('/')) { $slash = '/' }
            $slash + 'Users' + $slash + '<user>'
        }
    })
    return $s
}
function Sanitize-Detail([string]$Text) {
    $s = Redact-Text $Text
    $s = $s -replace '[\x00-\x08\x0b\x0c\x0e-\x1f]', ' '
    return (Cut-Text $s 900)
}
function Add-Finding($sev, $cat, $item, $detail, $mitre = '') {
    $tech = if ($mitre) { $mitre } else { Get-MitreTechnique $cat }
    [void]$findings.Add([pscustomobject]@{
        Severity = $sev
        Category = $cat
        MitreTechnique = $tech
        Item = (Sanitize-Detail $item)
        Detail = (Sanitize-Detail $detail)
    })
}
function Add-SectionFailure([string]$Name) {
    Add-Finding 'Low' 'Scan' $Name 'This section did not finish. Nothing was executed, deleted, or quarantined.'
}
function Get-ShannonEntropy([string]$Text) {
    if ([string]::IsNullOrEmpty($Text)) { return 0.0 }
    $counts = @{}
    foreach ($ch in $Text.ToCharArray()) {
        $k = [int][char]$ch
        if ($counts.ContainsKey($k)) { $counts[$k] = $counts[$k] + 1 } else { $counts[$k] = 1 }
    }
    $n = [double]$Text.Length
    $h = 0.0
    foreach ($c in $counts.Values) {
        $p = [double]$c / $n
        $h = $h - ($p * [Math]::Log($p, 2))
    }
    return $h
}
function Get-ByteEntropy([byte[]]$Bytes, [int]$Length) {
    if ($Length -le 0 -or $null -eq $Bytes) { return 0.0 }
    $counts = [int[]]::new(256)
    $n = $Length
    if ($n -gt $Bytes.Length) { $n = $Bytes.Length }
    for ($i = 0; $i -lt $n; $i++) { $counts[$Bytes[$i]] = $counts[$Bytes[$i]] + 1 }
    $h = 0.0
    $total = [double]$n
    for ($i = 0; $i -lt 256; $i++) {
        if ($counts[$i] -le 0) { continue }
        $p = [double]$counts[$i] / $total
        $h = $h - ($p * [Math]::Log($p, 2))
    }
    return $h
}
function Get-ContentHeuristics([string]$Text) {
    $hits = New-Object System.Collections.Generic.List[string]
    if ([string]::IsNullOrEmpty($Text)) { return @() }
    if ($Text.Length -gt $MaxContentBytes) { $Text = $Text.Substring(0, [int]$MaxContentBytes) }
    $evalMatches = [regex]::Matches($Text, $RxEvalCall)
    if ($evalMatches.Count -ge $EvalChainMinCount) { [void]$hits.Add('obfuscation-eval-chain') }
    $lines = $Text -split "`n"
    foreach ($line in $lines) {
        $lineText = $line
        if ($lineText.EndsWith("`r")) { $lineText = $lineText.Substring(0, $lineText.Length - 1) }
        if ($lineText.Length -ge $LongLineMinChars) {
            $lineEval = [regex]::Matches($lineText, $RxEvalCall)
            if ($lineEval.Count -ge $LongLineMinEvalCalls) {
                [void]$hits.Add('obfuscation-long-line')
                break
            }
        }
    }
    if ($Text.Length -ge $EntropyMinChars) {
        $entropy = Get-ShannonEntropy $Text
        if ($entropy -ge $EntropyRaw) {
            [void]$hits.Add('obfuscation-entropy')
        } elseif (($entropy -ge $EntropyWithMarkers) -and ($evalMatches.Count -ge 1)) {
            [void]$hits.Add('obfuscation-entropy')
        }
    }
    if ($Text -match $RxWScriptShell) { [void]$hits.Add('wscript-shell') }
    if ($Text -match $RxActiveXSpawn) { [void]$hits.Add('activex-spawn') }
    if ($Text -match $RxPowerShellSpawn) { [void]$hits.Add('powershell-spawn') }
    if (($Text -match $RxFetchClient) -and ($Text -match $RxExecSink)) { [void]$hits.Add('download-exec') }
    if ($Text -match $RxWebhook) { [void]$hits.Add('webhook-exfil') }
    if (($Text -match $RxClipboard) -and ($Text -match $RxWallet)) { [void]$hits.Add('clipboard-wallet') }
    return @($hits)
}
function Test-JavaUserWritableJar([string]$Command) {
    if ([string]::IsNullOrWhiteSpace($Command)) { return $false }
    if ($Command -notmatch $RxJavaExe) { return $false }
    if ($Command -notmatch $RxJarSwitch) { return $false }
    if ($Command -notmatch $RxUserWritable) { return $false }
    return $true
}
function Test-ScriptHostLaunch([string]$Command) {
    if ([string]::IsNullOrWhiteSpace($Command)) { return $false }
    if ($Command -notmatch $RxScriptHost) { return $false }
    if ($Command -match $RxScriptArg) { return $true }
    return $false
}
function Get-SeverityRank([string]$Severity) {
    switch ($Severity) {
        'High' { return 3 }
        'Medium' { return 2 }
        'Low' { return 1 }
        default { return 0 }
    }
}
function Get-HigherSeverity([string]$Current, [string]$Candidate) {
    if ((Get-SeverityRank $Candidate) -gt (Get-SeverityRank $Current)) { return $Candidate }
    return $Current
}
function Get-HitSeverity([string]$Hit) {
    switch ($Hit) {
        'obfuscation-eval-chain' { return 'High' }
        'obfuscation-long-line' { return 'Medium' }
        'obfuscation-entropy' { return 'Medium' }
        'wscript-shell' { return 'High' }
        'activex-spawn' { return 'High' }
        'powershell-spawn' { return 'High' }
        'download-exec' { return 'High' }
        'webhook-exfil' { return 'High' }
        'clipboard-wallet' { return 'High' }
        'rat-class-name' { return 'High' }
        'encrypted-config-blob' { return 'High' }
        default { return 'Low' }
    }
}
function Get-LocationFloor([string]$Location) {
    switch ($Location) {
        'startup' { return 'Medium' }
        'downloads' { return 'Low' }
        'desktop' { return 'Low' }
        'temp' { return 'Low' }
        'public' { return 'Low' }
        default { return 'Info' }
    }
}
function Get-PathLocation([string]$Path) {
    $p = [string]$Path
    if ($p -match '(?i)\\Start Menu\\Programs\\Startup\\') { return 'startup' }
    if ($p -match '(?i)\\Downloads\\') { return 'downloads' }
    if ($p -match '(?i)\\Desktop\\') { return 'desktop' }
    if ($p -match '(?i)\\Temp\\') { return 'temp' }
    if ($p -match '(?i)\\Users\\Public\\') { return 'public' }
    if ($p -match '(?i)\\AppData\\') { return 'appdata' }
    return 'other'
}
function Add-Unique([System.Collections.Generic.List[string]]$List, [string]$Value) {
    if ($List -and -not $List.Contains($Value)) { [void]$List.Add($Value) }
}
function Test-IsReparse([string]$LiteralPath) {
    try {
        $attrs = [IO.File]::GetAttributes($LiteralPath)
    } catch { return $false }
    return (($attrs -band [IO.FileAttributes]::ReparsePoint) -ne 0)
}
function Test-UnderDirectory([string]$ChildPath, [string]$ParentPath) {
    if ([string]::IsNullOrWhiteSpace($ChildPath) -or [string]::IsNullOrWhiteSpace($ParentPath)) { return $false }
    try {
        $child = [IO.Path]::GetFullPath($ChildPath).TrimEnd('\', '/')
        $parent = [IO.Path]::GetFullPath($ParentPath).TrimEnd('\', '/')
    } catch { return $false }
    if ([string]::Equals($child, $parent, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    $prefix = $parent + [IO.Path]::DirectorySeparatorChar
    return $child.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)
}
function Test-ReadableTarget([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if ($Path -match '[\x00-\x1f]') { return $false }
    if ($Path -match '(^|[\\/])\.\.([\\/]|$)') { return $false }
    if ($Path -match '^\\\\[.?]\\') { return $false }
    return $true
}
function Test-SkippedDirName([string]$Name) {
    foreach ($n in $script:SkipDirNames) {
        if ([string]::Equals($Name, $n, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}
function Test-WantedExt([string]$Path, [string[]]$Extensions) {
    $ext = [IO.Path]::GetExtension($Path)
    if (-not $ext) { return $false }
    foreach ($e in $Extensions) {
        if ([string]::Equals($ext, $e, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}
function Add-UniquePath($List, [string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    try { $full = [IO.Path]::GetFullPath($Path).TrimEnd('\') } catch { return }
    foreach ($p in $List) {
        if ([string]::Equals([string]$p, $full, [StringComparison]::OrdinalIgnoreCase)) { return }
    }
    [void]$List.Add($full)
}
function Get-Sha256Hex([string]$LiteralPath) {
    try {
        if (Test-IsReparse $LiteralPath) { return 'unavailable' }
        $info = [IO.FileInfo]::new($LiteralPath)
        if (-not $info.Exists) { return 'unavailable' }
        if ($info.Length -gt $MaxHashBytes) { return 'skipped-oversize' }
        $hash = Get-FileHash -LiteralPath $LiteralPath -Algorithm SHA256 -ErrorAction Stop
        if (-not $hash -or -not $hash.Hash) { return 'unavailable' }
        $script:filesHashed = [int]$script:filesHashed + 1
        return $hash.Hash.ToLowerInvariant()
    } catch {
        return 'unavailable'
    }
}
function Read-TextBounded([string]$LiteralPath, [int]$MaxBytes) {
    if (Test-IsReparse $LiteralPath) { return $null }
    $fs = $null
    try {
        $fs = [IO.File]::Open($LiteralPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        if ($fs.Length -gt $MaxBytes) { return $null }
        $count = [int]$fs.Length
        if ($count -le 0) { return '' }
        $buf = New-Object byte[] $count
        $got = 0
        while ($got -lt $count) {
            $n = $fs.Read($buf, $got, $count - $got)
            if ($n -le 0) { break }
            $got += $n
        }
        if ($got -ge 3 -and $buf[0] -eq 0xEF -and $buf[1] -eq 0xBB -and $buf[2] -eq 0xBF) {
            return [Text.Encoding]::UTF8.GetString($buf, 3, $got - 3)
        }
        if ($got -ge 2 -and $buf[0] -eq 0xFF -and $buf[1] -eq 0xFE) {
            return [Text.Encoding]::Unicode.GetString($buf, 2, $got - 2)
        }
        if ($got -ge 2 -and $buf[0] -eq 0xFE -and $buf[1] -eq 0xFF) {
            return [Text.Encoding]::BigEndianUnicode.GetString($buf, 2, $got - 2)
        }
        return [Text.Encoding]::UTF8.GetString($buf, 0, $got)
    } catch {
        return $null
    } finally {
        if ($null -ne $fs) { $fs.Dispose() }
    }
}
function Inspect-Jar([string]$LiteralPath, [bool]$ReadEntries) {
    $flags = New-Object System.Collections.Generic.List[string]
    $names = New-Object System.Collections.Generic.List[string]
    $result = @{ Flags = @(); Names = @(); Count = 0; Capped = $false; Opened = $false }
    if ((-not $script:zipReady) -or (Test-IsReparse $LiteralPath)) {
        $result.Flags = @($flags)
        return $result
    }
    $zip = $null
    try {
        $zip = [IO.Compression.ZipFile]::OpenRead($LiteralPath)
        $result.Opened = $true
    } catch {
        $result.Flags = @($flags)
        return $result
    }
    $readBudget = 2MB
    try {
        $i = 0
        foreach ($entry in $zip.Entries) {
            $i++
            if ($i -gt 400) { $result.Capped = $true; break }
            $n = [string]$entry.FullName
            if ($names.Count -lt 40) {
                $shown = $n -replace '[\r\n\x00-\x1f]', ' '
                if ($shown.Length -gt 80) { $shown = $shown.Substring(0, 80) }
                [void]$names.Add($shown)
            }
            if ($n -match $RxJarRatName) { Add-Unique $flags 'rat-class-name' }
            if ($ReadEntries -and $entry.Length -ge $ConfigBlobMinBytes -and $entry.Length -le 1MB -and $n -match $RxConfigBlobName -and $readBudget -gt 0) {
                $sampleLen = 8192
                if ($entry.Length -lt $sampleLen) { $sampleLen = [int]$entry.Length }
                if ($sampleLen -gt $readBudget) { $sampleLen = [int]$readBudget }
                $stream = $null
                try {
                    $stream = $entry.Open()
                    $buf = New-Object byte[] $sampleLen
                    $got = 0
                    while ($got -lt $sampleLen) {
                        $k = $stream.Read($buf, $got, $sampleLen - $got)
                        if ($k -le 0) { break }
                        $got += $k
                    }
                    $readBudget = $readBudget - $got
                    if ($got -ge $ConfigBlobMinBytes) {
                        $ent = Get-ByteEntropy $buf $got
                        if ($ent -ge $ConfigBlobEntropy) { Add-Unique $flags 'encrypted-config-blob' }
                    }
                } catch {
                } finally {
                    if ($null -ne $stream) { $stream.Dispose() }
                }
            }
        }
        $result.Count = $i
    } catch {
        Add-Unique $flags 'jar-open-failed'
    } finally {
        if ($null -ne $zip) { $zip.Dispose() }
    }
    $result.Flags = @($flags)
    $result.Names = @($names)
    return $result
}
function Get-FilesUnder {
    param(
        [string]$Root,
        [string[]]$Extensions,
        [int]$Limit,
        [string[]]$SkipRoots
    )
    $found = New-Object System.Collections.Generic.List[string]
    $empty = @()
    if ([string]::IsNullOrWhiteSpace($Root) -or -not (Test-Path -LiteralPath $Root)) { return ,$empty }
    if (Test-IsReparse $Root) { return ,$empty }
    $pending = New-Object System.Collections.Generic.List[object]
    [void]$pending.Add(@{ Path = $Root; Depth = 0 })
    $idx = 0
    while ($idx -lt $pending.Count -and $found.Count -lt $Limit) {
        $item = $pending[$idx]
        $idx++
        $dir = [string]$item.Path
        $depth = [int]$item.Depth
        if (Test-IsReparse $dir) { continue }
        if (Test-UnderDirectory $dir $script:OutFull) { continue }
        $entries = $null
        try { $entries = [IO.Directory]::EnumerateFileSystemEntries($dir) } catch { continue }
        foreach ($child in $entries) {
            if ($found.Count -ge $Limit) { break }
            try {
                if (Test-UnderDirectory $child $script:OutFull) { continue }
                $attrs = $null
                try { $attrs = [IO.File]::GetAttributes($child) } catch { continue }
                $isDir = ($attrs -band [IO.FileAttributes]::Directory) -ne 0
                $isReparse = ($attrs -band [IO.FileAttributes]::ReparsePoint) -ne 0
                if ($isDir) {
                    if ($isReparse) { continue }
                    if (Test-SkippedDirName ([IO.Path]::GetFileName($child))) { continue }
                    $childFull = $null
                    try { $childFull = [IO.Path]::GetFullPath($child).TrimEnd('\') } catch { continue }
                    $skip = $false
                    foreach ($s in @($SkipRoots)) {
                        if ($s -and [string]::Equals($childFull, ([string]$s).TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) { $skip = $true; break }
                    }
                    if ($skip) { continue }
                    if ($depth -lt 12) { [void]$pending.Add(@{ Path = $child; Depth = ($depth + 1) }) }
                } elseif ($isReparse) {
                    if (Test-WantedExt $child $Extensions) { [void]$found.Add($child) }
                } elseif (Test-WantedExt $child $Extensions) {
                    [void]$found.Add($child)
                }
            } catch { continue }
        }
    }
    return ,$found.ToArray()
}
function Add-FileFinding([string]$LiteralPath, [string]$Category) {
    if ([string]::IsNullOrWhiteSpace($LiteralPath)) { return }
    if (-not (Test-ReadableTarget $LiteralPath)) { return }
    $full = $null
    try { $full = [IO.Path]::GetFullPath($LiteralPath) } catch { return }
    if ($script:seenFiles.ContainsKey($full)) { return }
    $script:seenFiles[$full] = $true
    if (Test-IsReparse $full) {
        Add-Finding 'Medium' $Category $full ("reparse point not followed. " + $RemediationHint)
        return
    }
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { return }
    $info = Get-Item -LiteralPath $full -Force
    if (-not $info) { return }
    $ext = [string]$info.Extension
    $loc = Get-PathLocation $info.FullName
    $isPlainJs = [string]::Equals($ext, '.js', [StringComparison]::OrdinalIgnoreCase)
    $isJar = [string]::Equals($ext, '.jar', [StringComparison]::OrdinalIgnoreCase)
    $isClass = [string]::Equals($ext, '.class', [StringComparison]::OrdinalIgnoreCase)
    $isScript = $false
    foreach ($e in @('.js', '.jse', '.vbs', '.wsf', '.hta')) {
        if ([string]::Equals($ext, $e, [StringComparison]::OrdinalIgnoreCase)) { $isScript = $true; break }
    }
    $hits = New-Object System.Collections.Generic.List[string]
    $contentNote = 'content=not-applicable'
    $entryNote = ''
    $oversize = $false
    if ($isScript) {
        if ($info.Length -gt $MaxContentBytes) {
            $oversize = $true
            $contentNote = 'content=skipped-oversize'
        } else {
            $text = Read-TextBounded $info.FullName ([int]$MaxContentBytes)
            if ($null -eq $text) { $contentNote = 'content=unreadable' }
            else {
                $contentNote = 'content=read'
                foreach ($h in @(Get-ContentHeuristics $text)) { Add-Unique $hits ([string]$h) }
            }
        }
    }
    if ($isJar) {
        $jar = Inspect-Jar $info.FullName ($info.Length -le $MaxContentBytes)
        if (-not $jar.Opened) { Add-Unique $hits 'jar-open-failed' }
        foreach ($h in @($jar.Flags)) { Add-Unique $hits ([string]$h) }
        $shown = @($jar.Names) -join '; '
        $entryNote = " entryCount=$($jar.Count) entryCap=$($jar.Capped) entries=$shown"
        if ($info.Length -le $MaxContentBytes) { $contentNote = 'content=jar-entries' } else { $contentNote = 'content=jar-names-only' }
    }
    if ($isClass) {
        if ($info.Length -gt $MaxContentBytes) {
            $contentNote = 'content=skipped-oversize'
        } else {
            $text = Read-TextBounded $info.FullName ([int]$MaxContentBytes)
            $contentNote = 'content=class-strings'
            if ($text -and ($text -match $RxJarRatName)) { Add-Unique $hits 'rat-class-name' }
        }
    }
    if ($isPlainJs -and $loc -eq 'appdata' -and $hits.Count -eq 0 -and -not $oversize) { return }
    $floor = Get-LocationFloor $loc
    if ($isJar) { $floor = Get-HigherSeverity $floor 'Medium' }
    if ($isClass) { $floor = Get-HigherSeverity $floor 'Low' }
    if ((-not $isPlainJs) -and (-not $isJar) -and (-not $isClass) -and $isScript) { $floor = Get-HigherSeverity $floor 'Low' }
    if ($ext -match '^(?i)\.(hta|jse)$') { $floor = Get-HigherSeverity $floor 'Medium' }
    if ($isPlainJs -and $loc -eq 'appdata' -and $oversize) { $floor = Get-HigherSeverity $floor 'Low' }
    $sev = $floor
    foreach ($h in $hits) { $sev = Get-HigherSeverity $sev (Get-HitSeverity ([string]$h)) }
    $sha = Get-Sha256Hex $info.FullName
    $hitText = 'none'
    if ($hits.Count -gt 0) { $hitText = ($hits -join ',') }
    $detail = "sha256=$sha size=$($info.Length) location=$loc hits=$hitText $contentNote$entryNote | $RemediationHint"
    Add-Finding $sev $Category $info.FullName $detail
}
function Get-CommandPaths([string]$Command) {
    $paths = New-Object System.Collections.Generic.List[string]
    if ([string]::IsNullOrWhiteSpace($Command)) { return ,$paths.ToArray() }
    $matchesFound = [regex]::Matches($Command, $RxCommandPath)
    foreach ($match in $matchesFound) {
        $p = $match.Groups[1].Value
        if (-not $p) { $p = $match.Groups[2].Value }
        if (-not $p) { $p = $match.Groups[3].Value }
        if (-not $p) { continue }
        $expanded = [Environment]::ExpandEnvironmentVariables($p)
        if (Test-ReadableTarget $expanded) { [void]$paths.Add($expanded) }
    }
    return ,$paths.ToArray()
}
function Add-CommandFinding([string]$Category, [string]$Name, [string]$Command) {
    if ([string]::IsNullOrWhiteSpace($Command)) { return }
    $java = Test-JavaUserWritableJar $Command
    $hostLaunch = Test-ScriptHostLaunch $Command
    if (-not $java -and -not $hostLaunch) { return }
    $sev = 'Medium'
    if ($java -or ($Command -match $RxUserWritable) -or ($Command -match '(?i)(?:^|\s)-e(?:\s|$)')) { $sev = 'High' }
    $hits = @(Get-ContentHeuristics $Command)
    foreach ($h in $hits) { $sev = Get-HigherSeverity $sev (Get-HitSeverity ([string]$h)) }
    $hitText = 'none'
    if (@($hits).Count -gt 0) { $hitText = (@($hits) -join ',') }
    Add-Finding $sev $Category $Name ("cmd=$Command hits=$hitText | " + $RemediationHint)
    foreach ($path in @(Get-CommandPaths $Command)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        $cat = 'ScriptFile'
        if ($path -match '(?i)\.(?:jar|class)$') { $cat = 'JavaFile' }
        Add-FileFinding $path $cat
    }
}
function Get-FilesAndNote([string]$Root, [string[]]$Extensions, [int]$Limit, [string[]]$SkipRoots, [string]$Category) {
    $files = @(Get-FilesUnder -Root $Root -Extensions $Extensions -Limit $Limit -SkipRoots $SkipRoots)
    if ($files.Count -ge $Limit) {
        Add-Finding 'Info' 'Scan' $Root ("Enumeration stopped at $Limit matching files under this root. " + $RemediationHint)
    }
    foreach ($f in $files) { Add-FileFinding $f $Category }
}
function Test-RiskyPerm($Perms) {
    foreach ($p in @($Perms)) {
        $token = ([string]$p).Trim()
        if ($token -and ($token -match $RxRiskyPerm)) { return $true }
    }
    return $false
}
function Get-ManifestPermList($Manifest) {
    $list = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Manifest) { return ,$list.ToArray() }
    foreach ($bucket in @($Manifest.permissions, $Manifest.host_permissions, $Manifest.optional_permissions, $Manifest.optional_host_permissions)) {
        foreach ($p in @($bucket)) {
            if ($p) { [void]$list.Add([string]$p) }
        }
    }
    foreach ($cs in @($Manifest.content_scripts)) {
        if ($null -eq $cs) { continue }
        foreach ($m in @($cs.matches)) {
            if ($m) { [void]$list.Add([string]$m) }
        }
    }
    return ,$list.ToArray()
}
function Add-ExtensionFinding([string]$Browser, [string]$ProfileName, [string]$Id, [bool]$Sideloaded, $Perms, [string]$ExtName, [string]$ManifestPath) {
    $risky = Test-RiskyPerm $Perms
    if (-not $risky -and -not $Sideloaded) { return }
    $sev = 'Low'
    if ($Sideloaded -and $risky) { $sev = 'High' }
    elseif ($Sideloaded) { $sev = 'Medium' }
    $permText = Cut-Text ((@($Perms) | Where-Object { $_ }) -join ',') 300
    $sha = ''
    if ($ManifestPath -and (Test-ReadableTarget $ManifestPath) -and (Test-Path -LiteralPath $ManifestPath -PathType Leaf) -and -not (Test-IsReparse $ManifestPath)) {
        $sha = Get-Sha256Hex $ManifestPath
    }
    $detail = "profile=$ProfileName name=$ExtName sideloaded=$Sideloaded risky=$risky perms=$permText sha256=$sha | $RemediationHint"
    Add-Finding $sev 'BrowserExt' ("$Browser $Id") $detail
}
function Read-ZipEntryText([string]$LiteralPath, [string]$EntryName, [int]$MaxBytes) {
    if ((-not $script:zipReady) -or (Test-IsReparse $LiteralPath)) { return $null }
    $zip = $null
    $stream = $null
    $reader = $null
    try {
        $zip = [IO.Compression.ZipFile]::OpenRead($LiteralPath)
        $entry = $null
        foreach ($e in $zip.Entries) {
            if ([string]::Equals($e.FullName, $EntryName, [StringComparison]::OrdinalIgnoreCase)) { $entry = $e; break }
        }
        if (-not $entry -or $entry.Length -gt $MaxBytes) { return $null }
        $stream = $entry.Open()
        $reader = New-Object IO.StreamReader($stream, [Text.Encoding]::UTF8, $true)
        return $reader.ReadToEnd()
    } catch {
        return $null
    } finally {
        if ($null -ne $reader) { $reader.Dispose() }
        elseif ($null -ne $stream) { $stream.Dispose() }
        if ($null -ne $zip) { $zip.Dispose() }
    }
}
function Get-RiskScore($highCount, $medCount, $lowCount) {
    $rawScore = ([int]$highCount * 25) + ([int]$medCount * 8) + ([int]$lowCount * 2)
    return [math]::Min(100, [math]::Max(0, $rawScore))
}

try {
    if (-not ('System.IO.Compression.ZipFile' -as [type])) {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    }
    $script:zipReady = $null -ne ('System.IO.Compression.ZipFile' -as [type])
} catch {
    $script:zipReady = $false
}

$scriptExt = @('.js', '.jse', '.vbs', '.wsf', '.hta')
$javaExt = @('.jar', '.class')
$startupDirs = New-Object System.Collections.Generic.List[string]
foreach ($p in @(
    [Environment]::GetFolderPath('Startup'),
    (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'),
    (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
)) { Add-UniquePath $startupDirs $p }

$specificRoots = New-Object System.Collections.Generic.List[string]
foreach ($p in $startupDirs) { Add-UniquePath $specificRoots $p }
$downloads = Join-Path $env:USERPROFILE 'Downloads'
try {
    $shellFolders = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
    $rawDl = [string]$shellFolders.'{374DE290-123F-4565-9164-39C4925E467B}'
    if ($rawDl) {
        $expandedDl = [Environment]::ExpandEnvironmentVariables($rawDl)
        if (Test-ReadableTarget $expandedDl) { $downloads = $expandedDl }
    }
} catch { }
foreach ($p in @(
    $downloads,
    [Environment]::GetFolderPath('Desktop'),
    (Join-Path $env:PUBLIC 'Desktop'),
    $env:TEMP,
    (Join-Path $env:LOCALAPPDATA 'Temp'),
    $env:PUBLIC
)) { Add-UniquePath $specificRoots $p }

$appDataRoots = New-Object System.Collections.Generic.List[string]
foreach ($p in @($env:APPDATA, $env:LOCALAPPDATA)) { Add-UniquePath $appDataRoots $p }
$javaRoots = New-Object System.Collections.Generic.List[string]
foreach ($p in @(
    $env:APPDATA, $env:LOCALAPPDATA, $env:TEMP, (Join-Path $env:LOCALAPPDATA 'Temp'), $downloads
)) { Add-UniquePath $javaRoots $p }
foreach ($p in $startupDirs) { Add-UniquePath $javaRoots $p }

Write-Host "[1/5] Script files and content heuristics..."
try {
    foreach ($root in $specificRoots) {
        Get-FilesAndNote $root $scriptExt $PerRootLimit @() 'ScriptFile'
    }
    foreach ($root in $appDataRoots) {
        Get-FilesAndNote $root $scriptExt $AppDataFileLimit @($specificRoots) 'ScriptFile'
    }
} catch { Add-SectionFailure 'script-files' }

Write-Host "[2/5] Run keys, scheduled tasks, WMI, startup shortcuts..."
try {
    $runKeys = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    )
    foreach ($k in $runKeys) {
        $props = Get-ItemProperty -LiteralPath $k
        if (-not $props) { continue }
        foreach ($prop in @($props.PSObject.Properties)) {
            if ($prop.Name -like 'PS*') { continue }
            Add-CommandFinding 'Autorun' ("$k\$($prop.Name)") ([string]$prop.Value)
        }
    }
    try {
        foreach ($task in @(Get-ScheduledTask)) {
            if ($task.State -eq 'Disabled') { continue }
            foreach ($a in @($task.Actions)) {
                if (-not $a.Execute -and -not $a.Arguments) { continue }
                $cmd = ("{0} {1}" -f $a.Execute, $a.Arguments).Trim()
                $cat = 'ScheduledTask'
                if (Test-JavaUserWritableJar $cmd) { $cat = 'JavaPersist' }
                Add-CommandFinding $cat ("$($task.TaskPath)$($task.TaskName)") $cmd
            }
        }
    } catch { Add-SectionFailure 'scheduled-tasks' }
    try {
        foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer)) {
        if ([string]$c.Name -eq 'SCM Event Log Consumer') { continue }
        $className = [string]$c.CimClass.CimClassName
        $cmd = ("{0} {1}" -f $c.CommandLineTemplate, $c.ScriptText).Trim()
        if ($className -eq 'ActiveScriptEventConsumer') {
            $hits = @(Get-ContentHeuristics $cmd)
            $hitText = 'none'
            if (@($hits).Count -gt 0) { $hitText = (@($hits) -join ',') }
            Add-Finding 'High' 'WmiScript' ("$className : $($c.Name)") ("cmd=$cmd hits=$hitText | " + $RemediationHint)
            foreach ($path in @(Get-CommandPaths $cmd)) {
                if (Test-Path -LiteralPath $path -PathType Leaf) { Add-FileFinding $path 'ScriptFile' }
            }
            continue
        }
        Add-CommandFinding 'WmiScript' ("$className : $($c.Name)") $cmd
        }
    } catch { Add-SectionFailure 'wmi' }
    $lnkShell = $null
    try { $lnkShell = New-Object -ComObject WScript.Shell } catch { $lnkShell = $null }
    if ($lnkShell) {
        foreach ($d in $startupDirs) {
            if (-not (Test-Path -LiteralPath $d)) { continue }
            foreach ($file in @(Get-ChildItem -LiteralPath $d -Force -File)) {
                if (-not [string]::Equals($file.Extension, '.lnk', [StringComparison]::OrdinalIgnoreCase)) { continue }
                try {
                    $lnk = $lnkShell.CreateShortcut($file.FullName)
                    $cmd = ("{0} {1}" -f $lnk.TargetPath, $lnk.Arguments).Trim()
                } catch { continue }
                $cat = 'StartupFolder'
                if (Test-JavaUserWritableJar $cmd) { $cat = 'JavaPersist' }
                Add-CommandFinding $cat $file.FullName $cmd
            }
        }
    }
} catch { Add-SectionFailure 'persistence' }

Write-Host "[3/5] Java archives, classes, and java processes..."
try {
    $javaSkip = New-Object System.Collections.Generic.List[string]
    foreach ($p in @($env:TEMP, (Join-Path $env:LOCALAPPDATA 'Temp'), $downloads)) { Add-UniquePath $javaSkip $p }
    foreach ($p in $startupDirs) { Add-UniquePath $javaSkip $p }
    foreach ($root in $javaRoots) {
        $skip = @()
        $isBroad = $false
        foreach ($broad in @($env:APPDATA, $env:LOCALAPPDATA)) {
            if ($broad -and (Test-UnderDirectory $root $broad) -and [string]::Equals(([IO.Path]::GetFullPath($root).TrimEnd('\')), ([IO.Path]::GetFullPath($broad).TrimEnd('\')), [StringComparison]::OrdinalIgnoreCase)) {
                $isBroad = $true
            }
        }
        if ($isBroad) { $skip = @($javaSkip) }
        Get-FilesAndNote $root $javaExt $(if ($isBroad) { $AppDataFileLimit } else { $PerRootLimit }) $skip 'JavaFile'
    }
    foreach ($p in @(Get-CimInstance Win32_Process)) {
        $procName = [string]$p.Name
        if ($procName -notmatch '^(?i)javaw?\.exe$') { continue }
        $cmd = [string]$p.CommandLine
        if ((Test-JavaUserWritableJar $cmd) -or ($cmd -match '(?i)\.jar\b' -and $cmd -match $RxUserWritable)) {
            Add-Finding 'High' 'JavaProcess' ("$procName PID " + $p.ProcessId) ("path=$($p.ExecutablePath) cmd=$cmd | " + $RemediationHint)
            foreach ($path in @(Get-CommandPaths $cmd)) {
                if ($path -match '(?i)\.jar$' -and (Test-Path -LiteralPath $path -PathType Leaf)) { Add-FileFinding $path 'JavaFile' }
            }
        }
    }
} catch { Add-SectionFailure 'java' }

Write-Host "[4/5] Node processes and npm install scripts..."
try {
    foreach ($p in @(Get-CimInstance Win32_Process)) {
        if (-not [string]::Equals([string]$p.Name, 'node.exe', [StringComparison]::OrdinalIgnoreCase)) { continue }
        $exePath = [string]$p.ExecutablePath
        if ($exePath -notmatch '(?i)\\AppData\\') { continue }
        $cmd = [string]$p.CommandLine
        $sev = 'Medium'
        if ($cmd -match '(?i)(?:^|\s)-e(?:\s|$)') { $sev = 'High' }
        Add-Finding $sev 'NodeProcess' ("node.exe PID " + $p.ProcessId) ("path=$exePath cmd=$cmd | " + $RemediationHint)
    }
    $npmRoots = New-Object System.Collections.Generic.List[string]
    foreach ($p in @(
        (Join-Path $env:APPDATA 'npm\node_modules'),
        (Join-Path $env:LOCALAPPDATA 'npm\node_modules')
    )) { Add-UniquePath $npmRoots $p }
    $npmrc = Join-Path $env:USERPROFILE '.npmrc'
    if ($npmrc -and (Test-Path -LiteralPath $npmrc -PathType Leaf)) {
        foreach ($line in @(Get-Content -LiteralPath $npmrc)) {
            if ($line -match '^\s*prefix\s*=\s*(.+)\s*$') {
                $prefix = $matches[1].Trim().Trim('"').Trim("'")
                if ((Test-ReadableTarget $prefix) -and ($prefix -notmatch '(^|[\\/])\.\.([\\/]|$)')) {
                    Add-UniquePath $npmRoots (Join-Path ([Environment]::ExpandEnvironmentVariables($prefix)) 'node_modules')
                }
            }
        }
    }
    $cutoff = (Get-Date).AddDays(-1 * $RecentDays)
    foreach ($npmRoot in $npmRoots) {
        if (-not (Test-Path -LiteralPath $npmRoot) -or (Test-IsReparse $npmRoot)) { continue }
        foreach ($dir in @(Get-ChildItem -LiteralPath $npmRoot -Directory -Force)) {
            if (Test-IsReparse $dir.FullName) { continue }
            $pkgPath = Join-Path $dir.FullName 'package.json'
            if (-not (Test-Path -LiteralPath $pkgPath -PathType Leaf)) { continue }
            $pkgItem = Get-Item -LiteralPath $pkgPath -Force
            if ($pkgItem.LastWriteTime -lt $cutoff) { continue }
            $raw = Read-TextBounded $pkgPath 1000000
            if ($null -eq $raw) { continue }
            $json = $null
            try { $json = $raw | ConvertFrom-Json } catch { continue }
            if ($null -eq $json -or $null -eq $json.scripts) { continue }
            $installs = New-Object System.Collections.Generic.List[string]
            foreach ($prop in @($json.scripts.PSObject.Properties)) {
                $isInstall = $false
                foreach ($key in @('preinstall', 'install', 'postinstall')) {
                    if ([string]::Equals([string]$prop.Name, $key, [StringComparison]::OrdinalIgnoreCase)) { $isInstall = $true }
                }
                if ($isInstall -and $prop.Value) { [void]$installs.Add(([string]$prop.Name) + ': ' + [string]$prop.Value) }
            }
            if ($installs.Count -eq 0) { continue }
            $blob = $installs -join "`n"
            $hits = @(Get-ContentHeuristics $blob)
            $sev = 'Info'
            foreach ($h in $hits) { $sev = Get-HigherSeverity $sev (Get-HitSeverity ([string]$h)) }
            $pkgName = [string]$json.name
            if (-not $pkgName) { $pkgName = $dir.Name }
            $excerpt = Cut-Text ($installs -join ' | ') 160
            $hitText = 'none'
            if (@($hits).Count -gt 0) { $hitText = (@($hits) -join ',') }
            Add-Finding $sev 'NpmPackage' $pkgName ("listed only, not executed; modified=$($pkgItem.LastWriteTime.ToString('o')); scripts=$excerpt; hits=$hitText | " + $RemediationHint)
        }
    }
} catch { Add-SectionFailure 'node' }

Write-Host "[5/5] Browser extension manifests..."
try {
    $browserRoots = @(
        @{ Name = 'Chrome'; Root = (Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data') },
        @{ Name = 'Edge'; Root = (Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\User Data') },
        @{ Name = 'Brave'; Root = (Join-Path $env:LOCALAPPDATA 'BraveSoftware\Brave-Browser\User Data') }
    )
    foreach ($b in $browserRoots) {
        if (-not $b.Root -or -not (Test-Path -LiteralPath $b.Root) -or (Test-IsReparse $b.Root)) { continue }
        foreach ($profile in @(Get-ChildItem -LiteralPath $b.Root -Directory -Force)) {
            if (Test-IsReparse $profile.FullName) { continue }
            $prefPath = Join-Path $profile.FullName 'Preferences'
            $extRoot = Join-Path $profile.FullName 'Extensions'
            $hasPref = Test-Path -LiteralPath $prefPath -PathType Leaf
            $hasExt = Test-Path -LiteralPath $extRoot -PathType Container
            if (-not $hasPref -and -not $hasExt) { continue }
            $meta = @{}
            if ($hasPref -and -not (Test-IsReparse $prefPath)) {
                $prefInfo = Get-Item -LiteralPath $prefPath -Force
                if ($prefInfo -and $prefInfo.Length -le 20MB) {
                    $prefText = Read-TextBounded $prefPath 20MB
                    $pref = $null
                    try { if ($prefText) { $pref = $prefText | ConvertFrom-Json } } catch { $pref = $null }
                    if ($pref -and $pref.extensions -and $pref.extensions.ui -and ($pref.extensions.ui.developer_mode -eq $true)) {
                        Add-Finding 'Low' 'BrowserExt' ("$($b.Name) developer mode") ("profile=$($profile.Name) | " + $RemediationHint)
                    }
                    $settings = $null
                    if ($pref -and $pref.extensions) { $settings = $pref.extensions.settings }
                    if ($settings) {
                        foreach ($prop in @($settings.PSObject.Properties)) {
                            $ext = $prop.Value
                            if ($null -eq $ext -or $ext -is [string] -or $ext -is [int] -or $ext -is [bool]) { continue }
                            $locNum = 0
                            [void][int]::TryParse([string]$ext.location, [ref]$locNum)
                            $skip = ($locNum -eq 5)
                            $sideloaded = $false
                            if ($locNum -eq 4 -or $locNum -eq 8) { $sideloaded = $true }
                            elseif ($locNum -in 2, 3, 6, 7) { $sideloaded = $true }
                            elseif (($ext.from_webstore -eq $false) -and ($locNum -notin 0, 1, 5)) { $sideloaded = $true }
                            $meta[[string]$prop.Name] = @{ Skip = $skip; Sideloaded = $sideloaded; Path = [string]$ext.path; Manifest = $ext.manifest }
                        }
                    }
                }
            }
            $reported = @{}
            if ($hasExt -and -not (Test-IsReparse $extRoot)) {
                foreach ($idDir in @([IO.Directory]::EnumerateDirectories($extRoot))) {
                    if (Test-IsReparse $idDir) { continue }
                    $id = [IO.Path]::GetFileName($idDir)
                    $info = $meta[$id]
                    if ($info -and $info.Skip) { continue }
                    foreach ($verDir in @([IO.Directory]::EnumerateDirectories($idDir))) {
                        if (Test-IsReparse $verDir) { continue }
                        $manifestPath = Join-Path $verDir 'manifest.json'
                        if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf) -or (Test-IsReparse $manifestPath)) { continue }
                        $text = Read-TextBounded $manifestPath 1MB
                        if ($null -eq $text) { continue }
                        $manifest = $null
                        try { $manifest = $text | ConvertFrom-Json } catch { continue }
                        $perms = @(Get-ManifestPermList $manifest)
                        $side = $false
                        if ($info) { $side = [bool]$info.Sideloaded }
                        $extName = ''
                        if ($manifest) { $extName = [string]$manifest.name }
                        Add-ExtensionFinding $b.Name $profile.Name $id $side $perms $extName $manifestPath
                        $reported[$id] = $true
                        break
                    }
                }
            }
            foreach ($id in @($meta.Keys)) {
                if ($reported.ContainsKey($id)) { continue }
                $info = $meta[$id]
                if ($info.Skip) { continue }
                $manifest = $info.Manifest
                $manifestPath = ''
                if (-not $manifest -and $info.Path -and (Test-ReadableTarget ([string]$info.Path))) {
                    $candidate = Join-Path ([string]$info.Path) 'manifest.json'
                    if ((Test-Path -LiteralPath $candidate -PathType Leaf) -and -not (Test-IsReparse $candidate)) {
                        $text = Read-TextBounded $candidate 1MB
                        try { if ($text) { $manifest = $text | ConvertFrom-Json; $manifestPath = $candidate } } catch { $manifest = $null }
                    }
                }
                if (-not $manifest -and -not $info.Sideloaded) { continue }
                $perms = @(Get-ManifestPermList $manifest)
                $extName = ''
                if ($manifest) { $extName = [string]$manifest.name }
                Add-ExtensionFinding $b.Name $profile.Name $id ([bool]$info.Sideloaded) $perms $extName $manifestPath
            }
        }
    }
    $ffRoot = Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles'
    if ($ffRoot -and (Test-Path -LiteralPath $ffRoot) -and -not (Test-IsReparse $ffRoot)) {
        foreach ($profile in @(Get-ChildItem -LiteralPath $ffRoot -Directory -Force)) {
            if (Test-IsReparse $profile.FullName) { continue }
            $indexPath = Join-Path $profile.FullName 'extensions.json'
            if (-not (Test-Path -LiteralPath $indexPath -PathType Leaf) -or (Test-IsReparse $indexPath)) { continue }
            $indexInfo = Get-Item -LiteralPath $indexPath -Force
            if (-not $indexInfo -or $indexInfo.Length -gt 20MB) { continue }
            $indexText = Read-TextBounded $indexPath 20MB
            if ($null -eq $indexText) { continue }
            $index = $null
            try { $index = $indexText | ConvertFrom-Json } catch { continue }
            foreach ($a in @($index.addons)) {
                if ($a.type -and $a.type -ne 'extension') { continue }
                $perms = New-Object System.Collections.Generic.List[string]
                if ($a.userPermissions) {
                    foreach ($p in @($a.userPermissions.permissions)) { if ($p) { [void]$perms.Add([string]$p) } }
                    foreach ($p in @($a.userPermissions.origins)) { if ($p) { [void]$perms.Add([string]$p) } }
                }
                $loc = [string]$a.location
                $signed = 0
                $hasSigned = [int]::TryParse([string]$a.signedState, [ref]$signed)
                $systemLoc = $loc -in @('app-builtin', 'app-system-addons', 'app-system-defaults')
                $sideloaded = $false
                if ($loc -eq 'app-temporary' -or $loc -eq 'winreg-app-global') { $sideloaded = $true }
                elseif ((-not $systemLoc) -and $loc -eq 'app-profile' -and ((-not $hasSigned) -or $signed -lt 2) -and -not $a.sourceURI) { $sideloaded = $true }
                $manifestPath = ''
                if ($perms.Count -eq 0 -and $a.path -and (Test-ReadableTarget ([string]$a.path)) -and -not (Test-IsReparse ([string]$a.path))) {
                    $addonPath = [string]$a.path
                    if (Test-Path -LiteralPath $addonPath -PathType Leaf) {
                        $manifestText = Read-ZipEntryText $addonPath 'manifest.json' 1MB
                        if ($manifestText) {
                            try {
                                $mf = $manifestText | ConvertFrom-Json
                                foreach ($p in @(Get-ManifestPermList $mf)) { [void]$perms.Add([string]$p) }
                            } catch { }
                            $manifestPath = $addonPath
                        }
                    } elseif (Test-Path -LiteralPath $addonPath -PathType Container) {
                        $candidate = Join-Path $addonPath 'manifest.json'
                        if ((Test-Path -LiteralPath $candidate -PathType Leaf) -and -not (Test-IsReparse $candidate)) {
                            $manifestText = Read-TextBounded $candidate 1MB
                            try {
                                if ($manifestText) {
                                    $mf = $manifestText | ConvertFrom-Json
                                    foreach ($p in @(Get-ManifestPermList $mf)) { [void]$perms.Add([string]$p) }
                                }
                            } catch { }
                            $manifestPath = $candidate
                        }
                    }
                }
                $extName = ''
                if ($a.defaultLocale) { $extName = [string]$a.defaultLocale.name }
                if (-not $extName) { $extName = [string]$a.id }
                $permList = @($perms.ToArray())
                Add-ExtensionFinding 'Firefox' $profile.Name ([string]$a.id) $sideloaded $permList $extName $manifestPath
            }
        }
    }
} catch { Add-SectionFailure 'browser-extensions' }

if ($findings.Count -eq 0) {
    Add-Finding 'Info' 'Scan' 'ScriptHunt' ('No JavaScript, Java, Node, or risky browser-extension indicators in the scanned locations. ' + $RemediationHint)
}

$order = @{High=0; Medium=1; Low=2; Info=3}
$sorted = @($findings | Sort-Object { $order[$_.Severity] }, Category)
$highCnt = @($sorted | Where-Object Severity -eq 'High').Count
$medCnt = @($sorted | Where-Object Severity -eq 'Medium').Count
$lowCnt = @($sorted | Where-Object Severity -eq 'Low').Count
$infoCnt = @($sorted | Where-Object Severity -eq 'Info').Count
$riskScore = Get-RiskScore $highCnt $medCnt $lowCnt
$riskLevel = if ($riskScore -ge 70) { 'CRITICAL' } elseif ($riskScore -ge 40) { 'ELEVATED' } elseif ($riskScore -ge 15) { 'LOW' } else { 'CLEAN' }
ConvertTo-Json -InputObject $sorted -Depth 4 | Out-File -LiteralPath (Get-SafeOutputPath $OutDir 'findings.json' 'FindingsJson') -Encoding utf8
$sorted | Format-Table -AutoSize -Wrap | Out-String -Width 400 | Out-File -LiteralPath (Get-SafeOutputPath $OutDir 'findings.txt' 'FindingsTxt') -Encoding utf8

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$execSummary = [pscustomobject]@{
    GeneratedAt = (Get-Date -Format 'o')
    Mode = 'read-only'
    IsAdmin = [bool]$isAdmin
    RiskScore = $riskScore
    RiskLevel = $riskLevel
    Counts = [pscustomobject]@{ High = $highCnt; Medium = $medCnt; Low = $lowCnt; Info = $infoCnt }
    FilesHashed = [int]$script:filesHashed
    ContentBytesCap = [int64]$MaxContentBytes
}
ConvertTo-Json -InputObject $execSummary -Depth 4 | Out-File -LiteralPath (Get-SafeOutputPath $OutDir 'summary.json' 'SummaryJson') -Encoding utf8
$safeRiskLevel = ConvertTo-SafeHtml $riskLevel
$safeGeneratedAt = ConvertTo-SafeHtml $execSummary.GeneratedAt
$cspMeta = "<meta http-equiv=`"Content-Security-Policy`" content=`"default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';`">"
$htmlRows = @($sorted | Select-Object -First 100 | ForEach-Object { "<tr><td>$(ConvertTo-SafeHtml $_.Severity)</td><td>$(ConvertTo-SafeHtml $_.Category)</td><td>$(ConvertTo-SafeHtml $_.MitreTechnique)</td><td>$(ConvertTo-SafeHtml $_.Item)</td><td>$(ConvertTo-SafeHtml $_.Detail)</td></tr>" }) -join "`n"
$htmlReport = "<!doctype html><html><head><meta charset=`"utf-8`">$cspMeta<title>ScriptHunt Executive Summary</title><style>body{font-family:sans-serif;margin:24px;background:#0f172a;color:#e2e8f0}table{width:100%;border-collapse:collapse;margin-top:16px}th,td{border:1px solid #334155;padding:8px;text-align:left;font-size:13px}th{background:#1e293b}.badge{display:inline-block;padding:6px 12px;border-radius:6px;background:#1e293b;font-weight:bold;margin-right:8px}</style></head><body><h1>ScriptHunt Executive Summary</h1><div class=`"badge`">Generated: $safeGeneratedAt | RiskScore: $([int]$riskScore) / 100 ($safeRiskLevel) | High: $([int]$highCnt) | Medium: $([int]$medCnt) | Low: $([int]$lowCnt) | Info: $([int]$infoCnt)</div><table><thead><tr><th>Severity</th><th>Category</th><th>MitreTechnique</th><th>Item</th><th>Detail</th></tr></thead><tbody>$htmlRows</tbody></table></body></html>"
$htmlReport | Out-File -LiteralPath (Get-SafeOutputPath $OutDir 'summary.html' 'SummaryHtml') -Encoding utf8
Write-Host ("Done. Admin={0}  RiskScore={1}/100 ({2})  High={3} Medium={4} Low={5} Info={6}" -f $isAdmin, $riskScore, $riskLevel, $highCnt, $medCnt, $lowCnt, $infoCnt)
Write-Host ("Results: " + (Redact-Text $script:OutFull))
if ($Remediate -or $Restore) {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $remediator = Join-Path $PSScriptRoot 'Remediate.ps1'
        if (-not (Test-Path -LiteralPath $remediator -PathType Leaf)) {
            Write-Host 'Remediate.ps1 was not found. No changes were made.'
        } else {
            $findingsFile = Get-SafeOutputPath $OutDir 'findings.json' 'FindingsJson'
            & $remediator -FindingsPath $findingsFile -OutDir $OutDir -MinSeverity $MinSeverity -Confirm:$Confirm -Remediate:$Remediate -Force:$Force -KillProcess:$KillProcess -IncludeSigned:$IncludeSigned -AllowListPath $AllowListPath -Restore $Restore | Out-Null
        }
    } catch {
        Write-Host 'Remediation did not finish. Scan reports were left in place.'
    } finally {
        $ErrorActionPreference = $prevEap
    }
}
if ($PassThru) { ,$sorted }
