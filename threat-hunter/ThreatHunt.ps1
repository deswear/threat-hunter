# ThreatHunt.ps1 - Heuristic threat hunting for Windows.
# Default is read-only. -Remediate plans fixes and does not apply them unless -Confirm:$false or -Force.
# Usage: powershell -ExecutionPolicy Bypass -File ThreatHunt.ps1 [-OutDir <dir>] [-BaselinePath <path>] [-SaveBaseline] [-IncludeScripts] [-Remediate] [-Confirm:$false] [-Force]
param(
    [string]$OutDir = (Join-Path $PSScriptRoot "scan-results"),
    [string]$BaselinePath = '',
    [switch]$SaveBaseline,
    [switch]$IncludeEvents,
    [ValidateRange(1, 2160)]
    [int]$EventLookbackHours = 24,
    [switch]$IncludeScripts,
    [switch]$IncludeRules,
    [string]$RulesPath = '',
    [switch]$Remediate,
    [bool]$Confirm = $true,
    [switch]$Force,
    [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')]
    [string]$MinSeverity = 'High',
    [switch]$KillProcess,
    [switch]$IncludeSigned,
    [string]$AllowListPath = '',
    [string]$Restore = '',
    [switch]$IncludeVirusTotal,
    [ValidateRange(1, 20)]
    [int]$VirusTotalMaxLookups = 4
)

$ErrorActionPreference = 'SilentlyContinue'
# Turkish locale breaks case-insensitive matching (I/ı). Force invariant culture.
[Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture
[Threading.Thread]::CurrentThread.CurrentUICulture = [Globalization.CultureInfo]::InvariantCulture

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
if ($BaselinePath) { $BaselinePath = Test-SafePath $BaselinePath 'BaselinePath' }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Assert-NotSymlink $OutDir 'OutDir'
$findings = New-Object System.Collections.ArrayList
$sigCache = @{}

$mitreMap = @{
    Autorun         = 'T1547.001'
    StartupFolder   = 'T1547.001'
    Hijack          = 'T1546'
    ScheduledTask   = 'T1053.005'
    Service         = 'T1543.003'
    Driver          = 'T1543.003'
    WMI             = 'T1546.003'
    Process         = 'T1059'
    Masquerade      = 'T1036.005'
    Network         = 'T1071'
    RecentFile      = 'T1204.002'
    Posture         = 'T1562.001'
    DefenderHistory = 'T1562.001'
    Hosts           = 'T1565.001'
    Proxy           = 'T1090'
    DNS             = 'T1071.004'
    Account         = 'T1087.001'
    RootCert        = 'T1553.004'
    BrowserExt      = 'T1176'
    ScriptHunt      = 'T1059.007'
    PSHistory       = 'T1059.001'
    EventLog        = 'T1543.003'
}
function Get-MitreTechnique($cat) {
    if ($mitreMap.ContainsKey($cat)) { return $mitreMap[$cat] }
    return 'T1082'
}
function Add-Finding($sev, $cat, $item, $detail, $mitre = '') {
    $tech = if ($mitre) { $mitre } else { Get-MitreTechnique $cat }
    [void]$findings.Add([pscustomobject]@{Severity=$sev; Category=$cat; MitreTechnique=$tech; Item=$item; Detail=$detail})
}
function Get-Sig($path) {
    if (-not $path) { return 'NoAccess' }
    $path = $path -replace '^\\\\\?\\',''
    if ( -not (Test-Path -LiteralPath $path)) { return 'Missing' }
    if ($sigCache.ContainsKey($path)) { return $sigCache[$path] }
    $s = Get-AuthenticodeSignature -LiteralPath $path
    $r = if ($s.Status -eq 'Valid') { "Valid:" + ($s.SignerCertificate.Subject -replace '^CN=([^,]+).*','$1') } else { [string]$s.Status }
    $sigCache[$path] = $r; return $r
}
function Get-ExePath($cmd) {
    if (-not $cmd) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
    if ($c -match '^"([^"]+)"') { return $matches[1] }
    if ($c -match '^([A-Za-z]:\\.+?\.(exe|dll|bat|cmd|ps1|vbs|js|scr|com))(\s|$)') { return $matches[1] }
    if ($c -match '^(.+?\.(exe|dll|bat|cmd|ps1|vbs|js|scr|com))\b') { return $matches[1] }
    return ($c -split ' ')[0]
}
$userWritable = '\\(AppData|Temp|Users\\Public|ProgramData|Downloads|Desktop)\\'
$suspStrong = '(?i)(-enc(odedcommand)?\s|frombase64string|downloadstring|invoke-expression|\biex\b|bitsadmin|certutil.+-urlcache|regsvr32.+/i:http|rundll32.+javascript|curl.+\|\s*(sh|iex)|powershell.+http)'
$suspCmd = '(?i)(-enc(odedcommand)?\s|frombase64string|downloadstring|invoke-expression|\biex\b|bitsadmin|certutil.+-urlcache|mshta|regsvr32.+/i:http|rundll32.+javascript|wscript|cscript|-w(indowstyle)?\s+hidden|-nop\b|curl.+\|\s*(sh|iex)|powershell.+http)'

function Check-Entry($cat, $name, $cmd) {
    $exe = Get-ExePath $cmd
    $sig = Get-Sig $exe
    $sev = 'Info'; $why = @()
    if ($cmd -match $suspCmd) { $sev = 'High'; $why += 'suspicious command pattern' }
    if ($exe -match $userWritable -and $sig -notlike 'Valid*') { if ($sev -ne 'High') { $sev = 'Medium' }; $why += 'unsigned binary in user-writable path' }
    elseif ($sig -notlike 'Valid*' -and $sig -ne 'Missing') { if ($sev -eq 'Info') { $sev = 'Low' }; $why += "signature: $sig" }
    if ($sig -eq 'Missing' -and $exe) { if ($sev -eq 'Info') { $sev = 'Low' }; $why += 'target file missing (orphan)' }
    Add-Finding $sev $cat $name ("$cmd | sig=$sig" + $(if ($why) { " | " + ($why -join '; ') }))
}

Write-Host "[1/11] Registry autoruns..."
$runKeys = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
foreach ($k in $runKeys) {
    $p = Get-ItemProperty $k
    if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { Check-Entry 'Autorun' "$k\$($_.Name)" ([string]$_.Value) } }
}
# Winlogon / IFEO / AppInit hijacks
$wl = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
if ($wl.Shell -and $wl.Shell -ne 'explorer.exe') { Add-Finding 'High' 'Hijack' 'Winlogon\Shell' $wl.Shell }
if ($wl.Userinit -and $wl.Userinit -notmatch '^C:\\Windows\\system32\\userinit\.exe,?$') { Add-Finding 'High' 'Hijack' 'Winlogon\Userinit' $wl.Userinit }
$ai = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Windows'
if ($ai.AppInit_DLLs) { Add-Finding 'High' 'Hijack' 'AppInit_DLLs' $ai.AppInit_DLLs }
Get-ChildItem 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | ForEach-Object {
    $d = (Get-ItemProperty $_.PSPath).Debugger
    if ($d) { Add-Finding 'High' 'Hijack' "IFEO\$($_.PSChildName)" "Debugger=$d" }
    $sp = Get-ItemProperty (Join-Path 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' $_.PSChildName)
    if ($sp.MonitorProcess) { Add-Finding 'High' 'Hijack' "SilentProcessExit\$($_.PSChildName)" $sp.MonitorProcess }
}

Write-Host "[2/11] Startup folders..."
$startDirs = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
foreach ($d in $startDirs) { Get-ChildItem $d -File | Where-Object Name -ne 'desktop.ini' | ForEach-Object {
    $t = $_.FullName
    if ($_.Extension -eq '.lnk') { $t = (New-Object -ComObject WScript.Shell).CreateShortcut($_.FullName); $t = "$($t.TargetPath) $($t.Arguments)" }
    Check-Entry 'StartupFolder' $_.FullName $t } }

Write-Host "[3/11] Scheduled tasks..."
Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' } | ForEach-Object {
    $t = $_
    foreach ($a in $t.Actions) {
        if (-not $a.Execute) { continue }
        $cmd = "$($a.Execute) $($a.Arguments)"
        $isMs = $t.TaskPath -like '\Microsoft\*'
        $exe = Get-ExePath $cmd; $sig = Get-Sig $exe
        if ($isMs -and $sig -like 'Valid:Microsoft*' -and $cmd -notmatch $suspStrong) { continue }
        Check-Entry 'ScheduledTask' "$($t.TaskPath)$($t.TaskName)" $cmd
    }
}

Write-Host "[4/11] Services & drivers..."
Get-CimInstance Win32_Service | ForEach-Object {
    $exe = Get-ExePath $_.PathName
    $sig = Get-Sig $exe
    if ($sig -eq 'NoAccess' -or ($sig -like 'Valid:Microsoft*' -and $_.PathName -notmatch $suspCmd)) { return }
    if ($sig -eq 'Missing') { Add-Finding 'Low' 'Service' "$($_.Name) [$($_.State)/$($_.StartMode)]" "Orphan service, binary missing: $($_.PathName)"; return }
    $sev = if ($_.PathName -match $suspCmd) { 'High' } elseif ($exe -match $userWritable -and $sig -notlike 'Valid*') { 'High' } elseif ($sig -notlike 'Valid*') { 'Medium' } else { 'Info' }
    if ($_.PathName -notmatch '^"' -and $_.PathName -match '^[^"]*\s[^"]*\.exe' -and $_.PathName -notmatch '^C:\\Windows\\') { Add-Finding 'Low' 'Service' $_.Name "Unquoted path with spaces: $($_.PathName)" }
    Add-Finding $sev 'Service' "$($_.Name) [$($_.State)/$($_.StartMode)]" "$($_.PathName) | sig=$sig"
}
Get-CimInstance Win32_SystemDriver | Where-Object State -eq 'Running' | ForEach-Object {
    $p = $_.PathName -replace '^\\\?\?\\','' -replace '^\\SystemRoot', $env:windir -replace '^system32', "$env:windir\system32"
    $sig = Get-Sig $p
    if ($sig -notlike 'Valid*') { Add-Finding 'High' 'Driver' $_.Name "$p | sig=$sig" }
}

Write-Host "[5/11] WMI persistence..."
Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer | ForEach-Object {
    if ($_.Name -in 'SCM Event Log Consumer') { return }
    Add-Finding 'High' 'WMI' "$($_.CimClass.CimClassName): $($_.Name)" "$($_.CommandLineTemplate)$($_.ScriptText)"
}

Write-Host "[6/11] Running processes..."
$procs = @(Get-CimInstance Win32_Process)
$pmap = @{}; foreach ($p in $procs) { $pmap[[int]$p.ProcessId] = $p }
foreach ($p in $procs) {
    if (-not $p.ExecutablePath) { continue }
    $sig = Get-Sig $p.ExecutablePath
    $parentObj = $pmap[[int]$p.ParentProcessId]
    $parent = if ($parentObj) { $parentObj.Name } else { '' }
    if ($p.CommandLine -match $suspCmd) { Add-Finding 'High' 'Process' "$($p.Name) PID $($p.ProcessId) (parent $parent)" $p.CommandLine }
    elseif ($sig -notlike 'Valid*') {
        $sev = if ($p.ExecutablePath -match $userWritable) { 'Medium' } else { 'Low' }
        Add-Finding $sev 'Process' "$($p.Name) PID $($p.ProcessId) (parent $parent)" "$($p.ExecutablePath) | sig=$sig"
    }
    # masquerading: system names outside System32
    if ($p.Name -in 'svchost.exe','lsass.exe','csrss.exe','winlogon.exe','services.exe','smss.exe','explorer.exe','dllhost.exe','conhost.exe' -and
        ($p.ExecutablePath -replace '^\\\\\?\\','') -notmatch '^C:\\Windows\\(System32|SysWOW64|explorer\.exe)') { Add-Finding 'High' 'Masquerade' "$($p.Name) PID $($p.ProcessId)" $p.ExecutablePath }
    if ($p.Name -in 'cmd.exe','powershell.exe','pwsh.exe','wscript.exe','cscript.exe','mshta.exe' -and $parent -in 'WINWORD.EXE','EXCEL.EXE','OUTLOOK.EXE','POWERPNT.EXE','AcroRd32.exe') {
        Add-Finding 'High' 'Process' "$($p.Name) spawned by $parent" $p.CommandLine }
}

Write-Host "[7/11] Network connections..."
Get-NetTCPConnection -State Established,Listen | ForEach-Object {
    $pr = $pmap[[int]$_.OwningProcess]; $path = $pr.ExecutablePath; $sig = Get-Sig $path; if ($sig -eq 'NoAccess') { $sig = 'Valid:(protected system process)' }
    $remote = $_.RemoteAddress
    $isPrivate = $remote -match '^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1|0\.0\.0\.0|::$|fe80)'
    if ($_.State -eq 'Listen' -and $_.LocalAddress -in '0.0.0.0','::' -and $sig -notlike 'Valid*') {
        Add-Finding 'Medium' 'Network' "LISTEN :$($_.LocalPort) by $($pr.Name)" "$path | sig=$sig" }
    elseif ($_.State -eq 'Established' -and -not $isPrivate) {
        $sev = if ($sig -notlike 'Valid*') { 'Medium' } else { 'Info' }
        if ($_.RemotePort -in 4444,1337,31337,6667,6666,5555,8888,9001,9050) { $sev = 'High' }
        Add-Finding $sev 'Network' "$($pr.Name) -> ${remote}:$($_.RemotePort)" "$path | sig=$sig" }
}

Write-Host "[8/11] Recent executables in user-writable locations..."
$cut = (Get-Date).AddDays(-30)
$dirs = "$env:TEMP","$env:APPDATA","$env:LOCALAPPDATA\Temp","$env:PUBLIC","$env:USERPROFILE\Downloads","C:\ProgramData"
foreach ($d in $dirs) {
    Get-ChildItem $d -Recurse -File -Force -Include *.exe,*.dll,*.scr,*.ps1,*.vbs,*.js,*.hta,*.bat,*.cmd,*.jar -ErrorAction SilentlyContinue |
      Where-Object { $_.LastWriteTime -gt $cut -and $_.Length -lt 100MB -and $_.FullName -notmatch '\\(node_modules|\.git|Packages\\Microsoft|Claude|claude|Microsoft\\Teams)\\' } |
      Select-Object -First 400 | ForEach-Object {
        $sig = if ($_.Extension -in '.exe','.dll','.scr') { Get-Sig $_.FullName } else { 'script' }
        if ($sig -like 'Valid*') { return }
        $ads = Get-Item -LiteralPath $_.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue
        $sev = if ($_.Extension -in '.scr','.hta','.vbs') { 'Medium' } elseif ($_.Attributes -match 'Hidden') { 'Medium' } else { 'Low' }
        Add-Finding $sev 'RecentFile' $_.FullName "modified $($_.LastWriteTime) | sig=$sig | fromInternet=$([bool]$ads)"
      }
}

Write-Host "[9/11] Defender & security posture..."
$mp = Get-MpComputerStatus
if ($mp) {
    if (-not $mp.RealTimeProtectionEnabled) { Add-Finding 'High' 'Posture' 'Defender real-time protection' 'DISABLED' }
    if ($mp.AntivirusSignatureAge -gt 7) { Add-Finding 'Medium' 'Posture' 'Defender signatures' "$($mp.AntivirusSignatureAge) days old" }
    Add-Finding 'Info' 'Posture' 'Defender' "RTP=$($mp.RealTimeProtectionEnabled) Tamper=$($mp.IsTamperProtected) LastQuick=$($mp.QuickScanEndTime) LastFull=$($mp.FullScanEndTime)"
}
$pref = Get-MpPreference
foreach ($x in @($pref.ExclusionPath) + @($pref.ExclusionProcess) + @($pref.ExclusionExtension)) { if ($x -and $x -notmatch 'N/A') { Add-Finding 'Medium' 'Posture' 'Defender exclusion' $x } }
$threatMap = @{}; Get-MpThreat | ForEach-Object { $threatMap[$_.ThreatID] = $_.ThreatName }
Get-MpThreatDetection | Select-Object -First 50 | ForEach-Object {
    $n = $threatMap[$_.ThreatID]
    Add-Finding 'High' 'DefenderHistory' "$n" "$($_.InitialDetectionTime) | $($_.Resources -join ', ') | action=$($_.ActionSuccess)" }
Get-NetFirewallProfile | Where-Object { -not $_.Enabled } | ForEach-Object { Add-Finding 'High' 'Posture' "Firewall $($_.Name)" 'DISABLED' }
$uac = (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA
if ($uac -eq 0) { Add-Finding 'High' 'Posture' 'UAC' 'DISABLED' }
$rdp = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
if ($rdp -eq 0) { Add-Finding 'Medium' 'Posture' 'RDP' 'Remote Desktop ENABLED' }

Write-Host "[10/11] Hosts, proxy, DNS, accounts..."
Get-Content -LiteralPath "$env:windir\System32\drivers\etc\hosts" | Where-Object { $_ -match '^\s*\d' -and $_ -notmatch '^\s*(127\.0\.0\.1|::1)\s+localhost' } | ForEach-Object { Add-Finding 'Medium' 'Hosts' 'hosts entry' $_ }
$ie = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
if ($ie.ProxyEnable -eq 1) { Add-Finding 'Medium' 'Proxy' 'User proxy' $ie.ProxyServer }
if ($ie.AutoConfigURL) { Add-Finding 'Medium' 'Proxy' 'PAC URL' $ie.AutoConfigURL }
Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object ServerAddresses | ForEach-Object { Add-Finding 'Info' 'DNS' $_.InterfaceAlias ($_.ServerAddresses -join ', ') }
Get-LocalUser | Where-Object Enabled | ForEach-Object { Add-Finding 'Info' 'Account' $_.Name "LastLogon=$($_.LastLogon) Created? PasswordLastSet=$($_.PasswordLastSet)" }
(Get-LocalGroupMember -SID 'S-1-5-32-544') | ForEach-Object { Add-Finding 'Info' 'Account' "Administrators member" $_.Name }
Get-ChildItem 'Cert:\CurrentUser\Root','Cert:\LocalMachine\Root' | Where-Object { $_.NotBefore -gt (Get-Date).AddDays(-90) } | ForEach-Object { Add-Finding 'Medium' 'RootCert' $_.Subject "Added/issued recently: $($_.NotBefore) thumb=$($_.Thumbprint)" }

Write-Host "[11/11] Browser extensions & PowerShell history..."
$extRoots = "$env:LOCALAPPDATA\Google\Chrome\User Data","$env:LOCALAPPDATA\Microsoft\Edge\User Data","$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"
foreach ($r in $extRoots) { Get-ChildItem "$r\*\Extensions\*\*\manifest.json" | ForEach-Object {
    $m = Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json
    $perms = (@($m.permissions) + @($m.host_permissions)) -join ','
    $sev = if ($perms -match '<all_urls>|\*://\*/\*|webRequest|nativeMessaging|debugger|cookies') { 'Low' } else { 'Info' }
    Add-Finding $sev 'BrowserExt' "$($m.name) [$($_.Directory.Parent.Name)]" "perms=$perms" } }
$hist = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
if (Test-Path -LiteralPath $hist) { Select-String -LiteralPath $hist -Pattern $suspCmd | Select-Object -Last 20 | ForEach-Object { Add-Finding 'Medium' 'PSHistory' "line $($_.LineNumber)" $_.Line } }
# Security log: new services / failed logons (needs admin; silently skipped otherwise)
Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045; StartTime=(Get-Date).AddDays(-30)} -MaxEvents 30 | ForEach-Object { Add-Finding 'Low' 'EventLog' 'New service installed' "$($_.TimeCreated) $($_.Properties[0].Value) -> $($_.Properties[1].Value)" }
$fail = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddDays(-7)} -MaxEvents 500).Count
if ($fail -gt 20) { Add-Finding 'Medium' 'EventLog' 'Failed logons (7d)' "$fail" }
if ($IncludeEvents) {
    Write-Host "[events] Retrospective event-log scan..."
    $eventHunt = Join-Path $PSScriptRoot 'EventHunt.ps1'
    if (-not (Test-Path -LiteralPath $eventHunt -PathType Leaf)) {
        Add-Finding 'Info' 'EventHunt' 'EventHunt.ps1' 'IncludeEvents was set but EventHunt.ps1 is not beside ThreatHunt.ps1. Nothing was queried or changed.'
    } else {
        $eventOut = Join-Path $OutDir 'event-hunt'
        try {
            $eventFindings = @(& $eventHunt -OutDir $eventOut -EventLookbackHours $EventLookbackHours -PassThru)
            foreach ($ef in $eventFindings) {
                if ($null -ne $ef -and $ef.PSObject.Properties['Severity'] -and $ef.PSObject.Properties['Category']) {
                    [void]$findings.Add($ef)
                }
            }
        } catch {
            Add-Finding 'Info' 'EventHunt' 'EventHunt.ps1' 'Event log scan did not finish. This scan does not change the system. See the event-hunt output folder if it was created.'
        }
    }
}

function Get-RiskScore($highCount, $medCount, $lowCount) {
    $rawScore = ([int]$highCount * 25) + ([int]$medCount * 8) + ([int]$lowCount * 2)
    return [math]::Min(100, [math]::Max(0, $rawScore))
}
function Compare-HuntBaseline($currentFindings, $baselineFindings) {
    $currList = @($currentFindings | Where-Object { $_ -ne $null })
    $baseList = @($baselineFindings | Where-Object { $_ -ne $null })
    $baseMap = @{}
    foreach ($b in $baseList) {
        $k = ("{0}|{1}|{2}" -f [string]$b.Category, [string]$b.Item, [string]$b.Detail).ToLowerInvariant()
        if (-not $baseMap.ContainsKey($k)) { $baseMap[$k] = $b }
    }
    $currMap = @{}
    $newItems = New-Object System.Collections.ArrayList
    $persistentItems = New-Object System.Collections.ArrayList
    $resolvedItems = New-Object System.Collections.ArrayList
    foreach ($c in $currList) {
        $k = ("{0}|{1}|{2}" -f [string]$c.Category, [string]$c.Item, [string]$c.Detail).ToLowerInvariant()
        if (-not $currMap.ContainsKey($k)) { $currMap[$k] = $c }
        if ($baseMap.ContainsKey($k)) {
            [void]$persistentItems.Add([pscustomobject]@{ Status = 'PERSISTENT'; Severity = $c.Severity; Category = $c.Category; MitreTechnique = $c.MitreTechnique; Item = $c.Item; Detail = $c.Detail })
        } else {
            [void]$newItems.Add([pscustomobject]@{ Status = 'NEW'; Severity = $c.Severity; Category = $c.Category; MitreTechnique = $c.MitreTechnique; Item = $c.Item; Detail = $c.Detail })
        }
    }
    foreach ($b in $baseList) {
        $k = ("{0}|{1}|{2}" -f [string]$b.Category, [string]$b.Item, [string]$b.Detail).ToLowerInvariant()
        if (-not $currMap.ContainsKey($k)) {
            [void]$resolvedItems.Add([pscustomobject]@{ Status = 'RESOLVED'; Severity = $b.Severity; Category = $b.Category; MitreTechnique = $b.MitreTechnique; Item = $b.Item; Detail = $b.Detail })
        }
    }
    return [pscustomobject]@{
        HasBaseline = ($baseList.Count -gt 0)
        NewCount = $newItems.Count
        PersistentCount = $persistentItems.Count
        ResolvedCount = $resolvedItems.Count
        New = @($newItems)
        Persistent = @($persistentItems)
        Resolved = @($resolvedItems)
    }
}
if ($IncludeVirusTotal) {
    Write-Host "[virustotal] Optional hash reputation lookup..."
    $vtHunt = Join-Path $PSScriptRoot 'VirusTotalHunt.ps1'
    if (-not (Test-Path -LiteralPath $vtHunt -PathType Leaf)) {
        Add-Finding 'Info' 'VirusTotal' 'VirusTotalHunt.ps1' 'IncludeVirusTotal was set but VirusTotalHunt.ps1 is not beside ThreatHunt.ps1. No hashes were sent.'
    } else {
        $vtOut = Join-Path $OutDir 'virustotal'
        try {
            $vtFindings = @(& $vtHunt -OutDir $vtOut -PassThru -MaxLookups $VirusTotalMaxLookups -Findings @($findings.ToArray()))
            foreach ($vf in $vtFindings) {
                if ($null -ne $vf -and $vf.PSObject.Properties['Severity'] -and $vf.PSObject.Properties['Category']) {
                    [void]$findings.Add($vf)
                }
            }
        } catch {
            Add-Finding 'Info' 'VirusTotal' 'VirusTotalHunt.ps1' 'VirusTotal lookup did not finish. No file bytes were sent and nothing was changed.'
        }
    }
}
if ($IncludeScripts) {
    Write-Host "[scripts] ScriptHunt read-only JavaScript/Java scan..."
    $scriptHunt = Join-Path $PSScriptRoot 'ScriptHunt.ps1'
    if (-not (Test-Path -LiteralPath $scriptHunt)) {
        Add-Finding 'Low' 'ScriptHunt' 'ScriptHunt.ps1' 'IncludeScripts was set but ScriptHunt.ps1 is not beside ThreatHunt.ps1. Nothing was executed or changed.'
    } else {
        $scriptOut = Join-Path $OutDir 'script-hunt'
        try {
            $scriptFindings = @(& $scriptHunt -OutDir $scriptOut -PassThru)
            foreach ($sf in $scriptFindings) {
                if ($null -ne $sf -and $sf.PSObject.Properties['Severity'] -and $sf.PSObject.Properties['Category']) {
                    [void]$findings.Add($sf)
                }
            }
        } catch {
            Add-Finding 'Low' 'ScriptHunt' 'ScriptHunt.ps1' 'ScriptHunt did not finish. This scan does not change the system. See the script-hunt output folder if it was created.'
        }
    }
}
if ($IncludeRules) {
    Write-Host "[rules] Sigma and YARA read-only rule scan..."
    $ruleHunt = Join-Path $PSScriptRoot 'RuleHunt.ps1'
    if (-not (Test-Path -LiteralPath $ruleHunt -PathType Leaf)) {
        Add-Finding 'Info' 'RuleHunt' 'RuleHunt.ps1' 'IncludeRules was set but RuleHunt.ps1 is not beside ThreatHunt.ps1. Nothing was executed or changed.'
    } else {
        $ruleOut = Join-Path $OutDir 'rule-hunt'
        try {
            $ruleArgs = @{ OutDir = $ruleOut; PassThru = $true }
            if ($RulesPath) { $ruleArgs['RulesPath'] = $RulesPath }
            $ruleFindings = @(& $ruleHunt @ruleArgs)
            foreach ($rf in $ruleFindings) {
                if ($null -ne $rf -and $rf.PSObject.Properties['Severity'] -and $rf.PSObject.Properties['Category']) {
                    [void]$findings.Add($rf)
                }
            }
        } catch {
            Add-Finding 'Info' 'RuleHunt' 'RuleHunt.ps1' 'RuleHunt did not finish. This scan does not change the system. See the rule-hunt output folder if it was created.'
        }
    }
}
$order = @{High=0;Medium=1;Low=2;Info=3}
$sorted = @($findings | Sort-Object { $order[$_.Severity] }, Category)
$highCnt = @($sorted | Where-Object Severity -eq 'High').Count
$medCnt = @($sorted | Where-Object Severity -eq 'Medium').Count
$lowCnt = @($sorted | Where-Object Severity -eq 'Low').Count
$infoCnt = @($sorted | Where-Object Severity -eq 'Info').Count
$riskScore = Get-RiskScore $highCnt $medCnt $lowCnt
$riskLevel = if ($riskScore -ge 70) { 'CRITICAL' } elseif ($riskScore -ge 40) { 'ELEVATED' } elseif ($riskScore -ge 15) { 'LOW' } else { 'CLEAN' }
ConvertTo-Json -InputObject $sorted -Depth 3 | Out-File -LiteralPath (Get-SafeOutputPath $OutDir 'findings.json' 'FindingsJson') -Encoding utf8
$sorted | Format-Table -AutoSize -Wrap | Out-String -Width 400 | Out-File -LiteralPath (Get-SafeOutputPath $OutDir 'findings.txt' 'FindingsTxt') -Encoding utf8

$effectiveBaseline = if ($BaselinePath) { $BaselinePath } else { Join-Path $OutDir 'baseline.json' }
$effectiveBaseline = Test-SafePath $effectiveBaseline 'BaselinePath'
if (Test-Path -LiteralPath $effectiveBaseline -PathType Container) {
    Stop-UnsafePath "Invalid BaselinePath: expected a file path, got a directory ($effectiveBaseline)."
}
$baselineDiff = $null
if (Test-Path -LiteralPath $effectiveBaseline -PathType Leaf) {
    Assert-NotSymlink $effectiveBaseline 'BaselinePath'
    $baselineRaw = Get-Content -LiteralPath $effectiveBaseline -Raw -Encoding utf8 | ConvertFrom-Json
    $baselineItems = if ($null -eq $baselineRaw) { @() } else { @($baselineRaw) }
    $baselineDiff = Compare-HuntBaseline $sorted $baselineItems
    ConvertTo-Json -InputObject $baselineDiff -Depth 4 | Out-File -LiteralPath (Get-SafeOutputPath $OutDir 'baseline-diff.json' 'BaselineDiffJson') -Encoding utf8
}
if ($SaveBaseline) {
    $baseParent = Split-Path -Path $effectiveBaseline -Parent
    if ($baseParent) {
        $baseParent = Test-SafePath $baseParent 'BaselineDir'
        if (-not (Test-Path -LiteralPath $baseParent)) { New-Item -ItemType Directory -Force -Path $baseParent | Out-Null }
        Assert-NotSymlink $baseParent 'BaselineDir'
    }
    Assert-NotSymlink $effectiveBaseline 'BaselinePath'
    ConvertTo-Json -InputObject $sorted -Depth 3 | Out-File -LiteralPath $effectiveBaseline -Encoding utf8
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$diffSummary = if ($baselineDiff) { [pscustomobject]@{ Compared = $true; New = $baselineDiff.NewCount; Persistent = $baselineDiff.PersistentCount; Resolved = $baselineDiff.ResolvedCount } } else { [pscustomobject]@{ Compared = $false; New = 0; Persistent = 0; Resolved = 0 } }
$execSummary = [pscustomobject]@{
    GeneratedAt = (Get-Date -Format 'o')
    IsAdmin = [bool]$isAdmin
    RiskScore = $riskScore
    RiskLevel = $riskLevel
    Counts = [pscustomobject]@{ High = $highCnt; Medium = $medCnt; Low = $lowCnt; Info = $infoCnt }
    BaselineDiff = $diffSummary
}
ConvertTo-Json -InputObject $execSummary -Depth 3 | Out-File -LiteralPath (Get-SafeOutputPath $OutDir 'summary.json' 'SummaryJson') -Encoding utf8
$diffBanner = if ($baselineDiff) { "<div class=`"badge`">Baseline Diff: NEW $([int]$baselineDiff.NewCount) | PERSISTENT $([int]$baselineDiff.PersistentCount) | RESOLVED $([int]$baselineDiff.ResolvedCount)</div>" } else { '' }
$htmlRows = ($sorted | Select-Object -First 100 | ForEach-Object { "<tr><td>$(ConvertTo-SafeHtml $_.Severity)</td><td>$(ConvertTo-SafeHtml $_.Category)</td><td>$(ConvertTo-SafeHtml $_.MitreTechnique)</td><td>$(ConvertTo-SafeHtml $_.Item)</td><td>$(ConvertTo-SafeHtml $_.Detail)</td></tr>" }) -join "`n"
$safeRiskLevel = ConvertTo-SafeHtml $riskLevel
$safeGeneratedAt = ConvertTo-SafeHtml $execSummary.GeneratedAt
$cspMeta = "<meta http-equiv=`"Content-Security-Policy`" content=`"default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';`">"
$htmlReport = "<!doctype html><html><head><meta charset=`"utf-8`">$cspMeta<title>ThreatHunt Executive Summary</title><style>body{font-family:sans-serif;margin:24px;background:#0f172a;color:#e2e8f0}table{width:100%;border-collapse:collapse;margin-top:16px}th,td{border:1px solid #334155;padding:8px;text-align:left;font-size:13px}th{background:#1e293b}.badge{display:inline-block;padding:6px 12px;border-radius:6px;background:#1e293b;font-weight:bold;margin-right:8px}</style></head><body><h1>ThreatHunt Executive Summary</h1><div class=`"badge`">Generated: $safeGeneratedAt | RiskScore: $([int]$riskScore) / 100 ($safeRiskLevel) | High: $([int]$highCnt) | Medium: $([int]$medCnt) | Low: $([int]$lowCnt) | Info: $([int]$infoCnt)</div>$diffBanner<table><thead><tr><th>Severity</th><th>Category</th><th>MitreTechnique</th><th>Item</th><th>Detail</th></tr></thead><tbody>$htmlRows</tbody></table></body></html>"
$htmlReport | Out-File -LiteralPath (Get-SafeOutputPath $OutDir 'summary.html' 'SummaryHtml') -Encoding utf8
Write-Host ("Done. Admin={0}  RiskScore={1}/100 ({2})  High={3} Medium={4} Low={5} Info={6}" -f $isAdmin, $riskScore, $riskLevel, $highCnt, $medCnt, $lowCnt, $infoCnt)
if ($baselineDiff) { Write-Host ("Baseline diff: NEW={0} PERSISTENT={1} RESOLVED={2}" -f $baselineDiff.NewCount, $baselineDiff.PersistentCount, $baselineDiff.ResolvedCount) }
Write-Host "Results: $OutDir"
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
