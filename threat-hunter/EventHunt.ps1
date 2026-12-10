# EventHunt.ps1 - Read-only retrospective hunt over Windows event logs.
# Queries Security, System, Sysmon, and PowerShell for a configurable lookback window.
# If Sysmon is not installed, that log is skipped and the report says so. Nothing is changed.
# Usage:
#   powershell -ExecutionPolicy Bypass -File EventHunt.ps1 [-OutDir <dir>] [-EventLookbackHours <n>] [-PassThru]
param(
    [string]$OutDir = '',
    [ValidateRange(1, 2160)]
    [int]$EventLookbackHours = 24,
    [ValidateRange(1, 5000)]
    [int]$MaxEventsPerLog = 200,
    [ValidateRange(1, 100000)]
    [int]$FailedLogonThreshold = 15,
    [switch]$PassThru
)

$ErrorActionPreference = 'SilentlyContinue'
# Turkish locale breaks case-insensitive matching (I/ı). Force invariant culture.
[Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture
[Threading.Thread]::CurrentThread.CurrentUICulture = [Globalization.CultureInfo]::InvariantCulture

$script:EventHuntRoot = $PSScriptRoot
$script:ProfileKeep = @('Public', 'Default', 'Default User', 'All Users', 'defaultuser0')
$script:RxEncoded = '(?i)(-enc(odedcommand)?(\s|$)|frombase64string)'
$script:RxLolbin = '(?i)(certutil.{0,80}-urlcache|bitsadmin.{0,80}/transfer|mshta.{0,80}https?://|regsvr32.{0,40}/i:https?://)'
$script:RxDownload = '(?i)(downloadstring|\biex\b|net\.webclient)'
$script:RxUserWritable = '(?i)\\(AppData|Temp|Users\\Public|ProgramData|Downloads|Desktop)\\'
$script:RxLsass = '(?i)lsass\.exe'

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
function Protect-ReportText([string]$Text) {
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $clean = $Text -replace '[\x00-\x08\x0b\x0c\x0e-\x1f]', ''
    $clean = [regex]::Replace($clean, '(?i)([\\/])Users\1[^\\/:*?"<>|\r\n]+', {
        param($m)
        $full = [string]$m.Value
        $leaf = ($full -split '[\\/]')[-1]
        foreach ($name in $script:ProfileKeep) {
            if ([string]::Equals($leaf, $name, [StringComparison]::OrdinalIgnoreCase)) { return $full }
        }
        $slash = if ($full.StartsWith('/')) { '/' } else { '\' }
        return ($slash + 'Users' + $slash + '<user>')
    })
    $clean = $clean -replace '(?i)(api[_-]?key|password|passwd|secret|token)\s*[:=]\s*\S+', '$1=<redacted>'
    if ($clean.Length -gt 400) { $clean = $clean.Substring(0, 400) }
    return $clean
}
function New-HuntFinding([string]$Severity, [string]$Category, [string]$Item, [string]$Detail, [string]$Mitre) {
    $tech = if ($Mitre) { $Mitre } else { 'T1082' }
    return [pscustomobject]@{
        Severity = $Severity
        Category = $Category
        MitreTechnique = $tech
        Item = Protect-ReportText $Item
        Detail = Protect-ReportText $Detail
    }
}
function Get-EventHuntLogs {
    return @(
        'Security',
        'System',
        'Microsoft-Windows-Sysmon/Operational',
        'Microsoft-Windows-PowerShell/Operational',
        'Windows PowerShell'
    )
}
function Test-WinEventAvailable {
    return [bool](Get-Command -Name Get-WinEvent -ErrorAction SilentlyContinue)
}
function Format-EventTime($When) {
    if ($When -is [datetime]) {
        return $When.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    }
    return ''
}
function Get-EventPropertyText($Prop) {
    if ($null -eq $Prop) { return '' }
    if ($Prop -is [string] -or $Prop -is [ValueType]) { return [string]$Prop }
    $valueProp = $Prop.PSObject.Properties['Value']
    if ($valueProp -and $null -ne $valueProp.Value) { return [string]$valueProp.Value }
    return ''
}
function Get-EventRecordText($Event) {
    if ($null -eq $Event) { return '' }
    $parts = New-Object System.Collections.ArrayList
    if ($Event.PSObject.Properties['Message'] -and $Event.Message) { [void]$parts.Add([string]$Event.Message) }
    if ($Event.PSObject.Properties['Properties']) {
        foreach ($prop in @($Event.Properties)) {
            $text = Get-EventPropertyText $prop
            if (-not [string]::IsNullOrWhiteSpace($text)) { [void]$parts.Add($text) }
        }
    }
    return ($parts -join "`n")
}
function Get-SuspiciousEventFinding($Event) {
    if ($null -eq $Event) { return $null }
    $id = 0
    [void][int]::TryParse([string]$Event.Id, [ref]$id)
    if ($id -le 0) { return $null }
    $log = [string]$Event.LogName
    $text = Get-EventRecordText $Event
    $isSysmon = $log.IndexOf('Sysmon', [StringComparison]::OrdinalIgnoreCase) -ge 0
    $isPowerShell = $log.IndexOf('PowerShell', [StringComparison]::OrdinalIgnoreCase) -ge 0
    $isSecurity = [string]::Equals($log, 'Security', [StringComparison]::OrdinalIgnoreCase)
    $isSystem = [string]::Equals($log, 'System', [StringComparison]::OrdinalIgnoreCase)
    $when = Format-EventTime $Event.TimeCreated
    $item = $log + ' ' + $id
    if ($isSysmon -and $id -eq 8) {
        return New-HuntFinding 'High' 'EventHunt' $item ('CreateRemoteThread ' + $when) 'T1055'
    }
    if ($isSysmon -and $id -eq 10 -and $text -match $script:RxLsass) {
        return New-HuntFinding 'High' 'EventHunt' $item ('Process access touched lsass ' + $when) 'T1003.001'
    }
    if ($isSecurity -and $id -eq 4720) {
        return New-HuntFinding 'High' 'EventHunt' $item ('Local user account created ' + $when) 'T1136.001'
    }
    $commandIds = @(400, 403, 600, 4103, 4104)
    $commandEvent = ($isSysmon -and $id -eq 1) -or ($isSecurity -and $id -eq 4688) -or ($isPowerShell -and ($commandIds -contains $id))
    if ($commandEvent) {
        if ($text -match $script:RxEncoded) { return New-HuntFinding 'High' 'EventHunt' $item ('Encoded PowerShell marker ' + $when + ' ' + $text) 'T1059.001' }
        if ($text -match $script:RxLolbin) { return New-HuntFinding 'High' 'EventHunt' $item ('Download LOLBin marker ' + $when + ' ' + $text) 'T1105' }
        if ($text -match $script:RxDownload) { return New-HuntFinding 'High' 'EventHunt' $item ('Download-and-exec marker ' + $when + ' ' + $text) 'T1059' }
    }
    if (($isSystem -and $id -eq 7045) -or ($isSecurity -and $id -eq 4697)) {
        if ($text -match $script:RxUserWritable) {
            return New-HuntFinding 'Medium' 'EventHunt' $item ('Service path is user-writable ' + $when + ' ' + $text) 'T1543.003'
        }
    }
    if ($isSysmon -and $id -eq 11 -and $text -match $script:RxUserWritable -and $text -match '(?i)\.(exe|dll|ps1|js|vbs|bat)\b') {
        return New-HuntFinding 'Medium' 'EventHunt' $item ('Executable file created in a user-writable path ' + $when + ' ' + $text) 'T1204.002'
    }
    return $null
}
function Get-EventLogFailureKind([string]$Message) {
    $text = [string]$Message
    if ($text -match 'No events were found') { return 'empty' }
    if ($text -match 'could not be found|does not exist|cannot be found') { return 'missing' }
    if ($text -match 'Access is denied|not authorized|insufficient access|privilege') { return 'denied' }
    return 'error'
}
function Get-HuntWinEvents {
    param(
        [string]$LogName,
        [datetime]$StartTime,
        [int]$MaxEvents
    )
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = $LogName; StartTime = $StartTime } -MaxEvents $MaxEvents -ErrorAction Stop)
        return [pscustomobject]@{ Kind = 'ok'; Events = @($events | Where-Object { $null -ne $_ }) }
    } catch {
        $message = ''
        try { $message = [string]$_.Exception.Message } catch { $message = '' }
        return [pscustomobject]@{ Kind = (Get-EventLogFailureKind $message); Events = @() }
    }
}
function Get-EventSkipNote([string]$LogName, [string]$Kind) {
    $sysmon = $LogName.IndexOf('Sysmon', [StringComparison]::OrdinalIgnoreCase) -ge 0
    if ($sysmon -and ($Kind -eq 'missing' -or $Kind -eq 'error')) {
        return 'Sysmon operational log was skipped. Sysmon does not appear to be installed, or its Operational log is not available. Other logs were still queried. Nothing was changed.'
    }
    if ($Kind -eq 'missing') { return ('Event log ' + $LogName + ' was skipped because it is not available on this host. Nothing was changed.') }
    if ($Kind -eq 'denied') { return ('Event log ' + $LogName + ' was skipped because this session cannot read it. Nothing was changed.') }
    if ($Kind -eq 'error') { return ('Event log ' + $LogName + ' was skipped because the query did not complete. Nothing was changed.') }
    return ''
}
function Write-EventOutputs([string]$Directory, $Findings, $Summary) {
    $safeDir = Test-SafePath $Directory 'OutDir'
    if (-not (Test-Path -LiteralPath $safeDir -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $safeDir | Out-Null
    }
    Assert-NotSymlink $safeDir 'OutDir'
    $rows = @($Findings)
    $json = ConvertTo-Json -InputObject $rows -Depth 5
    if ([string]::IsNullOrWhiteSpace($json) -or $json -eq 'null') { $json = '[]' }
    if ($json.TrimStart().StartsWith('{')) { $json = '[' + $json + ']' }
    [IO.File]::WriteAllText((Get-SafeOutputPath $safeDir 'findings.json' 'FindingsJson'), $json)
    $lines = New-Object System.Collections.ArrayList
    foreach ($row in $rows) {
        [void]$lines.Add(('{0} {1} {2} {3}' -f $row.Severity, $row.Category, $row.Item, $row.Detail))
    }
    [IO.File]::WriteAllText((Get-SafeOutputPath $safeDir 'findings.txt' 'FindingsTxt'), ($lines -join "`n"))
    [IO.File]::WriteAllText((Get-SafeOutputPath $safeDir 'summary.json' 'SummaryJson'), (ConvertTo-Json -InputObject $Summary -Depth 5))
}
function Invoke-EventHuntMain {
    param(
        [string]$OutDir = '',
        [ValidateRange(1, 2160)]
        [int]$EventLookbackHours = 24,
        [ValidateRange(1, 5000)]
        [int]$MaxEventsPerLog = 200,
        [ValidateRange(1, 100000)]
        [int]$FailedLogonThreshold = 15
    )
    $findings = New-Object System.Collections.ArrayList
    if ([string]::IsNullOrWhiteSpace($OutDir)) { $OutDir = Join-Path $script:EventHuntRoot 'scan-results' }
    $OutDir = Test-SafePath $OutDir 'OutDir'
    $start = (Get-Date).AddHours(-1 * $EventLookbackHours)
    $logRows = New-Object System.Collections.ArrayList
    $sysmonStatus = 'not-queried'
    if (-not (Test-WinEventAvailable)) {
        $sysmonStatus = 'unavailable'
        [void]$findings.Add((New-HuntFinding 'Info' 'EventHunt' 'Get-WinEvent' 'Event log query was skipped because Get-WinEvent is not available on this host. Nothing was changed.' 'T1082'))
    } else {
        foreach ($logName in @(Get-EventHuntLogs)) {
            $packet = Get-HuntWinEvents -LogName $logName -StartTime $start -MaxEvents $MaxEventsPerLog
            $kind = [string]$packet.Kind
            $count = @($packet.Events).Count
            [void]$logRows.Add([pscustomobject]@{ LogName = $logName; Status = $kind; EventCount = $count })
            if ($logName.IndexOf('Sysmon', [StringComparison]::OrdinalIgnoreCase) -ge 0) { $sysmonStatus = $kind }
            $note = Get-EventSkipNote $logName $kind
            if ($note) { [void]$findings.Add((New-HuntFinding 'Info' 'EventHunt' $logName $note 'T1082')) }
            $failed = 0
            $kept = 0
            foreach ($event in @($packet.Events)) {
                $eventId = 0
                [void][int]::TryParse([string]$event.Id, [ref]$eventId)
                if ($eventId -eq 4625) { $failed++ }
                if ($kept -ge 40) { continue }
                $hit = Get-SuspiciousEventFinding $event
                if ($null -eq $hit) { continue }
                [void]$findings.Add($hit)
                $kept++
            }
            if ($failed -ge $FailedLogonThreshold) {
                [void]$findings.Add((New-HuntFinding 'Medium' 'EventHunt' 'Security 4625' ('Failed logons in the lookback window: ' + $failed) 'T1110'))
            }
        }
    }
    if ($sysmonStatus -eq 'missing') { $sysmonStatus = 'skipped' }
    $summary = [pscustomobject]@{
        GeneratedAt = [DateTime]::UtcNow.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
        LookbackHours = $EventLookbackHours
        WindowStart = $start.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture)
        SysmonStatus = $sysmonStatus
        ReadOnly = $true
        FindingCount = $findings.Count
        Logs = @($logRows.ToArray())
    }
    Write-EventOutputs $OutDir $findings $summary
    return @($findings.ToArray())
}

$invocationName = [string]$MyInvocation.InvocationName
$invocationLine = [string]$MyInvocation.Line
$isDotSource = ($invocationName -eq '.') -or ($invocationLine -match '^\s*\.\s')
if (-not $isDotSource) {
    $bound = @{}
    foreach ($key in $PSBoundParameters.Keys) {
        if ($key -eq 'PassThru') { continue }
        $bound[$key] = $PSBoundParameters[$key]
    }
    $eventResult = @(Invoke-EventHuntMain @bound)
    if ($PassThru) { ,$eventResult }
}
