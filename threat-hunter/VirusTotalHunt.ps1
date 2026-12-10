# VirusTotalHunt.ps1 - Optional read-only SHA-256 reputation lookup.
# The API key is read only from the VT_API_KEY environment variable.
# If that variable is unset, this step records a short note and sends nothing.
# Only hashes are sent, with HTTP GET. File bytes are never uploaded.
# Requests are spaced to stay under the public rate limit. Nothing on the system is changed.
# Usage:
#   powershell -ExecutionPolicy Bypass -File VirusTotalHunt.ps1 [-OutDir <dir>] [-Hashes <sha256>] [-PassThru]
param(
    [string]$OutDir = '',
    [ValidateRange(1, 20)]
    [int]$MaxLookups = 4,
    [ValidateRange(0, 120)]
    [int]$MinIntervalSeconds = 15,
    [string[]]$Hashes,
    [object[]]$Findings,
    [switch]$PassThru
)

$ErrorActionPreference = 'SilentlyContinue'
# Turkish locale breaks case-insensitive matching (I/ı). Force invariant culture.
[Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture
[Threading.Thread]::CurrentThread.CurrentUICulture = [Globalization.CultureInfo]::InvariantCulture

$script:VirusTotalRoot = $PSScriptRoot
$script:VtLastUtc = $null
$script:VtMaxHashBytes = 32MB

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
function New-HuntFinding([string]$Severity, [string]$Category, [string]$Item, [string]$Detail, [string]$Mitre) {
    $tech = if ($Mitre) { $Mitre } else { 'T1204.002' }
    $safeItem = if ($null -eq $Item) { '' } else { [string]$Item }
    $safeDetail = if ($null -eq $Detail) { '' } else { [string]$Detail }
    if ($safeItem.Length -gt 200) { $safeItem = $safeItem.Substring(0, 200) }
    if ($safeDetail.Length -gt 400) { $safeDetail = $safeDetail.Substring(0, 400) }
    return [pscustomobject]@{
        Severity = $Severity
        Category = $Category
        MitreTechnique = $tech
        Item = $safeItem
        Detail = $safeDetail
    }
}
function Test-VirusTotalConfigured {
    return -not [string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable('VT_API_KEY'))
}
function Get-VtUtcNow {
    return [datetime]::UtcNow
}
function Wait-VirusTotalInterval {
    param(
        [int]$MinIntervalSeconds,
        [scriptblock]$Sleep
    )
    if ($MinIntervalSeconds -le 0 -or $null -eq $script:VtLastUtc) { return 0 }
    $elapsed = ((Get-VtUtcNow) - $script:VtLastUtc).TotalSeconds
    $remain = $MinIntervalSeconds - $elapsed
    if ($remain -le 0) { return 0 }
    $delay = [int][math]::Ceiling($remain)
    if ($Sleep) { & $Sleep $delay } else { Start-Sleep -Seconds $delay }
    return $delay
}
function Get-HttpStatusCode($ErrorRecord) {
    if ($null -eq $ErrorRecord) { return 0 }
    $candidates = @()
    try { $candidates += $ErrorRecord.Exception } catch { }
    try { $candidates += $ErrorRecord.Exception.InnerException } catch { }
    foreach ($ex in $candidates) {
        if ($null -eq $ex) { continue }
        $responseProp = $ex.PSObject.Properties['Response']
        if (-not $responseProp -or $null -eq $responseProp.Value) { continue }
        $statusProp = $responseProp.Value.PSObject.Properties['StatusCode']
        if (-not $statusProp) { continue }
        $code = 0
        if ([int]::TryParse([string]$statusProp.Value, [ref]$code)) { return $code }
    }
    return 0
}
function Invoke-VtHashRequest {
    param([Parameter(Mandatory = $true)][string]$Sha256)
    $normalized = $Sha256.Trim().ToLowerInvariant()
    if ($normalized -notmatch '^[a-f0-9]{64}$') {
        return [pscustomobject]@{ Outcome = 'invalid'; Status = 0; Body = $null }
    }
    $apiKey = [Environment]::GetEnvironmentVariable('VT_API_KEY')
    if ([string]::IsNullOrWhiteSpace($apiKey)) {
        return [pscustomobject]@{ Outcome = 'not-configured'; Status = 0; Body = $null }
    }
    $uri = 'https://www.virustotal.com/api/v3/files/' + $normalized
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    } catch { }
    try {
        $body = Invoke-RestMethod -Method Get -Uri $uri -Headers @{ 'x-apikey' = $apiKey } -ErrorAction Stop
        $script:VtLastUtc = Get-VtUtcNow
        return [pscustomobject]@{ Outcome = 'ok'; Status = 200; Body = $body }
    } catch {
        $script:VtLastUtc = Get-VtUtcNow
        $code = Get-HttpStatusCode $_
        $outcome = if ($code -eq 404) { 'not-found' } else { 'error' }
        return [pscustomobject]@{ Outcome = $outcome; Status = $code; Body = $null }
    }
}
function ConvertTo-VtFinding([string]$Sha256, $Result) {
    $item = $Sha256.Trim().ToLowerInvariant()
    if ($null -eq $Result -or $Result.Outcome -eq 'not-configured') {
        return New-HuntFinding 'Info' 'VirusTotal' 'VT_API_KEY' 'VirusTotal lookup skipped: VT_API_KEY is not set. No hashes were sent.' 'T1204.002'
    }
    if ($Result.Outcome -eq 'not-found') {
        return New-HuntFinding 'Info' 'VirusTotal' $item 'VirusTotal has no report for this hash. Only the hash was sent.' 'T1204.002'
    }
    if ($Result.Outcome -ne 'ok') {
        $status = 0
        try { $status = [int]$Result.Status } catch { $status = 0 }
        $detail = 'VirusTotal request failed.'
        if ($status -gt 0) { $detail = 'VirusTotal request failed with HTTP ' + $status + '.' }
        return New-HuntFinding 'Low' 'VirusTotal' $item $detail 'T1204.002'
    }
    $malicious = 0
    $suspicious = 0
    try {
        $stats = $Result.Body.data.attributes.last_analysis_stats
        [void][int]::TryParse([string]$stats.malicious, [ref]$malicious)
        [void][int]::TryParse([string]$stats.suspicious, [ref]$suspicious)
    } catch {
        $malicious = 0
        $suspicious = 0
    }
    if ($malicious -gt 0) {
        return New-HuntFinding 'High' 'VirusTotal' $item ($malicious.ToString([Globalization.CultureInfo]::InvariantCulture) + ' engines reported this hash as malicious. Only the hash was sent.') 'T1204.002'
    }
    if ($suspicious -gt 0) {
        return New-HuntFinding 'Medium' 'VirusTotal' $item ($suspicious.ToString([Globalization.CultureInfo]::InvariantCulture) + ' engines reported this hash as suspicious. Only the hash was sent.') 'T1204.002'
    }
    return New-HuntFinding 'Info' 'VirusTotal' $item 'No engine reported this hash as malicious. Only the hash was sent.' 'T1204.002'
}
function Add-UniqueHash($List, $Seen, [string]$Value, [int]$MaxLookups) {
    if ($List.Count -ge $MaxLookups) { return }
    $norm = ([string]$Value).Trim().ToLowerInvariant()
    if ($norm -notmatch '^[a-f0-9]{64}$') { return }
    if ($Seen.ContainsKey($norm)) { return }
    $Seen[$norm] = $true
    [void]$List.Add($norm)
}
function Get-Sha256IfSafe([string]$PathValue) {
    if ([string]::IsNullOrWhiteSpace($PathValue)) { return $null }
    if ($PathValue -match '[\x00-\x1f]' -or $PathValue -match '(^|[\\/])\.\.([\\/]|$)') { return $null }
    $rooted = [IO.Path]::IsPathRooted($PathValue)
    if (-not $rooted) { return $null }
    if (-not (Test-Path -LiteralPath $PathValue -PathType Leaf)) { return $null }
    try {
        $length = (Get-Item -LiteralPath $PathValue).Length
        if ($length -gt $script:VtMaxHashBytes) { return $null }
        return (Get-FileHash -LiteralPath $PathValue -Algorithm SHA256).Hash.ToLowerInvariant()
    } catch {
        return $null
    }
}
function Get-Sha256Candidates {
    param(
        [string[]]$Hashes,
        [object[]]$Findings,
        [int]$MaxLookups
    )
    $list = New-Object System.Collections.ArrayList
    $seen = @{}
    foreach ($hash in @($Hashes)) { Add-UniqueHash $list $seen $hash $MaxLookups }
    foreach ($finding in @($Findings)) {
        if ($null -eq $finding -or $list.Count -ge $MaxLookups) { break }
        $blob = ''
        if ($finding.PSObject.Properties['Detail']) { $blob = [string]$finding.Detail }
        foreach ($match in [regex]::Matches($blob, '(?i)\b[a-f0-9]{64}\b')) {
            Add-UniqueHash $list $seen $match.Value $MaxLookups
            if ($list.Count -ge $MaxLookups) { break }
        }
        if ($list.Count -ge $MaxLookups) { break }
        $item = ''
        if ($finding.PSObject.Properties['Item']) { $item = [string]$finding.Item }
        $fileHash = Get-Sha256IfSafe $item
        if ($fileHash) { Add-UniqueHash $list $seen $fileHash $MaxLookups }
    }
    return @($list.ToArray())
}
function Write-VtOutputs([string]$Directory, $FindingsOut, $Summary) {
    $safeDir = Test-SafePath $Directory 'OutDir'
    if (-not (Test-Path -LiteralPath $safeDir -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $safeDir | Out-Null
    }
    Assert-NotSymlink $safeDir 'OutDir'
    $rows = @($FindingsOut)
    $json = ConvertTo-Json -InputObject $rows -Depth 4
    if ([string]::IsNullOrWhiteSpace($json) -or $json -eq 'null') { $json = '[]' }
    if ($json.TrimStart().StartsWith('{')) { $json = '[' + $json + ']' }
    [IO.File]::WriteAllText((Get-SafeOutputPath $safeDir 'findings.json' 'FindingsJson'), $json)
    $lines = New-Object System.Collections.ArrayList
    foreach ($row in $rows) {
        [void]$lines.Add(('{0} {1} {2} {3}' -f $row.Severity, $row.Category, $row.Item, $row.Detail))
    }
    [IO.File]::WriteAllText((Get-SafeOutputPath $safeDir 'findings.txt' 'FindingsTxt'), ($lines -join "`n"))
    [IO.File]::WriteAllText((Get-SafeOutputPath $safeDir 'summary.json' 'SummaryJson'), (ConvertTo-Json -InputObject $Summary -Depth 4))
}
function Invoke-VirusTotalMain {
    param(
        [string]$OutDir = '',
        [ValidateRange(1, 20)]
        [int]$MaxLookups = 4,
        [ValidateRange(0, 120)]
        [int]$MinIntervalSeconds = 15,
        [string[]]$Hashes,
        [object[]]$Findings,
        [scriptblock]$Sleep
    )
    $results = New-Object System.Collections.ArrayList
    if ([string]::IsNullOrWhiteSpace($OutDir)) { $OutDir = Join-Path $script:VirusTotalRoot 'scan-results' }
    $OutDir = Test-SafePath $OutDir 'OutDir'
    $configured = Test-VirusTotalConfigured
    $sent = 0
    if (-not $configured) {
        [void]$results.Add((New-HuntFinding 'Info' 'VirusTotal' 'VT_API_KEY' 'VirusTotal lookup skipped: VT_API_KEY is not set. No hashes were sent.' 'T1204.002'))
    } else {
        $candidates = @(Get-Sha256Candidates -Hashes $Hashes -Findings $Findings -MaxLookups $MaxLookups)
        if ($candidates.Count -eq 0) {
            [void]$results.Add((New-HuntFinding 'Info' 'VirusTotal' 'hashes' 'VirusTotal lookup skipped: no SHA-256 hashes were available. No request was sent.' 'T1204.002'))
        }
        $index = 0
        foreach ($candidate in $candidates) {
            if ($index -gt 0) {
                if ($Sleep) { $null = Wait-VirusTotalInterval -MinIntervalSeconds $MinIntervalSeconds -Sleep $Sleep }
                else { $null = Wait-VirusTotalInterval -MinIntervalSeconds $MinIntervalSeconds }
            }
            $response = Invoke-VtHashRequest -Sha256 $candidate
            if ($response.Outcome -eq 'not-configured') {
                [void]$results.Add((ConvertTo-VtFinding $candidate $response))
                break
            }
            [void]$results.Add((ConvertTo-VtFinding $candidate $response))
            $sent++
            $index++
        }
    }
    $summary = [pscustomobject]@{
        GeneratedAt = [DateTime]::UtcNow.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
        Configured = [bool]$configured
        Lookups = $sent
        MaxLookups = $MaxLookups
        MinIntervalSeconds = $MinIntervalSeconds
        HashesOnly = $true
        ReadOnly = $true
    }
    Write-VtOutputs $OutDir $results $summary
    return @($results.ToArray())
}

$invocationName = [string]$MyInvocation.InvocationName
$invocationLine = [string]$MyInvocation.Line
$isDotSource = ($invocationName -eq '.') -or ($invocationLine -match '^\s*\.\s')
if (-not $isDotSource) {
    $bound = @{}
    foreach ($key in $PSBoundParameters.Keys) {
        if ($key -eq 'PassThru' -or $key -eq 'Sleep') { continue }
        $bound[$key] = $PSBoundParameters[$key]
    }
    $vtResult = @(Invoke-VirusTotalMain @bound)
    if ($PassThru) { ,$vtResult }
}
