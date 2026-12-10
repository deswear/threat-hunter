# Remediate.ps1 - Opt-in remediation for ThreatHunt and ScriptHunt findings.
# Default is report-only. -Remediate plans actions and does not apply them.
# Apply with -Confirm:$false (asks for each item) or -Force (no prompts).
# Nothing is deleted. Files are moved to quarantine. Persistence is exported first.
# Processes are stopped only with -KillProcess. Browser profiles are never edited.
# No network calls.
# Usage:
#   powershell -ExecutionPolicy Bypass -File Remediate.ps1 -FindingsPath .\findings.json -Remediate
#   powershell -ExecutionPolicy Bypass -File Remediate.ps1 -FindingsPath .\findings.json -Remediate -Confirm:$false
#   powershell -ExecutionPolicy Bypass -File Remediate.ps1 -FindingsPath .\findings.json -Remediate -Force
#   powershell -ExecutionPolicy Bypass -File Remediate.ps1 -Restore .\remediation-manifest.json -Force
param(
    [string]$FindingsPath = '',
    [switch]$Remediate,
    [bool]$Confirm = $true,
    [switch]$Force,
    [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')]
    [string]$MinSeverity = 'High',
    [switch]$KillProcess,
    [switch]$IncludeSigned,
    [string]$AllowListPath = '',
    [string]$QuarantineRoot = '',
    [string]$Restore = '',
    [string]$OutDir = ''
)

$script:RemediateRoot = $PSScriptRoot
$script:THConfirm = $null
$script:QuarantineFileSddl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)'
$script:QuarantineDirectorySddl = 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$script:BrowserHelpText = 'Browser extensions are report-only. Do not edit browser profiles automatically. Remove the extension in the browser UI: Chrome at chrome://extensions, Edge at edge://extensions, Brave at brave://extensions, or Firefox at about:addons. Confirm the extension id, then choose Remove. Do not delete the profile folder.'
$script:ManualReviewText = 'No automatic remediation is defined for this finding. Review it manually. Nothing was changed.'
$script:RemediationWarning = 'WARNING: remediation can change this PC. Without -Confirm:$false or -Force this run only lists actions. Nothing is deleted. Files are moved into quarantine, persistence is disabled only after an export, and processes are stopped only with -KillProcess. Keep the restore manifest.'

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
function Test-PathShape([string]$PathValue) {
    if ([string]::IsNullOrWhiteSpace($PathValue)) { return $false }
    if ($PathValue -match '[\x00-\x1f]') { return $false }
    if ($PathValue -match '(^|[\\/])\.\.([\\/]|$)') { return $false }
    if ($PathValue.Trim() -match '^\\\\[.?]\\') { return $false }
    return $true
}
function Test-WindowsPlatform {
    if (Get-Variable -Name IsWindows -Scope Global -ErrorAction SilentlyContinue) { return [bool]$IsWindows }
    if (Get-Variable -Name IsWindows -ErrorAction SilentlyContinue) { return [bool]$IsWindows }
    return $true
}
function Write-TextFile([string]$LiteralPath, [string]$Text) {
    $parent = Split-Path -Path $LiteralPath -Parent
    if ($parent) { [void][IO.Directory]::CreateDirectory($parent) }
    $utf8 = New-Object System.Text.UTF8Encoding $false
    [IO.File]::WriteAllText($LiteralPath, $Text, $utf8)
}
function Add-LogLine([string]$LiteralPath, [string]$Line) {
    $parent = Split-Path -Path $LiteralPath -Parent
    if ($parent) { [void][IO.Directory]::CreateDirectory($parent) }
    $utf8 = New-Object System.Text.UTF8Encoding $false
    [IO.File]::AppendAllText($LiteralPath, ($Line + "`r`n"), $utf8)
}
function Limit-Text([string]$Text, [int]$Max) {
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $clean = [string]$Text -replace '[\x00-\x08\x0b\x0c\x0e-\x1f]', ' '
    if ($clean.Length -le $Max) { return $clean }
    return $clean.Substring(0, $Max)
}
function Resolve-FullPath([string]$PathValue) {
    if (-not (Test-PathShape $PathValue)) { return $null }
    try {
        $resolved = $PathValue.Trim()
        if (-not [IO.Path]::IsPathRooted($resolved) -and $PWD -and $PWD.Provider.Name -eq 'FileSystem') {
            $resolved = Join-Path $PWD.ProviderPath $resolved
        }
        return [IO.Path]::GetFullPath($resolved)
    } catch {
        return $null
    }
}
function Normalize-PathKey([string]$PathValue) {
    if ([string]::IsNullOrWhiteSpace($PathValue)) { return '' }
    $norm = $PathValue.Trim().Replace('/', '\')
    if ($norm.Length -gt 3) { $norm = $norm.TrimEnd('\') }
    return $norm
}
function Test-IsAdministrator {
    # Test hook only. Production runs leave THREATHUNTER_TEST_ADMIN unset.
    if ($env:THREATHUNTER_TEST_ADMIN -eq '1') { return $true }
    if ($env:THREATHUNTER_TEST_ADMIN -eq '0') { return $false }
    try {
        $current = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($current)
        return [bool]$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}
function Get-DefaultQuarantineRoot {
    $base = $env:ProgramData
    if ([string]::IsNullOrWhiteSpace($base)) { $base = 'C:\ProgramData' }
    return ($base.TrimEnd('\', '/') + '\ThreatHunter\Quarantine')
}
function Get-SeverityRank([string]$Severity) {
    $map = @{ Critical = 5; High = 4; Medium = 3; Low = 2; Info = 1 }
    foreach ($key in @($map.Keys)) {
        if ([string]::Equals([string]$key, [string]$Severity, [StringComparison]::OrdinalIgnoreCase)) { return [int]$map[$key] }
    }
    return 0
}
function Test-SeverityEligible([string]$Severity, [int]$MinRank) {
    $rank = Get-SeverityRank $Severity
    if ($rank -le 0) { return $false }
    return ($rank -ge $MinRank)
}
function Test-Category([string]$Category, [string[]]$Names) {
    foreach ($name in @($Names)) {
        if ([string]::Equals([string]$Category, [string]$name, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}
function Test-LooksLikeFilePath([string]$Value) {
    $text = [string]$Value
    if ($text -match '(?i)^[A-Za-z]:[\\/]') { return $true }
    if ($text -match '(?i)<user>') { return $true }
    if ((-not (Test-WindowsPlatform)) -and $text -and [IO.Path]::IsPathRooted($text)) { return $true }
    return $false
}
function Resolve-UserPlaceholder([string]$PathValue, [string]$UserProfile) {
    $text = [string]$PathValue
    if ($text -notmatch '(?i)^(?<prefix>[A-Za-z]:[\\/]Users[\\/])<user>(?<rest>[\\/].*)?$') { return $text }
    if ([string]::IsNullOrWhiteSpace($UserProfile)) { return $null }
    $rest = [string]$Matches.rest
    if (-not $rest) { $rest = '' }
    $sep = '\'
    if ($UserProfile.Contains('/') -and -not $UserProfile.Contains('\')) { $sep = '/' }
    $rest = $rest.Replace('\', $sep).Replace('/', $sep)
    return ($UserProfile.TrimEnd([char[]]@('\', '/')) + $rest)
}
function Resolve-FindingPath([string]$PathValue) {
    $resolved = Resolve-UserPlaceholder $PathValue $env:USERPROFILE
    if ([string]::IsNullOrWhiteSpace($resolved)) { return $null }
    if ($resolved -match '%[^%]+%') { $resolved = [Environment]::ExpandEnvironmentVariables($resolved) }
    return $resolved
}
function Test-ProtectedPathString([string]$PathValue) {
    if ([string]::IsNullOrWhiteSpace($PathValue)) { return $false }
    $norm = $PathValue.Trim().Replace('/', '\')
    $patterns = @(
        '(?i)^[A-Za-z]:\\Windows(\\.*)?$',
        '(?i)^[A-Za-z]:\\Program Files(\\.*)?$',
        '(?i)^[A-Za-z]:\\Program Files \(x86\)(\\.*)?$'
    )
    foreach ($pattern in $patterns) {
        if ($norm -match $pattern) { return $true }
    }
    $roots = New-Object System.Collections.Generic.List[string]
    if ($env:windir) { [void]$roots.Add($env:windir) }
    foreach ($envName in @('ProgramFiles', 'ProgramFiles(x86)')) {
        $value = [Environment]::GetEnvironmentVariable($envName)
        if ($value) { [void]$roots.Add($value) }
    }
    $full = Normalize-PathKey $norm
    foreach ($root in $roots) {
        $key = Normalize-PathKey $root
        if (-not $key -or -not $full) { continue }
        if ($full.Equals($key, [StringComparison]::OrdinalIgnoreCase)) { return $true }
        if ($full.StartsWith($key + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}
function Test-IsProtectedPath([string]$PathValue) {
    if (Test-ProtectedPathString $PathValue) { return $true }
    $full = Resolve-FullPath $PathValue
    if ($full -and (Test-ProtectedPathString $full)) { return $true }
    return $false
}
function Test-MicrosoftPublisher([string]$Subject) {
    $text = [string]$Subject
    if ([string]::IsNullOrWhiteSpace($text)) { return $false }
    if ($text -match '(?i)(^|,\s*)O\s*=\s*"?Microsoft( Corporation)?"?(\s*,|$)') { return $true }
    if ($text -match '(?i)(^|,\s*)CN\s*=\s*"?Microsoft( Corporation| Windows)?"?(\s*,|$)') { return $true }
    return $false
}
function Test-RecordedSignatureBlocked([string]$Signature, [bool]$AllowSigned) {
    if ($AllowSigned) { return $false }
    return ([string]$Signature).StartsWith('Valid:', [StringComparison]::OrdinalIgnoreCase)
}
function Get-SignatureReport([string]$LiteralPath) {
    $empty = [pscustomobject]@{ Status = 'Unavailable'; Subject = ''; Trusted = $false; Microsoft = $false }
    if (-not (Get-Command Get-AuthenticodeSignature -ErrorAction SilentlyContinue)) { return $empty }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $LiteralPath -ErrorAction Stop
    } catch {
        return $empty
    }
    $subject = ''
    if ($sig.SignerCertificate -and $sig.SignerCertificate.Subject) { $subject = [string]$sig.SignerCertificate.Subject }
    $status = [string]$sig.Status
    $trusted = ($status -eq 'Valid')
    $microsoft = $trusted -and (Test-MicrosoftPublisher $subject)
    return [pscustomobject]@{ Status = $status; Subject = $subject; Trusted = [bool]$trusted; Microsoft = [bool]$microsoft }
}
function Normalize-Hash([string]$Hash) {
    $text = ([string]$Hash).Trim()
    if ($text -notmatch '^[A-Fa-f0-9]{64}$') { return '' }
    return $text.ToLowerInvariant()
}
function Get-DetailHash([string]$Detail) {
    if ([string]$Detail -match '(?i)sha256=([A-Fa-f0-9]{64})') { return (Normalize-Hash $Matches[1]) }
    return ''
}
function Get-DetailSignature([string]$Detail) {
    if ([string]$Detail -match '(?i)(?:^|[|])\s*sig=([^|\r\n]+)') { return $Matches[1].Trim() }
    return ''
}
function Get-Sha256Hex([string]$LiteralPath) {
    try {
        $hash = Get-FileHash -LiteralPath $LiteralPath -Algorithm SHA256 -ErrorAction Stop
        return (Normalize-Hash $hash.Hash)
    } catch {
        return ''
    }
}
function Test-IsReparsePoint([string]$LiteralPath) {
    try {
        $full = Resolve-FullPath $LiteralPath
        if (-not $full) { return $true }
        if (-not ([IO.File]::Exists($full) -or [IO.Directory]::Exists($full))) { return $false }
        $attrs = [IO.File]::GetAttributes($full)
        return (($attrs -band [IO.FileAttributes]::ReparsePoint) -ne 0)
    } catch {
        return $true
    }
}
function Get-PathsFromText([string]$Text) {
    $list = New-Object System.Collections.Generic.List[string]
    $source = [string]$Text
    if ([string]::IsNullOrWhiteSpace($source)) { return @() }
    $patterns = @(
        '(?i)"(?<p>[A-Za-z]:\\[^"]+)"',
        '(?i)(?<p>[A-Za-z]:\\Users\\<user>\\[^\s|"<>]+)',
        '(?i)(?<p>[A-Za-z]:\\[^\s|"<>]+)',
        '(?i)(?<p>%[^%]+%\\[^\s|"<>]+)'
    )
    foreach ($pattern in $patterns) {
        foreach ($match in [regex]::Matches($source, $pattern)) {
            $path = $match.Groups['p'].Value.Trim().TrimEnd('.', ',', ';')
            if ($path -and -not $list.Contains($path)) { [void]$list.Add($path) }
        }
    }
    return @($list.ToArray())
}
function ConvertTo-StringList($Value) {
    $out = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Value) { return ,$out.ToArray() }
    $items = @($Value)
    foreach ($item in $items) {
        if ($null -eq $item) { continue }
        if ($item -isnot [string]) { return $null }
        [void]$out.Add([string]$item)
    }
    return ,$out.ToArray()
}
function Test-AllowEntryPath([string]$Entry) {
    if (-not (Test-PathShape $Entry)) { return $false }
    $trim = $Entry.Trim()
    if ($trim -match '^[A-Za-z]:[\\/]') { return $true }
    if ($trim -match '^\\\\[^\\]') { return $true }
    if ((-not (Test-WindowsPlatform)) -and [IO.Path]::IsPathRooted($trim)) { return $true }
    return $false
}
function Read-AllowList([string]$Path) {
    $empty = [pscustomobject]@{ Ok = $true; Hashes = @(); Paths = @(); Error = '' }
    if ([string]::IsNullOrWhiteSpace($Path)) { return $empty }
    if (-not (Test-PathShape $Path)) { return [pscustomobject]@{ Ok = $false; Hashes = @(); Paths = @(); Error = 'allowlist path is not safe' } }
    $full = Resolve-FullPath $Path
    if (-not $full -or -not (Test-Path -LiteralPath $full -PathType Leaf)) {
        return [pscustomobject]@{ Ok = $false; Hashes = @(); Paths = @(); Error = 'allowlist file was not found' }
    }
    if (Test-IsReparsePoint $full) {
        return [pscustomobject]@{ Ok = $false; Hashes = @(); Paths = @(); Error = 'allowlist file is a reparse point' }
    }
    try {
        $raw = [IO.File]::ReadAllText($full)
        $data = $raw | ConvertFrom-Json
    } catch {
        return [pscustomobject]@{ Ok = $false; Hashes = @(); Paths = @(); Error = 'allowlist file is not valid JSON' }
    }
    if ($null -eq $data -or $data -is [System.Array]) {
        return [pscustomobject]@{ Ok = $false; Hashes = @(); Paths = @(); Error = 'allowlist file must be a JSON object' }
    }
    $hashProp = $data.PSObject.Properties['hashes']
    $pathProp = $data.PSObject.Properties['paths']
    $hashes = ConvertTo-StringList $(if ($hashProp) { $hashProp.Value } else { @() })
    $paths = ConvertTo-StringList $(if ($pathProp) { $pathProp.Value } else { @() })
    if ($null -eq $hashes -or $null -eq $paths) {
        return [pscustomobject]@{ Ok = $false; Hashes = @(); Paths = @(); Error = 'allowlist hashes and paths must be arrays of strings' }
    }
    $normHashes = New-Object System.Collections.Generic.List[string]
    foreach ($hash in @($hashes)) {
        $norm = Normalize-Hash $hash
        if (-not $norm) {
            return [pscustomobject]@{ Ok = $false; Hashes = @(); Paths = @(); Error = 'allowlist hash must be 64 hex characters' }
        }
        [void]$normHashes.Add($norm)
    }
    foreach ($entry in @($paths)) {
        if (-not (Test-AllowEntryPath $entry)) {
            return [pscustomobject]@{ Ok = $false; Hashes = @(); Paths = @(); Error = 'allowlist path is not an absolute path' }
        }
    }
    return [pscustomobject]@{ Ok = $true; Hashes = @($normHashes.ToArray()); Paths = @($paths); Error = '' }
}
function Test-AllowListedHash([string]$Hash, $AllowList) {
    $norm = Normalize-Hash $Hash
    if (-not $norm) { return $false }
    foreach ($entry in @($AllowList.Hashes)) {
        if ([string]::Equals($norm, [string]$entry, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}
function Test-AllowListedPath([string]$Candidate, $AllowList) {
    $full = Normalize-PathKey $Candidate
    if (-not $full) { return $false }
    foreach ($entry in @($AllowList.Paths)) {
        $raw = [string]$entry
        if ($raw.Contains('*') -or $raw.Contains('?')) {
            $pattern = New-Object System.Management.Automation.WildcardPattern -ArgumentList $raw, ([System.Management.Automation.WildcardOptions]::IgnoreCase)
            if ($pattern.IsMatch($Candidate) -or $pattern.IsMatch($full)) { return $true }
            continue
        }
        $key = Normalize-PathKey $raw
        if (-not $key) { continue }
        if ($full.Equals($key, [StringComparison]::OrdinalIgnoreCase)) { return $true }
        $prefix = $raw.Trim()
        if ($prefix.EndsWith('\') -or $prefix.EndsWith('/')) {
            if ($full.StartsWith($key + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true }
        }
    }
    return $false
}
function Get-ToolingKeys {
    $keys = New-Object System.Collections.Generic.List[string]
    foreach ($name in @('Remediate.ps1', 'ThreatHunt.ps1', 'ScriptHunt.ps1', 'Hardening.ps1', 'Fix-Security.ps1', 'PhoneHunt.ps1', 'Restart-UmdfDevices.ps1', 'allowlist.json')) {
        $full = Resolve-FullPath (Join-Path $script:RemediateRoot $name)
        if ($full) { [void]$keys.Add((Normalize-PathKey $full)) }
    }
    return @($keys.ToArray())
}
function Test-IsToolingPath([string]$FullPath, $Context) {
    $key = Normalize-PathKey $FullPath
    if (-not $key) { return $false }
    foreach ($entry in @($Context.Tooling)) {
        if ($key.Equals([string]$entry, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    foreach ($entry in @($Context.OutputFiles)) {
        if ($key.Equals([string]$entry, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    $root = Normalize-PathKey $Context.QuarantineRoot
    if ($root -and ($key.Equals($root, [StringComparison]::OrdinalIgnoreCase) -or $key.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase))) { return $true }
    return $false
}
function Get-BlockReason([string]$PathValue, $Context, [string]$RecordedSignature, [string]$KnownHash) {
    $raw = Resolve-FindingPath $PathValue
    if ([string]::IsNullOrWhiteSpace($raw) -or -not (Test-PathShape $raw)) { return 'unsafe-path' }
    if (Test-IsProtectedPath $raw) { return 'protected-path' }
    if (Test-RecordedSignatureBlocked $RecordedSignature $Context.IncludeSigned) { return 'trusted-signature' }
    if ($KnownHash -and (Test-AllowListedHash $KnownHash $Context.AllowList)) { return 'allowlist' }
    $full = Resolve-FullPath $raw
    if (-not $full) { return 'unsafe-path' }
    if (Test-IsProtectedPath $full) { return 'protected-path' }
    if (Test-IsToolingPath $full $Context) { return 'protected-tooling' }
    if (Test-AllowListedPath $full $Context.AllowList) { return 'allowlist' }
    if (Test-AllowListedPath $raw $Context.AllowList) { return 'allowlist' }
    $exists = $false
    try { $exists = [bool](Test-Path -LiteralPath $full -PathType Leaf) } catch { return 'unsafe-path' }
    if (-not $exists) { return '' }
    if (Test-IsReparsePoint $full) { return 'reparse-point' }
    $hash = Get-Sha256Hex $full
    if ($hash -and (Test-AllowListedHash $hash $Context.AllowList)) { return 'allowlist' }
    $sig = Get-SignatureReport $full
    if ($sig.Trusted -and -not $Context.IncludeSigned) {
        if ($sig.Microsoft) { return 'signed-microsoft' }
        return 'trusted-signature'
    }
    return ''
}
function New-Action([string]$Type, [string]$Severity, [string]$Category, [string]$Item, [string]$Target) {
    return [pscustomobject]@{
        Id = ''
        Type = $Type
        Status = 'pending'
        Severity = [string]$Severity
        Category = [string]$Category
        Item = (Limit-Text $Item 300)
        Target = (Limit-Text $Target 500)
        Reason = ''
        Instructions = ''
        Reversible = $true
        Data = @{}
    }
}
function Set-ActionResult($Action, [string]$Status, [string]$Reason) {
    $Action.Status = $Status
    if ($Reason) { $Action.Reason = $Reason }
}
function Request-ActionApproval([string]$Message, $Context) {
    if (-not $Context.Ask) { return $true }
    if ($null -ne $script:THConfirm) { return [bool](& $script:THConfirm $Message) }
    $redirected = $true
    try { $redirected = [bool][Console]::IsInputRedirected } catch { $redirected = $true }
    if ($redirected) { return $false }
    $answer = Read-Host ($Message + ' [Y/N]')
    return [bool]($answer -match '^(?i)\s*y(es)?\s*$')
}
function Finish-Action($Action, $Context, [string]$Prompt) {
    if ($Action.Status -eq 'skipped' -or $Action.Status -eq 'reported') { return $Action }
    if (-not $Context.Apply) {
        Set-ActionResult $Action 'planned' ''
        return $Action
    }
    if (-not (Request-ActionApproval $Prompt $Context)) {
        Set-ActionResult $Action 'skipped' 'user-declined'
        return $Action
    }
    return $Action
}
function ConvertTo-RegKey([string]$PsKey) {
    $map = @(
        @('HKCU:\', 'HKEY_CURRENT_USER\'),
        @('HKLM:\', 'HKEY_LOCAL_MACHINE\'),
        @('HKCR:\', 'HKEY_CLASSES_ROOT\'),
        @('HKU:\', 'HKEY_USERS\')
    )
    foreach ($pair in $map) {
        if ($PsKey.StartsWith($pair[0], [StringComparison]::OrdinalIgnoreCase)) {
            return $pair[1] + $PsKey.Substring($pair[0].Length)
        }
    }
    return $null
}
function ConvertTo-PsKey([string]$RegKey) {
    $map = @(
        @('HKEY_CURRENT_USER\', 'HKCU:\'),
        @('HKEY_LOCAL_MACHINE\', 'HKLM:\'),
        @('HKEY_CLASSES_ROOT\', 'HKCR:\'),
        @('HKEY_USERS\', 'HKU:\')
    )
    foreach ($pair in $map) {
        if ($RegKey.StartsWith($pair[0], [StringComparison]::OrdinalIgnoreCase)) {
            return $pair[1] + $RegKey.Substring($pair[0].Length)
        }
    }
    return $null
}
function Escape-RegString([string]$Text) {
    if ($null -eq $Text) { return '' }
    return ([string]$Text).Replace('\', '\\').Replace('"', '\"')
}
function Unescape-RegString([string]$Text) {
    $sb = New-Object System.Text.StringBuilder
    $value = [string]$Text
    for ($i = 0; $i -lt $value.Length; $i++) {
        $ch = $value[$i]
        if ($ch -eq '\' -and ($i + 1) -lt $value.Length) {
            $next = $value[$i + 1]
            if ($next -eq '\' -or $next -eq '"') {
                [void]$sb.Append($next)
                $i++
                continue
            }
        }
        [void]$sb.Append($ch)
    }
    return $sb.ToString()
}
function Format-RegExport([string]$RegKey, [string]$ValueName, [string]$ValueData) {
    if ($ValueName -match '[\r\n]' -or $ValueData -match '[\r\n]') { return $null }
    $name = Escape-RegString $ValueName
    $data = Escape-RegString $ValueData
    return ("Windows Registry Editor Version 5.00`r`n`r`n[$RegKey]`r`n`"$name`"=`"$data`"`r`n")
}
function ConvertFrom-RegExport([string]$Text) {
    $key = ''
    $name = ''
    $data = ''
    foreach ($line in ([string]$Text -split '\r?\n')) {
        $trim = $line.Trim()
        if ($trim -match '^\[(.+)\]$') { $key = $Matches[1]; continue }
        if ($trim -match '^"((?:\\.|[^"])*)"\s*=\s*"((?:\\.|[^"])*)"\s*$') {
            $name = Unescape-RegString $Matches[1]
            $data = Unescape-RegString $Matches[2]
        }
    }
    if (-not $key -or -not $name) { return $null }
    return [pscustomobject]@{ RegKey = $key; ValueName = $name; ValueData = $data }
}
function Read-RunValue([string]$Key, [string]$Name) {
    try {
        $item = Get-Item -LiteralPath $Key -ErrorAction Stop
        $data = $item.GetValue($Name)
        if ($null -eq $data) { return $null }
        $kind = [string]$item.GetValueKind($Name)
        return [pscustomobject]@{ Data = [string]$data; Kind = $kind }
    } catch {
        return $null
    }
}
function Disable-RunKeyValue([string]$PsKey, [string]$ValueName, [string]$ValueData, [string]$RegPath) {
    try {
        $regKey = ConvertTo-RegKey $PsKey
        if (-not $regKey) { return $false }
        $body = Format-RegExport $regKey $ValueName $ValueData
        if (-not $body) { return $false }
        Write-TextFile $RegPath $body
        if (-not (Test-Path -LiteralPath $RegPath -PathType Leaf)) { return $false }
        Remove-ItemProperty -LiteralPath $PsKey -Name $ValueName -ErrorAction Stop
        return $true
    } catch {
        return $false
    }
}
function Get-RegExecutable {
    $cmd = Get-Command reg.exe -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { return [string]$cmd.Source }
    return ''
}
function Import-RegExportFile([string]$LiteralPath) {
    try {
        $raw = [IO.File]::ReadAllText($LiteralPath)
        $parsed = ConvertFrom-RegExport $raw
        if ($null -eq $parsed) { return $false }
        $regExe = Get-RegExecutable
        if ($regExe) {
            & $regExe import $LiteralPath | Out-Null
            return ($LASTEXITCODE -eq 0)
        }
        $psKey = ConvertTo-PsKey $parsed.RegKey
        if (-not $psKey) { return $false }
        Set-ItemProperty -LiteralPath $psKey -Name $parsed.ValueName -Value $parsed.ValueData -ErrorAction Stop
        return $true
    } catch {
        return $false
    }
}
function Split-RunKeyItem([string]$Item) {
    if ($Item -notmatch '^(?<hive>HKLM|HKCU|HKCR|HKU):\\(?<sub>.+)\\(?<name>[^\\]+)$') { return $null }
    $sub = [string]$Matches.sub
    $name = [string]$Matches.name
    if ($name -match '[\x00-\x1f]' -or $name.Length -gt 255) { return $null }
    $allowed = @(
        'Software\Microsoft\Windows\CurrentVersion\Run',
        'Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    )
    $ok = $false
    foreach ($entry in $allowed) {
        if ([string]::Equals($sub, $entry, [StringComparison]::OrdinalIgnoreCase)) { $ok = $true }
    }
    if (-not $ok) { return $null }
    $hive = [string]$Matches.hive
    return [pscustomobject]@{ Key = ($hive + ':\' + $sub); Name = $name; NeedsAdmin = -not $hive.Equals('HKCU', [StringComparison]::OrdinalIgnoreCase) }
}
function Split-TaskItem([string]$Item) {
    $norm = ([string]$Item).Trim().Replace('/', '\')
    if ($norm -notmatch '^(?<path>\\(?:[^\\]+\\)*)(?<name>[^\\]+)$') { return $null }
    $name = [string]$Matches.name
    $path = [string]$Matches.path
    if ([string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 260) { return $null }
    if ($name -match '[\x00-\x1f:\\/*?"<>|]' -or $path -match '[\x00-\x1f]' -or $path -match '\.\.') { return $null }
    return [pscustomobject]@{ TaskPath = $path; TaskName = $name }
}
function Disable-TaskAfterExport([string]$TaskPath, [string]$TaskName, [string]$XmlPath) {
    try {
        $xml = Export-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace([string]$xml)) { return $false }
        Write-TextFile $XmlPath ([string]$xml)
        if (-not (Test-Path -LiteralPath $XmlPath -PathType Leaf)) { return $false }
        Disable-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction Stop | Out-Null
        return $true
    } catch {
        return $false
    }
}
function Enable-TaskFromBackup([string]$TaskPath, [string]$TaskName, [string]$XmlPath) {
    try {
        $existing = $null
        try { $existing = Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction Stop } catch { $existing = $null }
        if ($existing) {
            Enable-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction Stop | Out-Null
            return $true
        }
        if (-not $XmlPath -or -not (Test-Path -LiteralPath $XmlPath -PathType Leaf)) { return $false }
        $xml = [IO.File]::ReadAllText($XmlPath)
        Register-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -Xml $xml -ErrorAction Stop | Out-Null
        return $true
    } catch {
        return $false
    }
}
function Split-WmiItem([string]$Item) {
    if ($Item -notmatch '^(?<class>CommandLineEventConsumer|ActiveScriptEventConsumer|__EventConsumer)\s*:\s*(?<name>.+)$') { return $null }
    $name = ([string]$Matches.name).Trim()
    if ([string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 260 -or $name -match '[\x00-\x1f]') { return $null }
    return [pscustomobject]@{ ClassName = [string]$Matches.class; Name = $name }
}
function Read-WmiPersistence([string]$ClassName, [string]$Name) {
    try {
        $escaped = $Name.Replace("'", "''")
        $found = @(Get-CimInstance -Namespace 'root\subscription' -ClassName $ClassName -Filter ("Name='" + $escaped + "'") -ErrorAction Stop)
        $consumer = $null
        foreach ($item in $found) {
            if ([string]::Equals([string]$item.Name, $Name, [StringComparison]::Ordinal)) { $consumer = $item; break }
        }
        if ($null -eq $consumer) { return $null }
        $bindings = New-Object System.Collections.Generic.List[object]
        $bindingObjects = New-Object System.Collections.Generic.List[object]
        $needle = [regex]::Escape($ClassName) + '\.Name="' + [regex]::Escape($Name) + '"'
        $allBindings = @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__FilterToConsumerBinding' -ErrorAction Stop)
        foreach ($binding in $allBindings) {
            $consumerPath = [string]$binding.Consumer
            if ($consumerPath -match $needle) {
                [void]$bindingObjects.Add($binding)
                [void]$bindings.Add([ordered]@{ filter = [string]$binding.Filter; consumer = $consumerPath })
            }
        }
        $props = [ordered]@{ Name = $Name }
        foreach ($propName in @('CommandLineTemplate', 'ExecutablePath', 'ScriptText', 'ScriptingEngine', 'ScriptFileName', 'SourceName')) {
            if ($consumer.PSObject.Properties[$propName]) {
                $val = $consumer.$propName
                if ($null -ne $val -and [string]$val -ne '') { $props[$propName] = [string]$val }
            }
        }
        $export = [ordered]@{
            className = $ClassName
            name = $Name
            properties = $props
            bindings = @($bindings.ToArray())
        }
        return [pscustomobject]@{ Export = $export; Consumer = $consumer; Bindings = @($bindingObjects.ToArray()) }
    } catch {
        return $null
    }
}
function Remove-WmiAfterExport([string]$ClassName, [string]$Name, [string]$BackupPath) {
    try {
        $read = Read-WmiPersistence $ClassName $Name
        if ($null -eq $read) { return $false }
        Write-TextFile $BackupPath (ConvertTo-Json -InputObject $read.Export -Depth 6)
        if (-not (Test-Path -LiteralPath $BackupPath -PathType Leaf)) { return $false }
        foreach ($binding in @($read.Bindings)) {
            Remove-CimInstance -InputObject $binding -ErrorAction Stop
        }
        Remove-CimInstance -InputObject $read.Consumer -ErrorAction Stop
        return $true
    } catch {
        return $false
    }
}
function Restore-WmiBackup([string]$LiteralPath) {
    try {
        $raw = [IO.File]::ReadAllText($LiteralPath)
        $data = $raw | ConvertFrom-Json
        if ($null -eq $data -or -not $data.className) { return $false }
        $props = @{}
        if ($data.properties) {
            foreach ($prop in $data.properties.PSObject.Properties) { $props[$prop.Name] = [string]$prop.Value }
        }
        New-CimInstance -Namespace 'root\subscription' -ClassName ([string]$data.className) -Property $props -ErrorAction Stop | Out-Null
        return $true
    } catch {
        return $false
    }
}
function Get-LiveProcessImage([int]$ProcessId) {
    try {
        if (-not (Get-Command Get-CimInstance -ErrorAction SilentlyContinue)) { return '' }
        $proc = Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId=" + $ProcessId) -ErrorAction Stop
        if ($proc -and $proc.ExecutablePath) { return [string]$proc.ExecutablePath }
    } catch { }
    return ''
}
function Split-ProcessId([string]$Item) {
    if ([string]$Item -notmatch '(?i)\bPID\s+(?<pid>\d{1,10})\b') { return 0 }
    $processId = 0
    if (-not [int]::TryParse([string]$Matches.pid, [ref]$processId)) { return 0 }
    if ($processId -le 4) { return 0 }
    return $processId
}
function Stop-LoggedProcess([int]$ProcessId, [string]$ImagePath, [string]$LogPath) {
    $utc = [DateTime]::UtcNow.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    $line = "process-kill pid=$ProcessId image=$ImagePath utc=$utc"
    Add-LogLine $LogPath $line
    Stop-Process -Id $ProcessId -ErrorAction Stop
}
function Get-PathSddl([string]$LiteralPath) {
    if (-not (Test-WindowsPlatform)) { return '' }
    try { return [string](Get-Acl -LiteralPath $LiteralPath -ErrorAction Stop).Sddl } catch { return '' }
}
function Set-PathSddl([string]$LiteralPath, [string]$Sddl) {
    if (-not (Test-WindowsPlatform)) { return [pscustomobject]@{ Applied = $false; Note = 'not-windows' } }
    try {
        $isDir = [IO.Directory]::Exists($LiteralPath)
        if ($isDir) { $acl = New-Object System.Security.AccessControl.DirectorySecurity }
        else { $acl = New-Object System.Security.AccessControl.FileSecurity }
        $acl.SetSecurityDescriptorSddlForm($Sddl)
        Set-Acl -LiteralPath $LiteralPath -AclObject $acl -ErrorAction Stop
        return [pscustomobject]@{ Applied = $true; Note = '' }
    } catch {
        return [pscustomobject]@{ Applied = $false; Note = (Limit-Text $_.Exception.Message 200) }
    }
}
function Initialize-QuarantineFolder([string]$Root) {
    if (-not (Test-PathShape $Root)) { return $null }
    $full = Resolve-FullPath $Root
    if (-not $full) { return $null }
    if (Test-IsProtectedPath $full) { return $null }
    [void][IO.Directory]::CreateDirectory($full)
    if (Test-IsReparsePoint $full) { return $null }
    $rootAcl = Set-PathSddl $full $script:QuarantineDirectorySddl
    if ((Test-WindowsPlatform) -and -not $rootAcl.Applied) { return $null }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $dest = Join-Path $full $stamp
    $n = 2
    while ([IO.Directory]::Exists($dest) -and $n -lt 50) {
        $dest = Join-Path $full ($stamp + '-' + $n)
        $n++
    }
    if ([IO.Directory]::Exists($dest)) { return $null }
    [void][IO.Directory]::CreateDirectory($dest)
    if (Test-IsReparsePoint $dest) { return $null }
    $dirAcl = Set-PathSddl $dest $script:QuarantineDirectorySddl
    if ((Test-WindowsPlatform) -and -not $dirAcl.Applied) { return $null }
    return $dest
}
function Move-QuarantineBack([string]$From, [string]$To) {
    if ((Test-Path -LiteralPath $From -PathType Leaf) -and -not (Test-Path -LiteralPath $To)) {
        $parent = Split-Path -Path $To -Parent
        if ($parent) { [void][IO.Directory]::CreateDirectory($parent) }
        Move-Item -LiteralPath $From -Destination $To -ErrorAction Stop
    }
}
function Invoke-FileQuarantine($Action, $Context) {
    $source = [string]$Action.Data['fullPath']
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { Set-ActionResult $Action 'failed' 'missing-target'; return }
    if (Test-IsReparsePoint $source) { Set-ActionResult $Action 'failed' 'reparse-point'; return }
    $hash = Get-Sha256Hex $source
    if (-not $hash) { Set-ActionResult $Action 'failed' 'hash-failed'; return }
    if (-not $Context.QuarantineDir) {
        $Context.QuarantineDir = Initialize-QuarantineFolder $Context.QuarantineRoot
    }
    if (-not $Context.QuarantineDir) { Set-ActionResult $Action 'failed' 'quarantine-unavailable'; return }
    $leaf = [IO.Path]::GetFileName($source)
    if ([string]::IsNullOrWhiteSpace($leaf)) { Set-ActionResult $Action 'failed' 'unsafe-path'; return }
    $destLeaf = $leaf + '.quarantined'
    $dest = Join-Path $Context.QuarantineDir $destLeaf
    if (Test-Path -LiteralPath $dest) { $dest = Join-Path $Context.QuarantineDir ($leaf + '.' + $hash.Substring(0, 8) + '.quarantined') }
    $originalAcl = Get-PathSddl $source
    try {
        Move-Item -LiteralPath $source -Destination $dest -ErrorAction Stop
    } catch {
        Set-ActionResult $Action 'failed' (Limit-Text $_.Exception.Message 200)
        return
    }
    $movedHash = Get-Sha256Hex $dest
    if ($movedHash -ne $hash) {
        try { Move-QuarantineBack $dest $source } catch { }
        Set-ActionResult $Action 'failed' 'hash-mismatch'
        return
    }
    $acl = Set-PathSddl $dest $script:QuarantineFileSddl
    if ((Test-WindowsPlatform) -and -not $acl.Applied) {
        try { Move-QuarantineBack $dest $source } catch { }
        Set-ActionResult $Action 'failed' 'acl-lock-failed'
        return
    }
    $Action.Data['sha256'] = $hash
    $Action.Data['originalPath'] = $source
    $Action.Data['originalAcl'] = $originalAcl
    $Action.Data['intendedSddl'] = $script:QuarantineFileSddl
    $Action.Data['aclApplied'] = [bool]$acl.Applied
    $Action.Data['aclNote'] = [string]$acl.Note
    $Action.Data['quarantinePath'] = $dest
    Set-ActionResult $Action 'applied' ''
}
function Get-FindingKind([string]$Category, [string]$Item) {
    if (Test-Category $Category @('BrowserExt')) { return 'BrowserExtension' }
    if (Test-Category $Category @('Autorun')) { return 'DisableRunValue' }
    if (Test-Category $Category @('StartupFolder')) { return 'QuarantineStartup' }
    if (Test-Category $Category @('ScheduledTask')) { return 'DisableScheduledTask' }
    if (Test-Category $Category @('WMI', 'WmiScript')) { return 'RemoveWmi' }
    if (Test-Category $Category @('Process', 'Masquerade', 'JavaProcess', 'NodeProcess')) { return 'Process' }
    if (Test-Category $Category @('RecentFile', 'ScriptFile', 'JavaFile')) { return 'QuarantineFile' }
    if (Test-Category $Category @('DefenderHistory')) { return 'DefenderFile' }
    if (Test-Category $Category @('JavaPersist')) {
        if ($Item -match '^\\') { return 'DisableScheduledTask' }
        if (Test-LooksLikeFilePath $Item) { return 'QuarantineStartup' }
    }
    return 'None'
}
function Add-ManualAction($List, [string]$Severity, [string]$Category, [string]$Item, [string]$Text) {
    $action = New-Action 'ManualReview' $Severity $Category $Item $Item
    $action.Reversible = $false
    $action.Instructions = $Text
    Set-ActionResult $action 'skipped' 'no-automatic-action'
    [void]$List.Add($action)
}
function Add-FileAction($List, $Context, [string]$Type, [string]$Severity, [string]$Category, [string]$Item, [string]$PathValue, [string]$RecordedSignature, [string]$KnownHash) {
    $action = New-Action $Type $Severity $Category $Item $PathValue
    $raw = Resolve-FindingPath $PathValue
    $block = Get-BlockReason $PathValue $Context $RecordedSignature $KnownHash
    if ($block) { Set-ActionResult $action 'skipped' $block; [void]$List.Add($action); return }
    $full = Resolve-FullPath $raw
    if (-not $full) { Set-ActionResult $action 'skipped' 'unsafe-path'; [void]$List.Add($action); return }
    $leaf = $false
    try { $leaf = [bool](Test-Path -LiteralPath $full -PathType Leaf) } catch { $leaf = $false }
    if (-not $leaf) { Set-ActionResult $action 'skipped' 'missing-target'; [void]$List.Add($action); return }
    $key = Normalize-PathKey $full
    if (-not $Context.Seen.Add($key)) { Set-ActionResult $action 'skipped' 'duplicate-target'; [void]$List.Add($action); return }
    if (-not (Test-IsAdministrator)) { Set-ActionResult $action 'skipped' 'administrator-required'; [void]$List.Add($action); return }
    $action.Data['fullPath'] = $full
    $action.Target = $full
    $ready = Finish-Action $action $Context ("Quarantine file " + $full)
    if ($ready.Status -eq 'pending') {
        try { Invoke-FileQuarantine $ready $Context } catch { Set-ActionResult $ready 'failed' (Limit-Text $_.Exception.Message 200) }
    }
    [void]$List.Add($ready)
}
function Add-PayloadQuarantine($List, $Context, $Finding, [string]$Text) {
    foreach ($path in @(Get-PathsFromText $Text)) {
        $resolved = Resolve-FindingPath $path
        if (-not $resolved) { continue }
        $full = Resolve-FullPath $resolved
        if (-not $full) { continue }
        $exists = $false
        try { $exists = [bool](Test-Path -LiteralPath $full -PathType Leaf) } catch { $exists = $false }
        if (-not $exists) { continue }
        Add-FileAction $List $Context 'QuarantineFile' $Finding.Severity $Finding.Category $Finding.Item $path (Get-DetailSignature $Finding.Detail) (Get-DetailHash $Finding.Detail)
    }
}
function Add-FindingActions($Finding, $Context, $List) {
    $severity = [string]$Finding.Severity
    $category = [string]$Finding.Category
    $item = [string]$Finding.Item
    $detail = [string]$Finding.Detail
    if (-not (Test-SeverityEligible $severity $Context.MinRank)) { return }
    $kind = Get-FindingKind $category $item
    if ($kind -eq 'BrowserExtension') {
        $action = New-Action 'BrowserExtension' $severity $category $item $item
        $action.Reversible = $false
        $action.Instructions = $script:BrowserHelpText
        Set-ActionResult $action 'reported' 'browser-report-only'
        [void]$List.Add($action)
        return
    }
    if ($kind -eq 'None') {
        Add-ManualAction $List $severity $category $item $script:ManualReviewText
        return
    }
    if ($kind -eq 'QuarantineFile' -or $kind -eq 'QuarantineStartup') {
        $paths = New-Object System.Collections.Generic.List[string]
        if (Test-LooksLikeFilePath $item) { [void]$paths.Add($item) }
        foreach ($extra in @(Get-PathsFromText $detail)) {
            if (-not $paths.Contains($extra)) { [void]$paths.Add($extra) }
        }
        if ($paths.Count -eq 0) { Add-ManualAction $List $severity $category $item $script:ManualReviewText; return }
        $blocked = ''
        foreach ($path in $paths) {
            $reason = Get-BlockReason $path $Context (Get-DetailSignature $detail) (Get-DetailHash $detail)
            if ($reason -and $reason -ne 'missing-target') { $blocked = $reason; break }
        }
        if ($blocked -and $kind -eq 'QuarantineStartup') {
            $action = New-Action $kind $severity $category $item $item
            Set-ActionResult $action 'skipped' $blocked
            [void]$List.Add($action)
            return
        }
        $primary = $paths[0]
        if ($kind -eq 'QuarantineFile' -and $blocked) {
            $action = New-Action $kind $severity $category $item $primary
            Set-ActionResult $action 'skipped' $blocked
            [void]$List.Add($action)
            return
        }
        Add-FileAction $List $Context $kind $severity $category $item $primary (Get-DetailSignature $detail) (Get-DetailHash $detail)
        if ($kind -eq 'QuarantineStartup') {
            foreach ($extra in @($paths)) {
                if ($extra -eq $primary) { continue }
                $resolved = Resolve-FindingPath $extra
                $full = Resolve-FullPath $resolved
                if (-not $full) { continue }
                $exists = $false
                try { $exists = [bool](Test-Path -LiteralPath $full -PathType Leaf) } catch { $exists = $false }
                if ($exists) { Add-FileAction $List $Context 'QuarantineFile' $severity $category $item $extra (Get-DetailSignature $detail) (Get-DetailHash $detail) }
            }
        }
        return
    }
    if ($kind -eq 'DefenderFile') {
        $added = $false
        foreach ($path in @(Get-PathsFromText ($item + "`n" + $detail))) {
            if (-not (Test-LooksLikeFilePath $path)) { continue }
            $added = $true
            Add-FileAction $List $Context 'QuarantineFile' $severity $category $item $path (Get-DetailSignature $detail) (Get-DetailHash $detail)
        }
        if (-not $added) { Add-ManualAction $List $severity $category $item $script:ManualReviewText }
        return
    }
    if ($kind -eq 'DisableRunValue') {
        $parsed = Split-RunKeyItem $item
        if ($null -eq $parsed) { Add-ManualAction $List $severity $category $item $script:ManualReviewText; return }
        $recorded = Get-DetailSignature $detail
        $knownHash = Get-DetailHash $detail
        $blocked = ''
        if (Test-RecordedSignatureBlocked $recorded $Context.IncludeSigned) { $blocked = 'trusted-signature' }
        $value = $null
        if (-not $blocked) { $value = Read-RunValue $parsed.Key $parsed.Name }
        $payloadText = $detail
        if ($value) { $payloadText = $payloadText + ' ' + $value.Data }
        if (-not $blocked) {
            foreach ($path in @(Get-PathsFromText $payloadText)) {
                $reason = Get-BlockReason $path $Context $recorded $knownHash
                if ($reason) { $blocked = $reason; break }
            }
        }
        $action = New-Action 'DisableRunValue' $severity $category $item ($parsed.Key + '\' + $parsed.Name)
        $action.Data['registryKey'] = $parsed.Key
        $action.Data['registryName'] = $parsed.Name
        if ($blocked) { Set-ActionResult $action 'skipped' $blocked; [void]$List.Add($action); return }
        if ($null -eq $value) { Set-ActionResult $action 'skipped' 'value-not-read'; [void]$List.Add($action); return }
        if ($parsed.NeedsAdmin -and -not (Test-IsAdministrator)) { Set-ActionResult $action 'skipped' 'administrator-required'; [void]$List.Add($action); return }
        $action.Data['valueData'] = Limit-Text $value.Data 32768
        $ready = Finish-Action $action $Context ("Disable Run value " + $parsed.Name)
        if ($ready.Status -eq 'pending') {
            $backup = Join-Path $Context.BackupDir ('run-' + ([guid]::NewGuid().ToString('n')) + '.reg')
            $ok = Disable-RunKeyValue $parsed.Key $parsed.Name $value.Data $backup
            if ($ok) {
                $ready.Data['backupPath'] = $backup
                Set-ActionResult $ready 'applied' ''
            } else {
                Set-ActionResult $ready 'failed' 'run-value-not-disabled'
                if (Test-Path -LiteralPath $backup -PathType Leaf) { $ready.Data['backupPath'] = $backup }
            }
        }
        [void]$List.Add($ready)
        if (-not $blocked) { Add-PayloadQuarantine $List $Context $Finding $payloadText }
        return
    }
    if ($kind -eq 'DisableScheduledTask') {
        $parsed = Split-TaskItem $item
        if ($null -eq $parsed) { Add-ManualAction $List $severity $category $item $script:ManualReviewText; return }
        $recorded = Get-DetailSignature $detail
        $blocked = ''
        if (Test-RecordedSignatureBlocked $recorded $Context.IncludeSigned) { $blocked = 'trusted-signature' }
        if (-not $blocked) {
            foreach ($path in @(Get-PathsFromText $detail)) {
                $reason = Get-BlockReason $path $Context $recorded (Get-DetailHash $detail)
                if ($reason) { $blocked = $reason; break }
            }
        }
        $action = New-Action 'DisableScheduledTask' $severity $category $item ($parsed.TaskPath + $parsed.TaskName)
        $action.Data['taskPath'] = $parsed.TaskPath
        $action.Data['taskName'] = $parsed.TaskName
        if ($blocked) { Set-ActionResult $action 'skipped' $blocked; [void]$List.Add($action); return }
        if (-not (Test-IsAdministrator)) { Set-ActionResult $action 'skipped' 'administrator-required'; [void]$List.Add($action); return }
        $ready = Finish-Action $action $Context ("Disable scheduled task " + $parsed.TaskPath + $parsed.TaskName)
        if ($ready.Status -eq 'pending') {
            $backup = Join-Path $Context.BackupDir ('task-' + ([guid]::NewGuid().ToString('n')) + '.xml')
            $ok = Disable-TaskAfterExport $parsed.TaskPath $parsed.TaskName $backup
            if ($ok) {
                $ready.Data['backupPath'] = $backup
                Set-ActionResult $ready 'applied' ''
            } else {
                Set-ActionResult $ready 'failed' 'task-not-disabled'
                if (Test-Path -LiteralPath $backup -PathType Leaf) { $ready.Data['backupPath'] = $backup }
            }
        }
        [void]$List.Add($ready)
        return
    }
    if ($kind -eq 'RemoveWmi') {
        $parsed = Split-WmiItem $item
        if ($null -eq $parsed) { Add-ManualAction $List $severity $category $item $script:ManualReviewText; return }
        $recorded = Get-DetailSignature $detail
        $blocked = ''
        if (Test-RecordedSignatureBlocked $recorded $Context.IncludeSigned) { $blocked = 'trusted-signature' }
        if (-not $blocked) {
            foreach ($path in @(Get-PathsFromText $detail)) {
                $reason = Get-BlockReason $path $Context $recorded (Get-DetailHash $detail)
                if ($reason) { $blocked = $reason; break }
            }
        }
        $action = New-Action 'RemoveWmi' $severity $category $item ($parsed.ClassName + ':' + $parsed.Name)
        $action.Data['wmiClass'] = $parsed.ClassName
        $action.Data['wmiName'] = $parsed.Name
        if ($blocked) { Set-ActionResult $action 'skipped' $blocked; [void]$List.Add($action); return }
        if (-not (Test-IsAdministrator)) { Set-ActionResult $action 'skipped' 'administrator-required'; [void]$List.Add($action); return }
        $ready = Finish-Action $action $Context ("Remove WMI consumer " + $parsed.Name)
        if ($ready.Status -eq 'pending') {
            $backup = Join-Path $Context.BackupDir ('wmi-' + ([guid]::NewGuid().ToString('n')) + '.json')
            $ok = Remove-WmiAfterExport $parsed.ClassName $parsed.Name $backup
            if ($ok) {
                $ready.Data['backupPath'] = $backup
                Set-ActionResult $ready 'applied' ''
            } else {
                Set-ActionResult $ready 'failed' 'wmi-not-removed'
                if (Test-Path -LiteralPath $backup -PathType Leaf) { $ready.Data['backupPath'] = $backup }
            }
        }
        [void]$List.Add($ready)
        return
    }
    if ($kind -eq 'Process') {
        $processId = Split-ProcessId $item
        $claimed = @(Get-PathsFromText ($detail + ' ' + $item))
        $live = ''
        if ($processId -gt 0 -and $processId -ne $PID) { $live = Get-LiveProcessImage $processId }
        $image = $live
        if (-not $image -and $claimed.Count -gt 0) { $image = Resolve-FindingPath $claimed[0] }
        $fileBlock = ''
        if ($image) { $fileBlock = Get-BlockReason $image $Context (Get-DetailSignature $detail) (Get-DetailHash $detail) }
        $killBlock = $fileBlock
        if ($processId -eq $PID) { $killBlock = 'current-process' }
        elseif ($processId -le 0) { $killBlock = 'process-id-missing' }
        elseif (-not $live) { $killBlock = 'process-image-unconfirmed' }
        elseif ($claimed.Count -gt 0) {
            $matched = $false
            $liveKey = Normalize-PathKey (Resolve-FullPath $live)
            foreach ($claim in $claimed) {
                $claimFull = Resolve-FullPath (Resolve-FindingPath $claim)
                if ($claimFull -and $liveKey -and $liveKey.Equals((Normalize-PathKey $claimFull), [StringComparison]::OrdinalIgnoreCase)) { $matched = $true }
            }
            if (-not $matched) { $killBlock = 'process-image-mismatch' }
        }
        $kill = New-Action 'KillProcess' $severity $category $item $(if ($image) { $image } else { $item })
        $kill.Reversible = $false
        $kill.Data['processId'] = $processId
        $kill.Data['imagePath'] = [string]$image
        if ($killBlock) { Set-ActionResult $kill 'skipped' $killBlock }
        elseif (-not $Context.KillProcess) { Set-ActionResult $kill 'skipped' 'KillProcess flag not set' }
        else {
            $ready = Finish-Action $kill $Context ("Stop process PID " + $processId)
            if ($ready.Status -eq 'pending') {
                try {
                    Stop-LoggedProcess $processId $image $Context.LogPath
                    $ready.Data['logPath'] = $Context.LogPath
                    Set-ActionResult $ready 'applied' ''
                } catch {
                    Set-ActionResult $ready 'failed' (Limit-Text $_.Exception.Message 200)
                }
            }
            $kill = $ready
        }
        [void]$List.Add($kill)
        if ($image -and -not $fileBlock) {
            Add-FileAction $List $Context 'QuarantineFile' $severity $category $item $image (Get-DetailSignature $detail) (Get-DetailHash $detail)
        } elseif ($image -and $fileBlock) {
            $fileAction = New-Action 'QuarantineFile' $severity $category $item $image
            Set-ActionResult $fileAction 'skipped' $fileBlock
            [void]$List.Add($fileAction)
        }
        return
    }
    Add-ManualAction $List $severity $category $item $script:ManualReviewText
}
function ConvertFrom-FindingsJson([string]$Text) {
    $trim = ([string]$Text).Trim()
    if ($trim -eq '' -or $trim -eq '[]' -or $trim -eq 'null') { return @() }
    $parsed = $trim | ConvertFrom-Json
    if ($null -eq $parsed) { return @() }
    if ($parsed -is [System.Array]) { return @($parsed) }
    if ($parsed.PSObject.Properties['Severity']) { return @($parsed) }
    return $null
}
function Get-DataValue($Action, [string]$Name) {
    $data = $Action.Data
    if ($null -eq $data) { return $null }
    if ($data -is [System.Collections.IDictionary]) {
        if ($data.Contains($Name)) { return $data[$Name] }
        return $null
    }
    $prop = $data.PSObject.Properties[$Name]
    if ($prop) { return $prop.Value }
    return $null
}
function Write-ManifestFile([string]$LiteralPath, $Manifest) {
    Write-TextFile $LiteralPath (ConvertTo-Json -InputObject $Manifest -Depth 8)
}
function New-Manifest([string]$Mode, $Context, $Actions) {
    $counts = @{ Planned = 0; Applied = 0; Skipped = 0; Failed = 0; Reported = 0 }
    foreach ($action in @($Actions)) {
        switch ($action.Status) {
            'planned' { $counts.Planned++ }
            'applied' { $counts.Applied++ }
            'skipped' { $counts.Skipped++ }
            'failed' { $counts.Failed++ }
            'reported' { $counts.Reported++ }
        }
    }
    return [pscustomobject]@{
        Version = 1
        CreatedAt = [DateTime]::UtcNow.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
        Mode = $Mode
        ChangesApplied = ($counts.Applied -gt 0)
        Apply = [bool]$Context.Apply
        Force = [bool]$Context.Force
        MinSeverity = [string]$Context.MinSeverity
        KillProcess = [bool]$Context.KillProcess
        IncludeSigned = [bool]$Context.IncludeSigned
        IsAdmin = [bool](Test-IsAdministrator)
        FindingsPath = [string]$Context.FindingsPath
        QuarantineRoot = [string]$Context.QuarantineRoot
        Warning = $script:RemediationWarning
        Counts = [pscustomobject]$counts
        Actions = @($Actions)
    }
}
function Write-RunManifest([string]$LiteralPath, $Manifest, $Context) {
    Write-ManifestFile $LiteralPath $Manifest
    if ($Context.QuarantineDir) {
        Write-ManifestFile (Join-Path $Context.QuarantineDir 'manifest.json') $Manifest
    }
    foreach ($action in @($Manifest.Actions)) { Write-ActionLine $action }
    Write-Host ("Remediation {0}: planned={1} applied={2} skipped={3} failed={4} reported={5}" -f $Manifest.Mode, $Manifest.Counts.Planned, $Manifest.Counts.Applied, $Manifest.Counts.Skipped, $Manifest.Counts.Failed, $Manifest.Counts.Reported)
    Write-Host ("Manifest: " + $LiteralPath)
}
function Write-ActionLine($Action) {
    $suffix = ''
    if ($Action.Reason) { $suffix = ' reason=' + $Action.Reason }
    Write-Host ('[{0}] {1} {2} {3} {4}{5}' -f $Action.Status, $Action.Type, $Action.Severity, $Action.Category, $Action.Target, $suffix)
    if ($Action.Instructions) { Write-Host ('    ' + $Action.Instructions) }
}
function Restore-ManifestActions($Manifest, $Context, $List) {
    $sourceActions = @()
    if ($Manifest -and $Manifest.PSObject.Properties['Actions'] -and $null -ne $Manifest.Actions) { $sourceActions = @($Manifest.Actions) }
    foreach ($source in $sourceActions) {
        if ($null -eq $source) { continue }
        $status = [string]$source.Status
        $type = [string]$source.Type
        $action = New-Action $type $source.Severity $source.Category $source.Item $source.Target
        $action.Data['sourceId'] = [string]$source.Id
        if ($status -ne 'applied') { Set-ActionResult $action 'skipped' 'not-applied'; [void]$List.Add($action); continue }
        if ($type -eq 'KillProcess') { $action.Reversible = $false; Set-ActionResult $action 'skipped' 'not-reversible'; [void]$List.Add($action); continue }
        if ($type -eq 'BrowserExtension' -or $type -eq 'ManualReview') { Set-ActionResult $action 'skipped' 'not-reversible'; [void]$List.Add($action); continue }
        $ready = Finish-Action $action $Context ("Restore " + $type + " " + $source.Target)
        if ($ready.Status -ne 'pending') { [void]$List.Add($ready); continue }
        $ok = $false
        try {
            if ($type -eq 'QuarantineFile' -or $type -eq 'QuarantineStartup') {
                if (-not (Test-IsAdministrator)) { Set-ActionResult $ready 'skipped' 'administrator-required'; [void]$List.Add($ready); continue }
                $from = [string](Get-DataValue $source 'quarantinePath')
                $to = [string](Get-DataValue $source 'originalPath')
                if (-not $from -or -not $to -or -not (Test-PathShape $to)) { Set-ActionResult $ready 'failed' 'restore-path-missing'; [void]$List.Add($ready); continue }
                if (Test-IsProtectedPath $to) { Set-ActionResult $ready 'skipped' 'protected-path'; [void]$List.Add($ready); continue }
                if (-not (Test-Path -LiteralPath $from -PathType Leaf)) { Set-ActionResult $ready 'skipped' 'already-restored'; [void]$List.Add($ready); continue }
                if (Test-Path -LiteralPath $to) { Set-ActionResult $ready 'failed' 'original-exists'; [void]$List.Add($ready); continue }
                Move-QuarantineBack $from $to
                $acl = [string](Get-DataValue $source 'originalAcl')
                if ($acl -and (Test-WindowsPlatform)) { [void](Set-PathSddl $to $acl) }
                $ready.Data['originalPath'] = $to
                $ready.Data['quarantinePath'] = $from
                $ok = -not (Test-Path -LiteralPath $from) -and (Test-Path -LiteralPath $to -PathType Leaf)
            } elseif ($type -eq 'DisableRunValue') {
                $backup = [string](Get-DataValue $source 'backupPath')
                if (-not $backup -or -not (Test-Path -LiteralPath $backup -PathType Leaf)) { Set-ActionResult $ready 'failed' 'backup-missing'; [void]$List.Add($ready); continue }
                $ok = Import-RegExportFile $backup
                $ready.Data['backupPath'] = $backup
            } elseif ($type -eq 'DisableScheduledTask') {
                $ok = Enable-TaskFromBackup ([string](Get-DataValue $source 'taskPath')) ([string](Get-DataValue $source 'taskName')) ([string](Get-DataValue $source 'backupPath'))
                $ready.Data['backupPath'] = [string](Get-DataValue $source 'backupPath')
            } elseif ($type -eq 'RemoveWmi') {
                $backup = [string](Get-DataValue $source 'backupPath')
                if (-not $backup -or -not (Test-Path -LiteralPath $backup -PathType Leaf)) { Set-ActionResult $ready 'failed' 'backup-missing'; [void]$List.Add($ready); continue }
                $ok = Restore-WmiBackup $backup
                $ready.Data['backupPath'] = $backup
            } else {
                Set-ActionResult $ready 'skipped' 'not-reversible'
                [void]$List.Add($ready)
                continue
            }
        } catch {
            Set-ActionResult $ready 'failed' (Limit-Text $_.Exception.Message 200)
            [void]$List.Add($ready)
            continue
        }
        if ($ready.Status -eq 'pending') {
            if ($ok) { Set-ActionResult $ready 'applied' '' } else { Set-ActionResult $ready 'failed' 'restore-failed' }
        }
        [void]$List.Add($ready)
    }
}
function Invoke-RemediationMain {
    param(
        [string]$FindingsPath = '',
        [switch]$Remediate,
        [bool]$Confirm = $true,
        [switch]$Force,
        [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')]
        [string]$MinSeverity = 'High',
        [switch]$KillProcess,
        [switch]$IncludeSigned,
        [string]$AllowListPath = '',
        [string]$QuarantineRoot = '',
        [string]$Restore = '',
        [string]$OutDir = ''
    )
    $ErrorActionPreference = 'Stop'
    [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture
    [Threading.Thread]::CurrentThread.CurrentUICulture = [Globalization.CultureInfo]::InvariantCulture
    $restoreMode = -not [string]::IsNullOrWhiteSpace($Restore)
    $remediateMode = [bool]$Remediate
    if (-not $restoreMode -and -not $remediateMode) {
        Write-Host 'Report only. Pass -Remediate to plan remediation, or -Restore <manifest> to undo a previous run. No changes were made.'
        return $null
    }
    Write-Host $script:RemediationWarning
    if (-not $OutDir) {
        if ($FindingsPath) { $OutDir = Split-Path -Path $FindingsPath -Parent }
        if (-not $OutDir -and $Restore) { $OutDir = Split-Path -Path $Restore -Parent }
        if (-not $OutDir) { $OutDir = Join-Path $script:RemediateRoot 'remediation-results' }
    }
    $OutDir = Test-SafePath $OutDir 'OutDir'
    [void][IO.Directory]::CreateDirectory((Resolve-FullPath $OutDir))
    Assert-NotSymlink $OutDir 'OutDir'
    $safeOut = Resolve-FullPath $OutDir
    if (-not $QuarantineRoot) { $QuarantineRoot = Get-DefaultQuarantineRoot }
    $apply = $Force.IsPresent -or (-not $Confirm)
    $context = [pscustomobject]@{
        Apply = $apply
        Ask = ($apply -and -not $Force.IsPresent)
        Force = [bool]$Force.IsPresent
        MinSeverity = $MinSeverity
        MinRank = (Get-SeverityRank $MinSeverity)
        KillProcess = [bool]$KillProcess
        IncludeSigned = [bool]$IncludeSigned
        FindingsPath = $FindingsPath
        QuarantineRoot = $QuarantineRoot
        QuarantineDir = $null
        AllowList = $null
        Tooling = @(Get-ToolingKeys)
        OutputFiles = (New-Object System.Collections.Generic.List[string])
        Seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        BackupDir = (Join-Path $safeOut 'remediation-backup')
        LogPath = (Join-Path $safeOut $(if ($restoreMode) { 'restore.log' } else { 'remediation.log' }))
    }
    $manifestName = $(if ($restoreMode) { 'restore-manifest.json' } else { 'remediation-manifest.json' })
    $manifestPath = Join-Path $safeOut $manifestName
    if ($restoreMode -and $FindingsPath -eq '' -and (Resolve-FullPath $Restore) -eq (Resolve-FullPath $manifestPath)) {
        $manifestPath = Join-Path $safeOut ('restore-manifest-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.json')
    }
    [void]$context.OutputFiles.Add((Normalize-PathKey $manifestPath))
    [void]$context.OutputFiles.Add((Normalize-PathKey $context.LogPath))
    $loaded = [pscustomobject]@{ Ok = $true; Hashes = @(); Paths = @(); Error = '' }
    $allowPath = $AllowListPath
    if (-not $allowPath) {
        $defaultAllow = Join-Path $script:RemediateRoot 'allowlist.json'
        if (Test-Path -LiteralPath $defaultAllow -PathType Leaf) { $allowPath = $defaultAllow }
    }
    if ($allowPath) {
        $allowPath = Test-SafePath $allowPath 'AllowListPath'
        [void]$context.OutputFiles.Add((Normalize-PathKey (Resolve-FullPath $allowPath)))
    }
    $loaded = Read-AllowList $allowPath
    if (-not $loaded.Ok) {
        $context.AllowList = [pscustomobject]@{ Hashes = @(); Paths = @() }
        $manifest = New-Manifest 'error' $context @()
        $manifest | Add-Member -NotePropertyName Error -NotePropertyValue $loaded.Error -Force
        Write-RunManifest $manifestPath $manifest $context
        Write-Host ("Allowlist refused: " + $loaded.Error + ' No changes were made.')
        return $manifest
    }
    $context.AllowList = $loaded
    [void][IO.Directory]::CreateDirectory($context.BackupDir)
    $actions = New-Object System.Collections.Generic.List[object]
    $mode = $(if ($apply) { 'apply' } else { 'dry-run' })
    if ($restoreMode) {
        $Restore = Test-SafePath $Restore 'Restore'
        if (-not (Test-Path -LiteralPath $Restore -PathType Leaf)) { Stop-UnsafePath "Invalid Restore: manifest file was not found ($Restore)." }
        Assert-NotSymlink $Restore 'Restore'
        $mode = $(if ($apply) { 'restore' } else { 'restore-dry-run' })
        try {
            $prior = [IO.File]::ReadAllText($Restore) | ConvertFrom-Json
        } catch {
            $manifest = New-Manifest 'error' $context @()
            $manifest | Add-Member -NotePropertyName Error -NotePropertyValue 'restore manifest is not valid JSON' -Force
            Write-RunManifest $manifestPath $manifest $context
            return $manifest
        }
        Restore-ManifestActions $prior $context $actions
    } else {
        if (-not $FindingsPath) { Stop-UnsafePath 'Invalid FindingsPath: path cannot be empty.' }
        $FindingsPath = Test-SafePath $FindingsPath 'FindingsPath'
        $context.FindingsPath = $FindingsPath
        if (-not (Test-Path -LiteralPath $FindingsPath -PathType Leaf)) { Stop-UnsafePath "Invalid FindingsPath: file was not found ($FindingsPath)." }
        Assert-NotSymlink $FindingsPath 'FindingsPath'
        [void]$context.OutputFiles.Add((Normalize-PathKey (Resolve-FullPath $FindingsPath)))
        $rawFindings = [IO.File]::ReadAllText($FindingsPath)
        $findings = ConvertFrom-FindingsJson $rawFindings
        if ($null -eq $findings) {
            $manifest = New-Manifest 'error' $context @()
            $manifest | Add-Member -NotePropertyName Error -NotePropertyValue 'findings file must be a JSON array of findings' -Force
            Write-RunManifest $manifestPath $manifest $context
            return $manifest
        }
        foreach ($finding in @($findings)) {
            if ($null -eq $finding) { continue }
            try { Add-FindingActions $finding $context $actions } catch {
                $failed = New-Action 'ManualReview' ([string]$finding.Severity) ([string]$finding.Category) ([string]$finding.Item) ([string]$finding.Item)
                Set-ActionResult $failed 'failed' (Limit-Text $_.Exception.Message 200)
                [void]$actions.Add($failed)
            }
        }
    }
    $index = 1
    foreach ($action in $actions) {
        $action.Id = ('{0:D4}' -f $index)
        $index++
    }
    $manifest = New-Manifest $mode $context @($actions.ToArray())
    Write-RunManifest $manifestPath $manifest $context
    return $manifest
}

$invocationName = [string]$MyInvocation.InvocationName
$invocationLine = [string]$MyInvocation.Line
$isDotSource = ($invocationName -eq '.') -or ($invocationLine -match '^\s*\.\s')
if (-not $isDotSource) {
    Invoke-RemediationMain @PSBoundParameters | Out-Null
}
