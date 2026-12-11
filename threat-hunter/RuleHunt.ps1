# RuleHunt.ps1 - Read-only Sigma and YARA matching for ThreatHunt.
# Default is report-only. This script never quarantines, deletes, or executes a sample.
# YARA runs only when a yara/yara64 binary is available. Otherwise that step is skipped.
# Usage:
#   powershell -ExecutionPolicy Bypass -File RuleHunt.ps1 [-RulesPath <dir>] [-OutDir <dir>] [-PassThru]
param(
    [string]$OutDir = '',
    [string]$RulesPath = '',
    [string]$YaraPath = '',
    [ValidateRange(1, 120)]
    [int]$YaraTimeoutSeconds = 30,
    [object[]]$Observations,
    [switch]$PassThru
)

$ErrorActionPreference = 'SilentlyContinue'
# Turkish locale breaks case-insensitive matching (I/ı). Force invariant culture.
[Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture
[Threading.Thread]::CurrentThread.CurrentUICulture = [Globalization.CultureInfo]::InvariantCulture

$script:RuleHuntRoot = $PSScriptRoot
$script:ProfileKeep = @('Public', 'Default', 'Default User', 'All Users', 'defaultuser0')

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
function Reset-RuleHuntErrorAction {
    $script:ErrorActionPreference = 'SilentlyContinue'
    $ErrorActionPreference = 'SilentlyContinue'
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
function ConvertFrom-YamlScalar([string]$Text) {
    $value = $Text.Trim()
    if ($value.Length -ge 2 -and $value.StartsWith("'") -and $value.EndsWith("'")) {
        return $value.Substring(1, $value.Length - 2).Replace("''", "'")
    }
    if ($value.Length -ge 2 -and $value.StartsWith('"') -and $value.EndsWith('"')) {
        $inner = $value.Substring(1, $value.Length - 2)
        return $inner.Replace('\n', "`n").Replace('\t', "`t").Replace('\"', '"').Replace('\\', '\')
    }
    $comment = $value.IndexOf(' #')
    if ($comment -ge 0) { $value = $value.Substring(0, $comment).Trim() }
    if ($value -eq '' -or $value -eq '~' -or $value -eq 'null') { return $null }
    if ($value -eq 'true') { return $true }
    if ($value -eq 'false') { return $false }
    return $value
}
function ConvertFrom-RuleYaml([string]$Text) {
    if ($null -eq $Text) { return $null }
    $root = [ordered]@{}
    $stack = New-Object System.Collections.ArrayList
    [void]$stack.Add([pscustomobject]@{ Indent = -1; Node = $root; Kind = 'map'; Key = $null; Owner = $null })
    foreach ($raw in ($Text -split '\r?\n')) {
        $line = [string]$raw
        if ($line -match '^\s*$' -or $line -match '^\s*#') { continue }
        if ($line -match "`t") { return $null }
        $indent = 0
        while ($indent -lt $line.Length -and $line[$indent] -eq ' ') { $indent++ }
        $payload = $line.Substring($indent)
        while ($stack.Count -gt 1 -and $indent -le $stack[$stack.Count - 1].Indent) {
            $stack.RemoveAt($stack.Count - 1)
        }
        $parent = $stack[$stack.Count - 1]
        if ($payload.StartsWith('- ')) {
            $itemText = $payload.Substring(2).Trim()
            if ($itemText.IndexOf(':') -ge 0 -and -not ($itemText.StartsWith("'") -or $itemText.StartsWith('"'))) { return $null }
            if ($parent.Kind -eq 'map') {
                if ($parent.Node.Count -ne 0 -or [string]::IsNullOrEmpty([string]$parent.Key)) { return $null }
                $list = New-Object System.Collections.ArrayList
                $parent.Owner[$parent.Key] = $list
                $stack.RemoveAt($stack.Count - 1)
                $parent = [pscustomobject]@{ Indent = $parent.Indent; Node = $list; Kind = 'list'; Key = $parent.Key; Owner = $parent.Owner }
                [void]$stack.Add($parent)
            }
            if ($parent.Kind -ne 'list') { return $null }
            [void]$parent.Node.Add((ConvertFrom-YamlScalar $itemText))
            continue
        }
        $colon = $payload.IndexOf(':')
        if ($colon -lt 1) { return $null }
        if ($parent.Kind -ne 'map') { return $null }
        $key = $payload.Substring(0, $colon).Trim()
        if ([string]::IsNullOrWhiteSpace($key) -or $parent.Node.Contains($key)) { return $null }
        $rest = $payload.Substring($colon + 1).Trim()
        if ($rest -eq '' -or $rest -eq '|' -or $rest -eq '>') {
            $child = [ordered]@{}
            $parent.Node[$key] = $child
            [void]$stack.Add([pscustomobject]@{ Indent = $indent; Node = $child; Kind = 'map'; Key = $key; Owner = $parent.Node })
        } else {
            $parent.Node[$key] = ConvertFrom-YamlScalar $rest
        }
    }
    return $root
}
function Get-DictValue($Map, [string]$Name) {
    if ($Map -isnot [System.Collections.IDictionary]) { return $null }
    foreach ($key in @($Map.Keys)) {
        if ([string]::Equals([string]$key, $Name, [StringComparison]::OrdinalIgnoreCase)) { return $Map[$key] }
    }
    return $null
}
function Get-SigmaMitre($Document) {
    $direct = [string](Get-DictValue $Document 'mitre')
    if ($direct -match '(?i)^T\d{4}(\.\d{3})?$') { return $direct.ToUpperInvariant() }
    $tags = Get-DictValue $Document 'tags'
    foreach ($tag in @($tags)) {
        $text = [string]$tag
        if ($text -match '(?i)^attack\.(t\d{4}(?:\.\d{3})?)$') { return $Matches[1].ToUpperInvariant() }
    }
    return 'T1059'
}
function ConvertTo-HuntSeverity([string]$Level) {
    switch ($Level.ToLowerInvariant()) {
        'critical' { return 'Critical' }
        'high' { return 'High' }
        'medium' { return 'Medium' }
        'low' { return 'Low' }
        'informational' { return 'Info' }
        'info' { return 'Info' }
        default { return 'Medium' }
    }
}
function New-SigmaRule($Document) {
    if ($Document -isnot [System.Collections.IDictionary]) { return $null }
    $title = [string](Get-DictValue $Document 'title')
    $detection = Get-DictValue $Document 'detection'
    if ([string]::IsNullOrWhiteSpace($title)) { return $null }
    if ($detection -isnot [System.Collections.IDictionary]) { return $null }
    $condition = [string](Get-DictValue $detection 'condition')
    if ([string]::IsNullOrWhiteSpace($condition)) { return $null }
    $selections = @{}
    foreach ($key in @($detection.Keys)) {
        $name = [string]$key
        if ([string]::Equals($name, 'condition', [StringComparison]::OrdinalIgnoreCase)) { continue }
        if ([string]::Equals($name, 'timeframe', [StringComparison]::OrdinalIgnoreCase)) { continue }
        $selections[$name] = $detection[$key]
    }
    if ($selections.Count -eq 0) { return $null }
    $level = [string](Get-DictValue $Document 'level')
    if ([string]::IsNullOrWhiteSpace($level)) { $level = 'medium' }
    $category = ''
    $logsource = Get-DictValue $Document 'logsource'
    if ($logsource -is [System.Collections.IDictionary]) { $category = [string](Get-DictValue $logsource 'category') }
    return [pscustomobject]@{
        Title = $title
        Id = [string](Get-DictValue $Document 'id')
        Level = $level
        Description = [string](Get-DictValue $Document 'description')
        Mitre = Get-SigmaMitre $Document
        Category = $category
        Selections = $selections
        Condition = $condition
    }
}
function Get-ObservationValue($Event, [string]$Name) {
    if ($null -eq $Event) { return $null }
    if ($Event -is [System.Collections.IDictionary]) {
        foreach ($key in @($Event.Keys)) {
            if ([string]::Equals([string]$key, $Name, [StringComparison]::OrdinalIgnoreCase)) { return $Event[$key] }
        }
        return $null
    }
    foreach ($prop in $Event.PSObject.Properties) {
        if ([string]::Equals($prop.Name, $Name, [StringComparison]::OrdinalIgnoreCase)) { return $prop.Value }
    }
    return $null
}
function Test-SigmaModifier([string]$Actual, [string]$Modifier, [string]$Expected) {
    if ([string]::IsNullOrEmpty($Expected)) { return $false }
    $kind = $Modifier.ToLowerInvariant()
    if ($kind -eq 'contains') { return $Actual.IndexOf($Expected, [StringComparison]::OrdinalIgnoreCase) -ge 0 }
    if ($kind -eq 'startswith') { return $Actual.StartsWith($Expected, [StringComparison]::OrdinalIgnoreCase) }
    if ($kind -eq 'endswith') { return $Actual.EndsWith($Expected, [StringComparison]::OrdinalIgnoreCase) }
    if ($kind -eq 're') {
        if ($Expected.Length -gt 200) { return $false }
        try { return [regex]::IsMatch($Actual, $Expected, [Text.RegularExpressions.RegexOptions]::IgnoreCase) }
        catch { return $false }
    }
    return [string]::Equals($Actual, $Expected, [StringComparison]::OrdinalIgnoreCase)
}
function Test-SigmaField([string]$FieldExpr, $Expected, $Event) {
    $pipe = $FieldExpr.IndexOf('|')
    $name = $FieldExpr
    $modifier = 'eq'
    if ($pipe -gt 0) {
        $name = $FieldExpr.Substring(0, $pipe)
        $modifier = $FieldExpr.Substring($pipe + 1)
    }
    $actual = Get-ObservationValue $Event $name
    if ($null -eq $actual) { return $false }
    $values = @()
    if ($Expected -is [string] -or $Expected -is [bool]) {
        $values = @($Expected)
    } elseif ($Expected -is [System.Collections.IEnumerable]) {
        $values = @($Expected)
    } else {
        $values = @($Expected)
    }
    foreach ($candidate in $values) {
        if ($null -eq $candidate) { continue }
        if (Test-SigmaModifier ([string]$actual) $modifier ([string]$candidate)) { return $true }
    }
    return $false
}
function Test-SigmaSelection($Selection, $Event) {
    if ($Selection -isnot [System.Collections.IDictionary]) { return $false }
    $keys = @($Selection.Keys)
    if ($keys.Count -eq 0) { return $false }
    foreach ($key in $keys) {
        if (-not (Test-SigmaField ([string]$key) $Selection[$key] $Event)) { return $false }
    }
    return $true
}
function Get-SigmaTokens([string]$Condition) {
    $tokens = New-Object System.Collections.ArrayList
    $index = 0
    while ($index -lt $Condition.Length) {
        $ch = $Condition[$index]
        if ([char]::IsWhiteSpace($ch)) { $index++; continue }
        if ($ch -eq '(' -or $ch -eq ')') {
            [void]$tokens.Add([string]$ch)
            $index++
            continue
        }
        $start = $index
        while ($index -lt $Condition.Length) {
            $next = $Condition[$index]
            if ([char]::IsWhiteSpace($next) -or $next -eq '(' -or $next -eq ')') { break }
            $index++
        }
        if ($index -gt $start) { [void]$tokens.Add($Condition.Substring($start, $index - $start)) }
    }
    return $tokens
}
function Peek-SigmaToken($Parser) {
    if ($Parser.Pos -ge $Parser.Tokens.Count) { return $null }
    return [string]$Parser.Tokens[$Parser.Pos]
}
function Read-SigmaToken($Parser) {
    $token = Peek-SigmaToken $Parser
    if ($null -ne $token) { $Parser.Pos = $Parser.Pos + 1 }
    return $token
}
function Test-SigmaKeyword([string]$Token, [string]$Word) {
    return [string]::Equals($Token, $Word, [StringComparison]::OrdinalIgnoreCase)
}
function Eval-SigmaQuantifier($Parser, $Results) {
    $kind = Read-SigmaToken $Parser
    $ofWord = Read-SigmaToken $Parser
    $pattern = Read-SigmaToken $Parser
    if (-not (Test-SigmaKeyword $ofWord 'of') -or [string]::IsNullOrWhiteSpace($pattern)) { return $null }
    if ($pattern -ne 'them' -and $pattern -notmatch '^[A-Za-z_][A-Za-z0-9_*]*$') { return $null }
    $chosen = New-Object System.Collections.ArrayList
    foreach ($name in @($Results.Keys)) {
        $include = $false
        if ($pattern -eq 'them' -or $pattern -eq '*') { $include = $true }
        else {
            $regex = '^' + ($pattern.Replace('*', '.*')) + '$'
            $include = [regex]::IsMatch([string]$name, $regex)
        }
        if ($include) { [void]$chosen.Add([string]$name) }
    }
    if ($chosen.Count -eq 0) { return $false }
    $hits = 0
    foreach ($name in $chosen) { if ($Results[$name]) { $hits++ } }
    if (Test-SigmaKeyword $kind 'all') { return ($hits -eq $chosen.Count) }
    if ($kind -eq '1' -or (Test-SigmaKeyword $kind 'any')) { return ($hits -ge 1) }
    return $null
}
function Eval-SigmaPrimary($Parser, $Results) {
    $token = Peek-SigmaToken $Parser
    if ($null -eq $token) { return $null }
    if ($token -eq '(') {
        [void](Read-SigmaToken $Parser)
        $inner = Eval-SigmaOr $Parser $Results
        if ($null -eq $inner) { return $null }
        if ((Read-SigmaToken $Parser) -ne ')') { return $null }
        return [bool]$inner
    }
    if ((Test-SigmaKeyword $token 'all') -or (Test-SigmaKeyword $token 'any') -or $token -eq '1') {
        return Eval-SigmaQuantifier $Parser $Results
    }
    [void](Read-SigmaToken $Parser)
    if ((Test-SigmaKeyword $token 'and') -or (Test-SigmaKeyword $token 'or') -or (Test-SigmaKeyword $token 'of') -or (Test-SigmaKeyword $token 'not')) { return $null }
    $known = $false
    $matched = $false
    foreach ($name in @($Results.Keys)) {
        if ([string]::Equals([string]$name, $token, [StringComparison]::Ordinal)) {
            $known = $true
            $matched = [bool]$Results[$name]
            break
        }
    }
    if (-not $known) { return $null }
    return $matched
}
function Eval-SigmaNot($Parser, $Results) {
    if (Test-SigmaKeyword (Peek-SigmaToken $Parser) 'not') {
        [void](Read-SigmaToken $Parser)
        $value = Eval-SigmaNot $Parser $Results
        if ($null -eq $value) { return $null }
        return -not [bool]$value
    }
    return Eval-SigmaPrimary $Parser $Results
}
function Eval-SigmaAnd($Parser, $Results) {
    $left = Eval-SigmaNot $Parser $Results
    if ($null -eq $left) { return $null }
    while (Test-SigmaKeyword (Peek-SigmaToken $Parser) 'and') {
        [void](Read-SigmaToken $Parser)
        $right = Eval-SigmaNot $Parser $Results
        if ($null -eq $right) { return $null }
        $left = ([bool]$left -and [bool]$right)
    }
    return [bool]$left
}
function Eval-SigmaOr($Parser, $Results) {
    $left = Eval-SigmaAnd $Parser $Results
    if ($null -eq $left) { return $null }
    while (Test-SigmaKeyword (Peek-SigmaToken $Parser) 'or') {
        [void](Read-SigmaToken $Parser)
        $right = Eval-SigmaAnd $Parser $Results
        if ($null -eq $right) { return $null }
        $left = ([bool]$left -or [bool]$right)
    }
    return [bool]$left
}
function Test-SigmaCondition([string]$Condition, $Results) {
    $parser = [pscustomobject]@{ Tokens = @(Get-SigmaTokens $Condition); Pos = 0 }
    $value = Eval-SigmaOr $parser $Results
    if ($null -eq $value) { return [pscustomobject]@{ Valid = $false; Match = $false } }
    if ($null -ne (Peek-SigmaToken $parser)) { return [pscustomobject]@{ Valid = $false; Match = $false } }
    return [pscustomobject]@{ Valid = $true; Match = [bool]$value }
}
function Test-SigmaLogSource($Rule, $Event) {
    $category = [string]$Rule.Category
    $kind = [string](Get-ObservationValue $Event 'EventType')
    if ([string]::IsNullOrWhiteSpace($category) -or [string]::IsNullOrWhiteSpace($kind)) { return $true }
    if ($category -eq 'process_creation') { return $kind -eq 'process' }
    return $true
}
function Test-SigmaRuleMatch($Rule, $Event) {
    if ($null -eq $Rule -or $null -eq $Event) { return [pscustomobject]@{ Valid = $false; Match = $false } }
    if (-not (Test-SigmaLogSource $Rule $Event)) { return [pscustomobject]@{ Valid = $true; Match = $false } }
    $results = @{}
    foreach ($name in @($Rule.Selections.Keys)) {
        $results[$name] = Test-SigmaSelection $Rule.Selections[$name] $Event
    }
    return Test-SigmaCondition $Rule.Condition $results
}
function Resolve-YaraCommand {
    foreach ($name in @('yara64.exe', 'yara64', 'yara.exe', 'yara')) {
        $cmd = Get-Command -Name $name -CommandType Application -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source -and (Test-Path -LiteralPath $cmd.Source -PathType Leaf)) { return [string]$cmd.Source }
    }
    return $null
}
function Find-YaraBinary([string]$Preferred) {
    if (-not [string]::IsNullOrWhiteSpace($Preferred)) {
        $safe = Test-SafePath $Preferred 'YaraPath'
        if (Test-Path -LiteralPath $safe -PathType Leaf) { return $safe }
        return $null
    }
    return Resolve-YaraCommand
}
function Format-ProcessArgument([string]$Value) {
    if ($Value -match '[\x00-\x1f"]') { Stop-UnsafePath 'Invalid process argument.' }
    if ($Value -notmatch '\s') { return $Value }
    return '"' + $Value + '"'
}
function ConvertFrom-YaraOutput([string]$Text) {
    $rows = New-Object System.Collections.ArrayList
    foreach ($raw in ([string]$Text -split '\r?\n')) {
        $line = $raw.Trim()
        if ($line -eq '' -or $line.StartsWith('0x')) { continue }
        $space = $line.IndexOf(' ')
        if ($space -lt 1) { continue }
        $rule = $line.Substring(0, $space).Trim()
        $path = $line.Substring($space + 1).Trim()
        if ($rule -match '^[A-Za-z0-9_:.$-]+$' -and -not [string]::IsNullOrWhiteSpace($path)) {
            [void]$rows.Add([pscustomobject]@{ Rule = $rule; Path = $path })
        }
    }
    return @($rows.ToArray())
}
function Get-YaraRuleMeta([string]$RuleText, [string]$RuleName) {
    $severity = 'high'
    $mitre = 'T1059'
    $leaf = $RuleName
    $colon = $leaf.LastIndexOf(':')
    if ($colon -ge 0) { $leaf = $leaf.Substring($colon + 1) }
    $pattern = '(?s)rule\s+' + [regex]::Escape($leaf) + '\s*\{(.*?)\}'
    $match = [regex]::Match([string]$RuleText, $pattern)
    if ($match.Success) {
        $body = $match.Groups[1].Value
        $sev = [regex]::Match($body, '(?i)severity\s*=\s*"([^"]+)"')
        if ($sev.Success) { $severity = $sev.Groups[1].Value }
        $tag = [regex]::Match($body, '(?i)mitre\s*=\s*"(T\d{4}(?:\.\d{3})?)"')
        if ($tag.Success) { $mitre = $tag.Groups[1].Value.ToUpperInvariant() }
    }
    return [pscustomobject]@{ Severity = (ConvertTo-HuntSeverity $severity); Mitre = $mitre }
}
function Invoke-YaraBinary([string]$Binary, [string]$RulesFile, [string]$Target, [int]$TimeoutSeconds) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Binary
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $psi.Arguments = (Format-ProcessArgument '-w') + ' ' + (Format-ProcessArgument '-r') + ' ' + (Format-ProcessArgument $RulesFile) + ' ' + (Format-ProcessArgument $Target)
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $timeoutMs = [Math]::Max(1, $TimeoutSeconds) * 1000
    if (-not $proc.WaitForExit($timeoutMs)) {
        try { $proc.Kill($true) } catch { try { $proc.Kill() } catch { } }
        try { [void]$stdoutTask.Wait(1000) } catch { }
        return [pscustomobject]@{ TimedOut = $true; ExitCode = $null; StdOut = '' }
    }
    try { $proc.WaitForExit() } catch { }
    $stdout = ''
    try { $stdout = [string]$stdoutTask.Result } catch { $stdout = '' }
    try { [void]$stderrTask.Result } catch { }
    return [pscustomobject]@{ TimedOut = $false; ExitCode = $proc.ExitCode; StdOut = $stdout }
}
function Test-YaraTargetAllowed([string]$PathValue) {
    try { $full = [IO.Path]::GetFullPath($PathValue) } catch { return $false }
    $trimmed = $full.TrimEnd('\', '/')
    if ($trimmed -eq '' -or $trimmed -eq '/' -or $trimmed -match '^[A-Za-z]:$') { return $false }
    if ($trimmed -match '(?i)^[A-Za-z]:\\Windows($|\\)') { return $false }
    if ($trimmed -eq '/tmp' -or $trimmed -eq '/var/tmp' -or $trimmed -eq '/private/tmp') { return $false }
    return $true
}
function Get-YaraTargets {
    $seen = @{}
    $targets = New-Object System.Collections.ArrayList
    $candidates = New-Object System.Collections.ArrayList
    foreach ($name in @('TEMP', 'TMP')) {
        $value = [Environment]::GetEnvironmentVariable($name)
        if ($value -and ($value -match '(?i)Temp|AppData|Users')) { [void]$candidates.Add($value) }
    }
    if ($env:USERPROFILE) {
        [void]$candidates.Add((Join-Path $env:USERPROFILE 'Downloads'))
        [void]$candidates.Add((Join-Path $env:USERPROFILE 'Desktop'))
        [void]$candidates.Add((Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'))
    }
    foreach ($candidate in $candidates) {
        if ($targets.Count -ge 4) { break }
        if (-not (Test-YaraTargetAllowed $candidate)) { continue }
        if (-not (Test-Path -LiteralPath $candidate -PathType Container)) { continue }
        try {
            $attrs = [IO.File]::GetAttributes($candidate)
            if (($attrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
        } catch { continue }
        $key = $candidate.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        [void]$targets.Add($candidate)
    }
    return @($targets.ToArray())
}
function Get-LiveObservations {
    $list = New-Object System.Collections.ArrayList
    if (-not (Get-Command Get-CimInstance -ErrorAction SilentlyContinue)) { return @($list.ToArray()) }
    try {
        foreach ($proc in @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)) {
            [void]$list.Add([pscustomobject]@{
                EventType = 'process'
                Image = [string]$proc.ExecutablePath
                CommandLine = [string]$proc.CommandLine
                ProcessId = [string]$proc.ProcessId
                ParentProcessId = [string]$proc.ParentProcessId
                Name = [string]$proc.Name
            })
        }
    } catch { }
    try {
        foreach ($svc in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
            [void]$list.Add([pscustomobject]@{
                EventType = 'service'
                Image = [string]$svc.PathName
                CommandLine = [string]$svc.PathName
                Name = [string]$svc.Name
                StartMode = [string]$svc.StartMode
            })
        }
    } catch { }
    return @($list.ToArray())
}
function Get-RuleFiles([string]$Root) {
    $sigma = New-Object System.Collections.ArrayList
    $yara = New-Object System.Collections.ArrayList
    $files = @(Get-ChildItem -LiteralPath $Root -Recurse -File -ErrorAction SilentlyContinue | Sort-Object FullName)
    foreach ($file in $files) {
        if (($sigma.Count + $yara.Count) -ge 200) { break }
        try {
            if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
        } catch { continue }
        $ext = $file.Extension.ToLowerInvariant()
        if ($ext -eq '.yml' -or $ext -eq '.yaml') { [void]$sigma.Add($file.FullName) }
        elseif ($ext -eq '.yar' -or $ext -eq '.yara') { [void]$yara.Add($file.FullName) }
    }
    return [pscustomobject]@{ Sigma = @($sigma.ToArray()); Yara = @($yara.ToArray()) }
}
function Write-RuleOutputs([string]$Directory, $Findings, $Summary) {
    $safeDir = Test-SafePath $Directory 'OutDir'
    if (-not (Test-Path -LiteralPath $safeDir -PathType Container)) {
        New-Item -ItemType Directory -Force -Path $safeDir | Out-Null
    }
    Assert-NotSymlink $safeDir 'OutDir'
    $rows = @($Findings)
    $json = ConvertTo-Json -InputObject $rows -Depth 4
    if ([string]::IsNullOrWhiteSpace($json) -or $json -eq 'null') { $json = '[]' }
    if ($json.TrimStart().StartsWith('{')) { $json = '[' + $json + ']' }
    [IO.File]::WriteAllText((Get-SafeOutputPath $safeDir 'findings.json' 'FindingsJson'), $json)
    $lines = New-Object System.Collections.ArrayList
    foreach ($row in $rows) {
        [void]$lines.Add(('{0} {1} {2} {3}' -f $row.Severity, $row.Category, $row.Item, $row.Detail))
    }
    [IO.File]::WriteAllText((Get-SafeOutputPath $safeDir 'findings.txt' 'FindingsTxt'), ($lines -join "`n"))
    $summaryJson = ConvertTo-Json -InputObject $Summary -Depth 4
    [IO.File]::WriteAllText((Get-SafeOutputPath $safeDir 'summary.json' 'SummaryJson'), $summaryJson)
}
function Invoke-RuleHuntMain {
    param(
        [string]$OutDir = '',
        [string]$RulesPath = '',
        [string]$YaraPath = '',
        [ValidateRange(1, 120)]
        [int]$YaraTimeoutSeconds = 30,
        [object[]]$Observations
    )
    $findings = New-Object System.Collections.ArrayList
    if ([string]::IsNullOrWhiteSpace($OutDir)) { $OutDir = Join-Path $script:RuleHuntRoot 'scan-results' }
    $OutDir = Test-SafePath $OutDir 'OutDir'
    if ([string]::IsNullOrWhiteSpace($RulesPath)) { $RulesPath = Join-Path $script:RuleHuntRoot 'rules' }
    $rulesSafe = $null
    try {
        $rulesSafe = Test-SafePath $RulesPath 'RulesPath'
    } catch {
        Reset-RuleHuntErrorAction
        [void]$findings.Add((New-HuntFinding 'Info' 'RuleHunt' 'RulesPath' 'Rules path was rejected. No rules were loaded and nothing was changed.' 'T1082'))
        $summary = [pscustomobject]@{ GeneratedAt = [DateTime]::UtcNow.ToString('o', [Globalization.CultureInfo]::InvariantCulture); SigmaRules = 0; YaraRules = 0; YaraStatus = 'skipped'; FindingCount = 1; ReadOnly = $true }
        Write-RuleOutputs $OutDir $findings $summary
        return @($findings.ToArray())
    }
    $sigmaRules = New-Object System.Collections.ArrayList
    $yaraFiles = @()
    $loadedSigma = 0
    if (-not (Test-Path -LiteralPath $rulesSafe)) {
        [void]$findings.Add((New-HuntFinding 'Info' 'RuleHunt' 'RulesPath' 'Rules folder was not found. No Sigma or YARA rules were applied. Nothing was changed.' 'T1082'))
    } else {
        $paths = @()
        if (Test-Path -LiteralPath $rulesSafe -PathType Leaf) { $paths = @($rulesSafe) }
        else {
            $grouped = Get-RuleFiles $rulesSafe
            $paths = @($grouped.Sigma)
            $yaraFiles = @($grouped.Yara)
        }
        foreach ($path in $paths) {
            $leaf = [IO.Path]::GetFileName($path)
            $parsed = $null
            try { $parsed = ConvertFrom-RuleYaml ([IO.File]::ReadAllText($path)) } catch { $parsed = $null }
            $rule = New-SigmaRule $parsed
            if ($null -eq $rule) {
                [void]$findings.Add((New-HuntFinding 'Info' 'RuleHunt' $leaf 'Sigma rule file was skipped because it could not be parsed. Nothing was changed.' 'T1082'))
                continue
            }
            $rule | Add-Member -NotePropertyName Source -NotePropertyValue $leaf -Force
            [void]$sigmaRules.Add($rule)
            $loadedSigma++
        }
    }
    $events = @()
    if ($PSBoundParameters.ContainsKey('Observations')) { $events = @($Observations | Where-Object { $null -ne $_ }) }
    else { $events = @(Get-LiveObservations) }
    if ($events.Count -eq 0) {
        [void]$findings.Add((New-HuntFinding 'Info' 'RuleHunt' 'telemetry' 'No process or service telemetry was supplied. Sigma rules were loaded but not matched against live data.' 'T1082'))
    }
    foreach ($rule in $sigmaRules) {
        $hits = 0
        foreach ($event in $events) {
            if ($hits -ge 20) { break }
            $decision = Test-SigmaRuleMatch $rule $event
            if (-not $decision.Valid) {
                [void]$findings.Add((New-HuntFinding 'Info' 'RuleHunt' $rule.Title 'Sigma condition was not applied because it uses unsupported syntax. Nothing was changed.' $rule.Mitre))
                break
            }
            if (-not $decision.Match) { continue }
            $image = [string](Get-ObservationValue $event 'Image')
            if ([string]::IsNullOrWhiteSpace($image)) { $image = $rule.Title }
            $command = [string](Get-ObservationValue $event 'CommandLine')
            $detail = 'rule=' + $rule.Title + ' id=' + $rule.Id + ' command=' + $command
            [void]$findings.Add((New-HuntFinding (ConvertTo-HuntSeverity $rule.Level) 'Sigma' $image $detail $rule.Mitre))
            $hits++
        }
    }
    $yaraStatus = 'skipped'
    $binary = $null
    try { $binary = Find-YaraBinary $YaraPath } catch { Reset-RuleHuntErrorAction; $binary = $null }
    if (-not $binary) {
        $note = 'YARA step skipped: no yara or yara64 binary was found on PATH. Sigma rules were still applied. Nothing was changed.'
        if (-not [string]::IsNullOrWhiteSpace($YaraPath)) {
            $note = 'YARA step skipped: the yara binary path was not usable. Sigma rules were still applied. Nothing was changed.'
        }
        [void]$findings.Add((New-HuntFinding 'Info' 'RuleHunt' 'YARA' $note 'T1082'))
    } elseif ($yaraFiles.Count -eq 0) {
        [void]$findings.Add((New-HuntFinding 'Info' 'RuleHunt' 'YARA' 'YARA step skipped: no .yar or .yara rules were found. Nothing was changed.' 'T1082'))
    } else {
        $targets = @(Get-YaraTargets)
        if ($targets.Count -eq 0) {
            [void]$findings.Add((New-HuntFinding 'Info' 'RuleHunt' 'YARA' 'YARA binary is available but no allowed scan directory was found. Nothing was changed.' 'T1082'))
        } else {
            $yaraStatus = 'ran'
            foreach ($ruleFile in $yaraFiles) {
                $ruleText = ''
                try { $ruleText = [IO.File]::ReadAllText($ruleFile) } catch { $ruleText = '' }
                foreach ($target in $targets) {
                    $run = $null
                    try { $run = Invoke-YaraBinary $binary $ruleFile $target $YaraTimeoutSeconds } catch { Reset-RuleHuntErrorAction; $run = $null }
                    if ($null -eq $run) {
                        [void]$findings.Add((New-HuntFinding 'Info' 'RuleHunt' 'YARA' 'YARA step skipped a directory because the scanner could not be started. Nothing was changed.' 'T1082'))
                        continue
                    }
                    if ($run.TimedOut) {
                        [void]$findings.Add((New-HuntFinding 'Info' 'RuleHunt' 'YARA' 'YARA scan timed out and was stopped. Partial matches from that directory were kept. Nothing was changed.' 'T1082'))
                        continue
                    }
                    $parsedHits = @(ConvertFrom-YaraOutput $run.StdOut)
                    if ($parsedHits.Count -eq 0 -and $null -ne $run.ExitCode -and [int]$run.ExitCode -ne 0) {
                        [void]$findings.Add((New-HuntFinding 'Info' 'RuleHunt' ([IO.Path]::GetFileName($ruleFile)) 'YARA exited without a match report. That rule file was skipped. Nothing was changed.' 'T1082'))
                        continue
                    }
                    $kept = 0
                    foreach ($hit in $parsedHits) {
                        if ($kept -ge 20) { break }
                        $meta = Get-YaraRuleMeta $ruleText $hit.Rule
                        $detail = 'rule=' + $hit.Rule + ' file=' + [IO.Path]::GetFileName($ruleFile)
                        [void]$findings.Add((New-HuntFinding $meta.Severity 'Yara' $hit.Path $detail $meta.Mitre))
                        $kept++
                    }
                }
            }
        }
    }
    $summary = [pscustomobject]@{
        GeneratedAt = [DateTime]::UtcNow.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
        SigmaRules = $loadedSigma
        YaraRules = @($yaraFiles).Count
        YaraStatus = $yaraStatus
        FindingCount = $findings.Count
        ReadOnly = $true
    }
    Write-RuleOutputs $OutDir $findings $summary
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
    $ruleResult = @(Invoke-RuleHuntMain @bound)
    if ($PassThru) { ,$ruleResult }
}
