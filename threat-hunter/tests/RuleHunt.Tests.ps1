BeforeAll {
    $script:RuleHuntScript = (Resolve-Path (Join-Path $PSScriptRoot '..\RuleHunt.ps1')).Path
    $script:SampleRules = (Resolve-Path (Join-Path $PSScriptRoot '..\rules')).Path
    $script:ThreatHuntScript = (Resolve-Path (Join-Path $PSScriptRoot '..\ThreatHunt.ps1')).Path
    . $script:RuleHuntScript
}

Describe 'Sigma rule engine' {
    It 'loads the shipped encoded-powershell rule and matches only the encoded command' {
        $path = Join-Path $script:SampleRules 'sigma\powershell-encoded.yml'
        $rule = New-SigmaRule (ConvertFrom-RuleYaml ([IO.File]::ReadAllText($path)))
        $rule.Title | Should -Be 'Encoded PowerShell command line'
        $rule.Mitre | Should -Be 'T1059.001'
        $hit = Test-SigmaRuleMatch $rule ([pscustomobject]@{ CommandLine = 'powershell.exe -encodedcommand SQBuAHYA' })
        $hit.Valid | Should -BeTrue
        $hit.Match | Should -BeTrue
        $miss = Test-SigmaRuleMatch $rule ([pscustomobject]@{ CommandLine = 'notepad.exe readme.txt' })
        $miss.Match | Should -BeFalse
    }

    It 'requires both selections in the shipped certutil rule' {
        $path = Join-Path $script:SampleRules 'sigma\lolbin-download.yml'
        $rule = New-SigmaRule (ConvertFrom-RuleYaml ([IO.File]::ReadAllText($path)))
        $bad = Test-SigmaRuleMatch $rule ([pscustomobject]@{ CommandLine = 'certutil.exe -hashfile a.txt SHA256' })
        $bad.Match | Should -BeFalse
        $good = Test-SigmaRuleMatch $rule ([pscustomobject]@{ CommandLine = 'certutil.exe -urlcache -split -f http://example.invalid/a.bin C:\Users\Public\a.bin' })
        $good.Valid | Should -BeTrue
        $good.Match | Should -BeTrue
    }

    It 'applies not, or, and 1 of conditions' {
        $yaml = @"
title: Quantified sample
id: 11111111-2222-3333-4444-555555555555
level: medium
mitre: T1059
detection:
  selection_enc:
    CommandLine|contains: '-encodedcommand'
  selection_lol:
    CommandLine|contains: certutil
  filter:
    CommandLine|contains: '-hashfile'
  condition: (selection_enc or selection_lol) and not filter
"@
        $rule = New-SigmaRule (ConvertFrom-RuleYaml $yaml)
        (Test-SigmaRuleMatch $rule ([pscustomobject]@{ CommandLine = 'powershell.exe -encodedcommand AA==' })).Match | Should -BeTrue
        (Test-SigmaRuleMatch $rule ([pscustomobject]@{ CommandLine = 'certutil.exe -hashfile a.txt' })).Match | Should -BeFalse
        $oneOf = @"
title: One of sample
id: 22222222-3333-4444-5555-666666666666
level: low
detection:
  selection_enc:
    CommandLine|contains: '-encodedcommand'
  selection_lol:
    CommandLine|contains: certutil
  condition: 1 of selection*
"@
        $wide = New-SigmaRule (ConvertFrom-RuleYaml $oneOf)
        (Test-SigmaRuleMatch $wide ([pscustomobject]@{ CommandLine = 'certutil.exe -hashfile a.txt' })).Match | Should -BeTrue
        (Test-SigmaRuleMatch $wide ([pscustomobject]@{ CommandLine = 'notepad.exe' })).Match | Should -BeFalse
    }

    It 'skips an unreadable sigma file and still matches a valid neighbor' {
        $root = Join-Path $TestDrive 'rules-mix'
        $sigma = Join-Path $root 'sigma'
        New-Item -ItemType Directory -Path $sigma | Out-Null
        [IO.File]::WriteAllText((Join-Path $sigma 'bad.yml'), "title: [broken`n")
        [IO.File]::Copy((Join-Path $script:SampleRules 'sigma\powershell-encoded.yml'), (Join-Path $sigma 'good.yml'))
        $out = Join-Path $TestDrive 'rules-mix-out'
        Mock Resolve-YaraCommand { return $null }
        $obs = [pscustomobject]@{ Image = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; CommandLine = 'powershell.exe -encodedcommand SQBuAHYA password=hunter2' }
        $result = @(Invoke-RuleHuntMain -OutDir $out -RulesPath $root -Observations @($obs))
        @($result | Where-Object Item -eq 'bad.yml').Count | Should -Be 1
        $match = @($result | Where-Object Category -eq 'Sigma')
        $match.Count | Should -Be 1
        $match[0].Detail | Should -Not -Match 'hunter2'
        $match[0].Detail | Should -Match '<redacted>'
        $match[0].Item | Should -Match 'powershell.exe'
    }
}

Describe 'YARA skip and report notes' {
    It 'records a PATH skip note and does not throw when no binary exists' {
        $out = Join-Path $TestDrive 'yara-skip'
        Mock Resolve-YaraCommand { return $null }
        $result = @(Invoke-RuleHuntMain -OutDir $out -RulesPath $script:SampleRules -Observations @())
        $note = @($result | Where-Object Item -eq 'YARA')[0]
        $note.Severity | Should -Be 'Info'
        $note.Detail | Should -Match 'YARA step skipped'
        $note.Detail | Should -Match 'no yara or yara64 binary'
        $note.Detail | Should -Match 'Nothing was changed'
        Test-Path -LiteralPath (Join-Path $out 'summary.json') | Should -BeTrue
        $summary = Get-Content -LiteralPath (Join-Path $out 'summary.json') -Raw | ConvertFrom-Json
        $summary.YaraStatus | Should -Be 'skipped'
        $summary.ReadOnly | Should -BeTrue
        $summary.SigmaRules | Should -Be 2
    }

    It 'records a skip note when YaraPath does not point at a binary' {
        $out = Join-Path $TestDrive 'yara-missing'
        $missing = Join-Path $TestDrive 'missing-yara.exe'
        $result = @(Invoke-RuleHuntMain -OutDir $out -RulesPath $script:SampleRules -YaraPath $missing -Observations @())
        (@($result | Where-Object Item -eq 'YARA')[0].Detail) | Should -Match 'binary path was not usable'
    }

    It 'parses yara stdout and reads severity from the sample rule' {
        $parsed = @(ConvertFrom-YaraOutput "TH_Suspicious_Download_Invoke C:\Users\example\payload.ps1`n0x1:`$download: DownloadString`n")
        $parsed.Count | Should -Be 1
        $parsed[0].Rule | Should -Be 'TH_Suspicious_Download_Invoke'
        $text = [IO.File]::ReadAllText((Join-Path $script:SampleRules 'yara\suspicious_script.yar'))
        $meta = Get-YaraRuleMeta $text $parsed[0].Rule
        $meta.Severity | Should -Be 'High'
        $meta.Mitre | Should -Be 'T1059'
        $finding = New-HuntFinding $meta.Severity 'Yara' $parsed[0].Path 'rule=TH_Suspicious_Download_Invoke' $meta.Mitre
        $finding.Item | Should -Be 'C:\Users\<user>\payload.ps1'
        $finding.Item | Should -Not -Match 'example'
    }

    It 'rejects a rules path that traverses parents and writes an Info note' {
        $out = Join-Path $TestDrive 'rejected-rules'
        $result = @(Invoke-RuleHuntMain -OutDir $out -RulesPath '..\outside-rules' -Observations @())
        (@($result | Where-Object Item -eq 'RulesPath')[0].Detail) | Should -Match 'rejected'
        Test-Path -LiteralPath (Join-Path $out 'findings.json') | Should -BeTrue
    }
}

Describe 'RuleHunt stays read-only and wired as opt-in' {
    It 'does not modify a file it can see and has no destructive commands' {
        $lab = Join-Path $TestDrive 'readonly'
        New-Item -ItemType Directory -Path $lab | Out-Null
        $sample = Join-Path $lab 'sample.txt'
        [IO.File]::WriteAllText($sample, 'DownloadString Invoke-Expression')
        $before = [IO.File]::ReadAllBytes($sample)
        Mock Resolve-YaraCommand { return $null }
        $result = @(Invoke-RuleHuntMain -OutDir (Join-Path $lab 'out') -RulesPath $script:SampleRules -Observations @([pscustomobject]@{ Image = $sample; CommandLine = 'notepad.exe sample.txt' }))
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($sample)) | Should -Be ([Convert]::ToBase64String($before))
        @($result | Where-Object Category -eq 'Sigma').Count | Should -Be 0
        $source = [IO.File]::ReadAllText($script:RuleHuntScript)
        foreach ($banned in @('Remove-Item', 'Stop-Process', 'Invoke-WebRequest', 'Invoke-RestMethod', 'Invoke-Expression')) {
            $source | Should -Not -Match $banned
        }
    }

    It 'is invoked from ThreatHunt only when IncludeRules is set' {
        $threat = [IO.File]::ReadAllText($script:ThreatHuntScript)
        $threat | Should -Match '\[switch\]\$IncludeRules'
        $threat | Should -Match '\[string\]\$RulesPath'
        $threat | Should -Match 'if \(\$IncludeRules\)'
        $threat | Should -Match 'RuleHunt\.ps1'
        $readme = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $script:RuleHuntScript -Parent) -Parent) 'README.md'))
        $readme | Should -Match '## Detection rules \(Sigma and YARA\)'
        $readme | Should -Match '-IncludeRules'
    }
}
