BeforeAll {
    $script:VtScript = (Resolve-Path (Join-Path $PSScriptRoot '..\VirusTotalHunt.ps1')).Path
    $script:ThreatHuntScript = (Resolve-Path (Join-Path $PSScriptRoot '..\ThreatHunt.ps1')).Path
    . $script:VtScript
}

Describe 'VirusTotal hash lookup' {
    BeforeEach {
        $script:VtLastUtc = $null
        Remove-Item Env:VT_API_KEY -ErrorAction SilentlyContinue
    }
    AfterEach {
        $script:VtLastUtc = $null
        Remove-Item Env:VT_API_KEY -ErrorAction SilentlyContinue
    }

    It 'skips without a request when VT_API_KEY is unset' {
        Mock Invoke-RestMethod { throw 'network should not be called' }
        $out = Join-Path $TestDrive 'vt-skip'
        $result = @(Invoke-VirusTotalMain -OutDir $out -Hashes @('ab' * 32) -MaxLookups 4)
        $result[0].Severity | Should -Be 'Info'
        $result[0].Detail | Should -Be 'VirusTotal lookup skipped: VT_API_KEY is not set. No hashes were sent.'
        Should -Invoke Invoke-RestMethod -Times 0
        $summary = Get-Content -LiteralPath (Join-Path $out 'summary.json') -Raw | ConvertFrom-Json
        $summary.Configured | Should -BeFalse
        $summary.Lookups | Should -Be 0
        $summary.HashesOnly | Should -BeTrue
        $summary.ReadOnly | Should -BeTrue
    }

    It 'sends only the hash with GET and does not write the key' {
        $env:VT_API_KEY = 'unit-test-key-do-not-use'
        $hash = 'ab' * 32
        Mock Invoke-RestMethod {
            param($Method, $Uri, $Headers)
            if ([string]$Method -ne 'Get') { throw 'method' }
            if ([string]$Uri -ne ('https://www.virustotal.com/api/v3/files/' + ('ab' * 32))) { throw 'uri' }
            if ([string]$Uri -match 'unit-test-key') { throw 'key in uri' }
            $header = [string]$Headers['x-apikey']
            $expected = [Environment]::GetEnvironmentVariable('VT_API_KEY')
            if ([string]::IsNullOrWhiteSpace($header) -or $header -ne $expected) { throw 'api header mismatch' }
            return [pscustomobject]@{
                data = [pscustomobject]@{
                    attributes = [pscustomobject]@{
                        last_analysis_stats = [pscustomobject]@{ malicious = 4; suspicious = 0; undetected = 10; harmless = 50 }
                    }
                }
            }
        }
        $out = Join-Path $TestDrive 'vt-hit'
        $result = @(Invoke-VirusTotalMain -OutDir $out -Hashes @('not-a-hash', $hash.ToUpperInvariant()) -MaxLookups 4 -MinIntervalSeconds 0)
        $result[0].Severity | Should -Be 'High'
        $result[0].Item | Should -Be $hash
        $result[0].Detail | Should -Match '4 engines'
        $result[0].Detail | Should -Match 'Only the hash was sent'
        Should -Invoke Invoke-RestMethod -Times 1
        $blob = (Get-Content -LiteralPath (Join-Path $out 'findings.json') -Raw) + (Get-Content -LiteralPath (Join-Path $out 'findings.txt') -Raw) + (Get-Content -LiteralPath (Join-Path $out 'summary.json') -Raw)
        $blob | Should -Not -Match 'unit-test-key-do-not-use'
        $blob | Should -Not -Match 'x-apikey'
    }

    It 'does not copy exception text when the request fails' {
        $env:VT_API_KEY = 'unit-test-key-do-not-use'
        Mock Invoke-RestMethod { throw 'unit-test-key-do-not-use SECRET-IN-EXCEPTION' }
        $out = Join-Path $TestDrive 'vt-fail'
        $hash = 'cd' * 32
        $result = @(Invoke-VirusTotalMain -OutDir $out -Hashes @($hash) -MinIntervalSeconds 0)
        $result[0].Detail | Should -Be 'VirusTotal request failed.'
        $result[0].Detail | Should -Not -Match 'SECRET-IN-EXCEPTION'
        $result[0].Detail | Should -Not -Match 'unit-test-key'
        $raw = Get-Content -LiteralPath (Join-Path $out 'findings.json') -Raw
        $raw | Should -Not -Match 'SECRET-IN-EXCEPTION'
        $raw | Should -Not -Match 'unit-test-key'
    }

    It 'spaces lookups and stops at MaxLookups' {
        $env:VT_API_KEY = 'unit-test-key-do-not-use'
        $script:Waits = @()
        Mock Wait-VirusTotalInterval {
            param($MinIntervalSeconds, $Sleep)
            $script:Waits += [int]$MinIntervalSeconds
            return [int]$MinIntervalSeconds
        }
        Mock Invoke-RestMethod {
            return [pscustomobject]@{
                data = [pscustomobject]@{
                    attributes = [pscustomobject]@{
                        last_analysis_stats = [pscustomobject]@{ malicious = 0; suspicious = 0; undetected = 1; harmless = 2 }
                    }
                }
            }
        }
        $hashA = 'aa' * 32
        $hashB = 'bb' * 32
        $hashC = 'cc' * 32
        $hashes = @($hashA, $hashB, $hashC)
        $out = Join-Path $TestDrive 'vt-rate'
        $result = @(Invoke-VirusTotalMain -OutDir $out -Hashes $hashes -MaxLookups 2 -MinIntervalSeconds 15)
        $result.Count | Should -Be 2
        Should -Invoke Invoke-RestMethod -Times 2
        $script:Waits.Count | Should -Be 1
        $script:Waits[0] | Should -Be 15
        @($result | Where-Object Severity -eq 'Info').Count | Should -Be 2
    }

    It 'hashes a local file and does not modify it' {
        $env:VT_API_KEY = 'unit-test-key-do-not-use'
        $file = Join-Path $TestDrive 'sample.bin'
        [IO.File]::WriteAllBytes($file, [byte[]](1, 2, 3, 4, 5))
        $before = [IO.File]::ReadAllBytes($file)
        $expected = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        $script:Uri = ''
        Mock Invoke-RestMethod {
            param($Uri)
            $script:Uri = [string]$Uri
            return [pscustomobject]@{
                data = [pscustomobject]@{
                    attributes = [pscustomobject]@{
                        last_analysis_stats = [pscustomobject]@{ malicious = 0; suspicious = 1; undetected = 0; harmless = 0 }
                    }
                }
            }
        }
        $out = Join-Path $TestDrive 'vt-file'
        $finding = [pscustomobject]@{ Severity = 'High'; Category = 'RecentFile'; Item = $file; Detail = 'unsigned' }
        $result = @(Invoke-VirusTotalMain -OutDir $out -Findings @($finding) -MaxLookups 1 -MinIntervalSeconds 0)
        $script:Uri | Should -Be ('https://www.virustotal.com/api/v3/files/' + $expected)
        $result[0].Severity | Should -Be 'Medium'
        $result[0].Item | Should -Be $expected
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($file)) | Should -Be ([Convert]::ToBase64String($before))
    }

    It 'waits out the remainder of the public interval' {
        $script:VtLastUtc = [datetime]::SpecifyKind([datetime]::Parse('2026-01-01T00:00:00'), 'Utc')
        Mock Get-VtUtcNow { return [datetime]::SpecifyKind([datetime]::Parse('2026-01-01T00:00:05'), 'Utc') }
        $script:Slept = -1
        $delay = Wait-VirusTotalInterval -MinIntervalSeconds 15 -Sleep { param($Seconds) $script:Slept = $Seconds }
        $delay | Should -Be 10
        $script:Slept | Should -Be 10
        $script:VtLastUtc = $null
        (Wait-VirusTotalInterval -MinIntervalSeconds 15 -Sleep { throw 'should not sleep' }) | Should -Be 0
    }
}

Describe 'VirusTotal stays opt-in and secret-free' {
    It 'is wired behind IncludeVirusTotal and the script never stores a key' {
        $source = [IO.File]::ReadAllText($script:VtScript)
        $source | Should -Match 'VT_API_KEY'
        $source | Should -Match 'Tls12'
        $source | Should -Match 'api/v3/files/'
        $source | Should -Not -Match 'VT_API_KEY\s*='
        $source | Should -Not -Match 'multipart'
        $source | Should -Not -Match 'Invoke-Expression'
        $source | Should -Not -Match 'Write-Host[^\r\n]*apiKey'
        $source | Should -Not -Match 'Write-Host[^\r\n]*VT_API_KEY'
        foreach ($banned in @('Remove-Item', 'Stop-Process')) {
            $source | Should -Not -Match $banned
        }
        $threat = [IO.File]::ReadAllText($script:ThreatHuntScript)
        $threat | Should -Match '\[switch\]\$IncludeVirusTotal'
        $threat | Should -Match 'if \(\$IncludeVirusTotal\)'
        $threat | Should -Match 'VirusTotalHunt\.ps1'
        $readme = [IO.File]::ReadAllText((Join-Path (Split-Path (Split-Path $script:VtScript -Parent) -Parent) 'README.md'))
        $readme | Should -Match '## VirusTotal hash lookup'
        $readme | Should -Match 'VT_API_KEY'
        $readme | Should -Match 'Only SHA-256 hashes are sent'
    }
}
