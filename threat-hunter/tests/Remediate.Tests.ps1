BeforeAll {
    $script:RemediateScript = (Resolve-Path (Join-Path $PSScriptRoot '..\Remediate.ps1')).Path
    . $script:RemediateScript

    foreach ($name in @(
        'Export-ScheduledTask', 'Disable-ScheduledTask', 'Enable-ScheduledTask', 'Get-ScheduledTask', 'Register-ScheduledTask',
        'Get-CimInstance', 'Remove-CimInstance', 'New-CimInstance', 'Get-AuthenticodeSignature'
    )) {
        if (Get-Command -Name $name -ErrorAction SilentlyContinue) { continue }
        $block = @"
[CmdletBinding()]
param(
    `$TaskName, `$TaskPath, `$Xml, `$Id, `$LiteralPath, `$Name, `$Value, `$Namespace, `$ClassName, `$Filter, `$InputObject, `$Property, `$Query
)
"@
        Set-Item -Path "Function:global:$name" -Value ([scriptblock]::Create($block))
    }

    function script:New-Lab {
        $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        $out = Join-Path $root 'out'
        $quarantine = Join-Path $root 'quarantine'
        foreach ($dir in @($root, $out, $quarantine)) {
            New-Item -ItemType Directory -Path $dir | Out-Null
        }
        $allow = Join-Path $root 'allowlist.json'
        Write-TextFile $allow '{"hashes":[],"paths":[]}'
        return [pscustomobject]@{ Root = $root; Out = $out; Quarantine = $quarantine; Allow = $allow }
    }

    function script:Save-Findings([string]$Directory, $Items) {
        $json = ConvertTo-Json -InputObject @($Items) -Depth 6
        if ($json.TrimStart().StartsWith('{')) { $json = '[' + $json + ']' }
        $path = Join-Path $Directory 'findings.json'
        Write-TextFile $path $json
        return $path
    }

    function script:New-Finding([string]$Severity, [string]$Category, [string]$Item, [string]$Detail) {
        return [pscustomobject]@{
            Severity = $Severity
            Category = $Category
            MitreTechnique = 'T1059'
            Item = $Item
            Detail = $Detail
        }
    }

    function script:Get-ActionRows($Manifest) {
        return @($Manifest.Actions)
    }
}

Describe 'Remediate safety gates' {
    AfterEach {
        Remove-Item Env:THREATHUNTER_TEST_ADMIN -ErrorAction SilentlyContinue
        $script:THConfirm = $null
    }

    It 'ranks Critical and High above Medium' {
        (Get-SeverityRank 'Critical') | Should -Be 5
        (Get-SeverityRank 'high') | Should -Be 4
        Test-SeverityEligible 'High' 4 | Should -BeTrue
        Test-SeverityEligible 'Critical' 4 | Should -BeTrue
        Test-SeverityEligible 'Medium' 4 | Should -BeFalse
        Test-SeverityEligible 'Low' 3 | Should -BeFalse
    }

    It 'refuses Windows and Program Files paths' {
        Test-IsProtectedPath 'C:\Windows\System32\payload.exe' | Should -BeTrue
        Test-IsProtectedPath 'C:\Program Files\App\payload.exe' | Should -BeTrue
        Test-IsProtectedPath 'C:\Program Files (x86)\App\payload.exe' | Should -BeTrue
        Test-IsProtectedPath 'C:\Users\Public\payload.exe' | Should -BeFalse
        Test-IsProtectedPath 'C:\WindowsApps\payload.exe' | Should -BeFalse
    }

    It 'recognizes a Microsoft publisher subject' {
        Test-MicrosoftPublisher 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' | Should -BeTrue
        Test-MicrosoftPublisher 'CN=Example Corp, O=Example Corp' | Should -BeFalse
    }

    It 'round-trips a registry export that contains quotes and backslashes' {
        $body = Format-RegExport 'HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run' 'a"b' 'C:\Users\Public\a.exe'
        $parsed = ConvertFrom-RegExport $body
        $parsed.ValueName | Should -Be 'a"b'
        $parsed.ValueData | Should -Be 'C:\Users\Public\a.exe'
        $parsed.RegKey | Should -Be 'HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run'
    }

    It 'maps a redacted profile path onto the supplied profile' {
        $resolved = Resolve-UserPlaceholder 'C:\Users\<user>\payload.exe' 'C:\LabProfile'
        $resolved | Should -Be 'C:\LabProfile\payload.exe'
    }
}

Describe 'Remediate file actions' {
    AfterEach {
        Remove-Item Env:THREATHUNTER_TEST_ADMIN -ErrorAction SilentlyContinue
        $script:THConfirm = $null
    }

    It 'does nothing unless -Remediate or -Restore is set' {
        $lab = New-Lab
        $file = Join-Path $lab.Root 'payload.exe'
        Write-TextFile $file 'sample'
        $findings = Save-Findings $lab.Root (New-Finding 'High' 'RecentFile' $file 'sig=NotSigned')
        $manifest = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow
        $manifest | Should -BeNullOrEmpty
        Test-Path -LiteralPath $file | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $lab.Out 'remediation-manifest.json') | Should -BeFalse
    }

    It 'dry run lists the quarantine and leaves the file in place' {
        $env:THREATHUNTER_TEST_ADMIN = '1'
        Mock Get-SignatureReport { [pscustomobject]@{ Status = 'NotSigned'; Subject = ''; Trusted = $false; Microsoft = $false } }
        $lab = New-Lab
        $file = Join-Path $lab.Root 'payload.exe'
        Write-TextFile $file 'sample'
        $findings = Save-Findings $lab.Root (New-Finding 'High' 'ScriptFile' $file 'sig=NotSigned')
        $manifest = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate
        (Get-ActionRows $manifest | Where-Object Target -eq $file).Status | Should -Be 'planned'
        Test-Path -LiteralPath $file | Should -BeTrue
        @(Get-ChildItem -LiteralPath $lab.Quarantine -Recurse -Filter '*.quarantined' -ErrorAction SilentlyContinue).Count | Should -Be 0
    }

    It 'force quarantine renames the file and records hash, path, and ACL' {
        $env:THREATHUNTER_TEST_ADMIN = '1'
        Mock Get-SignatureReport { [pscustomobject]@{ Status = 'NotSigned'; Subject = ''; Trusted = $false; Microsoft = $false } }
        $script:THConfirm = { throw 'Force must not ask' }
        $lab = New-Lab
        $file = Join-Path $lab.Root 'payload.exe'
        Write-TextFile $file 'sample'
        $expected = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        $findings = Save-Findings $lab.Root (New-Finding 'Critical' 'RecentFile' $file 'sig=NotSigned')
        $manifest = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        $row = @(Get-ActionRows $manifest | Where-Object Type -eq 'QuarantineFile')[0]
        $row.Status | Should -Be 'applied'
        $row.Data.sha256 | Should -Be $expected
        $row.Data.originalPath | Should -Be $file
        $row.Data.intendedSddl | Should -Be 'D:P(A;;FA;;;SY)(A;;FA;;;BA)'
        $row.Data.quarantinePath | Should -Match '\.quarantined$'
        Test-Path -LiteralPath $file | Should -BeFalse
        Test-Path -LiteralPath $row.Data.quarantinePath | Should -BeTrue
    }

    It 'asks per item unless Force is set' {
        $env:THREATHUNTER_TEST_ADMIN = '1'
        Mock Get-SignatureReport { [pscustomobject]@{ Status = 'NotSigned'; Subject = ''; Trusted = $false; Microsoft = $false } }
        $script:Asked = 0
        $script:THConfirm = { param($Message) $script:Asked++; return $false }
        $lab = New-Lab
        $file = Join-Path $lab.Root 'payload.exe'
        Write-TextFile $file 'sample'
        $findings = Save-Findings $lab.Root (New-Finding 'High' 'RecentFile' $file 'sig=NotSigned')
        $manifest = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Confirm:$false
        $script:Asked | Should -BeGreaterThan 0
        (Get-ActionRows $manifest)[0].Status | Should -Be 'skipped'
        (Get-ActionRows $manifest)[0].Reason | Should -Be 'user-declined'
        Test-Path -LiteralPath $file | Should -BeTrue
    }

    It 'skips Medium findings until MinSeverity says otherwise' {
        $env:THREATHUNTER_TEST_ADMIN = '1'
        Mock Get-SignatureReport { [pscustomobject]@{ Status = 'NotSigned'; Subject = ''; Trusted = $false; Microsoft = $false } }
        $lab = New-Lab
        $file = Join-Path $lab.Root 'payload.exe'
        Write-TextFile $file 'sample'
        $findings = Save-Findings $lab.Root (New-Finding 'Medium' 'ScriptFile' $file 'sig=NotSigned')
        $dry = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        @(Get-ActionRows $dry | Where-Object Target -eq $file).Count | Should -Be 0
        Test-Path -LiteralPath $file | Should -BeTrue
        $applied = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force -MinSeverity Medium
        (Get-ActionRows $applied | Where-Object Target -eq $file).Status | Should -Be 'applied'
    }

    It 'skips allowlisted hashes and paths' {
        $env:THREATHUNTER_TEST_ADMIN = '1'
        Mock Get-SignatureReport { [pscustomobject]@{ Status = 'NotSigned'; Subject = ''; Trusted = $false; Microsoft = $false } }
        $lab = New-Lab
        $file = Join-Path $lab.Root 'payload.exe'
        Write-TextFile $file 'sample'
        $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-TextFile $lab.Allow (ConvertTo-Json -InputObject @{ hashes = @($hash); paths = @() } -Depth 4)
        $findings = Save-Findings $lab.Root (New-Finding 'High' 'RecentFile' $file 'sig=NotSigned')
        $byHash = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        (Get-ActionRows $byHash)[0].Reason | Should -Be 'allowlist'
        Test-Path -LiteralPath $file | Should -BeTrue
        $prefix = $lab.Root.TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar
        Write-TextFile $lab.Allow (ConvertTo-Json -InputObject @{ hashes = @(); paths = @($prefix) } -Depth 4)
        $byPath = Invoke-RemediationMain -FindingsPath $findings -OutDir (Join-Path $lab.Root 'out2') -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        (Get-ActionRows $byPath)[0].Reason | Should -Be 'allowlist'
        Test-Path -LiteralPath $file | Should -BeTrue
    }

    It 'refuses a malformed allowlist and changes nothing' {
        $env:THREATHUNTER_TEST_ADMIN = '1'
        $lab = New-Lab
        $file = Join-Path $lab.Root 'payload.exe'
        Write-TextFile $file 'sample'
        Write-TextFile $lab.Allow '{'
        $findings = Save-Findings $lab.Root (New-Finding 'High' 'RecentFile' $file 'sig=NotSigned')
        $manifest = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        $manifest.Mode | Should -Be 'error'
        Test-Path -LiteralPath $file | Should -BeTrue
    }

    It 'refuses protected paths and trusted signatures' {
        $env:THREATHUNTER_TEST_ADMIN = '1'
        Mock Get-SignatureReport { [pscustomobject]@{ Status = 'NotSigned'; Subject = ''; Trusted = $false; Microsoft = $false } }
        $lab = New-Lab
        $windows = Save-Findings $lab.Root @(
            (New-Finding 'High' 'RecentFile' 'C:\Windows\System32\payload.exe' 'sig=NotSigned'),
            (New-Finding 'High' 'RecentFile' 'C:\Program Files\App\payload.exe' 'sig=NotSigned'),
            (New-Finding 'High' 'RecentFile' 'C:\Program Files (x86)\App\payload.exe' 'sig=NotSigned')
        )
        $protected = Invoke-RemediationMain -FindingsPath $windows -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        foreach ($row in (Get-ActionRows $protected)) { $row.Reason | Should -Be 'protected-path' }

        $file = Join-Path $lab.Root 'signed.exe'
        Write-TextFile $file 'sample'
        Mock Get-SignatureReport { [pscustomobject]@{ Status = 'Valid'; Subject = 'CN=Microsoft Windows, O=Microsoft Corporation'; Trusted = $true; Microsoft = $true } }
        $signedFindings = Save-Findings $lab.Root (New-Finding 'High' 'RecentFile' $file 'sig=NotSigned')
        $signed = Invoke-RemediationMain -FindingsPath $signedFindings -OutDir (Join-Path $lab.Root 'out-signed') -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        (Get-ActionRows $signed)[0].Reason | Should -Be 'signed-microsoft'
        Test-Path -LiteralPath $file | Should -BeTrue
        $allowed = Invoke-RemediationMain -FindingsPath $signedFindings -OutDir (Join-Path $lab.Root 'out-allowed') -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force -IncludeSigned
        (Get-ActionRows $allowed | Where-Object Type -eq 'QuarantineFile').Status | Should -Be 'applied'
    }

    It 'skips quarantine without administrator rights' {
        $env:THREATHUNTER_TEST_ADMIN = '0'
        Mock Get-SignatureReport { [pscustomobject]@{ Status = 'NotSigned'; Subject = ''; Trusted = $false; Microsoft = $false } }
        $lab = New-Lab
        $file = Join-Path $lab.Root 'payload.exe'
        Write-TextFile $file 'sample'
        $findings = Save-Findings $lab.Root (New-Finding 'High' 'RecentFile' $file 'sig=NotSigned')
        $manifest = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        (Get-ActionRows $manifest)[0].Reason | Should -Be 'administrator-required'
        Test-Path -LiteralPath $file | Should -BeTrue
    }

    It 'quarantines a startup shortcut and refuses one that points at Windows' {
        $env:THREATHUNTER_TEST_ADMIN = '1'
        Mock Get-SignatureReport { [pscustomobject]@{ Status = 'NotSigned'; Subject = ''; Trusted = $false; Microsoft = $false } }
        $lab = New-Lab
        $lnk = Join-Path $lab.Root 'evil.lnk'
        Write-TextFile $lnk 'shortcut'
        $ok = Save-Findings $lab.Root (New-Finding 'High' 'StartupFolder' $lnk 'cmd=C:\Users\Public\payload.js | sig=NotSigned')
        $moved = Invoke-RemediationMain -FindingsPath $ok -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        (Get-ActionRows $moved | Where-Object Type -eq 'QuarantineStartup').Status | Should -Be 'applied'
        Test-Path -LiteralPath $lnk | Should -BeFalse
        $lnk2 = Join-Path $lab.Root 'system.lnk'
        Write-TextFile $lnk2 'shortcut'
        $bad = Save-Findings $lab.Root (New-Finding 'High' 'StartupFolder' $lnk2 'cmd=C:\Windows\System32\cmd.exe | sig=Valid:Microsoft Windows')
        $skipped = Invoke-RemediationMain -FindingsPath $bad -OutDir (Join-Path $lab.Root 'out-startup') -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        (Get-ActionRows $skipped)[0].Status | Should -Be 'skipped'
        Test-Path -LiteralPath $lnk2 | Should -BeTrue
    }

    It 'resolves a redacted user path before quarantine' {
        $env:THREATHUNTER_TEST_ADMIN = '1'
        Mock Get-SignatureReport { [pscustomobject]@{ Status = 'NotSigned'; Subject = ''; Trusted = $false; Microsoft = $false } }
        $lab = New-Lab
        $profile = Join-Path $lab.Root 'profile'
        New-Item -ItemType Directory -Path $profile | Out-Null
        $file = Join-Path $profile 'payload.exe'
        Write-TextFile $file 'sample'
        $previous = $env:USERPROFILE
        try {
            $env:USERPROFILE = $profile
            $findings = Save-Findings $lab.Root (New-Finding 'High' 'ScriptFile' 'C:\Users\<user>\payload.exe' 'sig=NotSigned')
            $manifest = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        } finally {
            $env:USERPROFILE = $previous
        }
        (Get-ActionRows $manifest | Where-Object Type -eq 'QuarantineFile').Status | Should -Be 'applied'
        Test-Path -LiteralPath $file | Should -BeFalse
    }

    It 'restores a quarantined file only when apply is requested' {
        $env:THREATHUNTER_TEST_ADMIN = '1'
        Mock Get-SignatureReport { [pscustomobject]@{ Status = 'NotSigned'; Subject = ''; Trusted = $false; Microsoft = $false } }
        $lab = New-Lab
        $file = Join-Path $lab.Root 'payload.exe'
        Write-TextFile $file 'sample'
        $before = [IO.File]::ReadAllBytes($file)
        $findings = Save-Findings $lab.Root (New-Finding 'High' 'RecentFile' $file 'sig=NotSigned')
        $applied = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        $sourceManifest = Join-Path $lab.Out 'remediation-manifest.json'
        Test-Path -LiteralPath $file | Should -BeFalse
        $preview = Invoke-RemediationMain -Restore $sourceManifest -OutDir (Join-Path $lab.Root 'restore-preview') -AllowListPath $lab.Allow
        $preview.Mode | Should -Be 'restore-dry-run'
        Test-Path -LiteralPath $file | Should -BeFalse
        $restored = Invoke-RemediationMain -Restore $sourceManifest -OutDir (Join-Path $lab.Root 'restore-apply') -AllowListPath $lab.Allow -Force
        (Get-ActionRows $restored | Where-Object Type -eq 'QuarantineFile').Status | Should -Be 'applied'
        Test-Path -LiteralPath $file | Should -BeTrue
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($file)) | Should -Be ([Convert]::ToBase64String($before))
        $applied | Should -Not -BeNullOrEmpty
    }
}

Describe 'Remediate persistence and process actions' {
    AfterEach {
        Remove-Item Env:THREATHUNTER_TEST_ADMIN -ErrorAction SilentlyContinue
        $script:THConfirm = $null
    }

    It 'exports a Run value before removing it and still disables HKCU without admin' {
        $env:THREATHUNTER_TEST_ADMIN = '0'
        $script:Removed = $false
        Mock Get-Item {
            $obj = New-Object PSObject
            Add-Member -InputObject $obj -MemberType ScriptMethod -Name GetValue -Value { param($Name) return 'C:\Users\Public\evil.exe' } -Force
            Add-Member -InputObject $obj -MemberType ScriptMethod -Name GetValueKind -Value { param($Name) return 'String' } -Force
            return $obj
        }
        Mock Remove-ItemProperty {
            param($LiteralPath, $Name)
            $regs = @(Get-ChildItem -LiteralPath $script:LabOut -Recurse -Filter '*.reg' -ErrorAction SilentlyContinue)
            if ($regs.Count -lt 1) { throw 'registry export missing before Remove-ItemProperty' }
            $script:Removed = $true
        }
        $lab = New-Lab
        $script:LabOut = $lab.Out
        $file = Join-Path $lab.Root 'payload.exe'
        Write-TextFile $file 'sample'
        $findings = Save-Findings $lab.Root @(
            (New-Finding 'High' 'Autorun' 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\Evil' 'C:\Users\Public\evil.exe | sig=NotSigned'),
            (New-Finding 'High' 'RecentFile' $file 'sig=NotSigned')
        )
        $manifest = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        $script:Removed | Should -BeTrue
        (Get-ActionRows $manifest | Where-Object Type -eq 'DisableRunValue').Status | Should -Be 'applied'
        (Get-ActionRows $manifest | Where-Object Type -eq 'QuarantineFile').Reason | Should -Be 'administrator-required'
        Test-Path -LiteralPath $file | Should -BeTrue
        $reg = @(Get-ChildItem -LiteralPath $lab.Out -Recurse -Filter '*.reg')[0]
        [IO.File]::ReadAllText($reg.FullName) | Should -Match 'Evil'
    }

    It 'does not disable a Run value that points at Windows' {
        Mock Get-Item { throw 'registry should not be read for a protected target' }
        Mock Remove-ItemProperty { throw 'registry value should not be removed' }
        $lab = New-Lab
        $findings = Save-Findings $lab.Root (New-Finding 'High' 'Autorun' 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\Evil' 'C:\Windows\System32\cmd.exe | sig=Valid:Microsoft Windows')
        $manifest = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        (Get-ActionRows $manifest | Where-Object Type -eq 'DisableRunValue').Status | Should -Be 'skipped'
    }

    It 'exports a scheduled task before disabling it' {
        $env:THREATHUNTER_TEST_ADMIN = '1'
        $script:Disabled = $false
        Mock Export-ScheduledTask { param($TaskName, $TaskPath) return '<Task version="1.2"></Task>' }
        Mock Disable-ScheduledTask {
            param($TaskName, $TaskPath)
            $xml = @(Get-ChildItem -LiteralPath $script:LabOut -Recurse -Filter '*.xml' -ErrorAction SilentlyContinue)
            if ($xml.Count -lt 1) { throw 'task xml missing before Disable-ScheduledTask' }
            $script:Disabled = $true
        }
        $lab = New-Lab
        $script:LabOut = $lab.Out
        $findings = Save-Findings $lab.Root (New-Finding 'High' 'ScheduledTask' '\Custom\EvilTask' 'C:\Users\Public\evil.js | sig=NotSigned')
        $manifest = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        $script:Disabled | Should -BeTrue
        (Get-ActionRows $manifest | Where-Object Type -eq 'DisableScheduledTask').Status | Should -Be 'applied'
        [IO.File]::ReadAllText((@(Get-ChildItem -LiteralPath $lab.Out -Recurse -Filter '*.xml')[0].FullName)) | Should -Match '<Task'
    }

    It 'exports a WMI consumer before removing it' {
        $env:THREATHUNTER_TEST_ADMIN = '1'
        $script:WmiRemoved = $false
        Mock Get-CimInstance {
            param($ClassName, $Filter, $Namespace)
            if ($ClassName -eq '__FilterToConsumerBinding') {
                return [pscustomobject]@{
                    Filter = '\\.\root\subscription:__EventFilter.Name="F"'
                    Consumer = '\\.\root\subscription:CommandLineEventConsumer.Name="EvilConsumer"'
                }
            }
            return [pscustomobject]@{
                Name = 'EvilConsumer'
                CommandLineTemplate = 'wscript.exe C:\Users\Public\e.js'
                CimClass = [pscustomobject]@{ CimClassName = 'CommandLineEventConsumer' }
            }
        }
        Mock Remove-CimInstance {
            param($InputObject)
            $json = @(Get-ChildItem -LiteralPath $script:LabOut -Recurse -Filter 'wmi-*.json' -ErrorAction SilentlyContinue)
            if ($json.Count -lt 1) { throw 'wmi export missing before Remove-CimInstance' }
            $script:WmiRemoved = $true
        }
        $lab = New-Lab
        $script:LabOut = $lab.Out
        $findings = Save-Findings $lab.Root (New-Finding 'High' 'WMI' 'CommandLineEventConsumer: EvilConsumer' 'wscript.exe C:\Users\Public\e.js | sig=NotSigned')
        $manifest = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        $script:WmiRemoved | Should -BeTrue
        (Get-ActionRows $manifest | Where-Object Type -eq 'RemoveWmi').Status | Should -Be 'applied'
    }

    It 'stops a process only with -KillProcess and only after logging' {
        $env:THREATHUNTER_TEST_ADMIN = '1'
        Mock Get-SignatureReport { [pscustomobject]@{ Status = 'NotSigned'; Subject = ''; Trusted = $false; Microsoft = $false } }
        $lab = New-Lab
        $file = Join-Path $lab.Root 'payload.exe'
        Write-TextFile $file 'sample'
        $script:Killed = $false
        Mock Get-CimInstance {
            param($ClassName, $Filter)
            if ($ClassName -eq 'Win32_Process') { return [pscustomobject]@{ ExecutablePath = $file; ProcessId = 4242 } }
            return $null
        }
        Mock Stop-Process {
            param($Id)
            $log = Join-Path $script:LabOut 'remediation.log'
            $text = [IO.File]::ReadAllText($log)
            if ($text -notmatch 'pid=4242') { throw 'process stop was not logged first' }
            $script:Killed = $true
        }
        $script:LabOut = $lab.Out
        $findings = Save-Findings $lab.Root (New-Finding 'High' 'Process' 'payload.exe PID 4242' ($file + ' | sig=NotSigned'))
        $held = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        $script:Killed | Should -BeFalse
        (Get-ActionRows $held | Where-Object Type -eq 'KillProcess').Reason | Should -Be 'KillProcess flag not set'
        $script:Killed = $false
        $script:LabOut = Join-Path $lab.Root 'out-kill'
        $again = Save-Findings $lab.Root (New-Finding 'High' 'Process' 'payload.exe PID 4242' ($file + ' | sig=NotSigned'))
        $killed = Invoke-RemediationMain -FindingsPath $again -OutDir $script:LabOut -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force -KillProcess
        $script:Killed | Should -BeTrue
        (Get-ActionRows $killed | Where-Object Type -eq 'KillProcess').Status | Should -Be 'applied'
    }

    It 'reports browser extensions and does not edit a profile file' {
        $lab = New-Lab
        $profile = Join-Path $lab.Root 'Extensions'
        New-Item -ItemType Directory -Path $profile | Out-Null
        $manifestFile = Join-Path $profile 'manifest.json'
        Write-TextFile $manifestFile '{"name":"Sample"}'
        $before = [IO.File]::ReadAllText($manifestFile)
        $findings = Save-Findings $lab.Root (New-Finding 'High' 'BrowserExt' 'Chrome abcdef' 'perms=<all_urls>')
        $manifest = Invoke-RemediationMain -FindingsPath $findings -OutDir $lab.Out -QuarantineRoot $lab.Quarantine -AllowListPath $lab.Allow -Remediate -Force
        $row = (Get-ActionRows $manifest)[0]
        $row.Status | Should -Be 'reported'
        $row.Instructions | Should -Match 'chrome://extensions'
        $row.Instructions | Should -Match 'Do not delete the profile folder'
        [IO.File]::ReadAllText($manifestFile) | Should -Be $before
    }

    It 'restores an exported Run value and a disabled task from the manifest' {
        Mock Get-RegExecutable { return '' }
        Mock Set-ItemProperty {
            param($LiteralPath, $Name, $Value)
            $script:RestoredValue = $Value
            $script:RestoredName = $Name
        }
        Mock Get-ScheduledTask { param($TaskName, $TaskPath) return [pscustomobject]@{ TaskName = $TaskName } }
        Mock Enable-ScheduledTask { param($TaskName, $TaskPath) $script:Enabled = $true }
        $lab = New-Lab
        $reg = Join-Path $lab.Root 'run.reg'
        $body = Format-RegExport 'HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run' 'Evil' 'C:\Users\Public\evil.exe'
        Write-TextFile $reg $body
        $prior = [pscustomobject]@{
            Actions = @(
                [pscustomobject]@{
                    Id = '0001'
                    Type = 'DisableRunValue'
                    Status = 'applied'
                    Severity = 'High'
                    Category = 'Autorun'
                    Item = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\Evil'
                    Target = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run\Evil'
                    Data = [pscustomobject]@{ backupPath = $reg }
                },
                [pscustomobject]@{
                    Id = '0002'
                    Type = 'DisableScheduledTask'
                    Status = 'applied'
                    Severity = 'High'
                    Category = 'ScheduledTask'
                    Item = '\Custom\EvilTask'
                    Target = '\Custom\EvilTask'
                    Data = [pscustomobject]@{ taskPath = '\Custom\'; taskName = 'EvilTask'; backupPath = '' }
                },
                [pscustomobject]@{
                    Id = '0003'
                    Type = 'KillProcess'
                    Status = 'applied'
                    Severity = 'High'
                    Category = 'Process'
                    Item = 'payload.exe PID 4242'
                    Target = 'payload.exe'
                    Data = [pscustomobject]@{ processId = 4242 }
                }
            )
        }
        $priorPath = Join-Path $lab.Root 'prior.json'
        Write-TextFile $priorPath (ConvertTo-Json -InputObject $prior -Depth 6)
        $manifest = Invoke-RemediationMain -Restore $priorPath -OutDir $lab.Out -AllowListPath $lab.Allow -Force
        $script:RestoredName | Should -Be 'Evil'
        $script:RestoredValue | Should -Be 'C:\Users\Public\evil.exe'
        $script:Enabled | Should -BeTrue
        (Get-ActionRows $manifest | Where-Object Type -eq 'KillProcess').Reason | Should -Be 'not-reversible'
    }
}
