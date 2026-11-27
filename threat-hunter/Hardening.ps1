# Hardening.ps1 - read-only security posture check. Changes nothing.
param([string]$Out = "$env:TEMP\threat-hunter-admin\hardening.txt")
$ErrorActionPreference = 'SilentlyContinue'
[Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture
[Threading.Thread]::CurrentThread.CurrentUICulture = [Globalization.CultureInfo]::InvariantCulture

function Test-SafePath([string]$PathValue, [string]$ParamName = 'Path') {
    if ([string]::IsNullOrWhiteSpace($PathValue)) { throw "Invalid ${ParamName}: path cannot be empty." }
    if ($PathValue -match '[\x00-\x1f]') { throw "Invalid ${ParamName}: control characters are not allowed." }
    if ($PathValue -match '(^|[\\/])\.\.([\\/]|$)') { throw "Invalid ${ParamName}: path traversal ('..') is not allowed." }
    return $PathValue.Trim()
}

$Out = Test-SafePath $Out 'Out'
$r = New-Object System.Collections.ArrayList
function Rep($k, $v) { [void]$r.Add(([string]$k).PadRight(34) + " " + ((@($v) | % { [string]$_ }) -join ", ")) }
$mp = Get-MpComputerStatus; $pref = Get-MpPreference
Rep 'Defender RTP' $mp.RealTimeProtectionEnabled
Rep 'Defender Tamper' $mp.IsTamperProtected
Rep 'Defender SigAge(days)' $mp.AntivirusSignatureAge
Rep 'Defender PUAProtection' $pref.PUAProtection
Rep 'Defender CloudBlockLevel' $pref.CloudBlockLevel
Rep 'Defender MAPS' $pref.MAPSReporting
Rep 'Defender SampleSubmit' $pref.SubmitSamplesConsent
Rep 'Defender NetworkProtection' $pref.EnableNetworkProtection
Rep 'Defender ControlledFolderAccess' $pref.EnableControlledFolderAccess
Rep 'ASR rule count' (@($pref.AttackSurfaceReductionRules_Ids).Count)
Rep 'Defender exclusions' ((@($pref.ExclusionPath)+@($pref.ExclusionProcess)) -join ';')
Rep 'Other AV' ((Get-CimInstance -Namespace root\SecurityCenter2 AntiVirusProduct).displayName -join ', ')
Get-NetFirewallProfile | % { Rep "Firewall $($_.Name)" "$($_.Enabled) In=$($_.DefaultInboundAction)" }
Rep 'SMB1 server' (Get-SmbServerConfiguration).EnableSMB1Protocol
Rep 'SMB1 feature' (Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State
Rep 'SMB signing required' (Get-SmbServerConfiguration).RequireSecuritySignature
Rep 'RDP denied' (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
Rep 'Remote Assistance' (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Remote Assistance').fAllowToGetHelp
Rep 'WinRM service' (Get-Service WinRM).Status
Rep 'UAC EnableLUA' (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA
Rep 'UAC ConsentPromptAdmin' (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System').ConsentPromptBehaviorAdmin
Rep 'SecureBoot' (Confirm-SecureBootUEFI)
Rep 'TPM ready' (Get-Tpm).TpmReady
Rep 'BitLocker C:' ((Get-BitLockerVolume -MountPoint C:).ProtectionStatus)
Rep 'Device encryption' ((Get-BitLockerVolume -MountPoint C:).VolumeStatus)
Rep 'LSA RunAsPPL' (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Lsa').RunAsPPL
Rep 'Credential Guard/VBS' ((Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard Win32_DeviceGuard).VirtualizationBasedSecurityStatus)
Rep 'Memory integrity (HVCI)' (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity').Enabled
Rep 'SmartScreen (Explorer)' (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer').SmartScreenEnabled
Rep 'PS v2 feature' (Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root).State
Rep 'AutoRun NoDriveTypeAutoRun' (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer').NoDriveTypeAutoRun
Rep 'Guest enabled' (Get-LocalUser Guest).Enabled
Rep 'Administrator enabled' (Get-LocalUser Administrator).Enabled
$os = Get-CimInstance Win32_OperatingSystem; Rep 'OS build' "$($os.Caption) $($os.BuildNumber)"
$hf = Get-HotFix | Sort InstalledOn -Desc | Select -First 1; Rep 'Last hotfix' "$($hf.HotFixID) $($hf.InstalledOn)"
Rep 'WU last success' ((New-Object -ComObject Microsoft.Update.AutoUpdate).Results.LastInstallationSuccessDate)
# Outdated risky software
$apps = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' | ? DisplayName
$apps | ? { $_.DisplayName -match '(?i)java|flash|adobe reader|acrobat|winrar|7-zip|vlc|python|node\.js|putty|filezilla|anydesk|teamviewer|npcap|wireshark|bluestacks|utorrent|qbittorrent|zoom|openssl' } | % { Rep "App" "$($_.DisplayName) $($_.DisplayVersion)" }
Rep 'Listening ports (non-local)' ((Get-NetTCPConnection -State Listen | ? LocalAddress -in '0.0.0.0','::' | % { "$($_.LocalPort)/$((Get-Process -Id $_.OwningProcess).Name)" } | Sort -Unique) -join ', ')
$outDir = Split-Path -Parent $Out
if ($outDir) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
$r | Out-File -LiteralPath $Out -Encoding utf8


