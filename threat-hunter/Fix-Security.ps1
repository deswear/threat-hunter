# Fix-Security.ps1 - Threat-hunter tarama sonuclarina gore guvenlik duzeltmeleri.
# Yonetici olarak calistirin. Her adim icin onay ister (E/H). Once yedek alir.
# Geri alma: yedek klasorundeki .reg dosyalarini cift tiklayin; Defender/ozellik ayarlari icin Undo-Security.txt'ye bakin.
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Continue'
[Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture
[Threading.Thread]::CurrentThread.CurrentUICulture = [Globalization.CultureInfo]::InvariantCulture

function Test-SafePath([string]$PathValue, [string]$ParamName = 'Path') {
  if ([string]::IsNullOrWhiteSpace($PathValue)) { throw "Invalid ${ParamName}: path cannot be empty." }
  if ($PathValue -match '[\x00-\x1f]') { throw "Invalid ${ParamName}: control characters are not allowed." }
  if ($PathValue -match '(^|[\\/])\.\.([\\/]|$)') { throw "Invalid ${ParamName}: path traversal ('..') is not allowed." }
  return $PathValue.Trim()
}

$bk = Test-SafePath (Join-Path $env:USERPROFILE ("threat-hunter-yedek\" + (Get-Date -Format 'yyyyMMdd-HHmmss'))) 'BackupDir'
New-Item -ItemType Directory -Force -Path $bk | Out-Null
Start-Transcript -LiteralPath (Join-Path $bk 'log.txt') | Out-Null
$undo = Join-Path $bk 'Undo-Security.txt'

function Ask($q) { $a = Read-Host "`n$q [E/H]"; return ($a -match '^(e|y)') }
function Note($s) { Add-Content -LiteralPath $undo -Value $s -Encoding utf8 }

Write-Host "Yedek klasoru: $bk" -ForegroundColor Cyan
"# Geri alma komutlari (yonetici PowerShell'de calistirin)" | Out-File -LiteralPath $undo -Encoding utf8

# --- Mevcut durumu yedekle ---
Get-MpPreference | Out-File -LiteralPath (Join-Path $bk 'MpPreference-before.txt') -Encoding utf8
reg export "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" "$(Join-Path $bk 'HKCU-Run.reg')" /y | Out-Null
reg export "HKLM\System\CurrentControlSet\Control\Remote Assistance" "$(Join-Path $bk 'RemoteAssistance.reg')" /y | Out-Null

# 1) SMBv1 ozelligi (WannaCry vb. tarafindan istismar edilen eski protokol)
if ((Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State -eq 'Enabled') {
  if (Ask "1) Eski ve tehlikeli SMBv1 protokolu yuklu. Kaldirilsin mi? (yeniden baslatma gerekir)") {
    try {
      Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction Stop | Out-Null
      Note "Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol"
      Write-Host "  SMBv1 kaldirildi." -ForegroundColor Green
    } catch {
      Write-Host "  SMBv1 kaldirilamadi: $($_.Exception.Message)" -ForegroundColor Yellow
    }
  }
}

# 2) Defender Ag Korumasi (zararli sitelere/C2 sunucularina baglantiyi engeller)
if ((Get-MpPreference).EnableNetworkProtection -ne 1) {
  if (Ask "2) Defender Ag Korumasi kapali. Acilsin mi?") {
    try {
      Set-MpPreference -EnableNetworkProtection Enabled -ErrorAction Stop
      Note "Set-MpPreference -EnableNetworkProtection Disabled"
      Write-Host "  Ag Korumasi acildi." -ForegroundColor Green
    } catch {
      Write-Host "  Ag Korumasi acilamadi: $($_.Exception.Message)" -ForegroundColor Yellow
    }
  }
}

# 3) Bulut koruma seviyesi
if ((Get-MpPreference).CloudBlockLevel -lt 2) {
  if (Ask "3) Defender bulut engelleme seviyesi 'Varsayilan'. 'Yuksek' yapilsin mi? (yeni/bilinmeyen tehditlere karsi daha agresif)") {
    try {
      Set-MpPreference -CloudBlockLevel High -CloudExtendedTimeout 50 -ErrorAction Stop
      Note "Set-MpPreference -CloudBlockLevel Default -CloudExtendedTimeout 0"
      Write-Host "  Bulut koruma Yuksek." -ForegroundColor Green
    } catch {
      Write-Host "  Bulut koruma ayarlanamadi: $($_.Exception.Message)" -ForegroundColor Yellow
    }
  }
}

# 4) Saldiri Yuzeyi Azaltma (ASR) kurallari - antivirusun kacirdigi saldiri tekniklerini engeller
$asr = [ordered]@{
 'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550'='E-posta/webmail ile gelen calistirilabilir icerigi engelle'
 'D4F940AB-401B-4EFC-AADC-AD5F3C50688A'='Office uygulamalarinin alt surec baslatmasini engelle'
 '3B576869-A4EC-4529-8536-B80A7769E899'='Office uygulamalarinin calistirilabilir dosya olusturmasini engelle'
 '75668C1F-73B5-4CF0-BB93-3ECF5CB7CC84'='Office uygulamalarinin baska sureclere kod enjekte etmesini engelle'
 '5BEB7EFE-FD9A-4556-801D-275E5FFC04CC'='Gizlenmis (obfuscated) betikleri engelle'
 'D3E037E1-3EB8-44C8-A917-57927947596D'='JS/VBS ile indirilen dosyalarin calistirilmasini engelle'
 '9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2'='LSASS uzerinden parola calinmasini engelle'
 'E6DB77E5-3DF2-4CF1-B95A-636979351E5B'='WMI olay abonelikleriyle kalicilik kurulmasini engelle'
 '56A863A9-875E-4185-98A7-B882C64B5CE5'='Bilinen acikli imzali surucu yuklenmesini engelle'
 'B2B3F03D-6A65-4F7B-A9C7-1C7EF74A9BA4'='USB uzerinden imzasiz/guvenilmeyen islemleri engelle'
}
Write-Host "`n4) Onerilen ASR kurallari:"; $asr.Values | % { "   - $_" }
if (Ask "Bu ASR kurallari 'Engelle' modunda acilsin mi? (Office makrosu kullaniyorsaniz nadiren mesru islemleri engelleyebilir)") {
  $asrOk = 0
  $asrFail = 0
  foreach ($id in $asr.Keys) {
    try {
      Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions Enabled -ErrorAction Stop
      Note "Remove-MpPreference -AttackSurfaceReductionRules_Ids $id"
      $asrOk++
    } catch {
      $asrFail++
      Write-Host "  ASR kurali uygulanamadi ($id): $($_.Exception.Message)" -ForegroundColor Yellow
    }
  }
  if ($asrOk -gt 0 -and $asrFail -eq 0) {
    Write-Host "  ASR kurallari acildi ($asrOk/$($asr.Count))." -ForegroundColor Green
  } elseif ($asrOk -gt 0) {
    Write-Host "  ASR kurallari kismen acildi ($asrOk/$($asr.Count), $asrFail hata)." -ForegroundColor Yellow
  } else {
    Write-Host "  Hicbir ASR kurali acilamadi." -ForegroundColor Red
  }
}

# 5) Uzaktan Yardim
if ((Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Remote Assistance').fAllowToGetHelp -eq 1) {
  if (Ask "5) Windows Uzaktan Yardim acik (dolandiricilarin sik kullandigi bir yol). Kapatilsin mi?") {
    try {
      Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Remote Assistance' fAllowToGetHelp 0 -ErrorAction Stop
      Note "reg import `"$bk\RemoteAssistance.reg`""
      Write-Host "  Uzaktan Yardim kapatildi." -ForegroundColor Green
    } catch {
      Write-Host "  Uzaktan Yardim kapatilamadi: $($_.Exception.Message)" -ForegroundColor Yellow
    }
  }
}

# 6) Kaldirilmis programlardan kalan oksuz baslangic kayitlari (dosyasi yok)
function Get-ExePath($cmd) {
  if (-not $cmd) { return $null }
  $c = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
  if ($c -match '^"([^"]+)"') { return $matches[1] }
  if ($c -match '^([A-Za-z]:\\.+?\.(exe|dll|bat|cmd|ps1|vbs|js|scr|com))(\s|$)') { return $matches[1] }
  if ($c -match '^(.+?\.(exe|dll|bat|cmd|ps1|vbs|js|scr|com))\b') { return $matches[1] }
  return ($c -split ' ')[0]
}
$runOrphans = 'Teams','CiscoMeetingDaemon','EADM'
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$found = $runOrphans | ? { $v = (Get-ItemProperty $runKey -ErrorAction SilentlyContinue).$_; $exe = Get-ExePath $v; $v -and $exe -and -not (Test-Path -LiteralPath $exe) }
if ($found -and (Ask "6) Dosyasi silinmis baslangic kayitlari: $($found -join ', '). Temizlensin mi? (yedek: HKCU-Run.reg)")) {
  $found | % { Remove-ItemProperty $runKey $_ }; Note "reg import `"$bk\HKCU-Run.reg`""
  Write-Host "  Temizlendi." -ForegroundColor Green }

# 7) Oksuz hizmetler (programi kaldirilmis, exe yok)
$svcOrphans = 'EasyAntiCheat','EasyAntiCheat_EOS','EABackgroundService','HuaweiHiSuiteService64.exe'
$svcFound = $svcOrphans | ? { $_ -match '^[A-Za-z0-9._-]+$' } | ? { $s = Get-CimInstance Win32_Service -Filter "Name='$_'"; $exe = Get-ExePath $s.PathName; $s -and $exe -and -not (Test-Path -LiteralPath $exe) }
if ($svcFound -and (Ask "7) Exe dosyasi olmayan hizmetler: $($svcFound -join ', '). Silinsin mi? (kayit defteri yedegi alinir)")) {
  foreach ($s in $svcFound) {
    $regOut = Join-Path $bk "svc-$s.reg"
    reg export "HKLM\SYSTEM\CurrentControlSet\Services\$s" "$regOut" /y | Out-Null
    sc.exe delete "$s" | Out-Null
    Note "reg import `"$regOut`"  (sonra yeniden baslatin)"
  }
  Write-Host "  Hizmetler silindi." -ForegroundColor Green }

# 8) Oksuz Lenovo Vantage gorevleri
$tasks = @(@{P='\Lenovo\Vantage\Schedule\'; N='NotificationCenter'}, @{P='\Lenovo\Vantage\'; N='StartupFixPlan'})
$tFound = $tasks | ? { $t = Get-ScheduledTask -TaskPath $_.P -TaskName $_.N -ErrorAction SilentlyContinue
  $exe = if ($t -and $t.Actions) { Get-ExePath (($t.Actions[0].Execute) -replace '\\\\','\') } else { $null }
  $t -and $exe -and -not (Test-Path -LiteralPath $exe) }
if ($tFound -and (Ask "8) Dosyasi olmayan Lenovo Vantage gorevleri: $(($tFound | % { $_.N }) -join ', '). Silinsin mi?")) {
  foreach ($t in $tFound) {
    $safeTaskName = [regex]::Replace([string]$t.N, '[^A-Za-z0-9._-]', '_')
    $taskXml = Join-Path $bk "task-$safeTaskName.xml"
    Export-ScheduledTask -TaskPath $t.P -TaskName $t.N | Out-File -LiteralPath $taskXml -Encoding utf8
    Unregister-ScheduledTask -TaskPath $t.P -TaskName $t.N -Confirm:$false
    Note "Register-ScheduledTask -Xml (Get-Content -LiteralPath `"$taskXml`" -Raw) -TaskName '$($t.N)' -TaskPath '$($t.P)'"
  }
  Write-Host "  Gorevler silindi." -ForegroundColor Green }

Stop-Transcript | Out-Null
Write-Host "`nBitti. Yedek ve geri alma komutlari: $bk" -ForegroundColor Cyan
Write-Host "SMBv1 kaldirildiysa bilgisayari yeniden baslatin."
Read-Host "Kapatmak icin Enter"
