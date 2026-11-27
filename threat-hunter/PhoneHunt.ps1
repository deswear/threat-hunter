# PhoneHunt.ps1 - Read-only Android threat hunt + health check over adb.
# Changes NOTHING on the phone. Redacts e-mail addresses and coordinates in every output.
# Usage: powershell -ExecutionPolicy Bypass -File PhoneHunt.ps1 [-OutDir <dir>] [-Perf] [-Serial <id>] [-BaselinePath <path>] [-SaveBaseline]
param(
  [string]$Adb    = "$env:USERPROFILE\.claude\tools\android\platform-tools\adb.exe",
  [string]$OutDir = (Join-Path $env:USERPROFILE ("threat-hunter-raporlar\telefon-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))),
  [string]$Serial = '',
  [switch]$Perf,
  [int]$WaitSeconds = 60,
  [string]$BaselinePath = '',
  [switch]$SaveBaseline
)
$ErrorActionPreference = 'SilentlyContinue'
[Threading.Thread]::CurrentThread.CurrentCulture   = [Globalization.CultureInfo]::InvariantCulture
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
function Format-ShArg([string]$Value) {
  return "'" + (([string]$Value -replace '[\x00-\x1f]', '') -replace "'", "'\''") + "'"
}
function Protect-CsvField([object]$Value) {
  if ($null -eq $Value) { return '' }
  $raw = [string]$Value
  $hasFormulaPrefix = ($raw -match '^[\t\r]') -or ($raw -match '^\s*[=+\-@\t\r]')
  $s = ($raw -replace '[\r\n\x00-\x08\x0b\x0c\x0e-\x1f]', ' ').Trim()
  if ($hasFormulaPrefix -or $s -match '^[=+\-@\t]') { return "'" + $s }
  return $s
}
function ConvertTo-SafeHtml([object]$Value) {
  if ($null -eq $Value) { return '' }
  $clean = ([string]$Value -replace '[\x00-\x08\x0b\x0c\x0e-\x1f]', '')
  $encoded = [System.Net.WebUtility]::HtmlEncode($clean)
  return ($encoded -replace "'", '&#39;')
}

$Adb = Test-SafePath $Adb 'Adb' -AllowSymlink
$OutDir = Test-SafePath $OutDir 'OutDir'
if ($BaselinePath) { $BaselinePath = Test-SafePath $BaselinePath 'BaselinePath' }
if ($Serial -and $Serial -notmatch '^[A-Za-z0-9._:-]+$') {
  Write-Host "Gecersiz cihaz seri numarasi: $Serial" -ForegroundColor Red
  exit 2
}
if ($WaitSeconds -lt 1 -or $WaitSeconds -gt 600) { $WaitSeconds = 60 }

if (-not (Test-Path -LiteralPath $Adb) -and -not $PSBoundParameters.ContainsKey('Adb')) {
  $adbCmd = Get-Command adb -ErrorAction SilentlyContinue | Where-Object { $_.CommandType -eq 'Application' } | Select-Object -First 1
  if ($adbCmd -and $adbCmd.Source) {
    $Adb = Test-SafePath $adbCmd.Source 'Adb' -AllowSymlink
  }
}
if (-not (Test-Path -LiteralPath $Adb)) {
  Write-Host "adb bulunamadi: $Adb" -ForegroundColor Red
  Write-Host "Google platform-tools gerekli: https://developer.android.com/tools/releases/platform-tools"
  exit 2
}
$sig = Get-AuthenticodeSignature -LiteralPath $Adb
$subj = if ($sig -and $sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { '' }
$isGoogleSigner = ($subj -match '(^|,\s*)CN=("?Google LLC"?)(,|$)') -and ($subj -match '(^|,\s*)O=("?Google LLC"?)(,|$)')
if (-not $sig -or $sig.Status -ne 'Valid' -or -not $isGoogleSigner) { Write-Host "adb imzasi Google LLC degil veya gecersiz, calistirilmiyor." -ForegroundColor Red; exit 3 }

New-Item -ItemType Directory -Force -Path $OutDir, (Join-Path $OutDir 'raw') | Out-Null
Assert-NotSymlink $OutDir 'OutDir'
Assert-NotSymlink (Join-Path $OutDir 'raw') 'RawOutDir'
& $Adb start-server 2>$null | Out-Null

# ---- wait for an authorized device
$deadline = (Get-Date).AddSeconds($WaitSeconds); $shownHint = $false
while ($true) {
  $devs = (& $Adb devices) | Select-Object -Skip 1 | Where-Object { $_ -match '\S' }
  $ok = $devs | Where-Object { $_ -match "^(\S+)\s+device$" -and (-not $Serial -or $_ -like "$Serial*") } | Select-Object -First 1
  if ($ok) { $Serial = ($ok -split '\s+')[0]; break }
  if (-not $shownHint) {
    if ($devs -match 'unauthorized') { Write-Host "Telefonda 'USB hata ayiklamaya izin verilsin mi?' sorusuna Izin ver deyin..." -ForegroundColor Yellow }
    else { Write-Host "Telefon bulunamadi. Kabloyu takin, kilidi acin, USB hata ayiklamayi acin..." -ForegroundColor Yellow }
    $shownHint = $true }
  if ((Get-Date) -gt $deadline) { Write-Host "Yetkili cihaz yok, cikiliyor." -ForegroundColor Red; exit 4 }
  Start-Sleep 2
}

# ---- helpers
function Sh([string]$c) { $o = & $Adb -s $Serial shell $c 2>$null; if ($null -eq $o) { @() } else { @($o) } }
function ShS([string]$c) { (Sh $c) -join "`n" }
function Cut($s, [int]$n = 220) { $s = [string]$s; if ($s.Length -gt $n) { $s.Substring(0, $n) + '...' } else { $s } }
$script:acctMap = @{}
function Red($s) {
  $s = [string]$s
  $s = [regex]::Replace($s, '[\w\.\-+]+@[\w\-]+\.[\w\.\-]+', { param($m) if (-not $script:acctMap.ContainsKey($m.Value)) { $script:acctMap[$m.Value] = "<hesap-$($script:acctMap.Count + 1)>" }; $script:acctMap[$m.Value] })
  [regex]::Replace($s, '-?\d{1,3}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}', '<konum>')
}
function Raw($name, $text) {
  $safeName = [regex]::Replace([string]$name, '[^A-Za-z0-9._-]', '_')
  if (-not $safeName -or $safeName -match '^\.+$') { $safeName = 'raw' }
  (Red (($text | Out-String))) | Out-File -LiteralPath (Get-SafeOutputPath $OutDir "raw\$safeName.txt" 'RawFile') -Encoding utf8
}
$findings = New-Object System.Collections.ArrayList
$mitreMap = @{
  Cihaz            = 'T1426'
  Butunluk         = 'T1398'
  Guncellik        = 'T1426'
  Ayar             = 'T1547.001'
  Ag               = 'T1071'
  Kilit            = 'T1426'
  Konum            = 'T1430'
  Paket            = 'T1418'
  Casus            = 'T1418'
  Yetki            = 'T1404'
  SistemUygulamasi = 'T1543.003'
  Kaynak           = 'T1418'
  Gizli            = 'T1628'
  Taklit           = 'T1655'
  Erisilebilirlik  = 'T1453'
  Bildirim         = 'T1517'
  Klavye           = 'T1417.001'
  Yonetici         = 'T1401'
  Kullanici        = 'T1418'
  Rol              = 'T1547.001'
  Sifre            = 'T1409'
  OzelIzin         = 'T1059'
  VPN              = 'T1071'
  Hesap            = 'T1418'
  Pil              = 'T1426'
  Isi              = 'T1426'
  Performans       = 'T1426'
  Bellek           = 'T1426'
  Telsiz           = 'T1071'
  Imza             = 'T1418'
  Surec            = 'T1059'
}
function Get-MitreTechnique($cat) {
  if ($mitreMap.ContainsKey($cat)) { return $mitreMap[$cat] }
  return 'T1418'
}
function Add-Finding($sev, $cat, $item, $detail, $mitre = '') {
  $tech = if ($mitre) { $mitre } else { Get-MitreTechnique $cat }
  [void]$findings.Add([pscustomobject]@{ Severity = $sev; Category = $cat; MitreTechnique = $tech; Item = (Red $item); Detail = (Red (Cut $detail 400)) })
}
function PkgOf($component) { (([string]$component).Trim() -split '/')[0] }

$vendor = '^(android$|android\.|com\.android\.|com\.google\.|com\.samsung\.|com\.sec\.|com\.knox|com\.sem\.|com\.osp\.|com\.wssyncmldm|com\.wsomacp|com\.skms|com\.monotype|com\.mygalaxy|com\.hiya|com\.qualcomm|vendor\.|com\.microsoft\.appmanager|com\.facebook\.(system|services|appmanager)$)'
$trustedInstallers = 'com.android.vending','com.sec.android.app.samsungapps','com.samsung.android.app.updatecenter','com.samsung.android.app.omcagent','com.sec.android.preloadinstaller','com.samsung.android.scloud','com.samsung.android.spay'
$sideloadInstallers = 'com.google.android.packageinstaller','com.android.packageinstaller','com.samsung.android.packageinstaller','com.android.shell'
$stalker = '(?i)(mspy|flexispy|cocospy|spyic|hoverwatch|thetruthspy|ispyoo|cerberus|kidsguard|clevguard|spyzie|xnspy|umobix|eyezy|spyera|mobistealth|highster|ikeymonitor|spyhuman|trackview|snoopza|easylogger|mobilespy|spymaster|teensafe|monitor\.minder|famisafe|qustodio\.agent|meuspy|catwatchful|spylive|androidmonitor)'
$masq = '(?i)(system\.?update|update\.?service|sys\.?service|android\.system\.(core|helper|service)|wifi\.?service|battery\.?service|google\.?service\.?framework|play\.?services?\.?update)'

Write-Host "Telefon: $Serial  ->  $OutDir" -ForegroundColor Cyan

# ================= 1. Device integrity / patch level
Write-Host "[1/10] Cihaz butunlugu..."
$p = @{}; foreach ($l in (Sh 'getprop')) { if ($l -match '^\[([^\]]+)\]:\s*\[(.*)\]$') { $p[$matches[1]] = $matches[2].Trim() } }
foreach ($k in 'ro.product.model','ro.product.manufacturer','ro.build.version.release','ro.build.version.security_patch','ro.build.type','ro.build.tags','ro.boot.verifiedbootstate','ro.boot.flash.locked','ro.boot.warranty_bit','ro.debuggable','ro.secure','ro.crypto.state','ro.build.display.id') { if (-not $p.ContainsKey($k)) { $p[$k] = (ShS "getprop $k").Trim() } }
$su = (ShS 'which su 2>/dev/null; ls /system/xbin/su /system/bin/su /sbin/su /su/bin/su 2>/dev/null').Trim()
$selinux = (ShS 'getenforce').Trim()
$magisk = (ShS 'pm list packages | grep -i -E "magisk|supersu|kingroot|kingoroot|lsposed|xposed|riru|zygisk|apatch|kernelsu"').Trim()
Raw 'device' (($p.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) + "su=$su" + "selinux=$selinux" + "rootpkgs=$magisk")
Add-Finding 'Info' 'Cihaz' "$($p['ro.product.manufacturer']) $($p['ro.product.model'])" "Android $($p['ro.build.version.release']) | build $($p['ro.build.display.id']) | yama $($p['ro.build.version.security_patch'])"
if ($p['ro.boot.verifiedbootstate'] -and $p['ro.boot.verifiedbootstate'] -ne 'green') { Add-Finding 'High' 'Butunluk' 'Dogrulanmis onyukleme' "Durum: $($p['ro.boot.verifiedbootstate']) (green olmali) - sistem bolumu degistirilmis olabilir" }
if ($p['ro.boot.flash.locked'] -eq '0') { Add-Finding 'High' 'Butunluk' 'Onyukleyici kilidi' 'ACIK - root/ozel ROM ya da kurcalama' }
if ($p['ro.boot.warranty_bit'] -eq '1') { Add-Finding 'Medium' 'Butunluk' 'Samsung Knox sayaci' 'Tetiklenmis (0x1) - cihaz gecmiste rootlanmis/ozel yazilim yuklenmis' }
if ($su) { Add-Finding 'High' 'Butunluk' 'su ikili dosyasi' "Bulundu: $su" }
if ($magisk) { Add-Finding 'High' 'Butunluk' 'Root/hook paketleri' $magisk }
if ($selinux -and $selinux -ne 'Enforcing') { Add-Finding 'High' 'Butunluk' 'SELinux' "Durum: $selinux (Enforcing olmali)" }
if ($p['ro.debuggable'] -eq '1') { Add-Finding 'High' 'Butunluk' 'ro.debuggable=1' 'Uretim disi/hata ayiklama yapisi' }
if ($p['ro.build.tags'] -and $p['ro.build.tags'] -ne 'release-keys') { Add-Finding 'Medium' 'Butunluk' 'Yapi imzasi' "build.tags=$($p['ro.build.tags'])" }
if ($p['ro.crypto.state'] -and $p['ro.crypto.state'] -ne 'encrypted') { Add-Finding 'High' 'Butunluk' 'Depolama sifreleme' $p['ro.crypto.state'] }
$patch = $null; [void][datetime]::TryParseExact($p['ro.build.version.security_patch'], 'yyyy-MM-dd', $null, 'None', [ref]$patch)
if ($patch) { $age = [int]((Get-Date) - $patch).TotalDays
  if ($age -gt 180) { Add-Finding 'High' 'Guncellik' 'Guvenlik yamasi' "$age gun eski ($($p['ro.build.version.security_patch']))" }
  elseif ($age -gt 90) { Add-Finding 'Medium' 'Guncellik' 'Guvenlik yamasi' "$age gun eski ($($p['ro.build.version.security_patch']))" } }

# ================= 2. Settings
Write-Host "[2/10] Ayarlar..."
$sGlobal = @{}; foreach ($l in (Sh 'settings list global')) { if ($l -match '^([^=]+)=(.*)$') { $sGlobal[$matches[1].Trim()] = $matches[2].Trim() } }
$sSecure = @{}; foreach ($l in (Sh 'settings list secure')) { if ($l -match '^([^=]+)=(.*)$') { $sSecure[$matches[1].Trim()] = $matches[2].Trim() } }
$s = @{}
foreach ($k in 'global adb_enabled','global adb_wifi_enabled','global development_settings_enabled','global http_proxy','global global_http_proxy_host','global private_dns_mode','global private_dns_specifier','global always_on_vpn_app','secure always_on_vpn_app','secure lockscreen.disabled','secure lock_screen_lock_after_timeout','secure enabled_accessibility_services','secure enabled_notification_listeners','secure enabled_input_methods','secure default_input_method','secure autofill_service','secure credential_service','secure mock_location_app','global stay_on_while_plugged_in','global package_verifier_user_consent') {
  $x = $k -split ' '; $tbl = if ($x[0] -eq 'global') { $sGlobal } else { $sSecure }
  $v = if ($tbl.ContainsKey($x[1])) { $tbl[$x[1]] } else { (ShS "settings get $($x[0]) $($x[1])").Trim() }
  if ($v -eq 'null') { $v = '' }
  if (-not $s.ContainsKey($x[1]) -or $v) { $s[$x[1]] = $v }
}
Raw 'settings' ($s.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" })
if ($s['adb_enabled'] -eq '1') { Add-Finding 'Low' 'Ayar' 'USB hata ayiklama acik' 'Tarama bitince Gelistirici secenekleri > USB hata ayiklama kapatilmali' }
if ($s['adb_wifi_enabled'] -eq '1') { Add-Finding 'Medium' 'Ayar' 'Kablosuz hata ayiklama acik' 'Ayni agdaki cihazlar baglanmayi deneyebilir' }
if ($s['http_proxy'] -and $s['http_proxy'] -ne ':0') { Add-Finding 'High' 'Ag' 'Genel HTTP proxy' $s['http_proxy'] }
if ($s['global_http_proxy_host']) { Add-Finding 'High' 'Ag' 'Genel HTTP proxy (host)' $s['global_http_proxy_host'] }
if ($s['private_dns_mode'] -eq 'hostname') { Add-Finding 'Low' 'Ag' 'Ozel DNS' "Sunucu: $($s['private_dns_specifier']) - kendiniz ayarlamadiysaniz kontrol edin" }
$aov = $s['always_on_vpn_app']
if ($aov) { Add-Finding 'Medium' 'Ag' 'Her zaman acik VPN' "Uygulama: $aov - tum trafik bu uygulamadan gecer" }
if ($s['lockscreen.disabled'] -eq '1') { Add-Finding 'High' 'Kilit' 'Ekran kilidi' 'Kapali' }
$lt = 0; [void][int]::TryParse($s['lock_screen_lock_after_timeout'], [ref]$lt)
if ($lt -gt 300000) { Add-Finding 'Medium' 'Kilit' 'Otomatik kilit gecikmesi' ("{0} dakika - 'Hemen' ya da en fazla 30 sn onerilir" -f [int]($lt / 60000)) }
elseif ($lt -gt 60000) { Add-Finding 'Low' 'Kilit' 'Otomatik kilit gecikmesi' ("{0} dakika" -f [math]::Round($lt / 60000, 1)) }
if ($s['mock_location_app']) { Add-Finding 'High' 'Konum' 'Sahte konum uygulamasi (gelistirici)' $s['mock_location_app'] }

# ================= 3. Packages
Write-Host "[3/10] Paketler ve kaynaklari..."
$sysSet = @{}; foreach ($l in (Sh 'pm list packages -s')) { $sysSet[($l -replace '^package:', '').Trim()] = 1 }
$rows = foreach ($l in (Sh 'pm list packages -f -i -U')) {
  if ($l -match '^package:(.+)=([^=\s]+)\s+installer=(\S*)\s+uid:(\d+)') {
    [pscustomobject]@{ Path = $matches[1]; Pkg = $matches[2]; Installer = $matches[3]; Uid = [int]$matches[4]; Sys = $sysSet.ContainsKey($matches[2]) } } }
($rows | ForEach-Object { [pscustomobject]@{ Path = (Protect-CsvField $_.Path); Pkg = (Protect-CsvField $_.Pkg); Installer = (Protect-CsvField $_.Installer); Uid = $_.Uid; Sys = $_.Sys } }) | Export-Csv -LiteralPath (Get-SafeOutputPath $OutDir 'raw\packages.csv' 'PackagesCsv') -NoTypeInformation -Encoding utf8
$third = @($rows | Where-Object { -not $_.Sys })
$thirdByPkg = @{}; foreach ($r in $third) { $thirdByPkg[$r.Pkg] = $r }
$launcher = @{}; foreach ($l in (Sh 'cmd package query-activities --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER')) { if ($l -match '^\s*([\w\.]+)/') { $launcher[$matches[1]] = 1 } }
Add-Finding 'Info' 'Paket' 'Paket sayilari' "toplam=$($rows.Count) sistem=$($sysSet.Count) ucuncu-taraf=$($third.Count)"
foreach ($r in $rows) {
  if ($r.Pkg -match $stalker) { Add-Finding 'High' 'Casus' $r.Pkg "Bilinen takip/casus yazilim adi | installer=$($r.Installer)" }
  if (-not $r.Sys -and $r.Uid -lt 10000) { Add-Finding 'High' 'Yetki' $r.Pkg "Sistem disi paket sistem UID'si ile calisiyor (uid=$($r.Uid))" }
  if ($r.Sys -and $r.Path -like '/data/*' -and $r.Installer -and $r.Installer -ne 'null' -and $r.Installer -notin $trustedInstallers -and $r.Installer -ne $r.Pkg -and $r.Installer -notmatch $vendor) {
    Add-Finding 'Medium' 'SistemUygulamasi' $r.Pkg "Sistem uygulamasi beklenmeyen kaynaktan guncellenmis: $($r.Installer)" }
}
# per third-party app detail
$danger = 'READ_SMS','RECEIVE_SMS','SEND_SMS','READ_CALL_LOG','PROCESS_OUTGOING_CALLS','RECORD_AUDIO','CAMERA','ACCESS_BACKGROUND_LOCATION','ACCESS_FINE_LOCATION','READ_CONTACTS','READ_PHONE_STATE','BODY_SENSORS'
$pkgDump = @{}; $cur = $null; $buf = New-Object System.Text.StringBuilder
foreach ($l in (Sh 'dumpsys package packages')) {
  if ($l -match '^\s{2}Package \[([^\]]+)\]') { if ($cur) { $pkgDump[$cur] = $buf.ToString() }; $cur = $matches[1]; [void]$buf.Clear() }
  elseif ($cur) { [void]$buf.AppendLine($l) } }
if ($cur) { $pkgDump[$cur] = $buf.ToString() }
$detail = New-Object System.Collections.ArrayList
$i = 0
foreach ($r in $third) {
  $i++; if ($i % 15 -eq 0) { Write-Host "      $i / $($third.Count)" }
  $d = $pkgDump[$r.Pkg]; if (-not $d) { $d = ShS ("dumpsys package " + (Format-ShArg $r.Pkg)) }
  $granted = @([regex]::Matches($d, 'android\.permission\.([A-Z_]+): granted=true') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
  $dang = @($granted | Where-Object { $_ -in $danger })
  $first = ([regex]::Match($d, 'firstInstallTime=(\S+ \S+)')).Groups[1].Value
  $ver = ([regex]::Match($d, 'versionName=(\S+)')).Groups[1].Value
  $origin = if ($r.Pkg -like 'org.chromium.webapk.*') { 'webapk' } elseif ($r.Installer -in $trustedInstallers) { 'magaza' } elseif ($r.Installer -in $sideloadInstallers) { 'APK' } elseif (-not $r.Installer -or $r.Installer -eq 'null') { 'bilinmiyor' } else { "baska-magaza:$($r.Installer)" }
  $noIcon = -not $launcher.ContainsKey($r.Pkg)
  [void]$detail.Add([pscustomobject]@{ Pkg = $r.Pkg; Version = $ver; Origin = $origin; Installer = $r.Installer; FirstInstall = $first; NoIcon = $noIcon; Dangerous = ($dang -join ',') })
  $risky = @($dang | Where-Object { $_ -in 'READ_SMS','RECEIVE_SMS','SEND_SMS','READ_CALL_LOG','PROCESS_OUTGOING_CALLS','RECORD_AUDIO','ACCESS_BACKGROUND_LOCATION' })
  if ($origin -eq 'APK' -or $origin -like 'baska-magaza*') {
    $sev = if ($risky) { 'High' } else { 'Medium' }
    Add-Finding $sev 'Kaynak' $r.Pkg "Magaza disi kurulum ($origin) | kurulum $first | v$ver$(if ($dang) { ' | izinler: ' + ($dang -join ',') })" }
  elseif ($origin -eq 'bilinmiyor') { Add-Finding 'Low' 'Kaynak' $r.Pkg "Kurulum kaynagi kayitli degil (onyuklu ya da eski telefondan aktarilmis olabilir) | kurulum $first" }
  if ($noIcon -and $r.Pkg -notlike 'org.chromium.webapk.*') { Add-Finding 'Medium' 'Gizli' $r.Pkg "Uygulama cekmecesinde simgesi yok | kaynak=$origin$(if ($dang) { ' | izinler: ' + ($dang -join ',') })" }
  if ($r.Pkg -match $masq) { Add-Finding 'Medium' 'Taklit' $r.Pkg 'Paket adi sistem bileseni gibi gorunuyor ama sistem uygulamasi degil' }
}
($detail | ForEach-Object { [pscustomobject]@{ Pkg = (Protect-CsvField $_.Pkg); Version = (Protect-CsvField $_.Version); Origin = (Protect-CsvField $_.Origin); Installer = (Protect-CsvField $_.Installer); FirstInstall = (Protect-CsvField $_.FirstInstall); NoIcon = $_.NoIcon; Dangerous = (Protect-CsvField $_.Dangerous) } }) | Export-Csv -LiteralPath (Get-SafeOutputPath $OutDir 'raw\thirdparty.csv' 'ThirdPartyCsv') -NoTypeInformation -Encoding utf8

# ================= 4. High-power capabilities
Write-Host "[4/10] Yuksek yetkiler (erisilebilirlik, bildirim, klavye, yonetici)..."
foreach ($c in ($s['enabled_accessibility_services'] -split ':' | Where-Object { $_ })) { $pk = PkgOf $c
  $sev = if ($pk -match $vendor) { 'Info' } else { 'High' }
  Add-Finding $sev 'Erisilebilirlik' $pk "Erisilebilirlik hizmeti ACIK: ekrani okuyabilir, dokunuslari taklit edebilir | $c" }
foreach ($c in ($s['enabled_notification_listeners'] -split ':' | Where-Object { $_ })) { $pk = PkgOf $c
  if ($pk -notmatch $vendor) { Add-Finding 'Medium' 'Bildirim' $pk 'Tum bildirimleri (SMS kodlari dahil) okuyabilir' } }
foreach ($c in ($s['enabled_input_methods'] -split ':' | Where-Object { $_ })) { $pk = PkgOf (($c -split ';')[0])
  if ($pk -notmatch $vendor) { Add-Finding 'Medium' 'Klavye' $pk "Ucuncu taraf klavye: yazdiginiz her seyi gorur$(if ((PkgOf $s['default_input_method']) -eq $pk) { ' (VARSAYILAN)' })" } }
$dp = Sh 'dumpsys device_policy'; Raw 'device_policy' $dp
$admins = @($dp | ForEach-Object { [regex]::Matches($_, 'ComponentInfo\{([^/}]+)/') | ForEach-Object { $_.Groups[1].Value } } | Sort-Object -Unique)
foreach ($a in $admins) { $sev = if ($a -match $vendor) { 'Info' } else { 'High' }; Add-Finding $sev 'Yonetici' $a 'Aktif cihaz yoneticisi: kaldirilmayi engelleyebilir, ekrani kilitleyebilir, veriyi silebilir' }
if ($dp -match 'Device Owner' -and ($dp -join "`n") -match 'Device Owner:\s*\n?\s*admin=') { Add-Finding 'High' 'Yonetici' 'Device Owner' 'Cihaz bir kurum/uygulama tarafindan tam yonetiliyor (MDM)' }
foreach ($u in (Sh 'pm list users')) { if ($u -match 'UserInfo\{(\d+):([^:]*):') { if ($matches[1] -ne '0' -and $matches[1] -ne '150' -and $matches[1] -ne '95') { Add-Finding 'Low' 'Kullanici' "Ek kullanici/profil $($matches[1])" ($u.Trim()) } } }

# ================= 5. Default roles & special app ops
Write-Host "[5/10] Varsayilan roller ve ozel izinler..."
$roleSev = @{ SMS = 'Medium'; DIALER = 'Medium'; CALL_REDIRECTION = 'High'; CALL_SCREENING = 'Medium'; ASSISTANT = 'Medium'; HOME = 'Low'; BROWSER = 'Info' }
foreach ($role in $roleSev.Keys) {
  foreach ($h in (Sh "cmd role get-role-holders android.app.role.$role")) { $h = $h.Trim(); if ($h -and $h -notmatch $vendor) {
    Add-Finding $roleSev[$role] 'Rol' "$role = $h" 'Varsayilan rol ucuncu taraf uygulamada' } } }
foreach ($c in (@($s['autofill_service']) + ($s['credential_service'] -split ':') | Where-Object { $_ })) { $pk = PkgOf $c
  if ($pk -notmatch $vendor) { Add-Finding 'Low' 'Sifre' $pk 'Otomatik doldurma/sifre yoneticisi - taniyorsaniz sorun yok' } }
$opSev = @{ MOCK_LOCATION = 'High'; REQUEST_INSTALL_PACKAGES = 'Low'; SYSTEM_ALERT_WINDOW = 'Low'; GET_USAGE_STATS = 'Low'; MANAGE_EXTERNAL_STORAGE = 'Low'; WRITE_SETTINGS = 'Low' }
$opTxt = @{ MOCK_LOCATION = 'Sahte konum saglayabilir'; REQUEST_INSTALL_PACKAGES = 'Baska uygulama yukleyebilir'; SYSTEM_ALERT_WINDOW = 'Diger uygulamalarin ustune cizebilir (sahte giris ekrani riski)'; GET_USAGE_STATS = 'Hangi uygulamayi ne zaman kullandiginizi gorur'; MANAGE_EXTERNAL_STORAGE = 'Tum dosyalara erisir'; WRITE_SETTINGS = 'Sistem ayarlarini degistirebilir' }
foreach ($op in $opSev.Keys) { $hold = @(Sh "appops query-op $op allow" | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '^No operations' -and $_ -notmatch $vendor })
  Raw "appop-$op" $hold
  foreach ($h in $hold) { Add-Finding $opSev[$op] 'OzelIzin' $h "${op}: $($opTxt[$op])" } }

# ================= 6. Network: VPN, hotspot, listeners
Write-Host "[6/10] Ag: VPN, hotspot, dinleyen portlar..."
$vpnApps = @(Sh 'cmd package query-services --brief -a android.net.VpnService' | ForEach-Object { if ($_ -match '^\s*([\w\.]+)/') { $matches[1] } } | Sort-Object -Unique)
foreach ($v in $vpnApps) { if ($v -notmatch $vendor) {
  $act = (Sh ("appops get " + (Format-ShArg $v) + " ACTIVATE_VPN")) -join ' '
  $last = if ($act -match 'time=\+([^;\s]+)') { "son kullanim $($matches[1]) once" } else { 'hic etkinlestirilmemis' }
  Add-Finding 'Low' 'VPN' $v "VPN uygulamasi ($last). Acikken tum trafiginiz bu saglayicidan gecer; ucretsiz/bilinmeyen saglayicilarda risklidir" } }
$ifaces = (Sh 'ip -o addr show') -join "`n"; Raw 'ifaces' ($ifaces -replace 'inet6? [0-9a-f\.:]+/\d+', 'inet <ip>')
if ($ifaces -match '\btun\d+') { Add-Finding 'Info' 'VPN' 'VPN su an bagli' 'tun arayuzu aktif' }
if ($ifaces -match 'ap_br|swlan|softap') { Add-Finding 'Low' 'Ag' 'Mobil hotspot acik' 'Pil tuketir, Wi-Fi konumlandirmasini devre disi birakir (konum kaymasi)' }
Raw 'listen' (Sh 'ss -tln 2>/dev/null')

# ================= 7. Accounts & sign-in health
Write-Host "[7/10] Hesaplar ve oturum sagligi..."
$acc = Sh 'dumpsys account'
$types = @($acc | ForEach-Object { if ($_ -match 'Account \{name=.*?, type=([^\}]+)\}') { $matches[1] } }) | Group-Object | Sort-Object Count -Descending
Raw 'accounts' ($types | ForEach-Object { "$($_.Count) $($_.Name)" })
Add-Finding 'Info' 'Hesap' 'Hesap turleri' (($types | ForEach-Object { "$($_.Name)x$($_.Count)" }) -join ', ')
$lc = Sh 'logcat -d -t 4000'
$bad = @($lc | Where-Object { $_ -match 'BAD_AUTHENTICATION|BadAuthentication' }).Count
if ($bad -ge 5) { Add-Finding 'Medium' 'Hesap' 'Google oturum hatasi dongusu' "Son gunluk penceresinde $bad BAD_AUTHENTICATION. Bir Google hesabinin oturumu gecersiz: Play Hizmetleri islemciyi/pili yorar, Haritalar/konum paylasimi bozulur. Hesaba yeniden giris yapin ya da hesabi kaldirin." }
$nt = Sh 'dumpsys notification --noredact'
foreach ($t in ($nt | Where-Object { $_ -match 'android\.(title|text)=' -and $_ -match '(?i)oturum a|hesapta i|sign.?in required|account action|yeni oturum|new sign.?in|g.venlik uyar|security alert' } | ForEach-Object { ($_ -replace '^.*android\.(title|text)=\w*\s*\(?', '' -replace '\)\s*$', '').Trim() } | Sort-Object -Unique)) {
  $sev = if ($t -match '(?i)yeni oturum|new sign.?in|g.venlik uyar|security alert') { 'High' } else { 'Medium' }
  Add-Finding $sev 'Hesap' 'Bekleyen hesap bildirimi' "$t - telefonda bildirime dokunup inceleyin" }
$cs = Sh 'dumpsys content'; $authErr = @($cs | Where-Object { $_ -match 'authentication-error' }).Count
if ($authErr -gt 0) { Add-Finding 'Low' 'Hesap' 'Esitleme kimlik hatalari' "$authErr kayit (rehber/takvim/gmail esitlemesi basarisiz)" }

# ================= 8. Third-party background location / battery whitelist
Write-Host "[8/10] Arka plan konum ve pil muafiyetleri..."
$bgLoc = @($detail | Where-Object { $_.Dangerous -match 'ACCESS_BACKGROUND_LOCATION' } | ForEach-Object { $_.Pkg })
if ($bgLoc) { Add-Finding 'Info' 'Konum' 'Arka planda konum alabilen ucuncu taraf uygulamalar' ($bgLoc -join ', ') }
$wl = @(Sh 'dumpsys deviceidle whitelist' | Where-Object { $_ -match '^user,' } | ForEach-Object { ($_ -split ',')[1] } | Where-Object { $_ -notmatch $vendor })
if ($wl) { Add-Finding 'Info' 'Pil' 'Pil optimizasyonundan muaf ucuncu taraf uygulamalar' ($wl -join ', ') }

# ================= 9. Performance / health (optional)
if ($Perf) {
  Write-Host "[9/10] Pil, isi ve performans..."
  $bat = Sh 'dumpsys battery'; Raw 'battery' $bat
  $lvl = ([regex]::Match(($bat -join "`n"), '(?m)^\s*level:\s*(\d+)')).Groups[1].Value
  $asoc = ([regex]::Match(($bat -join "`n"), 'mSavedBatteryAsoc:\s*\[(\d+)\]')).Groups[1].Value
  $temp = ([regex]::Match(($bat -join "`n"), '(?m)^\s*temperature:\s*(\d+)')).Groups[1].Value
  $tempVal = 0
  $tempTxt = if ([int]::TryParse($temp, [ref]$tempVal)) { "$([math]::Round($tempVal / 10, 1)) C" } else { 'bilinmiyor' }
  Add-Finding 'Info' 'Pil' 'Pil durumu' "seviye %$lvl | saglik %$asoc | sicaklik $tempTxt"
  $asocVal = 0
  if ([int]::TryParse($asoc, [ref]$asocVal) -and $asocVal -lt 80) { Add-Finding 'Medium' 'Pil' 'Pil sagligi dusuk' "%$asocVal - pil degisimi dusunulebilir" }
  $th = Sh 'dumpsys thermalservice'; Raw 'thermal' $th
  $ts = ([regex]::Match(($th -join "`n"), 'Thermal Status:\s*(\d)')).Groups[1].Value
  $skin = ($th | Where-Object { $_ -match 'mName=SKIN' } | Select-Object -Last 1) -replace '.*mValue=([\d\.]+).*', '$1'
  $tsVal = 0
  if ([int]::TryParse($ts, [ref]$tsVal) -and $tsVal -ge 2) { Add-Finding 'Medium' 'Isi' 'Telefon isinmis' "Isi durumu $tsVal, kasa $skin C - islemci kisilir, takilma olur" }
  $upRaw = ((ShS 'cat /proc/uptime').Trim() -split '\s+')[0]
  $upVal = 0.0
  if ([double]::TryParse($upRaw, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$upVal)) {
    $days = [math]::Round($upVal / 86400, 1)
    if ($days -ge 3) { Add-Finding 'Low' 'Performans' 'Uzun suredir yeniden baslatilmadi' "$days gun" }
  }
  $mem = ShS 'cat /proc/meminfo'
  $mt = 0.0; $ma = 0.0; $st = 0.0; $sf = 0.0
  $mtOk = [double]::TryParse(([regex]::Match($mem, 'MemTotal:\s+(\d+)')).Groups[1].Value, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$mt)
  $maOk = [double]::TryParse(([regex]::Match($mem, 'MemAvailable:\s+(\d+)')).Groups[1].Value, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$ma)
  [void][double]::TryParse(([regex]::Match($mem, 'SwapTotal:\s+(\d+)')).Groups[1].Value, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$st)
  [void][double]::TryParse(([regex]::Match($mem, 'SwapFree:\s+(\d+)')).Groups[1].Value, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$sf)
  if ($mtOk -and $maOk -and $mt -gt 0) {
    Add-Finding 'Info' 'Bellek' 'RAM' ("bos {0:N1}/{1:N1} GB | takas kullanimi {2:N1} GB" -f ($ma / 1MB), ($mt / 1MB), (([math]::Max(0, $st - $sf)) / 1MB))
    if ($ma / $mt -lt 0.12) { Add-Finding 'Low' 'Bellek' 'Bellek baskisi' 'Bos RAM %12 altinda: arka plandaki uygulamalari kapatin / derin uykuya alin' }
  }
  $cpu = Sh 'dumpsys cpuinfo'; Raw 'cpuinfo' $cpu
  $topCpu = @($cpu | Where-Object { $_ -match '^\s*[\d\.]+%\s+\d+/' } | Select-Object -First 8 | ForEach-Object { ($_.Trim() -replace ':.*$', '') })
  Add-Finding 'Info' 'Performans' 'En cok islemci kullananlar' ($topCpu -join ' | ')
  $gms = $cpu | Where-Object { $_ -match '^\s*([\d\.]+)%\s+\d+/com\.google\.android\.gms:' } | Select-Object -First 1
  $gmsPct = 0.0
  if ($gms -and [double]::TryParse((($gms.Trim() -split '%')[0]), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$gmsPct) -and $gmsPct -ge 15) {
    Add-Finding 'Low' 'Performans' 'Google Play Hizmetleri yuksek islemci' "$(($gms.Trim() -split ':')[0]) - genelde bozuk hesap oturumu ya da esitleme dongusu"
  }
  $mi = Sh 'dumpsys meminfo'; $start = ($mi | Select-String 'Total PSS by process' | Select-Object -First 1).LineNumber
  if ($start) { Add-Finding 'Info' 'Bellek' 'En cok RAM kullananlar' ((($mi | Select-Object -Skip $start -First 8) | ForEach-Object { ($_.Trim() -replace '\s*\(pid.*$', '') }) -join ' | ') }
} else { Write-Host "[9/10] Performans atlandi (-Perf ile acilir)" }

# ================= 10. Radio, location, APK hashes, process cross-check (read-only)
Write-Host "[10/10] Telsiz, konum, APK ozetleri, surec capraz kontrolu..."
# 10a. Cellular: forced 2G fallback is a known IMSI-catcher indicator (also happens normally on poor coverage)
$tel = (Sh 'dumpsys telephony.registry') -join "`n"; Raw 'telephony' ($tel -replace '\d{10,}', '<no>')
$netTypes = @([regex]::Matches($tel, 'mDataNetworkType=(\d+)') | ForEach-Object { [int]$_.Groups[1].Value } | Select-Object -Unique)
$twoG = @(1, 2, 4, 16)  # GPRS, EDGE, CDMA 1x, GSM
if ($netTypes.Count -gt 0 -and (@($netTypes | Where-Object { $_ -notin $twoG }).Count -eq 0)) {
  Add-Finding 'Medium' 'Telsiz' '2G baglantisi' 'Veri yalnizca 2G uzerinden. Zayif sinyalde normal olabilir; surekli ise sahte baz istasyonu (IMSI yakalayici) belirtisi olabilir.' }
# 10b. Location: mock providers and GPS vs network disagreement
$loc = (Sh 'dumpsys location') -join "`n"; Raw 'location' ($loc -replace '-?\d{1,3}\.\d{4,}', '<konum>')
if ($loc -match 'isMock=true|mock(Provider|Location)[^\n]*true') { Add-Finding 'High' 'Konum' 'Sahte konum saglayicisi aktif' 'Konum verisi test/sahte kaynaktan geliyor olabilir' }
$lastGps = [regex]::Match($loc, 'gps[^\n]*?([-]?\d{1,3}\.\d{4,})\s*,\s*([-]?\d{1,3}\.\d{4,})')
$lastNet = [regex]::Match($loc, '(network|fused)[^\n]*?([-]?\d{1,3}\.\d{4,})\s*,\s*([-]?\d{1,3}\.\d{4,})')
if ($lastGps.Success -and $lastNet.Success) {
  $g1 = 0.0; $g2 = 0.0; $n1 = 0.0; $n2 = 0.0
  if ([double]::TryParse($lastGps.Groups[1].Value, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$g1) -and
      [double]::TryParse($lastGps.Groups[2].Value, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$g2) -and
      [double]::TryParse($lastNet.Groups[2].Value, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$n1) -and
      [double]::TryParse($lastNet.Groups[3].Value, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$n2)) {
    $km = 6371 * 2 * [math]::Asin([math]::Sqrt([math]::Pow([math]::Sin(($n1 - $g1) * [math]::PI / 360), 2) + [math]::Cos($g1 * [math]::PI / 180) * [math]::Cos($n1 * [math]::PI / 180) * [math]::Pow([math]::Sin(($n2 - $g2) * [math]::PI / 360), 2)))
    if ($km -gt 5) { Add-Finding 'Medium' 'Konum' 'GPS ile ag konumu farkli' ("Iki kaynak arasinda yaklasik {0:N1} km. Ag konumu yanlis olabilir ya da sahte konum kaynagi olabilir." -f $km) }
  }
}
# 10c. Installed third-party APK hashes (recorded for comparison with a known-good baseline; no verdict without one)
$hashes = New-Object System.Collections.ArrayList
$hashMap = @{}
for ($idx = 0; $idx -lt $third.Count; $idx += 25) {
  $chunk = $third[$idx..([math]::Min($idx + 24, $third.Count - 1))]
  $quoted = ($chunk | ForEach-Object { Format-ShArg $_.Path }) -join ' '
  foreach ($hl in (Sh "sha256sum -- $quoted 2>/dev/null")) {
    if ($hl -match '^([0-9a-fA-F]{64})\s+(.+)$') { $hashMap[$matches[2].Trim()] = $matches[1].ToLowerInvariant() }
  }
}
foreach ($r in $third) {
  $path = $r.Path
  $h = if ($hashMap.ContainsKey($path)) { $hashMap[$path] } else { (ShS ("sha256sum -- " + (Format-ShArg $path) + " 2>/dev/null")).Trim().Split(' ')[0] }
  [void]$hashes.Add([pscustomobject]@{ Pkg = (Protect-CsvField $r.Pkg); Path = (Protect-CsvField $path); Sha256 = (Protect-CsvField $h) })
}
$hashes | Export-Csv -LiteralPath (Get-SafeOutputPath $OutDir 'raw\apk-sha256.csv' 'ApkSha256Csv') -NoTypeInformation -Encoding utf8
Add-Finding 'Info' 'Imza' 'APK ozetleri' "$($hashes.Count) ucuncu taraf APK icin SHA-256 kaydedildi (raw\apk-sha256.csv). Dogrulamak icin bilinen-iyi ozetlerle karsilastirin."
# 10d. Process cross-check: running processes owned by third-party apps that have no launcher icon and hold dangerous permissions
$ps = Sh 'ps -A -o USER,NAME'; Raw 'processes' $ps
$runningOwners = @{}
foreach ($l in $ps) { if ($l -match '^u0_a(\d+)\s+(\S+)') { $runningOwners[[int]$matches[1] + 10000] = $matches[2] } }
foreach ($r in $detail) {
  $uidRow = $thirdByPkg[$r.Pkg]
  if ($uidRow -and $runningOwners.ContainsKey($uidRow.Uid) -and $r.NoIcon -and $r.Dangerous) {
    Add-Finding 'High' 'Surec' $r.Pkg "Simgesiz bir uygulama arka planda calisiyor ve hassas izinleri var: $($r.Dangerous)" }
}
# ================= Output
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
$order = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
$sorted = @($findings | Sort-Object { $order[$_.Severity] }, Category, Item)
ConvertTo-Json -InputObject $sorted -Depth 3 | Out-File -LiteralPath (Get-SafeOutputPath $OutDir 'findings.json' 'FindingsJson') -Encoding utf8

$OutRoot = Split-Path -Path $OutDir -Parent
if (-not $OutRoot) { $OutRoot = $OutDir }
$effectiveBaseline = if ($BaselinePath) { $BaselinePath } else { Join-Path $OutRoot 'baseline.json' }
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

$cnt = @{}; foreach ($k in 'High', 'Medium', 'Low', 'Info') { $cnt[$k] = @($sorted | Where-Object Severity -eq $k).Count }
$riskScore = Get-RiskScore $cnt.High $cnt.Medium $cnt.Low
$riskLevel = if ($riskScore -ge 70) { 'CRITICAL' } elseif ($riskScore -ge 40) { 'ELEVATED' } elseif ($riskScore -ge 15) { 'LOW' } else { 'CLEAN' }
$diffSummary = if ($baselineDiff) { [pscustomobject]@{ Compared = $true; New = $baselineDiff.NewCount; Persistent = $baselineDiff.PersistentCount; Resolved = $baselineDiff.ResolvedCount } } else { [pscustomobject]@{ Compared = $false; New = 0; Persistent = 0; Resolved = 0 } }
$execSummary = [pscustomobject]@{
  GeneratedAt = (Get-Date -Format 'o')
  Model = $p['ro.product.model']
  Android = $p['ro.build.version.release']
  SecurityPatch = $p['ro.build.version.security_patch']
  RiskScore = $riskScore
  RiskLevel = $riskLevel
  Counts = [pscustomobject]@{ High = $cnt.High; Medium = $cnt.Medium; Low = $cnt.Low; Info = $cnt.Info }
  BaselineDiff = $diffSummary
}
ConvertTo-Json -InputObject $execSummary -Depth 3 | Out-File -LiteralPath (Get-SafeOutputPath $OutDir 'summary.json' 'SummaryJson') -Encoding utf8
$diffBanner = if ($baselineDiff) { "<div class=`"badge`">Baseline Diff: NEW $([int]$baselineDiff.NewCount) | PERSISTENT $([int]$baselineDiff.PersistentCount) | RESOLVED $([int]$baselineDiff.ResolvedCount)</div>" } else { '' }
$htmlRows = ($sorted | Select-Object -First 100 | ForEach-Object { "<tr><td>$(ConvertTo-SafeHtml $_.Severity)</td><td>$(ConvertTo-SafeHtml $_.Category)</td><td>$(ConvertTo-SafeHtml $_.MitreTechnique)</td><td>$(ConvertTo-SafeHtml $_.Item)</td><td>$(ConvertTo-SafeHtml $_.Detail)</td></tr>" }) -join "`n"
$safeRiskLevel = ConvertTo-SafeHtml $riskLevel
$safeModel = ConvertTo-SafeHtml $p['ro.product.model']
$safeAndroid = ConvertTo-SafeHtml $p['ro.build.version.release']
$safePatch = ConvertTo-SafeHtml $p['ro.build.version.security_patch']
$safeGeneratedAt = ConvertTo-SafeHtml $execSummary.GeneratedAt
$cspMeta = "<meta http-equiv=`"Content-Security-Policy`" content=`"default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none';`">"
$htmlReport = "<!doctype html><html><head><meta charset=`"utf-8`">$cspMeta<title>PhoneHunt Executive Summary</title><style>body{font-family:sans-serif;margin:24px;background:#0f172a;color:#e2e8f0}table{width:100%;border-collapse:collapse;margin-top:16px}th,td{border:1px solid #334155;padding:8px;text-align:left;font-size:13px}th{background:#1e293b}.badge{display:inline-block;padding:6px 12px;border-radius:6px;background:#1e293b;font-weight:bold;margin-right:8px}</style></head><body><h1>PhoneHunt Executive Summary</h1><div class=`"badge`">Device: $safeModel (Android $safeAndroid / $safePatch) | Generated: $safeGeneratedAt</div><div class=`"badge`">RiskScore: $([int]$riskScore) / 100 ($safeRiskLevel) | Yuksek: $([int]$cnt.High) | Orta: $([int]$cnt.Medium) | Dusuk: $([int]$cnt.Low) | Bilgi: $([int]$cnt.Info)</div>$diffBanner<table><thead><tr><th>Severity</th><th>Category</th><th>MitreTechnique</th><th>Item</th><th>Detail</th></tr></thead><tbody>$htmlRows</tbody></table></body></html>"
$htmlReport | Out-File -LiteralPath (Get-SafeOutputPath $OutDir 'summary.html' 'SummaryHtml') -Encoding utf8
$rep = New-Object System.Collections.ArrayList
[void]$rep.Add("TELEFON TEHDIT TARAMASI - $(Get-Date -Format 'yyyy-MM-dd HH:mm')")
[void]$rep.Add("Cihaz: $($p['ro.product.model'])  Android $($p['ro.build.version.release'])  yama $($p['ro.build.version.security_patch'])")
[void]$rep.Add("RiskScore=$riskScore/100 ($riskLevel)  Yuksek=$($cnt.High)  Orta=$($cnt.Medium)  Dusuk=$($cnt.Low)  Bilgi=$($cnt.Info)")
if ($baselineDiff) { [void]$rep.Add("BaselineDiff: NEW=$($baselineDiff.NewCount) PERSISTENT=$($baselineDiff.PersistentCount) RESOLVED=$($baselineDiff.ResolvedCount)") }
[void]$rep.Add("Not: Salt-okunur. Root olmadan uygulama ici veriler, kullanici sertifikalari ve sistem dosyalari okunamaz.")
foreach ($sev in 'High', 'Medium', 'Low', 'Info') { $g = @($sorted | Where-Object Severity -eq $sev); if ($g) { [void]$rep.Add(""); [void]$rep.Add("== $sev ($($g.Count))"); foreach ($f in $g) { [void]$rep.Add("[$($f.Category)] $($f.Item)"); [void]$rep.Add("    $($f.Detail)") } } }
$rep | Out-File -LiteralPath (Get-SafeOutputPath $OutDir 'rapor.txt' 'TextReport') -Encoding utf8
Write-Host ("Bitti. RiskScore={0}/100 ({1}) Yuksek={2} Orta={3} Dusuk={4} Bilgi={5}" -f $riskScore, $riskLevel, $cnt.High, $cnt.Medium, $cnt.Low, $cnt.Info) -ForegroundColor Green
if ($baselineDiff) { Write-Host ("Baseline diff: NEW={0} PERSISTENT={1} RESOLVED={2}" -f $baselineDiff.NewCount, $baselineDiff.PersistentCount, $baselineDiff.ResolvedCount) }
Write-Host "Rapor: $(Join-Path $OutDir 'rapor.txt')"

