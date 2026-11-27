# Restarts devices stuck with Code 31 because the UMDF reflector (WUDFRd) failed at boot.
# Changes no settings; equivalent to "Disable/Enable device" in Device Manager.
#Requires -RunAsAdministrator
[Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture
[Threading.Thread]::CurrentThread.CurrentUICulture = [Globalization.CultureInfo]::InvariantCulture

function Test-SafePath([string]$PathValue, [string]$ParamName = 'Path') {
    if ([string]::IsNullOrWhiteSpace($PathValue)) { throw "Invalid ${ParamName}: path cannot be empty." }
    if ($PathValue -match '[\x00-\x1f]') { throw "Invalid ${ParamName}: control characters are not allowed." }
    if ($PathValue -match '(^|[\\/])\.\.([\\/]|$)') { throw "Invalid ${ParamName}: path traversal ('..') is not allowed." }
    return $PathValue.Trim()
}

$log = Test-SafePath "$env:TEMP\th-restart.txt" 'LogPath'
"run $(Get-Date)" | Out-File -LiteralPath $log -Encoding utf8
sc.exe start WUDFRd *>> $log
Get-PnpDevice -PresentOnly | Where-Object { $_.Problem -eq 'CM_PROB_FAILED_ADD' } | ForEach-Object {
    $id = [string]$_.InstanceId
    if ($id -and $id -notmatch '[\x00-\x1f"]') {
        "--- $($_.FriendlyName) | $id" | Out-File -LiteralPath $log -Append -Encoding utf8
        pnputil /restart-device "$id" *>> $log
    }
}
pnputil /scan-devices *>> $log
Start-Sleep 5
Get-PnpDevice -PresentOnly | Where-Object { $_.Status -ne 'OK' -or $_.Class -eq 'WPD' } | Select-Object Status, Class, FriendlyName, Problem | Format-Table -AutoSize | Out-String -Width 200 | Out-File -LiteralPath $log -Append -Encoding utf8
