# Restarts devices stuck with Code 31 because the UMDF reflector (WUDFRd) failed at boot.
# Changes no settings; equivalent to "Disable/Enable device" in Device Manager.
$log = "$env:TEMP\th-restart.txt"
"run $(Get-Date)" | Out-File $log
sc.exe start WUDFRd *>> $log
Get-PnpDevice -PresentOnly | Where-Object { $_.Problem -eq 'CM_PROB_FAILED_ADD' } | ForEach-Object {
    "--- $($_.FriendlyName) | $($_.InstanceId)" | Out-File $log -Append
    pnputil /restart-device "$($_.InstanceId)" *>> $log
}
pnputil /scan-devices *>> $log
Start-Sleep 5
Get-PnpDevice -PresentOnly | Where-Object { $_.Status -ne 'OK' -or $_.Class -eq 'WPD' } | Select-Object Status, Class, FriendlyName, Problem | Format-Table -AutoSize | Out-String -Width 200 | Out-File $log -Append
