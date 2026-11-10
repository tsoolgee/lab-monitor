# Station uninstall (run by the uninstaller after the exit password was verified).
param([string]$KioskUser = "kiosk")
$ProgressPreference = "SilentlyContinue"
sc.exe stop KioskService | Out-Null
Start-Sleep -Seconds 2
sc.exe delete KioskService | Out-Null
Get-NetFirewallRule -Group "KioskService" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
$wl = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
Set-ItemProperty -Path $wl -Name AutoAdminLogon -Value "0"
Remove-ItemProperty -Path $wl -Name ForceAutoLogon -ErrorAction SilentlyContinue
$ie = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings"
Set-ItemProperty -Path $ie -Name ProxyEnable -Value 0 -ErrorAction SilentlyContinue
# the kiosk account itself is disabled, not deleted (its files may matter)
Disable-LocalUser -Name $KioskUser -ErrorAction SilentlyContinue
