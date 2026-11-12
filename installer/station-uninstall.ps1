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
# the same values in the 32-bit view (written by a 32-bit service in the past)
Set-ItemProperty -Path "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings" -Name ProxyEnable -Value 0 -ErrorAction SilentlyContinue
$wl32 = "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon"
Set-ItemProperty -Path $wl32 -Name AutoAdminLogon -Value "0" -ErrorAction SilentlyContinue
Remove-ItemProperty -Path $wl32 -Name ForceAutoLogon -ErrorAction SilentlyContinue
# undo boot / logon-screen hardening
foreach ($exe in "utilman.exe", "sethc.exe", "osk.exe", "Narrator.exe", "Magnify.exe", "AtBroker.exe") {
  Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\$exe" -Name Debugger -ErrorAction SilentlyContinue
}
reagentc.exe /enable | Out-Null
bcdedit.exe /set "{current}" recoveryenabled Yes | Out-Null
bcdedit.exe /deletevalue "{current}" bootstatuspolicy | Out-Null
bcdedit.exe /deletevalue "{globalsettings}" advancedoptions | Out-Null
bcdedit.exe /deletevalue "{globalsettings}" optionsedit | Out-Null
# the kiosk user's own settings that the service kept: proxy, locked proxy page,
# browser rules, Windows' prevention layer, Office macros off
try {
  $sid = (New-Object Security.Principal.NTAccount($KioskUser)).Translate([Security.Principal.SecurityIdentifier]).Value
  $loadedHere = $false
  if (-not (Test-Path "Registry::HKEY_USERS\$sid")) {
    $prof = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -ErrorAction SilentlyContinue).ProfileImagePath
    if ($prof -and (Test-Path "$prof\NTUSER.DAT")) { reg.exe load "HKU\$sid" "$prof\NTUSER.DAT" | Out-Null; $loadedHere = $true }
  }
  $u = "Registry::HKEY_USERS\$sid\Software"
  if (Test-Path $u) {
    foreach ($k in "Policies\Microsoft\Windows\Safer", "Policies\Microsoft\Office", "Policies\Microsoft\Internet Explorer\Control Panel",
                   "Policies\Google\Chrome", "Policies\Microsoft\Edge", "Policies\Mozilla\Firefox") {
      Remove-Item "$u\$k" -Recurse -Force -ErrorAction SilentlyContinue
    }
    $is = "$u\Microsoft\Windows\CurrentVersion\Internet Settings"
    Set-ItemProperty -Path $is -Name ProxyEnable -Value 0 -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $is -Name ProxyServer, ProxyOverride -ErrorAction SilentlyContinue
  }
  if ($loadedHere) { [gc]::Collect(); reg.exe unload "HKU\$sid" | Out-Null }
} catch {}
# the kiosk account itself is disabled, not deleted (its files may matter)
Disable-LocalUser -Name $KioskUser -ErrorAction SilentlyContinue
