# Station hardening (run by the installer as administrator, after the kiosk is set up).
# Each step is chosen in the wizard; each one is checked after it runs.
# Results go to %TEMP%\kiosk-harden-result.txt as ASCII "name=ok|fail|skip"
# lines; the installer turns them into a Hebrew summary.
param(
  [switch]$Recovery,      # no Windows recovery environment, no automatic repair at boot
  [switch]$Power,         # no sleep / hibernation / fast startup
  [switch]$WakeOnLan,     # the network card may wake the PC (for turning on from the panel later)
  [int]$ActiveStart = -1, # Windows Update active hours (no restarts inside them)
  [int]$ActiveEnd = -1
)
$ProgressPreference = "SilentlyContinue"
$log = Join-Path $env:TEMP "kiosk-station-setup.log"
$res = Join-Path $env:TEMP "kiosk-harden-result.txt"
$lines = @()
function Log($m) { Add-Content -Path $log -Value ("{0}  harden: {1}" -f (Get-Date -Format s), $m) }
function Mark($name, $ok) { $script:lines += "$name=" + ($(if ($ok) { "ok" } else { "fail" })) }

# a 32-bit host on 64-bit Windows must reach the real System32 tools
$sys = Join-Path $env:SystemRoot "System32"
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $sys = Join-Path $env:SystemRoot "Sysnative" }
$reagentc = Join-Path $sys "reagentc.exe"
$bcdedit = Join-Path $sys "bcdedit.exe"
$powercfg = Join-Path $sys "powercfg.exe"

if ($Recovery) {
  try {
    & $reagentc /disable 2>&1 | ForEach-Object { Log $_ }
    & $bcdedit /set "{default}" recoveryenabled no 2>&1 | ForEach-Object { Log $_ }
    # check: the recovery environment is off and automatic recovery is off
    $info = (& $reagentc /info 2>&1 | Out-String)
    $winreOff = $info -match "Disabled" -or $info -match "מושבת"
    $bcd = (& $bcdedit /enum "{default}" 2>&1 | Out-String)
    $recOff = $bcd -match "recoveryenabled\s+No"
    Log "recovery check: winre off=$winreOff, recoveryenabled no=$recOff"
    Mark "winre" $winreOff
    Mark "bootrecovery" $recOff
  } catch { Log $_; Mark "winre" $false; Mark "bootrecovery" $false }
} else { $lines += "winre=skip"; $lines += "bootrecovery=skip" }

if ($Power) {
  try {
    foreach ($a in @("standby-timeout-ac", "standby-timeout-dc", "hibernate-timeout-ac", "hibernate-timeout-dc")) { & $powercfg /change $a 0 | Out-Null }
    & $powercfg /hibernate off 2>&1 | Out-Null
    # fast startup is a half-hibernation: the next boot is not clean
    New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power" -Force | Out-Null
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power" -Name HiberbootEnabled -Value 0 -Type DWord
    $hib = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power").HiberbootEnabled
    $q = (& $powercfg /query SCHEME_CURRENT SUB_SLEEP STANDBYIDLE 2>&1 | Out-String)
    $ok = ($hib -eq 0) -and ($q -match "0x00000000")
    Log "power check: fast startup off=$($hib -eq 0)"
    Mark "power" $ok
  } catch { Log $_; Mark "power" $false }
} else { $lines += "power=skip" }

if ($WakeOnLan) {
  try {
    $n = 0
    foreach ($ad in Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.MediaType -eq "802.3" }) {
      try {
        Set-NetAdapterPowerManagement -Name $ad.Name -WakeOnMagicPacket Enabled -ErrorAction Stop
        $n++
      } catch { Log "wol on $($ad.Name): $_" }
    }
    Mark "wol" ($n -gt 0)
  } catch { Log $_; Mark "wol" $false }
} else { $lines += "wol=skip" }

if ($ActiveStart -ge 0 -and $ActiveEnd -ge 0) {
  try {
    $k = "HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings"
    New-Item -Path $k -Force | Out-Null
    Set-ItemProperty -Path $k -Name ActiveHoursStart -Value $ActiveStart -Type DWord
    Set-ItemProperty -Path $k -Name ActiveHoursEnd -Value $ActiveEnd -Type DWord
    Set-ItemProperty -Path $k -Name SmartActiveHoursState -Value 0 -Type DWord -ErrorAction SilentlyContinue
    $p = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
    New-Item -Path $p -Force | Out-Null
    Set-ItemProperty -Path $p -Name SetActiveHours -Value 1 -Type DWord
    Set-ItemProperty -Path $p -Name ActiveHoursStart -Value $ActiveStart -Type DWord
    Set-ItemProperty -Path $p -Name ActiveHoursEnd -Value $ActiveEnd -Type DWord
    $v = Get-ItemProperty $p
    Mark "updatehours" (($v.ActiveHoursStart -eq $ActiveStart) -and ($v.ActiveHoursEnd -eq $ActiveEnd))
  } catch { Log $_; Mark "updatehours" $false }
} else { $lines += "updatehours=skip" }

# Secure Boot: can only be read here (it is set in the computer's setup screen)
try {
  $sb = Confirm-SecureBootUEFI -ErrorAction Stop
  $lines += "secureboot=" + ($(if ($sb) { "ok" } else { "fail" }))
} catch { $lines += "secureboot=unknown" }

Set-Content -Path $res -Value ($lines -join "`r`n") -Encoding ASCII
Log ($lines -join ", ")
exit 0
