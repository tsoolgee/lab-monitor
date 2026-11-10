# Station setup (run by the Inno Setup installer as administrator, T-16).
# Secrets arrive in environment variables, never on the command line:
#   KIOSK_EXIT_PASSWORD   the local exit password (F8)
# The kiosk user's password is generated here and only stored in the LSA secret.
param(
  [Parameter(Mandatory)] [string]$InstallDir,
  [Parameter(Mandatory)] [string]$Server,
  [Parameter(Mandatory)] [string]$Station,
  [Parameter(Mandatory)] [string]$Token,
  [Parameter(Mandatory)] [string]$CaFingerprint,
  [string]$KioskUser = "kiosk"
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$svcExe = Join-Path $InstallDir "kiosk-service.exe"
$data = Join-Path $env:ProgramData "TSOOL GEE\KioskService"
$log = Join-Path $env:TEMP "kiosk-station-setup.log"
function Log($m) { Add-Content -Path $log -Value ("{0}  {1}" -f (Get-Date -Format s), $m) }
function Run($what, [scriptblock]$b) {
  Log $what
  & $b
  if ($LASTEXITCODE -ne 0) { throw "$what failed (exit $LASTEXITCODE)" }
}

# 1. the kiosk account: a standard user with a long random password nobody knows
$bytes = New-Object byte[] 24
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$pw = [Convert]::ToBase64String($bytes)
$sec = ConvertTo-SecureString $pw -AsPlainText -Force
if (Get-LocalUser -Name $KioskUser -ErrorAction SilentlyContinue) {
  Set-LocalUser -Name $KioskUser -Password $sec -PasswordNeverExpires $true
} else {
  New-LocalUser -Name $KioskUser -Password $sec -PasswordNeverExpires -UserMayNotChangePassword -FullName "Kiosk" -Description "Kiosk station user" | Out-Null
  Add-LocalGroupMember -Group (Get-LocalGroup -SID "S-1-5-32-545").Name -Member $KioskUser
}
Log "kiosk user ready"

# 2. data folder: SYSTEM + Administrators only (keys, cached policy)
New-Item -ItemType Directory -Force -Path $data | Out-Null
icacls $data /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null

# 3. enrollment (one-time token + CA fingerprint), local exit password, autologon secret
Run "enroll" { & $svcExe enroll -server $Server -station $Station -token $Token -ca-fingerprint $CaFingerprint -kiosk-user $KioskUser }
Run "exit password" { & $svcExe set-exit-password }
$env:KIOSK_USER_PASSWORD = $pw
Run "autologon" { & $svcExe autologon }
Remove-Item Env:KIOSK_USER_PASSWORD
$pw = $null

# 4. the service: automatic, restarts on failure, only admins may stop it
sc.exe stop KioskService 2>$null | Out-Null
sc.exe delete KioskService 2>$null | Out-Null
Start-Sleep -Seconds 1
Run "create service" { sc.exe create KioskService binPath= "`"$svcExe`"" start= auto obj= LocalSystem DisplayName= "Kiosk Service" }
sc.exe description KioskService "Computer room kiosk: policy, network and session enforcement" | Out-Null
Run "recovery" { sc.exe failure KioskService reset= 86400 actions= restart/1000/restart/1000/restart/60000 }
sc.exe failureflag KioskService 1 | Out-Null
# SYSTEM/Admins full; interactive users may only query (no stop/pause/config)
Run "service ACL" { sc.exe sdset KioskService "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)" }
Run "start service" { sc.exe start KioskService }
Log "done"
