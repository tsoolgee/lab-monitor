# Installs the lab-monitor agent as a protected Windows service.
# RUN AS ADMINISTRATOR, on the target machine (or a test machine) — NOT here.
#
# What "cannot be deleted by a normal user" means in practice, and how this does it:
#   1. Files live under Program Files, writable only by SYSTEM/Administrators.
#   2. The service runs as LocalSystem and auto-restarts on failure.
#   3. The service security descriptor denies the Users group Stop/Delete/Config.
#   4. Room accounts must be Standard (not Admin) for any of this to hold — an
#      administrator or someone with physical/boot access can always override it.
#
# The interactive login screen + screen capture must run in the USER session
# (Session 0 isolation). The service therefore launches the agent in the active
# session; wiring that helper + the kiosk/shell lockdown is the on-machine step.

param(
  [string]$InstallDir = "C:\Program Files\LabMonitorAgent",
  [string]$DataDir    = "C:\ProgramData\LabMonitor",
  [string]$ExeName    = "LabMonitorAgent.exe",
  [string]$ServiceName = "LabMonitorAgent"
)

$ErrorActionPreference = "Stop"
if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this script as Administrator."
}

Write-Host "1) Copying files to $InstallDir"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
# find the EXE whether it sits next to this script or under .\dist\
$src = ".\$ExeName"
if (-not (Test-Path $src)) { $src = ".\dist\$ExeName" }
if (-not (Test-Path $src)) { throw "Could not find $ExeName next to install.ps1 or under .\dist\" }
Copy-Item -Force $src (Join-Path $InstallDir $ExeName)

Write-Host "2) Creating protected data dir $DataDir (SYSTEM + Admins only)"
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
icacls $DataDir /inheritance:r | Out-Null
icacls $DataDir /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null   # Users: no entry = no access

Write-Host "3) Locking down the install dir (Users read-only, cannot modify/delete)"
icacls $InstallDir /inheritance:r | Out-Null
icacls $InstallDir /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" | Out-Null

Write-Host "4) Creating the service (LocalSystem, auto-start)"
$exe = Join-Path $InstallDir $ExeName
& sc.exe create $ServiceName binPath= "`"$exe`"" start= auto obj= LocalSystem DisplayName= "Lab Monitor Agent" | Out-Null
& sc.exe description $ServiceName "Computer-room monitoring and access control." | Out-Null

Write-Host "5) Auto-restart on failure (1s, 1s, then every 60s)"
& sc.exe failure $ServiceName reset= 86400 actions= restart/1000/restart/1000/restart/60000 | Out-Null

Write-Host "6) Denying the Users group Stop/Pause/Delete/Config on the service"
# SY = SYSTEM (full), BA = Builtin Admins (full), IU/SU = interactive/service users (query+read only, no stop/delete)
$sddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
& sc.exe sdset $ServiceName $sddl | Out-Null

Write-Host "7) Starting the service"
& sc.exe start $ServiceName | Out-Null

Write-Host "`nInstalled. Remaining on-machine steps:"
Write-Host "  - Place the Google service-account JSON at $DataDir\gcloud-sa.json"
Write-Host "  - Place the user list at $DataDir\users.json (from the admin tool)"
Write-Host "  - Confirm room accounts are Standard, and apply kiosk/shell lockdown"
Write-Host "  - On Pro/Enterprise: import the AppLocker policy (hardened tier)"
