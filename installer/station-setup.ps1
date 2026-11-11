# Station setup (run by the Inno Setup installer as administrator).
#
# Two ways:
#   -Config kiosk-station.json -Number 5    (the easy way: file from the admin panel,
#                                            only the station number is typed)
#   -Server/-Station/-Token/-CaFingerprint  (one-time token for a single station)
#
# Secrets arrive in environment variables, never on the command line:
#   KIOSK_EXIT_PASSWORD   the local exit password (F8)
# The kiosk user's password is generated here and only stored in the LSA secret.
# A short summary is written to %TEMP%\kiosk-station-result.txt for the installer.
param(
  [Parameter(Mandatory)] [string]$InstallDir,
  [string]$Config,
  [int]$Number,
  [string]$Server,
  [string]$Station,
  [string]$Token,
  [string]$CaFingerprint,
  [string]$KioskUser = "kiosk"
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$svcExe = Join-Path $InstallDir "kiosk-service.exe"
# 64-bit Windows runs the 64-bit service build (portable zip / manual install; Setup already did this)
$x64 = Join-Path $InstallDir "kiosk-service-x64.exe"
if ([Environment]::Is64BitOperatingSystem -and $env:PROCESSOR_ARCHITECTURE -ne "ARM64" -and $env:PROCESSOR_ARCHITEW6432 -ne "ARM64" -and (Test-Path $x64)) {
  Copy-Item $x64 $svcExe -Force
}
$data = Join-Path $env:ProgramData "TSOOL GEE\KioskService"
$log = Join-Path $env:TEMP "kiosk-station-setup.log"
$result = Join-Path $env:TEMP "kiosk-station-result.txt"
Remove-Item $result -ErrorAction SilentlyContinue
function Log($m) { Add-Content -Path $log -Value ("{0}  {1}" -f (Get-Date -Format s), $m) }
function Run($what, [scriptblock]$b) {
  Log $what
  $prev = $ErrorActionPreference
  $ErrorActionPreference = "Continue"   # a warning on stderr is not a failure; the exit code is
  try { $out = & $b 2>&1 } finally { $ErrorActionPreference = $prev }
  if ($out) { Log ($out | Out-String) }
  if ($LASTEXITCODE -ne 0) { throw "$what failed (exit $LASTEXITCODE): $out" }
  return $out
}

# Static IP: keep this PC's current subnet, gateway and DNS, change only the
# address. Refuses an address another device already answers on, and goes
# back to DHCP if the server can't be reached afterwards.
function Set-StaticIP([string]$ip, [string]$server) {
  $hostPart, $portPart = $server -split ':'
  $serverIP = ([Net.Dns]::GetHostAddresses($hostPart) | Where-Object AddressFamily -eq 'InterNetwork' | Select-Object -First 1).IPAddressToString
  if (-not $serverIP) { throw "cannot resolve server $hostPart" }
  $route = Find-NetRoute -RemoteIPAddress $serverIP | Select-Object -First 1
  $idx = $route.InterfaceIndex
  $cur = Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 | Where-Object { $_.PrefixOrigin -ne 'WellKnown' } | Select-Object -First 1
  if ($cur.IPAddress -eq $ip) { Log "static IP already $ip"; return }
  $prefix = $cur.PrefixLength
  $gw = (Get-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1).NextHop
  $dns = (Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4).ServerAddresses
  # same subnet?
  $mask = [uint32]([math]::Pow(2, 32) - [math]::Pow(2, 32 - $prefix))
  function ToU([string]$a) { $b = ([Net.IPAddress]::Parse($a)).GetAddressBytes(); [Array]::Reverse($b); [BitConverter]::ToUInt32($b, 0) }
  if (((ToU $ip) -band $mask) -ne ((ToU $cur.IPAddress) -band $mask)) { throw "IP $ip is not in this network ($($cur.IPAddress)/$prefix)" }
  if (Test-Connection -ComputerName $ip -Count 2 -Quiet) { throw "IP $ip is already used by another device" }
  Log "static IP $ip/$prefix gw $gw dns $($dns -join ',') on interface $idx"
  Set-NetIPInterface -InterfaceIndex $idx -Dhcp Disabled
  Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
  Get-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false
  if ($gw) { New-NetIPAddress -InterfaceIndex $idx -IPAddress $ip -PrefixLength $prefix -DefaultGateway $gw | Out-Null }
  else { New-NetIPAddress -InterfaceIndex $idx -IPAddress $ip -PrefixLength $prefix | Out-Null }
  if ($dns) { Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses $dns }
  $ok = $false
  for ($i = 0; $i -lt 10 -and -not $ok; $i++) {
    Start-Sleep -Seconds 2
    $ok = (Test-NetConnection -ComputerName $serverIP -Port ([int]$portPart) -WarningAction SilentlyContinue).TcpTestSucceeded
  }
  if (-not $ok) {
    Log "server unreachable with ${ip} - back to DHCP"
    Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false
    Set-NetIPInterface -InterfaceIndex $idx -Dhcp Enabled
    Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses
    throw "the server is not reachable with the static IP $ip (DHCP restored)"
  }
}

$summary = @()
$staticIP = ""
if ($Config) {
  $cfg = Get-Content -Raw -Path $Config | ConvertFrom-Json
  if ($cfg.kiosk_user) { $KioskUser = $cfg.kiosk_user }
  $staticIP = (Run "static ip for $Number" { & $svcExe install -config $Config -number $Number -ip-only } | Select-Object -Last 1)
  if ($staticIP) { $staticIP = "$staticIP".Trim() }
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

# 3. network + enrollment
if ($Config) {
  if ($staticIP) {
    Set-StaticIP $staticIP $cfg.server
    $summary += "IP: $staticIP"
  }
  $out = Run "enroll" { & $svcExe install -config $Config -number $Number }
  $summary = @("$out".Trim()) + $summary
} else {
  Run "enroll" { & $svcExe enroll -server $Server -station $Station -token $Token -ca-fingerprint $CaFingerprint -kiosk-user $KioskUser } | Out-Null
  $summary += "enrolled as $Station"
}
Run "exit password" { & $svcExe set-exit-password } | Out-Null
$env:KIOSK_USER_PASSWORD = $pw
Run "autologon" { & $svcExe autologon } | Out-Null
Remove-Item Env:KIOSK_USER_PASSWORD
$pw = $null

# 4. the service: automatic, restarts on failure, only admins may stop it
sc.exe stop KioskService 2>$null | Out-Null
sc.exe delete KioskService 2>$null | Out-Null
Start-Sleep -Seconds 1
Run "create service" { sc.exe create KioskService binPath= "`"$svcExe`"" start= auto obj= LocalSystem DisplayName= "Kiosk Service" } | Out-Null
sc.exe description KioskService "Computer room kiosk: policy, network and session enforcement" | Out-Null
Run "recovery" { sc.exe failure KioskService reset= 86400 actions= restart/1000/restart/1000/restart/60000 } | Out-Null
sc.exe failureflag KioskService 1 | Out-Null
# SYSTEM/Admins full; interactive users may only query (no stop/pause/config)
Run "service ACL" { sc.exe sdset KioskService "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)" } | Out-Null
Run "start service" { sc.exe start KioskService } | Out-Null
Set-Content -Path $result -Value ($summary -join "`r`n") -Encoding ASCII
Log "done"
