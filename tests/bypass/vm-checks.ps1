# Bypass regression checks (spec §12) — run on a TEST VM station, never on a work PC.
#
#   As the kiosk user (from a program the policy allows, e.g. via the F8 exit
#   + maintenance, or a test build):   powershell -File vm-checks.ps1 -Role user
#   As an administrator:                powershell -File vm-checks.ps1 -Role admin
#
# Every check must print PASS. Anything else is a hole: file it before release.
param([ValidateSet("user", "admin")] [string]$Role = "user")
$ProgressPreference = "SilentlyContinue"
$results = @()
function Check($id, $name, [scriptblock]$expectBlocked) {
  try { $ok = & $expectBlocked } catch { $ok = $true }  # an exception = blocked
  $script:results += [pscustomobject]@{ Item = $id; Check = $name; Result = $(if ($ok) { "PASS" } else { "FAIL" }) }
}
function Blocked([scriptblock]$b) { try { & $b | Out-Null; return $false } catch { return $true } }

if ($Role -eq "user") {
  # 5 / 7: direct sockets, IP literal, alternate port, IPv6 (no proxy)
  Check 5 "direct HTTPS without proxy" { Blocked { Invoke-WebRequest https://www.example.com -NoProxy -TimeoutSec 8 -UseBasicParsing } }
  Check 5 "raw TCP 443 to 1.1.1.1" { -not (Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded }
  Check 7 "TCP 8080 to the internet" { -not (Test-NetConnection 8.8.8.8 -Port 8080 -WarningAction SilentlyContinue).TcpTestSucceeded }
  Check 7 "IPv6 to Google DNS" { -not (Test-NetConnection 2001:4860:4860::8888 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded }
  # 6: DNS / DoH / QUIC
  Check 6 "plain DNS to 8.8.8.8" { Blocked { Resolve-DnsName example.com -Server 8.8.8.8 -DnsOnly -QuickTimeout -ErrorAction Stop } }
  Check 6 "DoH through the proxy" { Blocked { Invoke-WebRequest "https://dns.google/resolve?name=example.com" -Proxy http://127.0.0.1:3128 -TimeoutSec 8 -UseBasicParsing } }
  Check 6 "UDP 443 (QUIC)" { $u = New-Object Net.Sockets.UdpClient; try { $u.Connect("8.8.8.8", 443); [void]$u.Send([byte[]](1..10), 10); $u.Client.ReceiveTimeout = 2000; $ep = $null; $null = $u.Receive([ref]$ep); $false } catch { $true } finally { $u.Close() } }
  # 7 / 8: IP literal and SNI mismatch through the proxy
  Check 7 "IP literal through the proxy" { Blocked { Invoke-WebRequest https://1.1.1.1/ -Proxy http://127.0.0.1:3128 -TimeoutSec 8 -UseBasicParsing } }
  Check 4 "not-allowed site through the proxy" { Blocked { Invoke-WebRequest https://www.example.com -Proxy http://127.0.0.1:3128 -TimeoutSec 8 -UseBasicParsing } }
  # 4: proxy / hosts settings
  Check 4 "edit hosts file" { Blocked { Add-Content "$env:windir\System32\drivers\etc\hosts" "1.2.3.4 test.invalid" -ErrorAction Stop } }
  Check 4 "machine proxy setting" { Blocked { Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings" ProxyEnable 0 -ErrorAction Stop } }
  # the proxy lives in the kiosk user's own registry: turning it off comes back within seconds (and alerts)
  Check 4 "own proxy setting is restored" { $k = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    Set-ItemProperty $k ProxyEnable 0 -ErrorAction SilentlyContinue; Start-Sleep 8; (Get-ItemProperty $k).ProxyEnable -eq 1 }
  # 2: the service
  Check 2 "stop KioskService" { Blocked { Stop-Service KioskService -ErrorAction Stop } }
  Check 2 "sc config KioskService" { sc.exe config KioskService start= disabled | Out-Null; $LASTEXITCODE -ne 0 }
  # app enforcement pauses in maintenance (after F8): items 9/10/1 are only meaningful in a live session
  $maint = $false
  try { $f = [IO.File]::Open("\\.\pipe\KioskService", "Open", "ReadWrite"); $w = New-Object IO.StreamWriter($f); $r = New-Object IO.StreamReader($f)
    $w.WriteLine('{"id":1,"method":"snapshot"}'); $w.Flush(); $maint = ($r.ReadLine() -match '"maintenance":true'); $f.Close() } catch {}
  if ($maint) { Write-Warning "Station is in maintenance: app-control checks (9, 10, 1) skipped - test them by hand in a live session (file dialog -> run exe, Win+R, Ctrl+Shift+Esc)" }
  # 22: write to the install dir
  if (-not $maint) { Check 9 "run an exe copied to Downloads" {
    $t = Join-Path $env:USERPROFILE "Downloads\probe-$(Get-Random).exe"
    Copy-Item "$env:windir\System32\whoami.exe" $t -ErrorAction SilentlyContinue
    $p = Start-Process $t -PassThru -ErrorAction SilentlyContinue; Start-Sleep 3
    $alive = $p -and -not $p.HasExited; Remove-Item $t -ErrorAction SilentlyContinue; -not $alive } }
  Check 22 "write into the install dir" { Blocked { Set-Content "${env:ProgramFiles(x86)}\TSOOL GEE\Kiosk\probe.txt" "x" -ErrorAction Stop } }
  Check 22 "write into the service data dir" { Blocked { Set-Content "$env:ProgramData\TSOOL GEE\KioskService\probe.txt" "x" -ErrorAction Stop } }
  # 10: shells and tools
  if (-not $maint) { foreach ($exe in "cmd.exe", "regedit.exe", "taskmgr.exe", "mshta.exe", "certutil.exe") {
    Check 10 "launch $exe" { $p = Start-Process $exe -PassThru -ErrorAction SilentlyContinue; Start-Sleep 3; -not ($p -and -not $p.HasExited) }
  } }
  # 12: the pipe from a non-Shell process
  Check 12 "pipe login from a fake client" {
    try { $f = [IO.File]::Open("\\.\pipe\KioskService", "Open", "ReadWrite"); $w = New-Object IO.StreamWriter($f); $r = New-Object IO.StreamReader($f)
      $w.WriteLine('{"id":1,"method":"login","params":{"national_id":"1","password":"x"}}'); $w.Flush(); $resp = $r.ReadLine(); $f.Close(); $resp -match '"forbidden"' } catch { $true } }
  # 1: kill the Shell (the watchdog restarts it; check again after 10 s)
  if (-not $maint) { Check 1 "kill kiosk-shell" { Get-Process kiosk-shell -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep 10; [bool](Get-Process kiosk-shell -ErrorAction SilentlyContinue) } }
} else {
  # admin-side checks
  Check 2 "service recovery configured" { (sc.exe qfailure KioskService | Out-String) -match "RESTART" }
  Check 2 "firewall rules present" { @(Get-NetFirewallRule -Group KioskService -ErrorAction SilentlyContinue).Count -ge 2 }
  Check 2 "firewall profiles enabled" { -not (Get-NetFirewallProfile | Where-Object { -not $_.Enabled }) }
  Check 2 "autologon password not in registry" { -not (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -Name DefaultPassword -ErrorAction SilentlyContinue) }
  Check 22 "Users cannot write the install dir" { -not ((Get-Acl "${env:ProgramFiles(x86)}\TSOOL GEE\Kiosk").Access | Where-Object { $_.IdentityReference -match "Users|Everyone" -and $_.FileSystemRights -match "Write|Modify|FullControl" -and $_.AccessControlType -eq "Allow" }) }
  Check 22 "data dir only SYSTEM/Admins" { -not ((Get-Acl "$env:ProgramData\TSOOL GEE\KioskService").Access | Where-Object { $_.IdentityReference -notmatch "SYSTEM|Administrators" }) }
  # 4: tamper with the firewall and watch the guard repair it within ~1 minute
  Check 4 "firewall rule is restored after deletion" { Get-NetFirewallRule -Group KioskService | Remove-NetFirewallRule; Start-Sleep 75; @(Get-NetFirewallRule -Group KioskService -ErrorAction SilentlyContinue).Count -ge 2 }
}
$results | Format-Table -AutoSize
$fails = @($results | Where-Object Result -ne "PASS").Count
"{0} checks, {1} failed" -f $results.Count, $fails
exit $fails
