; Kiosk management server installer (T-16).
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{1F7D9A23-3B6E-4E0C-8D52-9C4B1A6E2F31}
AppName=Kiosk Server
AppVersion={#AppVersion}
AppPublisher=TSOOL GEE
DefaultDirName={commonpf}\TSOOL GEE\KioskServer
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x86compatible
OutputDir=out
OutputBaseFilename=KioskServer-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "he"; MessagesFile: "compiler:Languages\Hebrew.isl"

[Files]
Source: "dist\kiosk-server.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\kiosk-import.exe"; DestDir: "{app}"; Flags: ignoreversion

[Run]
Filename: "https://localhost:8443/"; Description: "פתיחת לוח הניהול"; Flags: postinstall shellexec nowait skipifsilent

[UninstallRun]
Filename: "sc.exe"; Parameters: "stop KioskServer"; Flags: runhidden; RunOnceId: "stop"
Filename: "sc.exe"; Parameters: "delete KioskServer"; Flags: runhidden; RunOnceId: "del"
Filename: "netsh.exe"; Parameters: "advfirewall firewall delete rule name=""Kiosk Server 8443"""; Flags: runhidden; RunOnceId: "fw"

[Code]
var AdminPage: TInputQueryWizardPage;

function SetEnvironmentVariable(lpName, lpValue: string): Boolean;
  external 'SetEnvironmentVariableW@kernel32.dll stdcall';

// a reinstall over a running server: stop it before kiosk-server.exe is replaced
var StoppedServer, Installed: Boolean;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var rc: Integer;
begin
  Result := '';
  StoppedServer := True;
  Exec('sc.exe', 'stop KioskServer', '', SW_HIDE, ewWaitUntilTerminated, rc);
  Sleep(3000);
end;

// cancelled after the server was stopped: start it again
procedure DeinitializeSetup;
var rc: Integer;
begin
  if StoppedServer and not Installed then
    Exec('sc.exe', 'start KioskServer', '', SW_HIDE, ewWaitUntilTerminated, rc);
end;

procedure InitializeWizard;
begin
  AdminPage := CreateInputQueryPage(wpWelcome, 'מנהל ראשון',
    'החשבון שיתחבר ללוח הניהול. בכניסה הראשונה יוגדר אימות דו-שלבי.',
    'אם השרת כבר הותקן בעבר, השדות יידלגו.');
  AdminPage.Add('שם משתמש:', False);
  AdminPage.Add('סיסמה (10 תווים לפחות):', True);
  AdminPage.Values[0] := 'admin';
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (CurPageID = AdminPage.ID) and (Length(AdminPage.Values[1]) < 10) then begin
    MsgBox('הסיסמה קצרה מדי.', mbError, MB_OK); Result := False; end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var rc: Integer; exe: string;
begin
  if CurStep <> ssPostInstall then Exit;
  Installed := True;
  exe := ExpandConstant('{app}\kiosk-server.exe');
  SetEnvironmentVariable('KIOSK_ADMIN_PASSWORD', AdminPage.Values[1]);
  Exec(exe, '-create-admin "' + Trim(AdminPage.Values[0]) + '"', '', SW_HIDE, ewWaitUntilTerminated, rc); // fails harmlessly if admins exist
  SetEnvironmentVariable('KIOSK_ADMIN_PASSWORD', '');
  Exec('sc.exe', 'stop KioskServer', '', SW_HIDE, ewWaitUntilTerminated, rc);
  Exec('sc.exe', 'delete KioskServer', '', SW_HIDE, ewWaitUntilTerminated, rc);
  Exec('sc.exe', 'create KioskServer binPath= "\"' + exe + '\"" start= auto obj= LocalSystem DisplayName= "Kiosk Server"', '', SW_HIDE, ewWaitUntilTerminated, rc);
  Exec('sc.exe', 'failure KioskServer reset= 86400 actions= restart/5000/restart/5000/restart/60000', '', SW_HIDE, ewWaitUntilTerminated, rc);
  Exec('netsh.exe', 'advfirewall firewall delete rule name="Kiosk Server 8443"', '', SW_HIDE, ewWaitUntilTerminated, rc);
  Exec('netsh.exe', 'advfirewall firewall add rule name="Kiosk Server 8443" dir=in action=allow protocol=TCP localport=8443 profile=domain,private', '', SW_HIDE, ewWaitUntilTerminated, rc);
  Exec('sc.exe', 'start KioskServer', '', SW_HIDE, ewWaitUntilTerminated, rc);
end;
