; Kiosk station installer (T-16). Built in GitHub Actions: iscc /DAppVersion=x.y.z station.iss
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{8E0C6B44-5D7B-4C55-9C1A-6A1F2E7B9D10}
AppName=Kiosk Station
AppVersion={#AppVersion}
AppPublisher=TSOOL GEE
DefaultDirName={commonpf}\TSOOL GEE\Kiosk
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x86compatible
OutputDir=out
OutputBaseFilename=KioskStation-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName=Kiosk Station
CloseApplications=no
RestartIfNeededByRun=no
AlwaysRestart=yes

[Languages]
Name: "he"; MessagesFile: "compiler:Languages\Hebrew.isl"

[Files]
Source: "dist\kiosk-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\kiosk-shell.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\kiosk-local-admin.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "station-setup.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "station-uninstall.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{commonprograms}\ניהול עמדה"; Filename: "{app}\kiosk-local-admin.exe"

[Code]
var
  ServerPage, SecretPage: TInputQueryWizardPage;

function SetEnvironmentVariable(lpName, lpValue: string): Boolean;
  external 'SetEnvironmentVariableW@kernel32.dll stdcall';

procedure InitializeWizard;
begin
  ServerPage := CreateInputQueryPage(wpWelcome, 'חיבור לשרת הניהול',
    'הפרטים מופיעים בלוח הניהול ← רישום עמדות ← קוד רישום',
    'מזהה העמדה, הקוד החד-פעמי וטביעת האצבע של השרת.');
  ServerPage.Add('כתובת השרת (למשל 192.168.1.10:8443):', False);
  ServerPage.Add('מזהה העמדה (למשל LAB-01):', False);
  ServerPage.Add('קוד רישום חד-פעמי:', False);
  ServerPage.Add('טביעת אצבע של השרת:', False);
  ServerPage.Add('שם משתמש הקיוסק ב-Windows:', False);
  ServerPage.Values[4] := 'kiosk';

  SecretPage := CreateInputQueryPage(ServerPage.ID, 'סיסמת יציאה מהקיוסק',
    'יציאה מהקיוסק אפשרית רק בלחיצה על F8 ובהקלדת הסיסמה הזו.',
    'אפשר לשנות אותה אחר כך מלוח הניהול או מכלי הניהול בעמדה. השינוי האחרון קובע.');
  SecretPage.Add('סיסמת יציאה (6 תווים לפחות):', True);
  SecretPage.Add('שוב:', True);
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var i: Integer;
begin
  Result := True;
  if CurPageID = ServerPage.ID then
    for i := 0 to 4 do
      if Trim(ServerPage.Values[i]) = '' then begin
        MsgBox('יש למלא את כל השדות.', mbError, MB_OK); Result := False; Exit;
      end;
  if CurPageID = SecretPage.ID then begin
    if Length(SecretPage.Values[0]) < 6 then begin
      MsgBox('הסיסמה קצרה מדי.', mbError, MB_OK); Result := False; Exit; end;
    if SecretPage.Values[0] <> SecretPage.Values[1] then begin
      MsgBox('הסיסמאות אינן זהות.', mbError, MB_OK); Result := False; Exit; end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var rc: Integer; params: string;
begin
  if CurStep <> ssPostInstall then Exit;
  // the exit password goes through the environment, not the command line
  SetEnvironmentVariable('KIOSK_EXIT_PASSWORD', SecretPage.Values[0]);
  params := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\station-setup.ps1') + '"' +
    ' -InstallDir "' + ExpandConstant('{app}') + '"' +
    ' -Server "' + Trim(ServerPage.Values[0]) + '"' +
    ' -Station "' + Trim(ServerPage.Values[1]) + '"' +
    ' -Token "' + Trim(ServerPage.Values[2]) + '"' +
    ' -CaFingerprint "' + Trim(ServerPage.Values[3]) + '"' +
    ' -KioskUser "' + Trim(ServerPage.Values[4]) + '"';
  if not Exec('powershell.exe', params, '', SW_HIDE, ewWaitUntilTerminated, rc) or (rc <> 0) then
    MsgBox('ההגדרה נכשלה. פרטים בקובץ kiosk-station-setup.log בתיקיית TEMP.', mbError, MB_OK);
  SetEnvironmentVariable('KIOSK_EXIT_PASSWORD', '');
end;

function InitializeUninstall: Boolean;
var pw: string; rc: Integer;
begin
  // removing the kiosk requires the exit password (FR-I5)
  Result := False;
  pw := '';
  if not InputQuery('הסרת הקיוסק', 'סיסמת יציאה:', pw) then Exit;
  SetEnvironmentVariable('KIOSK_EXIT_PASSWORD', pw);
  if Exec(ExpandConstant('{app}\kiosk-service.exe'), 'verify-exit', '', SW_HIDE, ewWaitUntilTerminated, rc) and (rc = 0) then
    Result := True
  else
    MsgBox('סיסמה שגויה.', mbError, MB_OK);
  SetEnvironmentVariable('KIOSK_EXIT_PASSWORD', '');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var rc: Integer;
begin
  if CurUninstallStep = usUninstall then
    Exec('powershell.exe', '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\station-uninstall.ps1') + '"', '', SW_HIDE, ewWaitUntilTerminated, rc);
end;
