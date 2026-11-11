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
; the service matches Windows: a 32-bit service on 64-bit Windows sees a redirected registry and System32
Source: "dist\kiosk-service-x64.exe"; DestDir: "{app}"; DestName: "kiosk-service.exe"; Flags: ignoreversion; Check: IsWin64
Source: "dist\kiosk-service.exe"; DestDir: "{app}"; Flags: ignoreversion; Check: not IsWin64
Source: "dist\kiosk-shell.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "dist\kiosk-local-admin.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "station-setup.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "station-uninstall.ps1"; DestDir: "{app}"; Flags: ignoreversion
; the file browser for kiosk users (tsoolgee/kosher-explorer); the server allows it for everyone by default
Source: "dist\KosherExplorer.exe"; DestDir: "{commonpf}\TSOOL GEE\Kosher Explorer"; Flags: ignoreversion

[Icons]
Name: "{commonprograms}\ניהול עמדה"; Filename: "{app}\kiosk-local-admin.exe"

[Code]
var
  NumberPage, ServerPage, SecretPage: TInputQueryWizardPage;
  ConfigPath: string;

function SetEnvironmentVariable(lpName, lpValue: string): Boolean;
  external 'SetEnvironmentVariableW@kernel32.dll stdcall';

// The installer is 32-bit: on 64-bit Windows "powershell.exe" would be the
// 32-bit one (no New-LocalUser, no bcdedit, a redirected registry).
function PowerShellExe: string;
begin
  if IsWin64 then Result := ExpandConstant('{sysnative}\WindowsPowerShell\v1.0\powershell.exe')
  else Result := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
end;

// 45: a reinstall over a running station: stop the service and the kiosk
// screen before the files are replaced
var StoppedService, Installed: Boolean;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var rc: Integer;
begin
  Result := '';
  StoppedService := True;
  Exec('sc.exe', 'stop KioskService', '', SW_HIDE, ewWaitUntilTerminated, rc);
  Sleep(3000);
  Exec('taskkill.exe', '/F /IM kiosk-shell.exe', '', SW_HIDE, ewWaitUntilTerminated, rc);
  Exec('taskkill.exe', '/F /IM KosherExplorer.exe', '', SW_HIDE, ewWaitUntilTerminated, rc);
  Sleep(1000);
end;

// kiosk-station.json (admin panel -> רישום עמדות -> קובץ הגדרות להתקנה) next to
// this Setup: then only the station number and the local exit password are asked.
function HasConfig: Boolean;
begin
  ConfigPath := ExpandConstant('{src}\kiosk-station.json');
  Result := FileExists(ConfigPath);
end;

procedure InitializeWizard;
begin
  HasConfig;
  NumberPage := CreateInputQueryPage(wpWelcome, 'מספר העמדה',
    'הקלידו את מספר העמדה הזו (1, 2, 3...).',
    'השרת, הרישום, משתמש הקיוסק והכתובת ברשת (IP קבוע לפי המספר, אם הוגדר בקובץ) נקבעים אוטומטית מקובץ ההגדרות.');
  NumberPage.Add('מספר עמדה:', False);

  ServerPage := CreateInputQueryPage(NumberPage.ID, 'חיבור לשרת הניהול',
    'לא נמצא kiosk-station.json ליד קובץ ההתקנה, לכן צריך פרטים ידניים.',
    'אפשר גם להוריד בלוח הניהול "קובץ הגדרות להתקנה", לשים אותו ליד קובץ ההתקנה ולהפעיל שוב.');
  ServerPage.Add('כתובת השרת (למשל 192.168.1.10:8443):', False);
  ServerPage.Add('מזהה העמדה (למשל LAB-01):', False);
  ServerPage.Add('קוד רישום חד-פעמי:', False);
  ServerPage.Add('טביעת אצבע של השרת:', False);
  ServerPage.Add('שם משתמש הקיוסק ב-Windows:', False);
  ServerPage.Values[4] := 'kiosk';

  SecretPage := CreateInputQueryPage(ServerPage.ID, 'סיסמה מקומית ליציאה מהקיוסק',
    'הסיסמה של העמדה הזו. היא עובדת גם בלי שרת. יוצאים מהקיוסק רק ב-F8.',
    'סיסמת השרת (מלוח הניהול) תעבוד במקביל. אפשר לשנות את הסיסמה המקומית בכלי הניהול בעמדה או בלוח הניהול.');
  SecretPage.Add('סיסמה מקומית (6 תווים לפחות):', True);
  SecretPage.Add('שוב:', True);
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if (PageID = NumberPage.ID) and not HasConfig then Result := True;
  if (PageID = ServerPage.ID) and HasConfig then Result := True;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var i, n: Integer;
begin
  Result := True;
  if CurPageID = NumberPage.ID then begin
    n := StrToIntDef(Trim(NumberPage.Values[0]), 0);
    if (n < 1) or (n > 999) then begin
      MsgBox('מספר עמדה בין 1 ל-999.', mbError, MB_OK); Result := False; Exit; end;
  end;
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

// cancelled or failed after PrepareToInstall stopped the service: the station must not stay unlocked
procedure DeinitializeSetup;
var rc: Integer;
begin
  if StoppedService and not Installed then
    Exec('sc.exe', 'start KioskService', '', SW_HIDE, ewWaitUntilTerminated, rc);
end;

procedure CurStepChanged(CurStep: TSetupStep);
var rc: Integer; params: string; summary: AnsiString;
begin
  if CurStep <> ssPostInstall then Exit;
  Installed := True;
  // the exit password goes through the environment, not the command line
  SetEnvironmentVariable('KIOSK_EXIT_PASSWORD', SecretPage.Values[0]);
  params := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\station-setup.ps1') + '"' +
    ' -InstallDir "' + ExpandConstant('{app}') + '"';
  if HasConfig then
    params := params + ' -Config "' + ConfigPath + '" -Number ' + IntToStr(StrToIntDef(Trim(NumberPage.Values[0]), 0))
  else
    params := params +
      ' -Server "' + Trim(ServerPage.Values[0]) + '"' +
      ' -Station "' + Trim(ServerPage.Values[1]) + '"' +
      ' -Token "' + Trim(ServerPage.Values[2]) + '"' +
      ' -CaFingerprint "' + Trim(ServerPage.Values[3]) + '"' +
      ' -KioskUser "' + Trim(ServerPage.Values[4]) + '"';
  if not Exec(PowerShellExe, params, '', SW_HIDE, ewWaitUntilTerminated, rc) or (rc <> 0) then
    MsgBox('ההגדרה נכשלה. הפרטים בקובץ kiosk-station-setup.log שבתיקיית TEMP.' + #13#10 +
      'סיבות נפוצות: השרת לא זמין, מפתח ההתקנה פג או נוצל, או שה-IP כבר תפוס.', mbError, MB_OK)
  else if LoadStringFromFile(ExpandConstant('{%TEMP}\kiosk-station-result.txt'), summary) then
    MsgBox('העמדה מוכנה.' + #13#10 + String(summary) + #13#10 + 'המחשב יופעל מחדש ויעלה ישר לקיוסק.', mbInformation, MB_OK);
  SetEnvironmentVariable('KIOSK_EXIT_PASSWORD', '');
end;

function InitializeUninstall: Boolean;
var rc: Integer;
begin
  // removing the kiosk requires the exit password (FR-I5); the local admin tool
  // asks for it and checks it with the service files
  Result := Exec(ExpandConstant('{app}\kiosk-local-admin.exe'), '--verify-exit', '', SW_SHOW, ewWaitUntilTerminated, rc) and (rc = 0);
  if not Result then
    MsgBox('ההסרה בוטלה: נדרשת סיסמת היציאה.', mbError, MB_OK);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var rc: Integer;
begin
  if CurUninstallStep = usUninstall then
    Exec(PowerShellExe, '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\station-uninstall.ps1') + '"', '', SW_HIDE, ewWaitUntilTerminated, rc);
end;
