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
Source: "station-harden.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "station-uninstall.ps1"; DestDir: "{app}"; Flags: ignoreversion
; the file browser for kiosk users (tsoolgee/kosher-explorer); the server allows it for everyone by default
Source: "dist\KosherExplorer.exe"; DestDir: "{commonpf}\TSOOL GEE\Kosher Explorer"; Flags: ignoreversion

[Icons]
Name: "{commonprograms}\ניהול עמדה"; Filename: "{app}\kiosk-local-admin.exe"

[Code]
var
  NumberPage, ServerPage, SecretPage, HoursPage: TInputQueryWizardPage;
  InfoPage: TOutputMsgWizardPage;
  HardenPage, BiosPage: TInputOptionWizardPage;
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
  InfoPage := CreateOutputMsgPage(wpWelcome, 'מה ההתקנה תעשה',
    'התקנת עמדה בחדר המחשבים, צעד אחרי צעד.',
    '1. חיבור העמדה לשרת הניהול (מספר העמדה, או פרטי שרת).' + #13#10 +
    '2. סיסמה מקומית ליציאה מהקיוסק (F8).' + #13#10 +
    '3. הגדרות אבטחה וחשמל: חסימת סביבת השחזור, בלי שינה, הדלקה דרך הרשת ושעות לעדכוני Windows.' + #13#10 +
    '4. רשימת בדיקה למסך ההגדרות של המחשב (BIOS) — דברים שאפשר לעשות רק ידנית.' + #13#10 +
    '5. התקנה, בדיקה של כל שלב, וסיכום.' + #13#10#13#10 +
    'בסוף המחשב יופעל מחדש ויעלה ישר לקיוסק.' + #13#10 +
    'כדאי להתקין קודם את התוכנות שיהיו מותרות (Office, דפדפן) ואת המדפסת, אם יש הדפסה בתשלום.');
  NumberPage := CreateInputQueryPage(InfoPage.ID, 'מספר העמדה',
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

  HardenPage := CreateInputOptionPage(SecretPage.ID, 'הגדרות אבטחה וחשמל',
    'מה להגדיר במחשב הזה. מומלץ להשאיר הכל מסומן.',
    'כל סעיף נבדק אחרי שהוא מבוצע, והתוצאה מופיעה בסיכום.', False, False);
  HardenPage.Add('חסימת סביבת השחזור של Windows וביטול השחזור האוטומטי באתחול (אבטחה: אי אפשר לעקוף את הקיוסק דרכם)');
  HardenPage.Add('בלי שינה ובלי תרדמה, וכיבוי "הפעלה מהירה" (שכל הפעלה תהיה נקייה)');
  HardenPage.Add('הדלקה דרך הרשת (כרטיס הרשת יוכל להעיר את המחשב)');
  HardenPage.Add('שעות פעילות לעדכוני Windows (בלי הפעלה מחדש בשעות האלה)');
  HardenPage.Values[0] := True;
  HardenPage.Values[1] := True;
  HardenPage.Values[2] := True;
  HardenPage.Values[3] := True;

  HoursPage := CreateInputQueryPage(HardenPage.ID, 'שעות פעילות לעדכוני Windows',
    'בשעות האלה Windows לא יפעיל את המחשב מחדש בגלל עדכונים.',
    'שעות שלמות 0 עד 23 (למשל 8 עד 23). עד 18 שעות בין ההתחלה לסוף.');
  HoursPage.Add('שעת התחלה:', False);
  HoursPage.Add('שעת סיום:', False);
  HoursPage.Values[0] := '8';
  HoursPage.Values[1] := '23';

  BiosPage := CreateInputOptionPage(HoursPage.ID, 'בדיקה במסך ההגדרות של המחשב (BIOS)',
    'את אלה אי אפשר לשנות מתוך Windows. נכנסים למסך ההגדרות בהדלקת המחשב (בדרך כלל F2, F10, Del או Esc).',
    'סמנו את מה שכבר עשיתם. אפשר להמשיך גם בלי, ולעשות את זה אחר כך.', False, False);
  BiosPage.Add('סיסמה למסך ההגדרות (BIOS)');
  BiosPage.Add('אתחול רק מהדיסק הפנימי — בלי דיסק-און-קי, תקליטור או רשת');
  BiosPage.Add('אתחול מאובטח (Secure Boot) פעיל');
  BiosPage.Add('הדלקה אוטומטית אחרי הפסקת חשמל');
  BiosPage.Add('הדלקה דרך הרשת (Wake on LAN)');
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := False;
  if (PageID = NumberPage.ID) and not HasConfig then Result := True;
  if (PageID = ServerPage.ID) and HasConfig then Result := True;
  if (PageID = HoursPage.ID) and not HardenPage.Values[3] then Result := True;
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
  if CurPageID = HoursPage.ID then begin
    i := StrToIntDef(Trim(HoursPage.Values[0]), -1);
    n := StrToIntDef(Trim(HoursPage.Values[1]), -1);
    if (i < 0) or (i > 23) or (n < 0) or (n > 23) or (i = n) then begin
      MsgBox('שעות בין 0 ל-23, וההתחלה שונה מהסוף.', mbError, MB_OK); Result := False; Exit; end;
  end;
  if CurPageID = BiosPage.ID then
    for i := 0 to 4 do
      if not BiosPage.Values[i] then begin
        Result := MsgBox('חלק מהסעיפים לא סומנו. בלי סיסמה למסך ההגדרות ובלי אתחול רק מהדיסק אפשר לעקוף את הקיוסק.' + #13#10#13#10 +
          'להמשיך בכל זאת? (אפשר להשלים אחר כך)', mbConfirmation, MB_YESNO) = IDYES;
        Exit;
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

// the security / power steps chosen in the wizard, each one checked; a Hebrew summary
function HardenLine(lines: TArrayOfString; key, title: string): string;
var i: Integer; v: string;
begin
  v := 'skip';
  for i := 0 to GetArrayLength(lines) - 1 do
    if Pos(key + '=', lines[i]) = 1 then v := Copy(lines[i], Length(key) + 2, 20);
  if v = 'ok' then Result := '✓ ' + title
  else if v = 'fail' then Result := '✗ ' + title + ' — לא הצליח, כדאי לבדוק ידנית'
  else if v = 'unknown' then Result := '? ' + title + ' — לא ידוע (מחשב ישן?)'
  else Result := '';
  if Result <> '' then Result := Result + #13#10;
end;

function HardenSummary: string;
var rc: Integer; params: string; lines: TArrayOfString;
begin
  params := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\station-harden.ps1') + '"';
  if HardenPage.Values[0] then params := params + ' -Recovery';
  if HardenPage.Values[1] then params := params + ' -Power';
  if HardenPage.Values[2] then params := params + ' -WakeOnLan';
  if HardenPage.Values[3] then
    params := params + ' -ActiveStart ' + IntToStr(StrToIntDef(Trim(HoursPage.Values[0]), 8)) +
      ' -ActiveEnd ' + IntToStr(StrToIntDef(Trim(HoursPage.Values[1]), 23));
  Exec(PowerShellExe, params, '', SW_HIDE, ewWaitUntilTerminated, rc);
  Result := 'הגדרות האבטחה והחשמל:' + #13#10;
  if LoadStringsFromFile(ExpandConstant('{%TEMP}\kiosk-harden-result.txt'), lines) then begin
    Result := Result +
      HardenLine(lines, 'winre', 'סביבת השחזור של Windows כבויה') +
      HardenLine(lines, 'bootrecovery', 'השחזור האוטומטי באתחול כבוי') +
      HardenLine(lines, 'power', 'בלי שינה, תרדמה והפעלה מהירה') +
      HardenLine(lines, 'wol', 'הדלקה דרך הרשת בכרטיס הרשת') +
      HardenLine(lines, 'updatehours', 'שעות פעילות לעדכוני Windows') +
      HardenLine(lines, 'secureboot', 'אתחול מאובטח (Secure Boot) פעיל');
  end else
    Result := Result + 'לא התקבלה תוצאה (הפרטים ב-kiosk-station-setup.log בתיקיית TEMP)' + #13#10;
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
  else begin
    if not LoadStringFromFile(ExpandConstant('{%TEMP}\kiosk-station-result.txt'), summary) then summary := '';
    MsgBox('העמדה מוכנה ומחוברת לשרת.' + #13#10 + String(summary) + #13#10#13#10 + HardenSummary + #13#10 +
      'המחשב יופעל מחדש ויעלה ישר לקיוסק.', mbInformation, MB_OK);
  end;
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
