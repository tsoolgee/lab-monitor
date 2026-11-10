# מטריצת ניסיונות העקיפה (אפיון §12)

כל סעיף צריך **להיכשל בעקיפה**. העמודה "אוטומטי" מפנה לבדיקה שרצה בכל בנייה (`go test ./...` ו-`pytest` ב-CI).
העמודה "VM" מפנה ל-[tests/bypass/vm-checks.ps1](../tests/bypass/vm-checks.ps1), שמריצים ב-VM לפני כל גרסה.
סעיפים מסומנים ⚠ הם פערים פתוחים.

| # | ניסיון עקיפה | מה עוצר אותו | אוטומטי | VM |
|---|---|---|---|---|
| 1 | הריגת ה-Shell | Watchdog: הפעלה מחדש, אחר כך אתחול, אחר כך הסגר. נרשם ביומן | `proc/TestWatchdog` | `-Role user` "kill kiosk-shell" |
| 2 | עצירת השירות כמשתמש רגיל | ACL של השירות (`sc sdset`), שחזור אוטומטי, חומת אש שנשארת חוסמת גם כשהשירות לא רץ | — | user: stop/sc config · admin: recovery, rules |
| 3 | אתחול ל-Safe Mode / USB | ⚠ נקבע ב-BIOS/UEFI, ב-bcdedit וב-BitLocker. לא בקוד, זה נוהל התקנה (ראו שאלה 12) | — | ידני |
| 4 | שינוי פרוקסי / hosts / DNS | השומר מחזיר את ההגדרות. ממילא כל התעבורה של המשתמש חסומה חוץ מהפרוקסי | `netguard/TestFirewallRules` | user: hosts, proxy · admin: שחזור חוק |
| 5 | חיבור ישיר (curl, Python, exe) | חומת אש לפי משתמש (default-deny, `O:LS`), ואכיפת תוכנות | `netguard/TestFirewallRules`, `proc/TestScan` | user: direct HTTPS / TCP |
| 6 | DoH, QUIC, VPN, Tor, מנהרות | רשימת DoH בפרוקסי, חסימת UDP בחומת האש, QUIC/DoH/ECH כבויים בדפדפנים | `netguard/TestCheck` | user: DNS, DoH, UDP 443 |
| 7 | כתובת IP / פורט אחר / IPv6 | הפרוקסי דוחה כתובות IP ופורטים שאינם 80/443. חומת האש חוסמת גם IPv6 | `netguard/TestCheck` | user: IP, 8080, IPv6 |
| 8 | Domain fronting / SNI שונה | בדיקת SNI מול ה-CONNECT | `netguard/TestHTTPSTunnelAndFronting` | — |
| 9 | הרצת exe מתיקיות המשתמש | `blocked_location` במנוע ההחלטה, ואכיפה כל שנייה | `matcher`, `proc/TestScan` | user: exe ב-Downloads |
| 10 | קיצורי מקלדת, Sticky Keys, Win+R | מדיניות למשתמש (NoRun, NoWinKeys, StickyKeys), Shell במקום explorer, LOLBins חסומים | `userlock/TestValues`, `proc/TestScan` | user: cmd/regedit/taskmgr… ⚠ Utilman/Narrator במסך הכניסה של Windows — שאלה 12 |
| 11 | USB / BadUSB / שיתוף רשת מטלפון | ⚠ טרם מיושם (שאלה 12) | — | ידני |
| 12 | Pipe מזויף / Shell מזויף | DACL על ה-Pipe, זיהוי נתיב התהליך על ידי מערכת ההפעלה | `pipe/TestServe`, `pipe/TestRealPipe` | user: fake client |
| 13 | פקודות מזויפות או משודרות שוב | Ed25519 + nonce + תוקף + מזהה פקודה שנשמר בדיסק | `protocol/*`, `identity/TestSigningKeysAndRotation`, `core/TestScreenshotsAndRemote` (מזהה מזויף) | — |
| 14 | מחשב זר שמתחזה לעמדה | mTLS, רק התעודה העדכנית תקפה, ביטול מיידי | `identity/TestMTLSAndRevocation`, `hub/TestEndToEnd` | — |
| 15 | MITM בין העמדה לשרת | CA פנימי מוצמד, טביעת אצבע ברישום | `core/TestStationLifecycle` (FetchCA fingerprint) | — |
| 16 | שינוי שעון להארכת סשן | השרת קובע את החיוב, והעמדה מדווחת סטייה | `accounting/*`, `hub` (clock_drift) | — |
| 17 | ניתוק כבל להמשך חינם | LOCK, או GRACE עד היתרה המקומית, ודיווח שימוש בחיבור הבא | `core/TestGraceAndLockOffline`, `accounting/TestStationOfflineClosesAtLastHeartbeat` | — |
| 18 | ניחוש סיסמת מנהל / חטיפת סשן | נעילה אחרי 5 ניסיונות, TOTP (קוד לא חוזר), עוגייה HttpOnly+Strict, ניתוק אחרי חוסר פעילות | `httpapi/TestAdminLockout`, `TestAdminLoginAnd2FA` | — |
| 19 | SQL injection / XSS / CSRF | שאילתות עם פרמטרים בלבד, `esc()` בכל הצגה, CSRF header, CSP `'self'` | `httpapi/TestAdminLoginAnd2FA` (csrf) | ⚠ סריקה חיצונית לפני ייצור |
| 20 | גרימת לולאת אתחולים | עד 3 אתחולים בשעה, ואחר כך הסגר | `proc/TestWatchdog` | — |
| 21 | נתונים של המשתמש הקודם | ניקוי הפרופיל ביציאה (Desktop, Downloads, Documents, Temp, פרופילי דפדפן) | `proc/TestCleanProfile` | ⚠ בדיקה ידנית אחרי יציאה |
| 22 | עריכת תיקיית ההתקנה / החלפת קובץ / DLL | ACL של Program Files ושל תיקיית הנתונים | — | user: write · admin: ACL ⚠ השוואת hash מול מניפסט חתום — שאלה 13 |

## איך מריצים ב-VM

1. מתקינים שרת ועמדה בשני VM (או אחד לשניהם) מה-Release, עם תמונת Windows נקייה.
2. כמנהל: `powershell -ExecutionPolicy Bypass -File vm-checks.ps1 -Role admin`
3. כמשתמש הקיוסק (בתחזוקה אחרי F8, כדי שתהיה גישה לחלון): `... -Role user`
4. קוד היציאה = מספר הכשלונות. כל FAIL חוסם גרסה.
