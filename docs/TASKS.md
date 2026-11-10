# לוח משימות — Kiosk v2

שני מתכנתים (או יותר) עובדים במקביל. הלוח הזה הוא מקור האמת למי עושה מה.

## איך לוקחים משימה

1. `git pull` — תמיד לפני שלוקחים.
2. בוחרים משימה במצב `פתוח` שכל התלויות שלה `גמור`.
3. משנים את המצב ל-`בעבודה — <שם>` ואת התאריך, ועושים קומיט **רק על הקובץ הזה**:
   `git commit -m "claim T-xx" docs/TASKS.md && git push`
   אם ה-push נכשל (מישהו אחר לקח באותו רגע) — `git pull --rebase`, ובודקים שוב שהמשימה עדיין פנויה.
4. עובדים. דוחפים לעתים קרובות (כל שינוי שעובר בדיקות), כדי שהשני יראה.
5. בסיום: קוד + בדיקות שעוברות (`go test ./...` וגם `python -m pytest -q`), המצב ל-`גמור`, קומיט ו-push.
6. נתקעים? כותבים את השאלה ב-[QUESTIONS.md](QUESTIONS.md), בוחרים ברירת מחדל וממשיכים. לא עוצרים.

כללים: לא נוגעים בקבצים של משימה שמישהו אחר מחזיק בלי לתאם. משימה שלא זזה 3 ימים — מותר לשאול אם לשחרר אותה.
אל תשבור את `agent/` הישן. אל תריץ את ה-EXE של העמדה על מחשב עבודה — הוא נועל את המסך.

## משימות

| # | משימה | תלויות | תיקיות | מצב |
|---|---|---|---|---|
| T-01 | שרת: אחסון (משתמשים, יומן תנועות, ביקורת משורשרת, מתגים) | — | internal/server/store | גמור |
| T-02 | שרת: CA, טוקן רישום, mTLS, מפתח חתימה | T-01 | internal/pki, internal/server/identity | גמור |
| T-03 | שרת: חשבונאות זמן/קרדיט/מכסות, אזור אישי | T-01 | internal/server/accounting | גמור |
| T-04 | שרת: Hub, דופק, תור פקודות, מדיניות חתומה | T-02, T-03 | internal/server/hub, internal/server/policy | גמור |
| T-05 | סיסמת יציאה מהקיוסק: בשרת (לוח ניהול, לכל עמדה), נמשכת בכל עלייה, שינוי מקומי מהעמדה מסונכרן לשרת | T-04 | internal/server/..., internal/protocol | גמור (צד שרת; צד העמדה ב-T-10 וב-T-14) |
| T-06 | שרת: API ניהול + כניסת מנהל עם 2FA (TOTP) והרשאות לפי תפקיד | T-04 | internal/server/httpapi | גמור |
| T-07 | שרת: לוח ניהול בדפדפן (מוטמע ב-EXE), תצוגה חיה, משתמשים, מדיניות, עמדות, פקודות | T-06 | internal/server/web | גמור |
| T-08 | שרת: EXE `cmd/kiosk-server` (קונפיג, הפעלה, שירות Windows) | T-06 | cmd/kiosk-server | גמור |
| T-09 | שרת: ייבוא חד-פעמי מהגיליון הקיים (משתמשים, פרופילים) | T-01 | cmd/kiosk-import | פתוח |
| T-10 | עמדה: שירות Windows, רישום, חיבור לשרת, מטמון מדיניות עם `valid_until`, LOCK/GRACE | T-04 | cmd/kiosk-service, internal/service/core | גמור |
| T-11 | עמדה: חומת אש לכל משתמש (default-deny), פרוקסי רשימה-לבנה, חסימת QUIC/DoH, שומר הגדרות | T-10 | internal/service/net | בעבודה — Claude (10/11) |
| T-12 | עמדה: Named Pipe מוגן, `CreateProcessAsUser`, Watchdog (הפעלה מחדש → אתחול → הסגר) | T-10 | internal/service/proc, internal/service/pipe | פתוח |
| T-13 | Shell בפייתון: נעילה, אזור אישי, שעון, משגר, יציאה בסיסמה — רק מבקש דרך ה-Pipe | T-12 | kiosk/shell | פתוח |
| T-14 | תוכנת ניהול מקומית בעמדה (שינוי סיסמת יציאה, מצב תחזוקה, אבחון) | T-05, T-12 | cmd/kiosk-local-admin | פתוח |
| T-15 | שליטה מרחוק מובנית + צילומי מסך דרך שרת הניהול | T-07, T-10 | internal/service/remote, internal/server/remote | פתוח |
| T-16 | התקנה: Inno Setup לעמדה ולשרת, נעילת מערכת, CI ו-Release ב-Actions | T-08, T-13 | installer, .github | פתוח |
| T-17 | מטריצת העקיפות (אפיון §12) כבדיקות חוזרות + תיעוד | T-16 | tests/bypass | פתוח |

## הערות למשימות

**סיסמת יציאה (T-05 → T-10, T-13, T-14).** השרת מוכן: הסיסמה מגיעה כ-hash של argon2id בתוך המדיניות החתומה (`Policy.ExitPassword`), בכל חיבור (כלומר בכל עלייה) ובכל רענון. מה שנשאר בעמדה:
- **T-10:** לשמור את ה-hash עם המדיניות במטמון. כשאין שרת, משתמשים בגרסה החדשה מבין שתיים: מה שבמטמון, או שינוי מקומי שעוד לא סונכרן (`protocol.NewerExit`). אין hash = אי אפשר לצאת.
- **T-14:** כלי הניהול המקומי מבקש את הסיסמה הנוכחית, מאמת אותה בשירות דרך ה-Pipe, יוצר hash חדש עם `passwd.Strong`, והשירות שולח `exit_password` (רק את ה-hash) לשרת. אם השרת עונה `stale`, מנהל שינה אחרי זה, והעמדה מקבלת את החדשה במדיניות הבאה. אם אין שרת, השינוי נשמר מקומית ונשלח בחיבור הבא.
- **T-13:** כפתור "יציאה" במסך הנעילה. הסיסמה נבדקת בשירות, לא ב-Shell, וכל יציאה נרשמת ביומן.
- **T-06/T-07:** בלוח הניהול קוראים ל-`hub.SetExitPassword` (לכולם או לעמדה) ול-`ClearStationExitPassword`. מציגים רק מטא-דאטה: מתי, מי ומאיפה (`ListExitPasswords`).

**API ניהול (T-06 → T-07).** כל הנקודות תחת `/api/v1/admin/` — רשימה מלאה ב-`AdminRoutes` (internal/server/httpapi/admin_routes.go). כניסה: `POST login` → `next` = `done` / `totp` / `enroll_totp` (מחזיר `secret` + `otpauth_url` להצגה כ-QR) → `POST login/totp`. העוגייה HttpOnly+SameSite=Strict; כל בקשה שאינה GET חייבת כותרת `X-CSRF-Token` (הערך מגיע בתשובת הכניסה וב-`GET me`). זרם חי: `GET events` (SSE). הרשאות לפי תפקיד ב-`RolePerms`. טעינת יתרה מחייבת `idem_key` (לחיצה כפולה לא מחייבת פעמיים). המנהל הראשון נוצר רק משורת הפקודה (`CreateFirstAdmin`, T-08).

**הרצת השרת (T-08).** `go build -o kiosk-server.exe ./cmd/kiosk-server`. בפעם הראשונה: `kiosk-server -create-admin root` (הסיסמה מ-`KIOSK_ADMIN_PASSWORD` או מהקלט), ואחר כך `kiosk-server` (ברירות מחדל: פורט 8443, נתונים ב-`%ProgramData%\TSOOL GEE\KioskServer`). תעודת ה-CA לעמדות נמצאת ב-`ca.pem` שבתיקיית הנתונים, וגם ב-`https://<שרת>:8443/ca.pem`. כשהשרת מותקן כשירות בשם `KioskServer`, הוא מזהה זאת לבד. ריצה בלי הרשאות מנהל לא נועלת את תיקיית הנתונים, וזה בכוונה (מצב פיתוח).

**לוח הניהול (T-07).** HTML/JS/CSS רגילים, בלי ספריות חיצוניות (ה-CSP מתיר רק `'self'`), מוטמעים ב-EXE מ-`internal/server/web/static`. כל שינוי שם דורש בנייה מחדש של השרת. לפיתוח: `kiosk-server -data .devdata -listen 127.0.0.1:8443 -dev-http 127.0.0.1:8099`, ואז פותחים את http://127.0.0.1:8099 (HTTP מקומי בלבד, בלי TLS). התיקייה `.devdata/` לא נכנסת ל-git. בכניסה הראשונה מוצג מפתח להקלדה באפליקציית האימות; אין עדיין קוד QR.

**שירות העמדה (T-10).** הקוד ב-`internal/service/core`, ה-EXE ב-`cmd/kiosk-service` (`enroll` / `run` / `status`, וגם שירות Windows בשם `KioskService`). הנתונים נשמרים ב-`%ProgramData%\TSOOL GEE\KioskService`, והמפתח הפרטי מוצפן ב-DPAPI של המחשב. הרישום בודק את טביעת האצבע של ה-CA, שמוצגת בלוח הניהול ליד קוד הרישום. מה שמתחבר מכאן הלאה:
- **T-11/T-12:** מממשים את הממשק `core.Actions` (נעילה, ניתוק, הודעה, הפעלה מחדש, תחזוקה, צילום מסך, יציאה מהקיוסק) ואת `core.IntegrityFunc`. כרגע כל בדיקות השלמות מדווחות כ-`unchecked`, וזה בכוונה. אירועים מדווחים עם `Station.ReportEvent`. אכיפה מסתמכת על `Station.Policy()`, ורק כש-`PolicyUsable()` מחזיר true.
- **T-12/T-13:** ה-Shell מדבר עם `Station` דרך ה-Pipe: `Snapshot`, `Login`, `Enter`, `Personal`, `Logout`, `ExitKiosk(pw)`, `ChangeExitPassword`. כל שינוי מגיע ב-`OnChange`.
- כשאין שרת: אחרי `DisconnectTolerance` (30 שנ') חל ה-fail mode מהמדיניות. במצב LOCK הסשן נסגר. במצב GRACE הוא ממשיך עד שהיתרה המקומית נגמרת, ובחיבור הבא העמדה מדווחת לשרת על הזמן שנוצל בלי שרת. כניסה חדשה תמיד מחייבת שרת.
