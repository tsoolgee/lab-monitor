שרת הניהול לחדר המחשבים — הוראות
===================================

מה יש כאן
  KioskServer-Setup-<גרסה>.exe   התקנה רגילה (מומלץ). מתקין שירות Windows בשם KioskServer,
                                   פותח את פורט 8443 בחומת האש ויוצר את המנהל הראשון.
  KioskServer-Portable-<גרסה>.zip  אותם קבצים בלי התקנה:
     kiosk-server.exe    השרת עצמו
     kiosk-import.exe    ייבוא חד-פעמי של משתמשים ופרופילים מהמערכת הישנה

התקנה רגילה
  1. מריצים את KioskServer-Setup כמנהל, ממלאים שם משתמש וסיסמה למנהל הראשון.
  2. פותחים בדפדפן  https://<כתובת השרת>:8443
     (הדפדפן יזהיר על תעודה — השרת משתמש ב-CA פנימי משלו. אפשר להוסיף את
      https://<כתובת השרת>:8443/ca.pem לאישורים המהימנים כדי שהאזהרה תיעלם)
  3. בכניסה הראשונה מגדירים אפליקציית אימות (Google/Microsoft Authenticator).
  4. בלשונית "עדכונים": מזינים טוקן GitHub לקריאה בלבד — מאז השרת והעמדות מתעדכנים לבד.
  5. בלשונית "רישום עמדות": "קובץ הגדרות להתקנה" → kiosk-station.json, ושמים אותו ליד
     KioskStation-Setup בכל עמדה.

הרצה בלי התקנה (Portable)
  kiosk-server.exe -create-admin admin        (פעם ראשונה; הסיסמה מתבקשת)
  kiosk-server.exe                            (רץ רק כל עוד החלון פתוח)
  כשירות Windows (עולה עם המחשב, בלי כניסה למשתמש, רץ כ-SYSTEM) — בחלון מנהל:
  kiosk-server.exe -install-service
  kiosk-server.exe -uninstall-service         (הסרה)
  הנתונים ב-%ProgramData%\TSOOL GEE\KioskServer

גישה ללוח הניהול מבחוץ (Cloudflare Tunnel)
  מפנים את הטאנל ל-  https://localhost:8443
  ובהגדרות ה-Origin של הטאנל: noTLSVerify: true  (השרת משתמש בתעודה פנימית)
  - עובד ללוח הניהול בלבד. העמדות מתחברות ישירות ברשת הפנימית; נקודות החיבור של
    העמדות חסומות אוטומטית לכל מה שמגיע דרך הטאנל.
  - השרת מזהה את ה-IP האמיתי של מי שנכנס מבחוץ (חסימת ניסיונות, IP מורשים ליומן).
  - מומלץ מאוד לשים מעל הטאנל Cloudflare Access (Zero Trust) כשכבת כניסה נוספת,
    ולהשאיר את האימות הדו-שלבי של הלוח פעיל.

ייבוא מהמערכת הישנה (פעם אחת, כשהשרת כבוי)
  kiosk-import.exe -cache directory-cache.json -dry-run
  kiosk-import.exe -cache directory-cache.json
  (directory-cache.json נמצא בתיקיית הנתונים של כל עמדה ישנה. מחקו אותו אחרי הייבוא —
   יש בו סיסמאות גלויות.)

גיבוי
  כל המידע בתיקייה %ProgramData%\TSOOL GEE\KioskServer (kiosk.db + התיקיות שבה).
  מגבים אותה כשהשירות KioskServer עצור.
