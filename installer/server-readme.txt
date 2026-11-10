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
  kiosk-server.exe                            (נתונים ב-%ProgramData%\TSOOL GEE\KioskServer)

ייבוא מהמערכת הישנה (פעם אחת, כשהשרת כבוי)
  kiosk-import.exe -cache directory-cache.json -dry-run
  kiosk-import.exe -cache directory-cache.json
  (directory-cache.json נמצא בתיקיית הנתונים של כל עמדה ישנה. מחקו אותו אחרי הייבוא —
   יש בו סיסמאות גלויות.)

גיבוי
  כל המידע בתיקייה %ProgramData%\TSOOL GEE\KioskServer (kiosk.db + התיקיות שבה).
  מגבים אותה כשהשירות KioskServer עצור.
