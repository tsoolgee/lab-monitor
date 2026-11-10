# מעקב חדר מחשבים — LabMonitorAgent

סוכן Windows לחדר מחשבים: מסך כניסה נעול עם ת.ז. וסיסמה, רק תוכנות מאושרות רצות, צילום מסך תקופתי, וכל הנתונים נשלחים ל-Google Sheet ול-Drive דרך Apps Script.

> **הערת שחזור:** קוד המקור נמחק ושוחזר מתוך `LabMonitorAgent.exe` (PyInstaller, Python 3.15.0b3).
> כל 9 המודולים שוחזרו ידנית מהבייטקוד ונבדקו: הם מתקמפלים לבייטקוד **זהה** למקור (כולל docstrings ו-type hints).
> הערות רגילות (`#`) לא נשמרות ב-EXE, ולכן ההערות בקוד נכתבו מחדש.
> `Code.gs` (צד ה-Apps Script) **לא** היה בתוך ה-EXE — הוא שמור בעורך ה-Apps Script של ה-Sheet "מעקב אחר מחשבים", וצריך להעתיק אותו משם ל-`agent/appscript/Code.gs`.

## מה התוכנה עושה

לולאה אינסופית: **נעילה → זיהוי → ניטור + צילום → יציאה → חוזר חלילה.**

1. **מסך כניסה** (`lockscreen.py`) — חלון מלא, תמיד-עליון, בלי סגירה; Alt+F4 / Esc / Ctrl+W נבלעים. מזינים ת.ז. + סיסמה.
2. **אימות** (`directory.py`) — רשימת המשתמשים והפרופילים נמשכת מה-Sheet לפני כל כניסה ונשמרת במטמון מקומי (`directory-cache.json`), כך שגם בלי אינטרנט אפשר להיכנס. ת.ז. מנורמלת ל-9 ספרות, השוואת סיסמה בזמן קבוע (`hmac.compare_digest`), סיסמה ריקה לעולם לא עוברת.
3. **קוד מנהל-על** קבוע `12120000` בשני השדות — פותח את שולחן העבודה ועוצר את הניטור עד ההפעלה הבאה (`agent_main.py`).
4. **ניטור תוכנות** (`monitor.py` + `matcher.py`) — כל שנייה סורק תהליכים חדשים ומחליט:
   - תוכנות מערכת (cmd, PowerShell, מנהל המשימות, regedit, mmc, control...) — **תמיד חסומות**.
   - כל דבר שרץ מתוך `C:\Users\`, `C:\Windows\Temp\`, `C:\ProgramData\` — חסום (חוסם EXE נייד).
   - מותר רק מה שבפרופיל של המשתמש: לפי נתיב/תיקייה, hash, או חותם דיגיטלי (החותם עוד לא ממומש → לא מתאים לעולם).
   - אחרת — נסגר (`kill`), אלא אם `enforce_block=false` (מצב ביקורת בלבד).
   - כל אירוע נרשם בגיליון.
   - פרופיל בסיס: Word, קורא PDF, תורת אמת, אוצריא.
5. **צילום מסך** (`capture.py`) — כל 10 שניות, מוקטן לרוחב 1366, WebP באיכות 60, עולה ל-Drive (תיקייה לכל משתמש, שם = תאריך ושעה).
6. **סרגל צף** (`float_button.py`) — שם המשתמש, שעון זמן הפעלה, כפתור "יציאה", נגרר. יציאה אוטומטית אחרי 20 דקות בלי מקלדת/עכבר.
7. **דופק** — כל 60 שניות שולח "alive" לגיליון ("הדלקה" בפעם הראשונה).
8. **תור לא מקוון** — אם השליחה נכשלת, הנתונים נשמרים ב-`C:\ProgramData\LabMonitor\queue\` (אבל כרגע אין קוד ששולח את התור מחדש).

### תקשורת (`cloudsync.py`)
POST ל-Web App של Apps Script עם `secret`, פעולות: `session_open`, `session_close`, `heartbeat`, `event`, `screenshot`; ו-GET `action=directory` שמחזיר `{ok, users, profiles}` (מטמון 20 שניות). `truststore` מאפשר לעבוד מאחורי נטפרי.

### הגדרות (`config.py`)
`C:\ProgramData\LabMonitor\config.json` דורס את ברירות המחדל:
`station_id`, `capture_interval_seconds`, `image_quality`, `heartbeat_seconds`, `idle_logout_minutes`, `enforce_block`, `webapp_url`, `webapp_secret`.

## מבנה

```
agent/
  agent_main.py    נקודת הכניסה והתזמור
  config.py        הגדרות + פרופיל בסיס
  matcher.py       מנוע ההחלטה (מותר/חסום)
  monitor.py       סריקת תהליכים וסגירה
  directory.py     משתמשים/פרופילים + מטמון
  cloudsync.py     Apps Script Web App
  capture.py       צילום מסך WebP
  lockscreen.py    מסך הכניסה
  float_button.py  הסרגל הצף
  test_matcher.py  בדיקות מול spec/match-vectors.json
  build.py         בניית EXE
  install.ps1      התקנה כשירות מוגן
docs/              התמליל המקורי וההוראות
```

## בנייה

```
cd agent
pip install -r requirements.txt pyinstaller
python test_matcher.py
python build.py        # → agent/dist/LabMonitorAgent.exe
```

GitHub Actions בונה בכל push; תגית `v*` יוצרת Release.

## ידוע / לשיפור
- `install.ps1` יוצר שירות שמריץ את ה-EXE ישירות כ-SYSTEM — אבל ה-EXE הוא אפליקציית GUI ולא שירות Windows אמיתי, ובגלל Session 0 מסך הכניסה לא יוצג למשתמש. צריך מעטפת שירות שמפעילה את הסוכן בסשן המשתמש.
- התור הלא-מקוון נכתב אבל אף פעם לא נשלח מחדש.
- כתובת ה-Web App והסוד צרובים בקוד.
- אימות חותם דיגיטלי (Authenticode) לא ממומש.
