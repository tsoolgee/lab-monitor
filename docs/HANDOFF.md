# Kiosk v2 — מסמך העברה

המסמך מרכז את מצב הפרויקט ומכיל פרומפט מוכן להמשך העבודה. העבודה מחולקת למשימות ב-[TASKS.md](TASKS.md). **כל מתכנת לוקח משימה שם (claim + push) לפני שהוא מתחיל.** שאלות נאספות ב-[QUESTIONS.md](QUESTIONS.md) ונשאלות בבת אחת, לא באמצע העבודה.

## מה הפרויקט

מערכת ניהול מאובטחת לחדר מחשבים ברשת מקומית. יש שרת ניהול מרכזי, ובכל עמדה שירות SYSTEM שאוכף את המדיניות ו-Shell בלי הרשאות שמציג את הממשק. האפיון המלא: `Kiosk_System_Specification_v2.md`, ומזהי דרישות כמו `FR-S1` ו-`SEC-N2` מפנים אליו. העקרונות: Fail-closed, השרת הוא מקור האמת, האכיפה נעשית במערכת ההפעלה ולא בממשק, והכול חתום ומבוקר.

## מצב נוכחי (10/11/2026)

כל 17 המשימות ב-[TASKS.md](TASKS.md) נכתבו, נבדקו בבדיקות אוטומטיות ונדחפו. ההערות בתחתית TASKS.md מתעדות כל רכיב.

**מה עוד לא נבדק בפועל:** שום דבר לא רץ עדיין על עמדת Windows אמיתית. זה כולל את חומת האש לפי משתמש, הפעלת תוכנות בשם המשתמש, ה-Watchdog, הכניסה האוטומטית, החלפת ה-Shell והזרקת הקלט. הצעד הבא הוא VM עם ה-Release, והרצת [tests/bypass/vm-checks.ps1](../tests/bypass/vm-checks.ps1) לפי [BYPASS-MATRIX.md](BYPASS-MATRIX.md).

## מבנה הקוד

- `cmd/kiosk-server`, `internal/server/*`: השרת. כולל אחסון ב-SQLite, CA, חשבונאות, Hub, API, ולוח ניהול שמוטמע ב-EXE.
- `cmd/kiosk-service`, `internal/service/*`: השירות בעמדה. כולל את הליבה, הרשת (netguard), התהליכים (proc), ה-Pipe, הצילום (screen) ונעילת המשתמש (userlock).
- `kiosk/shell`, `kiosk/localadmin`: ה-Shell וכלי הניהול המקומי, בפייתון.
- `cmd/kiosk-import`: ייבוא מהמערכת הישנה.
- `installer/`, `.github/workflows/kiosk-v2.yml`: התקנות Inno ו-CI. תגית `v2.*` יוצרת Release.
- `agent/`: הגרסה הישנה שרצה היום. **לא לשבור אותה.**

## סביבת בנייה

- Go 1.27 נייד ב-`C:\Users\USER\.go-sdk\go\bin`. בדיקות: `go test ./...` וגם `python -m pytest -q`.
- פיתוח מקומי, בלי לגעת במחשב:
  - `kiosk-server -data .devdata -listen 127.0.0.1:8443 -dev-http 127.0.0.1:8099`
  - `kiosk-service run -data .devdata\station -dev-pipe`
  - `KIOSK_SHELL_WINDOWED=1 python -m kiosk.shell`
- **חשבון GitHub:** סשנים אחרים במחשב מחליפים את החשבון הפעיל של gh. לדחוף עם `GH_TOKEN=$(gh auth token -u tsoolgee) git push`.
- אסור להריץ את השירות כשירות אמיתי, את ה-Shell במסך מלא או את ה-EXE הישן על מחשב עבודה: הם נועלים אותו.

---

## פרומפט להמשך — להעתיק לאייג'נט הבא

```
אתה ממשיך את פרויקט Kiosk v2 בריפו tsoolgee/lab-monitor (Documents/CLAOD/lab-monitor).
קרא קודם את docs/HANDOFF.md, docs/TASKS.md (כולל ההערות בסוף), docs/QUESTIONS.md ו-docs/BYPASS-MATRIX.md.

כללי עבודה:
- לפני כל משימה: git pull, claim בקומיט נפרד על docs/TASKS.md, ואז push. לדחוף כל שינוי שעובר בדיקות.
- לא לעצור על שאלות: לבחור ברירת מחדל סבירה, לרשום את השאלה ב-docs/QUESTIONS.md ולהמשיך.
- Go לשרת ולשירות, Python ל-Shell. בדיקות: go test ./... וגם python -m pytest -q.
- עקרונות שלא מתפשרים עליהם: Fail-closed, השרת מקור האמת, אכיפה במערכת ההפעלה, ה-Shell רק מבקש, הכול חתום ומבוקר.
- GitHub: החשבון tsoolgee, והוא התורם היחיד. בלי Co-Authored-By ובלי אזכור של Claude בקומיטים.
- לענות תמיד בעברית.

התחל מבדיקת VM (התקנה מה-Release והרצת tests/bypass/vm-checks.ps1), ותקן כל FAIL.
```
