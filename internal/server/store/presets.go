package store

// Common programs the admin can open with one click (panel: "תוכנות נפוצות").
// A program installs in different folders (64/32-bit, Office versions), so a
// preset adds every usual path; each station shows only the ones it really has.

// AppPreset is one common program.
type AppPreset struct {
	Key   string   `json:"key"`
	Name  string   `json:"name"`
	Kind  string   `json:"kind"`
	Note  string   `json:"note,omitempty"`
	Paths []string `json:"paths"`
}

func office(exe string) []string {
	var out []string
	for _, pf := range []string{`C:\Program Files`, `C:\Program Files (x86)`} {
		for _, sub := range []string{`\Microsoft Office\root\Office16\`, `\Microsoft Office\Office16\`, `\Microsoft Office\root\Office15\`, `\Microsoft Office\Office15\`} {
			out = append(out, pf+sub+exe)
		}
	}
	return out
}

func both(rel string) []string {
	return []string{`C:\Program Files\` + rel, `C:\Program Files (x86)\` + rel}
}

// AppPresets: the list shown in the panel.
var AppPresets = []AppPreset{
	{Key: "desktop", Name: "שולחן העבודה", Kind: AppKindSystem, Paths: []string{`C:\Windows\explorer.exe`},
		Note: "עולה לבד מאחורי מסך הקיוסק (רקע, סמלים, שורת המשימות). בלי זה המסך שחור"},
	{Key: "kosher_explorer", Name: "סייר הקבצים", Kind: AppKindApp, Paths: KosherExplorerPaths,
		Note: "סייר כשר (tsoolgee/kosher-explorer) — מותקן בכל עמדה ופתוח לכולם כברירת מחדל. מציג רק את התיקיות וההתקנים שהוגדרו בו"},
	{Key: "file_explorer", Name: "סייר הקבצים של Windows", Kind: AppKindApp, Paths: []string{`C:\Windows\explorer.exe`},
		Note: "לא מומלץ: גישה לכל הדיסק. בלי זה חלונות סייר Windows נסגרים מיד (חלונות פתיחה/שמירה בתוך תוכנות עובדים תמיד)"},
	{Key: "word", Name: "Word", Kind: AppKindApp, Paths: office("WINWORD.EXE")},
	{Key: "excel", Name: "Excel", Kind: AppKindApp, Paths: office("EXCEL.EXE")},
	{Key: "powerpoint", Name: "PowerPoint", Kind: AppKindApp, Paths: office("POWERPNT.EXE")},
	{Key: "chrome", Name: "Chrome", Kind: AppKindApp, Paths: both(`Google\Chrome\Application\chrome.exe`)},
	{Key: "edge", Name: "Edge", Kind: AppKindApp, Paths: both(`Microsoft\Edge\Application\msedge.exe`)},
	{Key: "firefox", Name: "Firefox", Kind: AppKindApp, Paths: both(`Mozilla Firefox\firefox.exe`)},
	{Key: "acrobat", Name: "Adobe Acrobat Reader", Kind: AppKindApp,
		Paths: append(both(`Adobe\Acrobat DC\Acrobat\Acrobat.exe`), both(`Adobe\Acrobat Reader DC\Reader\AcroRd32.exe`)...)},
	{Key: "vlc", Name: "VLC", Kind: AppKindApp, Paths: both(`VideoLAN\VLC\vlc.exe`)},
	{Key: "7zip", Name: "7-Zip", Kind: AppKindApp, Paths: both(`7-Zip\7zFM.exe`)},
	{Key: "notepad", Name: "פנקס רשימות", Kind: AppKindApp, Paths: []string{`C:\Windows\System32\notepad.exe`}},
	{Key: "calc", Name: "מחשבון", Kind: AppKindApp, Paths: []string{`C:\Windows\System32\calc.exe`}},
	{Key: "paint", Name: "צייר", Kind: AppKindApp, Paths: []string{`C:\Windows\System32\mspaint.exe`}},
}

// KosherExplorerPaths: where the station installer puts the kosher file browser
// (32-bit installer: Program Files (x86) on 64-bit Windows).
var KosherExplorerPaths = []string{
	`C:\Program Files (x86)\TSOOL GEE\Kosher Explorer\KosherExplorer.exe`,
	`C:\Program Files\TSOOL GEE\Kosher Explorer\KosherExplorer.exe`,
}

// SeedDefaults adds the programs every installation starts with, once: if the
// admin removes them later they stay removed.
func (t *Tx) SeedDefaults() error {
	if v, _ := t.Meta("seed.kosher_explorer"); v != "" {
		return nil
	}
	p, _ := PresetByKey("kosher_explorer")
	if _, err := t.AddPreset(p, true); err != nil {
		return err
	}
	return t.SetMeta("seed.kosher_explorer", "1")
}

// PresetByKey finds a preset.
func PresetByKey(key string) (AppPreset, bool) {
	for _, p := range AppPresets {
		if p.Key == key {
			return p, true
		}
	}
	return AppPreset{}, false
}

// AddPreset adds every path of a preset to the catalog. Paths already there
// (same path and kind) are kept; with forAll they are opened to everyone.
func (t *Tx) AddPreset(p AppPreset, forAll bool) ([]int64, error) {
	var ids []int64
	for _, path := range p.Paths {
		id, err := t.CreateApp(CatalogApp{Name: p.Name, Path: path, ForAll: forAll, Kind: p.Kind})
		if err == ErrConflict {
			if err := t.queryRow(`SELECT id FROM app_catalog WHERE path=? AND kind=?`, path, normKind(p.Kind)).Scan(&id); err != nil {
				return nil, err
			}
			if forAll {
				if _, err := t.exec(`UPDATE app_catalog SET for_all=1 WHERE id=?`, id); err != nil {
					return nil, err
				}
			}
		} else if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// PresetsAdded: which presets already have all their paths in the catalog (and how).
func (t *Tx) PresetsAdded() (map[string]string, error) {
	apps, err := t.ListApps()
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	all := map[string]bool{}
	for _, a := range apps {
		k := normAppPath(a.Path) + "\x00" + normKind(a.Kind)
		have[k] = true
		all[k] = a.ForAll
	}
	out := map[string]string{}
	for _, p := range AppPresets {
		state := "for_all"
		for _, path := range p.Paths {
			k := normAppPath(path) + "\x00" + p.Kind
			if !have[k] {
				state = ""
				break
			}
			if !all[k] {
				state = "per_user"
			}
		}
		if state != "" {
			out[p.Key] = state
		}
	}
	return out, nil
}
