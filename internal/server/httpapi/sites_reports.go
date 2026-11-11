package httpapi

import (
	"strings"
	"encoding/csv"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"lab-monitor/internal/server/store"
)

// ---- websites (item 3) ----

// SiteRoutes: website catalog, per-user sites, blocked-sites log.
func (a *Admin) SiteRoutes(mux *http.ServeMux) {
	p := "/api/v1/admin/"
	mux.HandleFunc("GET "+p+"sites", a.authed(PermView, a.listSites))
	mux.HandleFunc("POST "+p+"sites", a.authed(PermPolicy, a.createSite))
	mux.HandleFunc("PUT "+p+"sites/{id}", a.authed(PermPolicy, a.updateSite))
	mux.HandleFunc("DELETE "+p+"sites/{id}", a.authed(PermPolicy, a.deleteSite))
	mux.HandleFunc("GET "+p+"sites/blocked", a.authed(PermView, a.blockedSites))
	mux.HandleFunc("GET "+p+"users/{id}/sites", a.authed(PermView, a.userSites))
	mux.HandleFunc("PUT "+p+"users/{id}/sites", a.authed(PermUsers, a.setUserSites))
}

func (a *Admin) listSites(w http.ResponseWriter, r *http.Request, s *Session) {
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.ListSites() })
}

func (a *Admin) createSite(w http.ResponseWriter, r *http.Request, s *Session) {
	var req store.Site
	if !readJSON(w, r, 2<<10, &req) {
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		id, err := t.CreateSite(req)
		if err != nil {
			return nil, err
		}
		return map[string]int64{"id": id}, s.audit(t, "site.create", "site:"+strconvI(id), req)
	})
	a.Hub.RefreshPolicy("")
}

func (a *Admin) updateSite(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	var req store.Site
	if !readJSON(w, r, 2<<10, &req) {
		return
	}
	req.ID = id
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.UpdateSite(req); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "site.update", "site:"+strconvI(id), req)
	})
	a.Hub.RefreshPolicy("")
}

func (a *Admin) deleteSite(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.DeleteSite(id); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "site.delete", "site:"+strconvI(id), nil)
	})
	a.Hub.RefreshPolicy("")
}

func (a *Admin) blockedSites(w http.ResponseWriter, r *http.Request, s *Session) {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 || days > 180 {
		days = 7
	}
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.BlockedSites(t.Now()-int64(days)*86400, 100) })
}

func (a *Admin) userSites(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) { return t.UserSiteIDs(id) })
}

func (a *Admin) setUserSites(w http.ResponseWriter, r *http.Request, s *Session) {
	id, err := pathID(r)
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	var req struct {
		SiteIDs []int64 `json:"site_ids"`
	}
	if !readJSON(w, r, 16<<10, &req) {
		return
	}
	a.tx(w, r, func(t *store.Tx) (any, error) {
		if err := t.SetUserSites(id, req.SiteIDs); err != nil {
			return nil, err
		}
		return nil, s.audit(t, "user.sites", "user:"+strconvI(id), req.SiteIDs)
	})
	a.Hub.RefreshPolicy("")
}

// ---- reports (item 4) ----

// ReportRoutes: /reports/{kind}?from=YYYY-MM-DD&to=YYYY-MM-DD[&format=csv]
func (a *Admin) ReportRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/admin/reports/{kind}", a.authed(PermView, a.report))
}

func (a *Admin) loc(t *store.Tx) *time.Location {
	tz, _ := t.Setting(store.SetTimezone)
	if l, err := time.LoadLocation(tz); err == nil {
		return l
	}
	return time.Local
}

func (a *Admin) report(w http.ResponseWriter, r *http.Request, s *Session) {
	kind := r.PathValue("kind")
	var rows [][]string
	var header []string
	var data any
	err := a.St.WithTx(r.Context(), func(t *store.Tx) error {
		loc := a.loc(t)
		day := func(q string, def time.Time) time.Time {
			if d, err := time.ParseInLocation("2006-01-02", q, loc); err == nil {
				return d
			}
			return def
		}
		now := time.Unix(t.Now(), 0).In(loc)
		today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
		from := day(r.URL.Query().Get("from"), today.AddDate(0, 0, -30)).Unix()
		to := day(r.URL.Query().Get("to"), today).AddDate(0, 0, 1).Unix() // inclusive end day
		hm := func(sec int64) string { return fmt.Sprintf("%d:%02d", sec/3600, sec%3600/60) }
		ts := func(u int64) string {
			if u == 0 {
				return ""
			}
			return time.Unix(u, 0).In(loc).Format("2006-01-02 15:04")
		}
		switch kind {
		case "users":
			res, err := t.UsageByUser(from, to)
			data = res
			header = []string{"שם", "ת.ז.", "כניסות", "זמן (שעות:דקות)", "דקות", "עלות (₪)", "שימוש אחרון"}
			for _, x := range res {
				rows = append(rows, []string{x.Name, x.NationalID, fmt.Sprint(x.Sessions), hm(x.Seconds), fmt.Sprint(x.Seconds / 60),
					fmt.Sprintf("%.2f", float64(x.CostAgorot)/100), ts(x.LastSession)})
			}
			return err
		case "stations":
			res, err := t.UsageByStation(from, to)
			data = res
			header = []string{"עמדה", "שם", "כניסות", "זמן (שעות:דקות)", "משתמשים שונים"}
			for _, x := range res {
				rows = append(rows, []string{x.StationID, x.Name, fmt.Sprint(x.Sessions), hm(x.Seconds), fmt.Sprint(x.Users)})
			}
			return err
		case "hours":
			pts, err := t.UsagePoints(from, to)
			var byHour [24]int64
			for _, p := range pts {
				byHour[time.Unix(p[0], 0).In(loc).Hour()] += p[1]
			}
			days := max(1, (to-from)/86400)
			type hr struct {
				Hour        int     `json:"hour"`
				Seconds     int64   `json:"seconds"`
				AvgStations float64 `json:"avg_stations"` // stations busy on average in that hour
			}
			out := []hr{}
			header = []string{"שעה", "זמן כולל (שעות:דקות)", "עמדות תפוסות בממוצע"}
			for h, sec := range byHour {
				avg := float64(sec) / 3600 / float64(days)
				out = append(out, hr{h, sec, avg})
				rows = append(rows, []string{fmt.Sprintf("%02d:00", h), hm(sec), fmt.Sprintf("%.1f", avg)})
			}
			data = out
			return err
		case "apps":
			res, err := t.BlockedApps(from, to)
			data = res
			header = []string{"תוכנה", "נתיב", "פעמים", "משתמשים", "אחרון"}
			for _, x := range res {
				rows = append(rows, []string{x.AppName, x.Path, fmt.Sprint(x.Count), fmt.Sprint(x.Users), ts(x.Last)})
			}
			return err
		case "sites":
			res, err := t.BlockedSitesBetween(from, to, 500)
			data = res
			header = []string{"אתר", "ניסיונות", "עמדות", "משתמשים", "אחרון"}
			for _, x := range res {
				rows = append(rows, []string{x.Host, fmt.Sprint(x.Count), fmt.Sprint(x.Stations), fmt.Sprint(x.Users), ts(x.Last)})
			}
			return err
		}
		return bad("unknown_report")
	})
	if err != nil {
		writeErrMapped(w, err)
		return
	}
	if r.URL.Query().Get("format") != "csv" {
		writeJSON(w, http.StatusOK, data)
		return
	}
	// CSV with a UTF-8 BOM so Excel shows Hebrew correctly
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="report-%s.csv"`, kind))
	w.Write([]byte("\xef\xbb\xbf"))
	cw := csv.NewWriter(w)
	cw.Write(header)
	for _, row := range rows { // a value from a station (host, file name) must not become an Excel formula
		for i, v := range row {
			if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
				row[i] = "'" + v
			}
		}
	}
	cw.WriteAll(rows)
}
