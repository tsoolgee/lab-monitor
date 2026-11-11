package store

import (
	"errors"
	"regexp"
	"strings"
)

// Website catalog (item 3): like the app catalog — some sites are open to
// everyone, others opened per user. Everything else is blocked by the proxy.
// "wikipedia.org" also allows its subdomains (he.wikipedia.org...).

// Site is one allowed website.
type Site struct {
	ID     int64  `json:"id"`
	Domain string `json:"domain"`
	Note   string `json:"note"`
	ForAll bool   `json:"for_all"`
}

var (
	ErrBadDomain = errors.New("bad_domain")
	domainRe     = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
)

// NormDomain turns "https://www.Example.com/path" into "www.example.com".
func NormDomain(d string) (string, error) {
	d = strings.ToLower(strings.TrimSpace(d))
	d = strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "http://")
	if i := strings.IndexAny(d, "/?#:"); i >= 0 {
		d = d[:i]
	}
	d = strings.TrimPrefix(strings.TrimSuffix(d, "."), "*.")
	if !domainRe.MatchString(d) {
		return "", ErrBadDomain
	}
	return d, nil
}

func (t *Tx) sites(q string, args ...any) ([]Site, error) {
	rows, err := t.query(`SELECT id, domain, note, for_all FROM site_catalog `+q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Site{}
	for rows.Next() {
		var s Site
		var all int64
		if err := rows.Scan(&s.ID, &s.Domain, &s.Note, &all); err != nil {
			return nil, err
		}
		s.ForAll = all != 0
		out = append(out, s)
	}
	return out, rows.Err()
}

// ListSites returns the catalog.
func (t *Tx) ListSites() ([]Site, error) { return t.sites(`ORDER BY for_all DESC, domain`) }

// CreateSite adds a site (domain normalised).
func (t *Tx) CreateSite(s Site) (int64, error) {
	d, err := NormDomain(s.Domain)
	if err != nil {
		return 0, err
	}
	res, err := t.exec(`INSERT INTO site_catalog (domain, note, for_all) VALUES (?,?,?)`, d, strings.TrimSpace(s.Note), boolInt(s.ForAll))
	if isUnique(err) {
		return 0, ErrConflict
	}
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateSite edits a site.
func (t *Tx) UpdateSite(s Site) error {
	d, err := NormDomain(s.Domain)
	if err != nil {
		return err
	}
	res, err := t.exec(`UPDATE site_catalog SET domain=?, note=?, for_all=? WHERE id=?`, d, strings.TrimSpace(s.Note), boolInt(s.ForAll), s.ID)
	return mustAffect(res, err)
}

// DeleteSite removes a site and its per-user grants.
func (t *Tx) DeleteSite(id int64) error {
	if _, err := t.exec(`DELETE FROM user_sites WHERE site_id=?`, id); err != nil {
		return err
	}
	if _, err := t.exec(`DELETE FROM group_sites WHERE site_id=?`, id); err != nil {
		return err
	}
	res, err := t.exec(`DELETE FROM site_catalog WHERE id=?`, id)
	return mustAffect(res, err)
}

// UserSiteIDs returns the sites opened for one user.
func (t *Tx) UserSiteIDs(userID int64) ([]int64, error) {
	rows, err := t.query(`SELECT site_id FROM user_sites WHERE user_id=? ORDER BY site_id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		rows.Scan(&id)
		out = append(out, id)
	}
	return out, rows.Err()
}

// SetUserSites replaces the user's opened sites.
func (t *Tx) SetUserSites(userID int64, ids []int64) error {
	if _, err := t.UserByID(userID); err != nil {
		return err
	}
	if _, err := t.exec(`DELETE FROM user_sites WHERE user_id=?`, userID); err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := t.exec(`INSERT OR IGNORE INTO user_sites (user_id, site_id) SELECT ?, id FROM site_catalog WHERE id=?`, userID, id); err != nil {
			return err
		}
	}
	return nil
}

// SitesForUser: the for-all sites plus the user's own.
func (t *Tx) SitesForUser(userID int64) ([]Site, error) {
	return t.sites(`WHERE for_all=1 OR id IN (SELECT site_id FROM user_sites WHERE user_id=?)
		OR id IN (SELECT site_id FROM group_sites WHERE group_id=(SELECT role_group_id FROM users WHERE id=?))
		ORDER BY domain`, userID, userID)
}

// BlockedSite is one host stations tried to reach and the proxy refused.
type BlockedSite struct {
	Host     string `json:"host"`
	Count    int64  `json:"count"`
	Stations int64  `json:"stations"`
	Users    int64  `json:"users"`
	Last     int64  `json:"last"`
}

// BlockedSites aggregates proxy refusals since `since` by host (port dropped), most frequent first.
func (t *Tx) BlockedSites(since int64, limit int) ([]BlockedSite, error) {
	return t.BlockedSitesBetween(since, 1<<62, limit)
}

// BlockedSitesBetween is BlockedSites for [since, until).
func (t *Tx) BlockedSitesBetween(since, until int64, limit int) ([]BlockedSite, error) {
	rows, err := t.query(`SELECT CASE WHEN instr(dest, ':') > 0 THEN substr(dest, 1, instr(dest, ':') - 1) ELSE dest END AS host,
		COUNT(*), COUNT(DISTINCT station_id), COUNT(DISTINCT user_id), MAX(ts)
		FROM proxy_logs WHERE ts>=? AND ts<? AND decision LIKE 'blocked:%' GROUP BY host ORDER BY 2 DESC LIMIT ?`, since, until, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BlockedSite{}
	for rows.Next() {
		var b BlockedSite
		if err := rows.Scan(&b.Host, &b.Count, &b.Stations, &b.Users, &b.Last); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
