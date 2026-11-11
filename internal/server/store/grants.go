package store

// Program and site grants beyond the "for everyone" ones:
//   - per user, permanent or until a time (temporary grant);
//   - per user group (every member gets them).

// TempGrant is a program opened for a user until a time.
type TempGrant struct {
	AppID     int64  `json:"app_id"`
	Name      string `json:"name"`
	ExpiresAt int64  `json:"expires_at"`
}

// GrantApps opens programs for users, permanently (expiresAt nil) or until
// expiresAt. A permanent grant is never shortened by a temporary one; a
// temporary one is extended to the later time.
func (t *Tx) GrantApps(userIDs, appIDs []int64, expiresAt *int64) error {
	for _, u := range userIDs {
		for _, a := range appIDs {
			if _, err := t.exec(`INSERT INTO user_apps (user_id, app_id, expires_at)
				SELECT u.id, c.id, ? FROM users u, app_catalog c WHERE u.id=? AND c.id=?
				ON CONFLICT(user_id, app_id) DO UPDATE SET expires_at = CASE
					WHEN user_apps.expires_at IS NULL OR excluded.expires_at IS NULL THEN NULL
					ELSE max(user_apps.expires_at, excluded.expires_at) END`, nullInt(expiresAt), u, a); err != nil {
				return err
			}
		}
	}
	return nil
}

// UserTempApps lists a user's temporary grants that are still running.
func (t *Tx) UserTempApps(userID int64) ([]TempGrant, error) {
	rows, err := t.query(`SELECT ua.app_id, c.name, ua.expires_at FROM user_apps ua JOIN app_catalog c ON c.id=ua.app_id
		WHERE ua.user_id=? AND ua.expires_at IS NOT NULL AND ua.expires_at > ? ORDER BY ua.expires_at`, userID, t.now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TempGrant{}
	for rows.Next() {
		var g TempGrant
		if err := rows.Scan(&g.AppID, &g.Name, &g.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// RevokeUserApp removes one program from a user (permanent or temporary).
func (t *Tx) RevokeUserApp(userID, appID int64) error {
	_, err := t.exec(`DELETE FROM user_apps WHERE user_id=? AND app_id=?`, userID, appID)
	return err
}

// GrantsExpiredBetween: did any temporary grant end in (from, to]? Then the
// stations need a new policy.
func (t *Tx) GrantsExpiredBetween(from, to int64) (bool, error) {
	var n int
	err := t.queryRow(`SELECT COUNT(*) FROM user_apps WHERE expires_at > ? AND expires_at <= ?`, from, to).Scan(&n)
	return n > 0, err
}

// PruneExpiredGrants deletes temporary grants that ended more than a day ago.
func (t *Tx) PruneExpiredGrants() error {
	_, err := t.exec(`DELETE FROM user_apps WHERE expires_at IS NOT NULL AND expires_at < ?`, t.now-86400)
	return err
}

func (t *Tx) ids(q string, args ...any) ([]int64, error) {
	rows, err := t.query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// GroupAppIDs / GroupSiteIDs: what a group has opened.
func (t *Tx) GroupAppIDs(groupID int64) ([]int64, error) {
	return t.ids(`SELECT app_id FROM group_apps WHERE group_id=? ORDER BY app_id`, groupID)
}

func (t *Tx) GroupSiteIDs(groupID int64) ([]int64, error) {
	return t.ids(`SELECT site_id FROM group_sites WHERE group_id=? ORDER BY site_id`, groupID)
}

// SetGroupApps replaces the programs opened for a group.
func (t *Tx) SetGroupApps(groupID int64, appIDs []int64) error {
	if _, err := t.RoleGroupByID(groupID); err != nil {
		return err
	}
	if _, err := t.exec(`DELETE FROM group_apps WHERE group_id=?`, groupID); err != nil {
		return err
	}
	for _, id := range appIDs {
		if _, err := t.exec(`INSERT OR IGNORE INTO group_apps (group_id, app_id) SELECT ?, id FROM app_catalog WHERE id=?`, groupID, id); err != nil {
			return err
		}
	}
	return nil
}

// SetGroupSites replaces the sites opened for a group.
func (t *Tx) SetGroupSites(groupID int64, siteIDs []int64) error {
	if _, err := t.RoleGroupByID(groupID); err != nil {
		return err
	}
	if _, err := t.exec(`DELETE FROM group_sites WHERE group_id=?`, groupID); err != nil {
		return err
	}
	for _, id := range siteIDs {
		if _, err := t.exec(`INSERT OR IGNORE INTO group_sites (group_id, site_id) SELECT ?, id FROM site_catalog WHERE id=?`, groupID, id); err != nil {
			return err
		}
	}
	return nil
}
