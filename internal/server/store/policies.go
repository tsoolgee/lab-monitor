package store

import (
	"database/sql"
	"errors"
	"fmt"
)

// Policy assignment targets, from least to most specific (FR-E1).
const (
	TargetGlobal       = "global"        // target_id "*"
	TargetStationGroup = "station_group" // stations.group_name
	TargetStation      = "station"       // station_id
	TargetGroup        = "group"         // role_groups.id
	TargetUser         = "user"          // users.id
)

// Specificity orders targets: a more specific assignment overrides a less specific one.
var Specificity = map[string]int{TargetGlobal: 0, TargetStationGroup: 1, TargetStation: 2, TargetGroup: 3, TargetUser: 4}

// PolicyRow is a stored policy.
type PolicyRow struct {
	ID        int64
	Name      string
	Version   int64
	BodyJSON  string
	UpdatedBy *int64
	UpdatedAt int64
}

// Assignment links a policy to a target.
type Assignment struct {
	ID         int64
	TargetType string
	TargetID   string
	PolicyID   int64
	Priority   int64
}

func scanPolicy(r interface{ Scan(...any) error }) (PolicyRow, error) {
	var p PolicyRow
	var ub sql.NullInt64
	err := r.Scan(&p.ID, &p.Name, &p.Version, &p.BodyJSON, &ub, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNotFound
	}
	p.UpdatedBy = ptr(ub)
	return p, err
}

// CreatePolicy stores a new policy (version 1) and its history row.
func (t *Tx) CreatePolicy(name, body string, by *int64) (int64, error) {
	res, err := t.exec(`INSERT INTO policies (name, version, body_json, updated_by, updated_at) VALUES (?,1,?,?,?)`, name, body, nullInt(by), t.now)
	if err != nil {
		if isUnique(err) {
			return 0, ErrConflict
		}
		return 0, err
	}
	id, _ := res.LastInsertId()
	_, err = t.exec(`INSERT INTO policy_history (policy_id, version, body_json, updated_by, updated_at) VALUES (?,1,?,?,?)`, id, body, nullInt(by), t.now)
	return id, err
}

// UpdatePolicy bumps the version and keeps the old body in history (for preview/rollback).
func (t *Tx) UpdatePolicy(id int64, body string, by *int64) (int64, error) {
	var v int64
	err := t.queryRow(`UPDATE policies SET version=version+1, body_json=?, updated_by=?, updated_at=? WHERE id=? RETURNING version`,
		body, nullInt(by), t.now, id).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	_, err = t.exec(`INSERT INTO policy_history (policy_id, version, body_json, updated_by, updated_at) VALUES (?,?,?,?,?)`, id, v, body, nullInt(by), t.now)
	return v, err
}

// PolicyVersionBody returns a historical body (for rollback).
func (t *Tx) PolicyVersionBody(id, version int64) (string, error) {
	var b string
	err := t.queryRow(`SELECT body_json FROM policy_history WHERE policy_id=? AND version=?`, id, version).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return b, err
}

// PolicyByID loads a policy.
func (t *Tx) PolicyByID(id int64) (PolicyRow, error) {
	return scanPolicy(t.queryRow(`SELECT id, name, version, body_json, updated_by, updated_at FROM policies WHERE id=?`, id))
}

// PolicyByName loads a policy by name.
func (t *Tx) PolicyByName(name string) (PolicyRow, error) {
	return scanPolicy(t.queryRow(`SELECT id, name, version, body_json, updated_by, updated_at FROM policies WHERE name=?`, name))
}

// ListPolicies returns every policy.
func (t *Tx) ListPolicies() ([]PolicyRow, error) {
	rows, err := t.query(`SELECT id, name, version, body_json, updated_by, updated_at FROM policies ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PolicyRow
	for rows.Next() {
		p, err := scanPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Assign links a policy to a target (idempotent; updates the priority).
func (t *Tx) Assign(targetType, targetID string, policyID, priority int64) error {
	if _, ok := Specificity[targetType]; !ok {
		return fmt.Errorf("bad target type %q", targetType)
	}
	if targetType == TargetGlobal {
		targetID = "*"
	}
	_, err := t.exec(`INSERT INTO policy_assignments (target_type, target_id, policy_id, priority) VALUES (?,?,?,?)
		ON CONFLICT(target_type, target_id, policy_id) DO UPDATE SET priority=excluded.priority`, targetType, targetID, policyID, priority)
	return err
}

// Unassign removes a link.
func (t *Tx) Unassign(targetType, targetID string, policyID int64) error {
	if targetType == TargetGlobal {
		targetID = "*"
	}
	res, err := t.exec(`DELETE FROM policy_assignments WHERE target_type=? AND target_id=? AND policy_id=?`, targetType, targetID, policyID)
	return mustAffect(res, err)
}

// AssignmentsFor returns the assignments matching any of the given (type,id) targets.
func (t *Tx) AssignmentsFor(targets map[string]string) ([]Assignment, error) {
	rows, err := t.query(`SELECT id, target_type, target_id, policy_id, priority FROM policy_assignments`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Assignment
	for rows.Next() {
		var a Assignment
		if err := rows.Scan(&a.ID, &a.TargetType, &a.TargetID, &a.PolicyID, &a.Priority); err != nil {
			return nil, err
		}
		if id, ok := targets[a.TargetType]; ok && id == a.TargetID {
			out = append(out, a)
		}
	}
	return out, rows.Err()
}

// BumpPolicyVersions raises every station's policy counter (after a restore
// from backup, so stations accept new policies again).
func (t *Tx) BumpPolicyVersions(by int64) error {
	_, err := t.exec(`UPDATE station_policy_versions SET version = version + ?`, by)
	return err
}

// NextStationPolicyVersion returns a strictly increasing version for the station's next signed policy.
func (t *Tx) NextStationPolicyVersion(stationID string) (int64, error) {
	var v int64
	err := t.queryRow(`INSERT INTO station_policy_versions (station_id, version) VALUES (?, 1)
		ON CONFLICT(station_id) DO UPDATE SET version=version+1 RETURNING version`, stationID).Scan(&v)
	return v, err
}

// CreateRoleGroup adds a role group.
func (t *Tx) CreateRoleGroup(name string, defaultPolicy *int64) (int64, error) {
	res, err := t.exec(`INSERT INTO role_groups (name, default_policy_id) VALUES (?,?)`, name, nullInt(defaultPolicy))
	if isUnique(err) {
		return 0, ErrConflict
	}
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// RoleGroup is a user group with its own limits (nil = the general default, -1 = none).
type RoleGroup struct {
	ID            int64
	Name          string
	DefaultPolicy *int64
	QuotaDaily    *int64  `json:"quota_daily_sec"`
	QuotaWeekly   *int64  `json:"quota_weekly_sec"`
	QuotaMonthly  *int64  `json:"quota_monthly_sec"`
	QuotaTotal    *int64  `json:"quota_total_sec"`
	MaxDebtAgorot *int64  `json:"max_debt_agorot"`
	LobbyMaxSec   *int64  `json:"lobby_max_sec"`
	HoursJSON     *string `json:"hours_json"`
	Members       int64   `json:"members"`
}

const groupCols = `id, name, default_policy_id, quota_daily_sec, quota_weekly_sec, quota_monthly_sec, quota_total_sec,
	max_debt_agorot, lobby_max_sec, hours_json, (SELECT COUNT(*) FROM users WHERE role_group_id=role_groups.id)`

func scanGroup(r interface{ Scan(...any) error }) (RoleGroup, error) {
	var g RoleGroup
	var dp, qd, qw, qm, qt, md, lm sql.NullInt64
	var hj sql.NullString
	if err := r.Scan(&g.ID, &g.Name, &dp, &qd, &qw, &qm, &qt, &md, &lm, &hj, &g.Members); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return g, ErrNotFound
		}
		return g, err
	}
	g.DefaultPolicy, g.QuotaDaily, g.QuotaWeekly, g.QuotaMonthly, g.QuotaTotal = ptr(dp), ptr(qd), ptr(qw), ptr(qm), ptr(qt)
	g.MaxDebtAgorot, g.LobbyMaxSec = ptr(md), ptr(lm)
	if hj.Valid {
		g.HoursJSON = &hj.String
	}
	return g, nil
}

// ListRoleGroups returns all role groups.
func (t *Tx) ListRoleGroups() ([]RoleGroup, error) {
	rows, err := t.query(`SELECT ` + groupCols + ` FROM role_groups ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RoleGroup
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// RoleGroupByID loads one group.
func (t *Tx) RoleGroupByID(id int64) (RoleGroup, error) {
	return scanGroup(t.queryRow(`SELECT `+groupCols+` FROM role_groups WHERE id=?`, id))
}

// UpdateRoleGroup saves a group's name and limits.
func (t *Tx) UpdateRoleGroup(g RoleGroup) error {
	res, err := t.exec(`UPDATE role_groups SET name=?, quota_daily_sec=?, quota_weekly_sec=?, quota_monthly_sec=?,
		quota_total_sec=?, max_debt_agorot=?, lobby_max_sec=?, hours_json=? WHERE id=?`,
		g.Name, nullInt(g.QuotaDaily), nullInt(g.QuotaWeekly), nullInt(g.QuotaMonthly), nullInt(g.QuotaTotal),
		nullInt(g.MaxDebtAgorot), nullInt(g.LobbyMaxSec), nullStrP(g.HoursJSON), g.ID)
	if isUnique(err) {
		return ErrConflict
	}
	return mustAffect(res, err)
}

// DeleteRoleGroup removes a group: its members stay, without a group.
func (t *Tx) DeleteRoleGroup(id int64) error {
	for _, q := range []string{
		`UPDATE users SET role_group_id=NULL WHERE role_group_id=?`,
		`DELETE FROM group_apps WHERE group_id=?`,
		`DELETE FROM group_sites WHERE group_id=?`,
		`DELETE FROM policy_assignments WHERE target_type='group' AND target_id=CAST(? AS TEXT)`,
	} {
		if _, err := t.exec(q, id); err != nil {
			return err
		}
	}
	res, err := t.exec(`DELETE FROM role_groups WHERE id=?`, id)
	return mustAffect(res, err)
}

// ListAssignments returns every assignment.
func (t *Tx) ListAssignments() ([]Assignment, error) {
	rows, err := t.query(`SELECT id, target_type, target_id, policy_id, priority FROM policy_assignments ORDER BY target_type, target_id, priority`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Assignment{}
	for rows.Next() {
		var a Assignment
		if err := rows.Scan(&a.ID, &a.TargetType, &a.TargetID, &a.PolicyID, &a.Priority); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
