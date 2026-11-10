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

// RoleGroup is a row of role_groups.
type RoleGroup struct {
	ID            int64
	Name          string
	DefaultPolicy *int64
}

// ListRoleGroups returns all role groups.
func (t *Tx) ListRoleGroups() ([]RoleGroup, error) {
	rows, err := t.query(`SELECT id, name, default_policy_id FROM role_groups ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RoleGroup
	for rows.Next() {
		var g RoleGroup
		var dp sql.NullInt64
		if err := rows.Scan(&g.ID, &g.Name, &dp); err != nil {
			return nil, err
		}
		g.DefaultPolicy = ptr(dp)
		out = append(out, g)
	}
	return out, rows.Err()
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
