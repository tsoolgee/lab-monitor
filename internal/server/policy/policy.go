// Package policy computes the effective policy for a station (and the user
// logged in on it) and signs it for delivery (FR-E1, FR-E2, FR-E3).
//
// Merge rules, from least to most specific target
// (global < station_group < station < role group < user; ties by priority):
//   - apps, allow_urls, block_urls: union of all levels;
//   - enforce_block, fail_mode, schedule: the most specific level that sets it wins;
//   - features: per-switch overlay on top of the global feature switches.
//
// Safety defaults when nothing says otherwise: enforce_block=true, fail_mode=LOCK.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"lab-monitor/internal/matcher"
	"lab-monitor/internal/pki"
	"lab-monitor/internal/protocol"
	"lab-monitor/internal/server/store"
)

// Body is what an admin edits; stored as policies.body_json.
type Body struct {
	EnforceBlock *bool             `json:"enforce_block,omitempty"`
	Apps         []matcher.AppRule `json:"apps,omitempty"`
	AllowURLs    []string          `json:"allow_urls,omitempty"`
	BlockURLs    []string          `json:"block_urls,omitempty"`
	FailMode     string            `json:"fail_mode,omitempty"`
	Schedule     []protocol.Window `json:"schedule,omitempty"`
	Features     map[string]bool   `json:"features,omitempty"`
}

// Parse validates a body.
func Parse(s string) (Body, error) {
	var b Body
	dec := json.NewDecoder(strings.NewReader(s))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return b, fmt.Errorf("policy body: %w", err)
	}
	for _, a := range b.Apps {
		switch a.Kind {
		case matcher.KindPath, matcher.KindHash, matcher.KindSignature:
		default:
			return b, fmt.Errorf("app rule kind %q", a.Kind)
		}
		if strings.TrimSpace(a.Value) == "" {
			return b, fmt.Errorf("app rule with empty value")
		}
	}
	if b.FailMode != "" && b.FailMode != protocol.FailLock && b.FailMode != protocol.FailGrace {
		return b, fmt.Errorf("fail_mode %q", b.FailMode)
	}
	for k := range b.Features {
		if _, ok := store.DefaultFeatures[k]; !ok {
			return b, fmt.Errorf("unknown feature %q", k)
		}
	}
	return b, nil
}

// Effective is the merged result before signing.
type Effective struct {
	Apps      matcher.AppProfile
	AllowURLs []string
	BlockURLs []string
	FailMode  string
	Schedule  []protocol.Window
	Features  map[string]bool
	Sources   []string // policy names applied, in order (for the admin preview)
}

// Compute merges every policy that applies to station (and userID if > 0).
func Compute(t *store.Tx, stationID string, userID int64) (Effective, error) {
	st, err := t.StationByID(stationID)
	if err != nil {
		return Effective{}, err
	}
	targets := map[string]string{store.TargetGlobal: "*", store.TargetStation: stationID}
	if st.GroupName != "" {
		targets[store.TargetStationGroup] = st.GroupName
	}
	var roleDefault *int64
	if userID > 0 {
		u, err := t.UserByID(userID)
		if err != nil {
			return Effective{}, err
		}
		targets[store.TargetUser] = strconv.FormatInt(userID, 10)
		if u.RoleGroupID != nil {
			targets[store.TargetGroup] = strconv.FormatInt(*u.RoleGroupID, 10)
			gs, err := t.ListRoleGroups()
			if err != nil {
				return Effective{}, err
			}
			for _, g := range gs {
				if g.ID == *u.RoleGroupID {
					roleDefault = g.DefaultPolicy
				}
			}
		}
	}
	as, err := t.AssignmentsFor(targets)
	if err != nil {
		return Effective{}, err
	}
	if roleDefault != nil {
		// a role group's default policy acts as a group assignment with the lowest priority
		as = append(as, store.Assignment{TargetType: store.TargetGroup, PolicyID: *roleDefault, Priority: -1 << 31})
	}
	sort.SliceStable(as, func(i, j int) bool {
		si, sj := store.Specificity[as[i].TargetType], store.Specificity[as[j].TargetType]
		if si != sj {
			return si < sj
		}
		return as[i].Priority < as[j].Priority
	})

	feats, err := t.Features()
	if err != nil {
		return Effective{}, err
	}
	e := Effective{Apps: matcher.AppProfile{EnforceBlock: true}, FailMode: protocol.FailLock, Features: feats}
	if g, _ := t.Feature(store.FeatOfflineGrace); g {
		e.FailMode = protocol.FailGrace
	}
	seenApp, seenAllow, seenBlock, seenPol := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[int64]bool{}
	for _, a := range as {
		if seenPol[a.PolicyID] {
			continue
		}
		seenPol[a.PolicyID] = true
		p, err := t.PolicyByID(a.PolicyID)
		if err != nil {
			return Effective{}, err
		}
		b, err := Parse(p.BodyJSON)
		if err != nil {
			return Effective{}, fmt.Errorf("policy %q: %w", p.Name, err)
		}
		e.Sources = append(e.Sources, p.Name)
		if b.EnforceBlock != nil {
			e.Apps.EnforceBlock = *b.EnforceBlock
		}
		for _, r := range b.Apps {
			k := r.Kind + "\x00" + strings.ToLower(r.Value)
			if !seenApp[k] {
				seenApp[k] = true
				e.Apps.Apps = append(e.Apps.Apps, r)
			}
		}
		for _, u := range b.AllowURLs {
			if u = strings.ToLower(strings.TrimSpace(u)); u != "" && !seenAllow[u] {
				seenAllow[u] = true
				e.AllowURLs = append(e.AllowURLs, u)
			}
		}
		for _, u := range b.BlockURLs {
			if u = strings.ToLower(strings.TrimSpace(u)); u != "" && !seenBlock[u] {
				seenBlock[u] = true
				e.BlockURLs = append(e.BlockURLs, u)
			}
		}
		if b.FailMode != "" {
			e.FailMode = b.FailMode
		}
		if b.Schedule != nil {
			e.Schedule = b.Schedule
		}
		for k, v := range b.Features {
			e.Features[k] = v
		}
	}
	// the app catalog: programs open to everyone + the ones opened for this user
	cat, err := t.AppsForUser(userID)
	if err != nil {
		return Effective{}, err
	}
	for _, a := range cat {
		sys := a.Kind == store.AppKindSystem
		k := matcher.KindPath + "\x00" + strings.ToLower(a.Path)
		if sys {
			k += "\x00system" // the same exe can be the desktop (system) and File Explorer (app)
		}
		if seenApp[k] {
			// a policy already allows this exe: keep one rule, with the catalog's name
			// (for the menu), hash pin and kind
			for i := range e.Apps.Apps {
				r := &e.Apps.Apps[i]
				if r.Kind == matcher.KindPath && strings.EqualFold(r.Value, a.Path) && r.System == sys {
					if r.AppName == "" {
						r.AppName = a.Name
					}
					if r.SHA256 == "" {
						r.SHA256 = a.SHA256
					}
				}
			}
			continue
		}
		seenApp[k] = true
		e.Apps.Apps = append(e.Apps.Apps, matcher.AppRule{Kind: matcher.KindPath, Value: a.Path, AppName: a.Name, SHA256: a.SHA256, System: sys})
	}
	if len(cat) > 0 {
		e.Sources = append(e.Sources, "קטלוג תוכנות")
	}
	// the website catalog: sites open to everyone + the ones opened for this user
	sites, err := t.SitesForUser(userID)
	if err != nil {
		return Effective{}, err
	}
	for _, s := range sites {
		if !seenAllow[s.Domain] {
			seenAllow[s.Domain] = true
			e.AllowURLs = append(e.AllowURLs, s.Domain)
		}
	}
	if len(sites) > 0 {
		e.Sources = append(e.Sources, "אתרים מותרים")
	}
	return e, nil
}

// Issue computes, versions and signs the policy for a station.
func Issue(t *store.Tx, signer *pki.Signer, stationID string, userID int64) (protocol.Signed, protocol.Policy, error) {
	e, err := Compute(t, stationID, userID)
	if err != nil {
		return protocol.Signed{}, protocol.Policy{}, err
	}
	v, err := t.NextStationPolicyVersion(stationID)
	if err != nil {
		return protocol.Signed{}, protocol.Policy{}, err
	}
	validity, err := t.SettingInt(store.SetPolicyValiditySec)
	if err != nil {
		return protocol.Signed{}, protocol.Policy{}, err
	}
	tz, err := t.Setting(store.SetTimezone)
	if err != nil {
		return protocol.Signed{}, protocol.Policy{}, err
	}
	p := protocol.Policy{
		StationID: stationID, Version: v, IssuedAt: t.Now(), ValidUntil: t.Now() + validity,
		FailMode: e.FailMode, Apps: e.Apps, AllowURLs: e.AllowURLs, BlockURLs: e.BlockURLs,
		Features: e.Features, UserID: userID, Schedule: e.Schedule, Timezone: tz,
	}
	switch ep, err := t.ExitPasswordFor(stationID); {
	case err == nil:
		p.ExitPassword = &protocol.ExitPassword{Hash: ep.Hash, SetAt: ep.SetAt}
	case !errors.Is(err, store.ErrNotFound):
		return protocol.Signed{}, protocol.Policy{}, err
	}
	if v, err := t.SettingInt(store.SetNetLossRebootSec); err == nil {
		p.NetLossRebootSec = &v
	}
	if u, err := t.Setting(store.SetPanelPublicURL); err == nil && (strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")) {
		p.PanelURL = u
	}
	if m, err := t.Setting(store.SetBarMode); err == nil {
		p.BarMode = m
	}
	if lt, err := t.Setting(store.SetLoginTitle); err == nil {
		p.LoginTitle = lt
	}
	if m, on, err := t.StationAutoUpdate(stationID); err == nil {
		p.AutoUpdate, p.AutoUpdateMode = on, m
	}
	if x, err := t.Setting(store.SetExplorerConfig); err == nil && json.Valid([]byte(x)) && strings.HasPrefix(strings.TrimSpace(x), "{") {
		p.Explorer = json.RawMessage(x)
	}
	switch ep, err := t.LocalExitPasswordFor(stationID); {
	case err == nil:
		p.LocalExitPassword = &protocol.ExitPassword{Hash: ep.Hash, SetAt: ep.SetAt}
	case !errors.Is(err, store.ErrNotFound):
		return protocol.Signed{}, protocol.Policy{}, err
	}
	s, err := signer.Sign(protocol.TagPolicy, p)
	return s, p, err
}
