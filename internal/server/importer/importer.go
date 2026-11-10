// Package importer moves users and profiles from the old system (task T-09).
//
// Source: directory-cache.json that every old agent keeps in its data folder
// (a copy of the Google Sheet's Users + Profiles tabs):
//
//	{"users":    {"<ת.ז.>": {"name": "...", "pw": "...", "profile": "..."}},
//	 "profiles": {"<name>": {"enforce_block": true, "apps": [{"kind","value","app_name"}]}}}
//
// Each profile becomes a policy plus a role group whose default policy it is;
// each user gets an Argon2id hash of the old plaintext password and that group.
// Users that already exist are left untouched. Plaintext never reaches the database.
package importer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"

	"lab-monitor/internal/matcher"
	"lab-monitor/internal/server/passwd"
	"lab-monitor/internal/server/store"
)

type oldUser struct {
	Name    string `json:"name"`
	PW      any    `json:"pw"` // the Sheet sometimes stores numbers
	Profile string `json:"profile"`
}

type oldProfile struct {
	EnforceBlock *bool             `json:"enforce_block"`
	Apps         []matcher.AppRule `json:"apps"`
}

type cache struct {
	Users    map[string]oldUser    `json:"users"`
	Profiles map[string]oldProfile `json:"profiles"`
}

// Report summarises an import.
type Report struct {
	Profiles      int      `json:"profiles"`
	UsersCreated  int      `json:"users_created"`
	UsersExisting int      `json:"users_existing"`
	Skipped       []string `json:"skipped"` // ids with a problem (no password, bad id)
}

// BaseProfile is the old default profile name.
const BaseProfile = "בסיס"

func pwString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return fmt.Sprintf("%.0f", x)
	}
	return ""
}

// Import reads the cache JSON and writes everything in one transaction.
// dryRun computes the report without changing anything.
func Import(ctx context.Context, st *store.Store, r io.Reader, params passwd.Params, dryRun bool) (Report, error) {
	var c cache
	if err := json.NewDecoder(r).Decode(&c); err != nil {
		return Report{}, fmt.Errorf("read cache: %w", err)
	}
	if len(c.Users) == 0 && len(c.Profiles) == 0 {
		return Report{}, errors.New("nothing to import")
	}
	// hash outside the transaction (slow) — only for users we will create
	hashes := map[string]string{}
	var rep Report
	ids := make([]string, 0, len(c.Users))
	for id := range c.Users {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		u := c.Users[id]
		nid := store.NormalizeNationalID(id)
		pw := pwString(u.PW)
		if nid == "" || pw == "" {
			rep.Skipped = append(rep.Skipped, id)
			continue
		}
		if !dryRun {
			h, err := passwd.Hash(pw, params)
			if err != nil {
				return rep, err
			}
			hashes[nid] = h
		}
	}
	err := st.WithTx(ctx, func(t *store.Tx) error {
		groups := map[string]int64{}
		names := make([]string, 0, len(c.Profiles))
		for n := range c.Profiles {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, name := range names {
			p := c.Profiles[name]
			body, _ := json.Marshal(map[string]any{"enforce_block": p.EnforceBlock == nil || *p.EnforceBlock, "apps": p.Apps})
			pid, err := t.CreatePolicy("ייבוא: "+name, string(body), nil)
			if errors.Is(err, store.ErrConflict) {
				pol, err := t.PolicyByName("ייבוא: " + name)
				if err != nil {
					return err
				}
				pid = pol.ID
			} else if err != nil {
				return err
			}
			gid, err := t.CreateRoleGroup(name, &pid)
			if errors.Is(err, store.ErrConflict) {
				gs, _ := t.ListRoleGroups()
				for _, g := range gs {
					if g.Name == name {
						gid = g.ID
					}
				}
			} else if err != nil {
				return err
			}
			groups[name] = gid
			rep.Profiles++
		}
		for _, id := range ids {
			u := c.Users[id]
			nid := store.NormalizeNationalID(id)
			if nid == "" || pwString(u.PW) == "" {
				continue
			}
			if _, err := t.UserByNationalID(nid); err == nil {
				rep.UsersExisting++
				continue
			}
			prof := u.Profile
			if prof == "" {
				prof = BaseProfile
			}
			var g *int64
			if gid, ok := groups[prof]; ok {
				g = &gid
			}
			name := u.Name
			if name == "" {
				name = nid
			}
			if _, err := t.CreateUser(nid, hashes[nid], store.UserFields{DisplayName: name, Active: true, RoleGroupID: g}); err != nil {
				return fmt.Errorf("user %s: %w", nid, err)
			}
			rep.UsersCreated++
		}
		if _, err := t.Audit(store.ActorSystem, "", "import.sheet", "", rep, ""); err != nil {
			return err
		}
		if dryRun {
			return errDryRun
		}
		return nil
	})
	if errors.Is(err, errDryRun) {
		err = nil
	}
	return rep, err
}

var errDryRun = errors.New("dry run")
