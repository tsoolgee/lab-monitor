package httpapi

import (
	"testing"

	"lab-monitor/internal/server/store"
)

// Who sees a profile detail: from the chosen level up; "self" only the owner.
func TestProfileVisibility(t *testing.T) {
	cases := []struct {
		see, viewer string
		want        bool
	}{
		{store.RoleReadOnly, store.RoleReadOnly, true},
		{store.RoleOperator, store.RoleSupport, false},
		{store.RoleOperator, store.RoleOperator, true},
		{store.RoleOperator, store.RoleSuperAdmin, true},
		{store.RoleSuperAdmin, store.RoleOperator, false},
		{"self", store.RoleSuperAdmin, false},
		{"bogus", store.RoleOperator, false}, // unknown: only super admins
	}
	for _, c := range cases {
		if got := visibleTo(c.see, c.viewer); got != c.want {
			t.Errorf("%s seen by %s: %v", c.see, c.viewer, got)
		}
	}
}
