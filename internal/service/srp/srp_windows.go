//go:build windows

package srp

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

func fingerprint(rules []Rule) string {
	h := sha256.New()
	for _, r := range rules {
		fmt.Fprintf(h, "%d|%s\n", r.Level, strings.ToLower(r.Path))
	}
	fmt.Fprint(h, strings.Join(ExecutableTypes, ","))
	return fmt.Sprintf("%x", h.Sum(nil))[:32]
}

// loaded: the kiosk user's hive exists only while they are logged on.
func loaded(sid string) bool {
	k, err := registry.OpenKey(registry.USERS, sid, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	k.Close()
	return true
}

// Apply writes the rules for the kiosk user (only if something differs).
// Returns true when it wrote.
func Apply(sid string, rules []Rule) (bool, error) {
	if !loaded(sid) {
		return false, nil
	}
	base := sid + `\` + Key + `\CodeIdentifiers`
	fp := fingerprint(rules)
	if k, err := registry.OpenKey(registry.USERS, base, registry.QUERY_VALUE); err == nil {
		cur, _, _ := k.GetStringValue("KioskRules")
		lvl, _, lerr := k.GetIntegerValue("DefaultLevel")
		k.Close()
		if cur == fp && lerr == nil && lvl == Disallowed {
			return false, nil
		}
	}
	if err := deleteTree(registry.USERS, sid+`\`+Key); err != nil {
		return false, err
	}
	k, _, err := registry.CreateKey(registry.USERS, base, registry.ALL_ACCESS)
	if err != nil {
		return false, err
	}
	defer k.Close()
	// the rules first, the "everything else is refused" level last: never a
	// moment where Windows itself is refused
	for _, r := range rules {
		rk, _, err := registry.CreateKey(registry.USERS, fmt.Sprintf(`%s\%d\Paths\%s`, base, r.Level, r.ID()), registry.ALL_ACCESS)
		if err != nil {
			return true, err
		}
		rk.SetExpandStringValue("ItemData", r.Path)
		rk.SetDWordValue("SaferFlags", 0)
		rk.SetStringValue("Description", "kiosk")
		rk.Close()
	}
	k.SetDWordValue("TransparentEnabled", 1) // programs only, not every DLL
	k.SetDWordValue("PolicyScope", 0)
	k.SetDWordValue("AuthenticodeEnabled", 0)
	k.SetStringsValue("ExecutableTypes", ExecutableTypes)
	k.SetStringValue("KioskRules", fp)
	return true, k.SetDWordValue("DefaultLevel", Disallowed)
}

// Remove takes the rules off (maintenance, switch off). Returns true when there was something.
func Remove(sid string) (bool, error) {
	if !loaded(sid) {
		return false, nil
	}
	if k, err := registry.OpenKey(registry.USERS, sid+`\`+Key, registry.QUERY_VALUE); err != nil {
		return false, nil
	} else {
		k.Close()
	}
	// "everything is allowed" first, then the rest goes
	if k, err := registry.OpenKey(registry.USERS, sid+`\`+Key+`\CodeIdentifiers`, registry.SET_VALUE); err == nil {
		k.SetDWordValue("DefaultLevel", Unrestricted)
		k.Close()
	}
	return true, deleteTree(registry.USERS, sid+`\`+Key)
}

func deleteTree(root registry.Key, path string) error {
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil // nothing there
	}
	subs, _ := k.ReadSubKeyNames(-1)
	k.Close()
	for _, s := range subs {
		if err := deleteTree(root, path+`\`+s); err != nil {
			return err
		}
	}
	return registry.DeleteKey(root, path)
}
