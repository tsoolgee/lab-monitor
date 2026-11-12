//go:build windows

package office

import (
	"golang.org/x/sys/windows/registry"
)

func loaded(sid string) bool {
	k, err := registry.OpenKey(registry.USERS, sid, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	k.Close()
	return true
}

// Set makes the kiosk user's macros allowed or not. Returns true when it changed something.
func Set(sid string, allowed bool) (bool, error) {
	if !loaded(sid) {
		return false, nil
	}
	if allowed {
		if k, err := registry.OpenKey(registry.USERS, sid+`\`+Root, registry.QUERY_VALUE); err != nil {
			return false, nil // nothing of ours there
		} else {
			k.Close()
		}
		return true, deleteTree(registry.USERS, sid+`\`+Root)
	}
	changed := false
	for _, v := range Off() {
		k, _, err := registry.CreateKey(registry.USERS, sid+`\`+v.Key, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			return changed, err
		}
		if cur, _, err := k.GetIntegerValue(v.Name); err != nil || uint32(cur) != v.Data {
			err = k.SetDWordValue(v.Name, v.Data)
			changed = true
			if err != nil {
				k.Close()
				return changed, err
			}
		}
		k.Close()
	}
	return changed, nil
}

func deleteTree(root registry.Key, path string) error {
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil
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
