package printmon

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// FileSet remembers handled print jobs in a small JSON file (a day back), so a
// job that was charged is not charged again after the service restarts.
type FileSet struct {
	Path string

	mu   sync.Mutex
	m    map[string]int64
	load bool
}

func (f *FileSet) init() {
	if f.load {
		return
	}
	f.load = true
	f.m = map[string]int64{}
	if b, err := os.ReadFile(f.Path); err == nil {
		json.Unmarshal(b, &f.m)
	}
}

func (f *FileSet) Has(k string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.init()
	_, ok := f.m[k]
	return ok
}

func (f *FileSet) Add(k string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.init()
	now := time.Now().Unix()
	f.m[k] = now
	for x, t := range f.m {
		if now-t > 86400 {
			delete(f.m, x)
		}
	}
	if b, err := json.Marshal(f.m); err == nil {
		os.WriteFile(f.Path, b, 0o600)
	}
}
