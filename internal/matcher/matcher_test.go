package matcher

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type vectorFile struct {
	AlwaysBlock     []string `json:"always_block"`
	BlockedPrefixes []string `json:"blocked_path_prefixes"`
	Cases           []struct {
		Name    string     `json:"name"`
		Profile AppProfile `json:"profile"`
		Proc    struct {
			Path      string `json:"path"`
			FileName  string `json:"fileName"`
			Publisher string `json:"publisher"`
			SigValid  bool   `json:"sigValid"`
			SHA256    string `json:"sha256"`
		} `json:"proc"`
		Expect string `json:"expect"`
		Why    string `json:"why"`
	} `json:"cases"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "kiosk", "core", "spec", "match-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVectors(t *testing.T) {
	v := loadVectors(t)
	if len(v.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			p := ProcInfo{Path: c.Proc.Path, FileName: c.Proc.FileName, Publisher: c.Proc.Publisher,
				SigValid: c.Proc.SigValid, SHA256: c.Proc.SHA256}
			got, reason := Decide(p, c.Profile, v.AlwaysBlock, v.BlockedPrefixes)
			if got != c.Expect {
				t.Errorf("got %s (%s), want %s — %s", got, reason, c.Expect, c.Why)
			}
		})
	}
}

func TestDefaultsMatchSpec(t *testing.T) {
	v := loadVectors(t)
	if !slices.Equal(DefaultAlwaysBlock, v.AlwaysBlock) {
		t.Error("DefaultAlwaysBlock differs from match-vectors.json")
	}
	if !slices.Equal(DefaultBlockedPrefixes, v.BlockedPrefixes) {
		t.Error("DefaultBlockedPrefixes differs from match-vectors.json")
	}
}
