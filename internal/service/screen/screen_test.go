package screen

import "testing"

func TestInputValid(t *testing.T) {
	ok := []Input{{Type: "move", X: .5, Y: .5}, {Type: "down", Button: 2}, {Type: "wheel", Delta: -120}, {Type: "key_down", VK: 0x41}, {Type: "text", Text: "שלום"}}
	bad := []Input{{Type: "move", X: 2}, {Type: "down", Button: 5}, {Type: "key_up"}, {Type: "text"}, {Type: "run", Text: "cmd"}, {Type: "wheel", Delta: 99999}}
	for _, i := range ok {
		if !i.Valid() {
			t.Errorf("rejected %+v", i)
		}
	}
	for _, i := range bad {
		if i.Valid() {
			t.Errorf("accepted %+v", i)
		}
	}
}
