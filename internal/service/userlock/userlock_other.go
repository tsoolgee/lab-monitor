//go:build !windows

package userlock

import (
	"errors"
	"log"
)

func StoreAutologonPassword(string) error { return errors.New("windows only") }

type Guard struct {
	User, SID, ShellPath string
	Log                  *log.Logger
	Debug                bool
}

func (g *Guard) Ensure() bool { return false }

func EnsureBoot() []string         { return []string{"windows only"} }
func SecureBoot() (on, known bool) { return false, false }
