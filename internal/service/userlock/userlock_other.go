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
}

func (g *Guard) Ensure() bool { return false }
