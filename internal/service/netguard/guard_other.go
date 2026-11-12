//go:build !windows

package netguard

import (
	"context"
	"errors"
	"log"
	"time"
)

// Guard is Windows-only; elsewhere it reports failure (fail-closed).
type Guard struct {
	SID       string
	ProxyAddr string
	Log       *log.Logger
	Debug     bool
	OnTamper  func(kind, detail string)
	Open      func() bool
	OnOpen    func(open bool)
}

func LookupUserSID(string) (string, error)                { return "", errors.New("windows only") }
func (g *Guard) Ensure(context.Context) (bool, bool)      { return false, false }
func (g *Guard) Status() (bool, bool)                     { return false, false }
func (g *Guard) Checked() bool                            { return false }
func (g *Guard) Run(ctx context.Context, _ time.Duration) { <-ctx.Done() }
