//go:build !windows

package main

import (
	"context"

	"lab-monitor/internal/service/core"
)

func startHost(context.Context, *core.Station, core.Config) error { return nil }

func startDevPipe(context.Context, *core.Station) {}

func screenHelperMain() error { return nil }
