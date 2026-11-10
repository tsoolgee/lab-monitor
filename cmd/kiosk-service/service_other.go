//go:build !windows

package main

import "lab-monitor/internal/service/core"

func isService() bool { return false }

func runService(core.Files) error { return nil }
