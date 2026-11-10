//go:build !windows

package main

import "lab-monitor/internal/server/app"

func isService() bool { return false }

func runService(cfg app.Config) error { return nil }
