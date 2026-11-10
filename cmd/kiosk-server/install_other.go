//go:build !windows

package main

import "errors"

func installService([]string, string) error { return errors.New("windows only") }
func uninstallService() error               { return errors.New("windows only") }
