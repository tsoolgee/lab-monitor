// Package web embeds the admin panel (task T-07) into the server EXE.
package web

import "embed"

//go:embed static
var Files embed.FS
