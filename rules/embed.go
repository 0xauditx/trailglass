// Package rules contains the versioned, data-only community rule packs.
package rules

import "embed"

// Builtin provides defaults for the internal rule compiler.
//
//go:embed *.json
var Builtin embed.FS
