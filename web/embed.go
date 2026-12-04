// Package web contains the embedded wukong setup UI.
package web

import "embed"

// FS holds the static admin console assets.
//
//go:embed index.html app.js style.css
var FS embed.FS
