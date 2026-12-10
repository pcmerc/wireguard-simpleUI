// Package web embeds the templates, static assets and translations.
package web

import "embed"

// FS contains templates/, static/ and locales/.
//
//go:embed templates static locales
var FS embed.FS
