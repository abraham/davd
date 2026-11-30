package migrations

import "embed"

// FS embeds all versioned SQL schema migrations for davd.
//
//go:embed *.sql
var FS embed.FS
