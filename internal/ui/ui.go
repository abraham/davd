package ui

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
)

//go:embed templates/*.html static/*
var content embed.FS

var (
	accountTmpl = template.Must(template.ParseFS(content, "templates/account.html"))
	vaultTmpl   = template.Must(template.ParseFS(content, "templates/vault.html"))
)

// MintedTokenView holds the one-time plaintext token shown immediately after creation.
type MintedTokenView struct {
	Name      string
	Plaintext string
	DAVURL    string
	ReadOnly  bool
}

// TokenRow represents a single row in an App Passwords table.
type TokenRow struct {
	KeyID        string
	Name         string
	ReadOnly     bool
	PathPrefix   string
	SubPath      string
	CreatedText  string
	LastUsedText string
	ExpiresText  string
	Status       string
	Active       bool
}

// VaultSummary describes a top-level user vault directory on the main overview page.
type VaultSummary struct {
	Name             string
	Href             string
	DAVPath          string
	SizeBytes        int64
	SizeHuman        string
	ActiveTokenCount int
}

// ShareSummary describes an authorized configured shared space.
type ShareSummary struct {
	Name             string
	DAVURL           string
	ReadOnly         bool
	SizeBytes        int64
	SizeHuman        string
	ActiveTokenCount int
}

// AccountPageData supplies template data for /_/account (vaults overview).
type AccountPageData struct {
	Authenticated     bool
	DisplayName       string
	Email             string
	SuggestedUsername string
	UsedBytes         int64
	QuotaBytes        int64
	UsedHuman         string
	QuotaHuman        string
	QuotaPercent      int
	ErrorMessage      string
	MintedToken       *MintedTokenView
	Vaults            []VaultSummary
	Shares            []ShareSummary
	OtherTokens       []TokenRow
}

// VaultPageData supplies template data for /_/vaults/{name}.
type VaultPageData struct {
	DisplayName       string
	Email             string
	SuggestedUsername string
	Name              string
	VaultHref         string
	StepUpHref        string
	DAVURL            string
	SizeBytes         int64
	SizeHuman         string
	ActiveTokenCount  int
	NeedsStepUp       bool
	ErrorMessage      string
	MintedToken       *MintedTokenView
	Tokens            []TokenRow
}

// RenderAccount renders the minimal server-side HTML vaults overview page.
func RenderAccount(w http.ResponseWriter, data AccountPageData) error {
	return renderTemplate(w, accountTmpl, data)
}

// RenderVault renders the server-side HTML detail page for a single vault.
func RenderVault(w http.ResponseWriter, data VaultPageData) error {
	return renderTemplate(w, vaultTmpl, data)
}

func renderTemplate(w http.ResponseWriter, tmpl *template.Template, data any) error {
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, err := w.Write(buf.Bytes())
	return err
}

// StaticHandler serves embedded static CSS assets under /_/static/.
func StaticHandler() http.Handler {
	sub, err := fs.Sub(content, "static")
	if err != nil {
		panic("ui: static fs: " + err.Error())
	}
	return http.FileServer(http.FS(sub))
}

// FormatBytes formats a byte count into human-readable binary units.
func FormatBytes(n int64) string {
	if n < 0 {
		n = 0
	}
	const (
		kib = 1 << 10
		mib = 1 << 20
		gib = 1 << 30
		tib = 1 << 40
	)
	switch {
	case n >= tib:
		return fmt.Sprintf("%.2f TiB", float64(n)/float64(tib))
	case n >= gib:
		return fmt.Sprintf("%.2f GiB", float64(n)/float64(gib))
	case n >= mib:
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(mib))
	case n >= kib:
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(kib))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
