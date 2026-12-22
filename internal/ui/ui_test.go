package ui_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/abraham/davd/internal/ui"
)

func TestRenderAccount(t *testing.T) {
	t.Parallel()

	t.Run("unauthenticated renders sign-in link", func(t *testing.T) {
		t.Parallel()
		rec := httptest.NewRecorder()
		if err := ui.RenderAccount(rec, ui.AccountPageData{Authenticated: false}); err != nil {
			t.Fatalf("RenderAccount: %v", err)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Errorf("Content-Type = %q, want text/html", ct)
		}
		if !strings.Contains(rec.Body.String(), `href="/_/login"`) {
			t.Errorf("expected sign-in link in unauthenticated page")
		}
	})

	t.Run("authenticated renders vaults, escapes HTML, and hides absent optional sections", func(t *testing.T) {
		t.Parallel()
		rec := httptest.NewRecorder()
		err := ui.RenderAccount(rec, ui.AccountPageData{
			Authenticated:     true,
			DisplayName:       `<script>alert(1)</script>`,
			Email:             "alice@example.com",
			SuggestedUsername: "alice@example.com",
			UsedBytes:         512 << 20,
			QuotaBytes:        1 << 30,
			UsedHuman:         "512.0 MiB",
			QuotaHuman:        "1.00 GiB",
			QuotaPercent:      50,
			ErrorMessage:      "bad <b>input</b>",
			Vaults: []ui.VaultSummary{
				{
					Name:             "My Notes",
					Href:             "/_/vaults/My%20Notes",
					DAVPath:          "/dav/home/My Notes/",
					SizeBytes:        4096,
					SizeHuman:        "4.0 KiB",
					ActiveTokenCount: 2,
				},
			},
		})
		if err != nil {
			t.Fatalf("RenderAccount: %v", err)
		}
		body := rec.Body.String()
		if strings.Contains(body, "#ZgotmplZ") {
			t.Errorf("template produced #ZgotmplZ")
		}
		if strings.Contains(body, "<script>alert(1)</script>") {
			t.Errorf("raw script tag was not HTML-escaped")
		}
		if strings.Contains(body, "<b>input</b>") {
			t.Errorf("raw HTML in ErrorMessage was not escaped")
		}
		if !strings.Contains(body, `action="/_/vaults"`) {
			t.Errorf("quick-create vault form missing from main page")
		}
		if !strings.Contains(body, `href="/_/vaults/My%20Notes"`) || !strings.Contains(body, "4.0 KiB") || !strings.Contains(body, "2 app passwords") {
			t.Errorf("vault summary row missing expected details")
		}
		if strings.Contains(body, "Shared Spaces") {
			t.Errorf("Shared Spaces section should be hidden when empty")
		}
		if strings.Contains(body, "Other App Passwords") {
			t.Errorf("Other App Passwords section should be hidden when empty")
		}
	})

	t.Run("renders shares, other tokens, and minted banner when present", func(t *testing.T) {
		t.Parallel()
		rec := httptest.NewRecorder()
		err := ui.RenderAccount(rec, ui.AccountPageData{
			Authenticated:     true,
			DisplayName:       "Alice",
			SuggestedUsername: "alice@example.com",
			MintedToken: &ui.MintedTokenView{
				Name:      "MacBook",
				Plaintext: "davd_keyid1234567_secret",
				DAVURL:    "https://dav.example.com/dav/home/",
				ReadOnly:  true,
			},
			Shares: []ui.ShareSummary{
				{
					Name:             "team",
					DAVURL:           "https://dav.example.com/dav/shared/team/",
					ReadOnly:         false,
					SizeHuman:        "12.0 MiB",
					ActiveTokenCount: 1,
				},
			},
			OtherTokens: []ui.TokenRow{
				{
					KeyID:        "keyid1234567",
					Name:         "MacBook",
					ReadOnly:     true,
					CreatedText:  "2026-06-01",
					LastUsedText: "Never",
					ExpiresText:  "2027-01-01",
					Status:       "Active",
					Active:       true,
				},
			},
		})
		if err != nil {
			t.Fatalf("RenderAccount: %v", err)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "davd_keyid1234567_secret") {
			t.Errorf("minted token plaintext missing from rendered HTML")
		}
		if !strings.Contains(body, "Shared Spaces") || !strings.Contains(body, "https://dav.example.com/dav/shared/team/") {
			t.Errorf("Shared Spaces section missing when shares present")
		}
		if !strings.Contains(body, "Other App Passwords") || !strings.Contains(body, `/_/account/tokens/keyid1234567/revoke`) {
			t.Errorf("Other App Passwords section or revoke action missing")
		}
	})
}

func TestRenderVault(t *testing.T) {
	t.Parallel()

	t.Run("renders vault details, tokens with dates, add form, and delete form", func(t *testing.T) {
		t.Parallel()
		rec := httptest.NewRecorder()
		err := ui.RenderVault(rec, ui.VaultPageData{
			DisplayName:       "Alice",
			Email:             "alice@example.com",
			SuggestedUsername: "alice@example.com",
			Name:              "My Vault",
			VaultHref:         "/_/vaults/My%20Vault",
			StepUpHref:        "/_/login?stepup=1&return=%2F_%2Fvaults%2FMy%2520Vault",
			DAVURL:            "https://dav.example.com/dav/home/My%20Vault/",
			SizeBytes:         2048,
			SizeHuman:         "2.0 KiB",
			ActiveTokenCount:  1,
			MintedToken: &ui.MintedTokenView{
				Name:      "iPad",
				Plaintext: "davd_keyid9999999_secret",
				DAVURL:    "https://dav.example.com/dav/home/My%20Vault/",
			},
			Tokens: []ui.TokenRow{
				{
					KeyID:        "keyid1234567",
					Name:         "MacBook Finder",
					CreatedText:  "2026-06-01",
					LastUsedText: "2026-06-02 10:00 UTC",
					ExpiresText:  "2026-09-01",
					Status:       "Active",
					Active:       true,
				},
			},
		})
		if err != nil {
			t.Fatalf("RenderVault: %v", err)
		}
		body := rec.Body.String()
		if strings.Contains(body, "#ZgotmplZ") {
			t.Errorf("template produced #ZgotmplZ")
		}
		for _, want := range []string{
			"My Vault",
			"2.0 KiB",
			"https://dav.example.com/dav/home/My%20Vault/",
			"MacBook Finder",
			"2026-06-01",
			"2026-06-02 10:00 UTC",
			`action="/_/vaults/My%20Vault/tokens"`,
			`action="/_/vaults/My%20Vault/delete"`,
			`name="return" value="/_/vaults/My%20Vault"`,
			"davd_keyid9999999_secret",
			`<script src="/_/static/copy.js" defer></script>`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("vault HTML missing %q", want)
			}
		}
		// Banner and card: URL, username, and four snippets each.
		if got := strings.Count(body, `data-copy aria-label="Copy to clipboard"`); got != 13 {
			t.Errorf("copy buttons = %d, want 13", got)
		}
		if !strings.Contains(body, `<code class="token-value">davd_keyid9999999_secret</code>`) ||
			!strings.Contains(body, `aria-live="polite">Copy</span>`) {
			t.Error("copyable secret or accessible copy status missing")
		}
		if !strings.Contains(body, `<svg aria-hidden="true" viewBox="0 0 24 24"`) {
			t.Error("copy SVG icon missing")
		}
	})

	t.Run("needs step-up renders GET login link instead of add app password form", func(t *testing.T) {
		t.Parallel()
		rec := httptest.NewRecorder()
		err := ui.RenderVault(rec, ui.VaultPageData{
			DisplayName: "Alice",
			Name:        "Notes",
			VaultHref:   "/_/vaults/Notes",
			StepUpHref:  "/_/login?stepup=1&return=%2F_%2Fvaults%2FNotes",
			DAVURL:      "https://dav.example.com/dav/home/Notes/",
			SizeHuman:   "0 B",
			NeedsStepUp: true,
		})
		if err != nil {
			t.Fatalf("RenderVault: %v", err)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `href="/_/login?stepup=1&amp;return=%2F_%2Fvaults%2FNotes"`) {
			t.Errorf("expected step-up GET link in vault HTML")
		}
		if strings.Contains(body, `action="/_/vaults/Notes/tokens"`) {
			t.Errorf("expected add app password form to be hidden while NeedsStepUp is true")
		}
	})
}

func TestPagesRenderFooter(t *testing.T) {
	t.Parallel()
	pages := map[string]func(http.ResponseWriter) error{
		"account":       func(w http.ResponseWriter) error { return ui.RenderAccount(w, ui.AccountPageData{}) },
		"vault":         func(w http.ResponseWriter) error { return ui.RenderVault(w, ui.VaultPageData{}) },
		"oauth consent": func(w http.ResponseWriter) error { return ui.RenderOAuthConsent(w, ui.OAuthConsentData{}) },
		"oauth error": func(w http.ResponseWriter) error {
			return ui.RenderOAuthError(w, http.StatusBadRequest, ui.OAuthErrorData{})
		},
	}
	for name, render := range pages {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rec := httptest.NewRecorder()
			if err := render(rec); err != nil {
				t.Fatalf("render: %v", err)
			}
			body := rec.Body.String()
			for _, want := range []string{`<a href="https://abrah.am">Abraham Williams</a>`, `<a href="https://github.com/abraham/davd">Source</a>`} {
				if !strings.Contains(body, want) {
					t.Errorf("footer missing %s", want)
				}
			}
		})
	}
}

func TestStaticHandlerServesAssets(t *testing.T) {
	t.Parallel()

	for path, wantType := range map[string]string{
		"/style.css": "text/css",
		"/copy.js":   "text/javascript",
	} {
		rec := httptest.NewRecorder()
		ui.StaticHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Fatalf("GET %s = %d (%d bytes), want 200 with a body", path, rec.Code, rec.Body.Len())
		}
		// The portal sends nosniff, so browsers reject scripts without a JavaScript type.
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, wantType) {
			t.Errorf("GET %s Content-Type = %q, want %s", path, ct, wantType)
		}
	}
}

func TestFormatBytes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   int64
		want string
	}{
		{name: "negative clamped to zero", in: -42, want: "0 B"},
		{name: "zero", in: 0, want: "0 B"},
		{name: "bytes", in: 512, want: "512 B"},
		{name: "kibibytes", in: 1536, want: "1.5 KiB"},
		{name: "mebibytes", in: 5 << 20, want: "5.0 MiB"},
		{name: "gibibytes", in: 2 << 30, want: "2.00 GiB"},
		{name: "tebibytes", in: 3 << 40, want: "3.00 TiB"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := ui.FormatBytes(tt.in); got != tt.want {
				t.Errorf("FormatBytes(%d) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
