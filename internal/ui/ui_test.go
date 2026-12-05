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

	t.Run("authenticated escapes HTML and renders tokens and minted banner", func(t *testing.T) {
		t.Parallel()
		rec := httptest.NewRecorder()
		err := ui.RenderAccount(rec, ui.AccountPageData{
			Authenticated:     true,
			DisplayName:       `<script>alert(1)</script>`,
			Email:             "alice@example.com",
			SuggestedUsername: "alice@example.com",
			HomeURL:           "https://dav.example.com/dav/home/",
			UsedBytes:         512 << 20,
			QuotaBytes:        1 << 30,
			UsedHuman:         "512.0 MiB",
			QuotaHuman:        "1.00 GiB",
			QuotaPercent:      50,
			ErrorMessage:      "bad <b>input</b>",
			MintedToken: &ui.MintedTokenView{
				Name:      "MacBook",
				Plaintext: "davd_keyid1234567_secret",
				DAVURL:    "https://dav.example.com/dav/home/docs/",
				ReadOnly:  true,
			},
			Tokens: []ui.TokenRow{
				{
					KeyID:        "keyid1234567",
					Name:         "MacBook",
					ReadOnly:     true,
					PathPrefix:   "/home/docs",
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
		if strings.Contains(body, "<script>alert(1)</script>") {
			t.Errorf("raw script tag was not HTML-escaped")
		}
		if strings.Contains(body, "<b>input</b>") {
			t.Errorf("raw HTML in ErrorMessage was not escaped")
		}
		if !strings.Contains(body, "davd_keyid1234567_secret") {
			t.Errorf("minted token plaintext missing from rendered HTML")
		}
		if !strings.Contains(body, `/_/account/tokens/keyid1234567/revoke`) {
			t.Errorf("revoke form action missing from rendered HTML")
		}
	})

	t.Run("needs step-up renders GET login link instead of mint form", func(t *testing.T) {
		t.Parallel()
		rec := httptest.NewRecorder()
		err := ui.RenderAccount(rec, ui.AccountPageData{
			Authenticated: true,
			DisplayName:   "Alice",
			NeedsStepUp:   true,
		})
		if err != nil {
			t.Fatalf("RenderAccount: %v", err)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `href="/_/login?stepup=1"`) {
			t.Errorf("expected step-up GET link in HTML")
		}
		if strings.Contains(body, `action="/_/account/tokens"`) {
			t.Errorf("expected mint form to be hidden while NeedsStepUp is true")
		}
	})
}

func TestStaticHandlerServesCSS(t *testing.T) {
	t.Parallel()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/style.css", nil)
	ui.StaticHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /style.css = %d, want 200", rec.Code)
	}
	if rec.Body.Len() == 0 {
		t.Errorf("expected non-empty style.css")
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
