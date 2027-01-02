package auth

import (
	"errors"
	"fmt"
	"testing"
)

func TestNormalizeOrigin(t *testing.T) {
	t.Parallel()
	valid := map[string]string{
		"https://App.Example.com":      "https://app.example.com",
		"https://app.example.com:443/": "https://app.example.com",
		"https://app.example.com:8443": "https://app.example.com:8443",
		"http://localhost:5173":        "http://localhost:5173",
		"http://dev.localhost":         "http://dev.localhost",
		"http://127.0.0.1:80":          "http://127.0.0.1",
		"http://[::1]:8080":            "http://[::1]:8080",
		"https://[2001:DB8::1]":        "https://[2001:db8::1]",
		"https://xn--nxasmq6b.example": "https://xn--nxasmq6b.example",
	}
	for in, want := range valid {
		if got, err := normalizeOrigin(in); err != nil || got != want {
			t.Errorf("normalizeOrigin(%q) = (%q, %v), want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "null", "*", "app.example.com", "ftp://app.example.com", "http://app.example.com",
		"https://app.example.com/path", "https://user@app.example.com", "https://app.example.com?",
		"https://app.example.com#x", "https://ünicode.example", "https://",
	} {
		if got, err := normalizeOrigin(in); err == nil {
			t.Errorf("normalizeOrigin(%q) = %q, want error", in, got)
		}
	}
}

func TestNormalizeAllowedOrigins(t *testing.T) {
	t.Parallel()
	got, err := normalizeAllowedOrigins(SplitOriginList("https://a.example, https://A.example:443\n\thttp://localhost:3000,,"))
	if err != nil || len(got) != 2 || got[0] != "https://a.example" || got[1] != "http://localhost:3000" {
		t.Errorf("normalizeAllowedOrigins = (%v, %v), want [https://a.example http://localhost:3000]", got, err)
	}
	if got, err := normalizeAllowedOrigins(nil); err != nil || got == nil || len(got) != 0 {
		t.Errorf("normalizeAllowedOrigins(nil) = (%#v, %v), want empty non-nil slice", got, err)
	}
	if _, err := normalizeAllowedOrigins([]string{"https://ok.example", "https://bad.example/path"}); !errors.Is(err, ErrInvalidAppPasswordInput) {
		t.Errorf("invalid origin err = %v, want ErrInvalidAppPasswordInput", err)
	}
	many := make([]string, maxAllowedOrigins+1)
	for i := range many {
		many[i] = fmt.Sprintf("https://app%d.example", i)
	}
	if _, err := normalizeAllowedOrigins(many); !errors.Is(err, ErrInvalidAppPasswordInput) {
		t.Errorf("%d origins err = %v, want ErrInvalidAppPasswordInput", len(many), err)
	}
}
