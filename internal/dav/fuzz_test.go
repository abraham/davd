package dav

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func FuzzDestinationValidation(f *testing.F) {
	f.Add("https://dav.example.com/dav/home/a.txt")
	f.Add("https://dav.example.com:443/dav/home/a%20b.txt")
	f.Add("https://evil.example.com/dav/home/a.txt")
	f.Add("http://dav.example.com/dav/home/a.txt")
	f.Add("https://dav.example.com/dav/home/../secret")
	f.Add("https://dav.example.com/dav/home/.davd-tmp/x")
	f.Add("/dav/home/relative.txt")
	f.Add("://bad-url")
	f.Add("https://user:pass@dav.example.com/dav/home/a.txt")
	f.Add("https://dav.example.com/dav/home/a.txt?x=1")
	f.Add("https://dav.example.com/dav/home/a.txt#frag")
	f.Add("/dav/home/a%3Fb%23c.txt")

	pubURL, _ := url.Parse("https://dav.example.com")
	h := NewHandler(pubURL, NewLockManager(), nil, nil)

	f.Fuzz(func(t *testing.T, rawDst string) {
		req := httptest.NewRequest("MOVE", "/dav/home/src.txt", nil)
		req.Header.Set("Destination", rawDst)
		_, ok := h.validateAndRewriteDestination(req)
		if !ok {
			return
		}
		if strings.ContainsAny(rawDst, "?#") {
			t.Fatalf("Destination %q with a query or fragment was accepted", rawDst)
		}
		rewritten := req.Header.Get("Destination")
		// Accepted Destinations must be rewritten to path-only under /dav without traversal or .davd-tmp.
		if strings.Contains(rewritten, "://") {
			t.Fatalf("rewritten Destination %q still contains scheme", rewritten)
		}
		if rewritten != "/dav" && !strings.HasPrefix(rewritten, "/dav/") {
			t.Fatalf("rewritten Destination %q escaped /dav prefix", rewritten)
		}
		if u, err := url.Parse(rewritten); err == nil {
			for seg := range strings.SplitSeq(u.Path, "/") {
				if seg == ".." || seg == ".davd-tmp" {
					t.Fatalf("rewritten Destination %q contains forbidden segment %q", rewritten, seg)
				}
			}
		}
	})
}
