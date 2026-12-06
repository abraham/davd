package auth

import (
	"strings"
	"testing"
)

func FuzzParseAppPassword(f *testing.F) {
	f.Add("")
	f.Add("davd_0123456789ab_" + strings.Repeat("A", 43) + "000000")
	f.Add("davd_short_x")
	f.Add("not_a_token_at_all")
	f.Add("davd_0123456789ab_extra_underscore")

	f.Fuzz(func(t *testing.T, raw string) {
		parsed, err := ParseAppPassword(raw)
		if err == nil {
			if len(parsed.KeyID) != appPasswordKeyIDLen || len(parsed.Secret) != appPasswordSecretLen {
				t.Fatalf("invalid parsed lengths: keyID=%d secret=%d", len(parsed.KeyID), len(parsed.Secret))
			}
		}
		normPrefix, pErr := NormalizeTokenPathPrefix(raw)
		if pErr == nil && normPrefix != "" {
			if !strings.HasPrefix(normPrefix, "/") {
				t.Fatalf("normalized path_prefix %q missing leading slash", normPrefix)
			}
			for seg := range strings.SplitSeq(normPrefix, "/") {
				if seg == ".." || strings.EqualFold(seg, ".davd-tmp") {
					t.Fatalf("normalized path_prefix %q contains forbidden segment %q", normPrefix, seg)
				}
			}
		}
	})
}
