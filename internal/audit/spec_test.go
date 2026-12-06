package audit_test

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/abraham/davd/internal/audit"
)

// specSection returns the text of docs/OBSERVABILITY.md between the "## <from>." and
// "## <to>." headings.
func specSection(t *testing.T, from, to string) string {
	t.Helper()
	raw, err := os.ReadFile("../../docs/OBSERVABILITY.md")
	if err != nil {
		t.Fatalf("read spec: %v", err)
	}
	doc := string(raw)
	start := strings.Index(doc, "\n## "+from+". ")
	end := strings.Index(doc, "\n## "+to+". ")
	if start < 0 || end < start {
		t.Fatalf("spec sections %s..%s not found", from, to)
	}
	return doc[start:end]
}

var eventRow = regexp.MustCompile("(?m)^\\| `([a-z_]+)`( \\*\\(Planned\\)\\*)? \\| `(?:INFO|WARN)` \\|")

func TestAuditEventsMatchSpec(t *testing.T) {
	t.Parallel()
	var documented, planned []string
	for _, m := range eventRow.FindAllStringSubmatch(specSection(t, "3", "4"), -1) {
		if m[2] != "" {
			planned = append(planned, m[1])
			continue
		}
		documented = append(documented, m[1])
	}
	if len(documented) == 0 {
		t.Fatal("no audit events parsed from spec §3")
	}
	for _, e := range documented {
		if !slices.Contains(audit.Events, e) {
			t.Errorf("spec documents audit event %q that internal/audit does not declare", e)
		}
	}
	for _, e := range audit.Events {
		if !slices.Contains(documented, e) && !slices.Contains(planned, e) {
			t.Errorf("internal/audit declares event %q missing from spec §3", e)
		}
	}
	if len(slices.Compact(slices.Sorted(slices.Values(audit.Events)))) != len(audit.Events) {
		t.Error("audit.Events contains duplicates")
	}
}
