package checks

import (
	"slices"
	"testing"
)

func TestIsRedirectCode(t *testing.T) {
	for code, want := range map[int]bool{200: false, 301: true, 302: true, 303: false, 307: true, 308: true, 404: false} {
		if got := isRedirectCode(code); got != want {
			t.Errorf("isRedirectCode(%d) = %v, want %v", code, got, want)
		}
	}
}

// Only a version tag that differs in case is reported as such.
func TestCaseOnlyVersion(t *testing.T) {
	recs := []string{"v=DMARC1; p=none", "v=dmarc1; p=none", "v=DMARC2; p=none", "v=spf1 -all"}
	if got := caseOnlyVersion(recs); !slices.Equal(got, []string{"v=dmarc1; p=none"}) {
		t.Errorf("caseOnlyVersion = %q", got)
	}
}
