package finding_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog/message"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/finding"
)

func TestExplainKeepsEnglishInDetailAndInJSON(t *testing.T) {
	var f finding.Finding
	f.Explain(message.Verbatim("as written"))
	if f.Detail != "as written" {
		t.Fatalf("Detail = %q", f.Detail)
	}
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(raw); strings.Contains(strings.ToLower(got), "message") || !strings.Contains(got, `"detail":"as written"`) {
		t.Errorf("the JSON contract changed: %s", got)
	}
}

func TestDetailInFallsBackWhenDetailWasReplaced(t *testing.T) {
	f := finding.Unknown("x.y.z", finding.AreaDNS, finding.TierPassive, message.CheckCancelled.With())
	if f.Detail != "check cancelled" {
		t.Fatalf("Detail = %q", f.Detail)
	}
	if got := f.DetailIn(catalog.PT); got == f.Detail || got == "" {
		t.Errorf("no Portuguese detail: %q", got)
	}
	f.Detail = "replaced later"
	if got := f.DetailIn(catalog.PT); got != "replaced later" {
		t.Errorf("a stale message must not hide the current detail, got %q", got)
	}
}
