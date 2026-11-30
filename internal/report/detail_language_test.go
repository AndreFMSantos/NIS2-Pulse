package report_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog/message"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/finding"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/report"
)

func TestDetailIsWrittenInTheReportLanguageInEverySection(t *testing.T) {
	r := sample()
	r.Findings = nil
	for _, s := range []finding.Status{finding.StatusFail, finding.StatusInfo, finding.StatusUnknown} {
		f := finding.Finding{ID: "dns.caa.issue", Area: finding.AreaDNS, Tier: finding.TierPassive, Status: s}
		f.Explain(message.CheckCancelled.With())
		r.Findings = append(r.Findings, f)
	}
	for lang, want := range map[catalog.Lang]string{
		catalog.PT: message.CheckCancelled.With().In(catalog.PT),
		catalog.EN: "check cancelled",
	} {
		var b bytes.Buffer
		if err := report.WriteMarkdown(&b, r, lang); err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(b.String(), want); got != 3 {
			t.Errorf("%s: detail %q appears %d times, want 3", lang, want, got)
		}
	}
}
