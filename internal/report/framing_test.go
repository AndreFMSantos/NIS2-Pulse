package report_test

import (
	"strings"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/report"
)

// No cited provision names the tool's findings: the reader must be told that
// connecting them is the project's reading.
func TestFramingSaysTheConnectionIsOurReading(t *testing.T) {
	for lang, want := range map[catalog.Lang]string{catalog.PT: "a ligação é uma leitura nossa", catalog.EN: "the connection is our reading"} {
		out := renderIn(t, twoTLSFindings(), lang)
		// Once under each of the two findings that cite law, and once in the annex.
		if n := strings.Count(out, want); n != 3 {
			t.Errorf("[%s] scan report: want the statement under both findings and in the annex, got %d", lang, n)
		}
		var b strings.Builder
		if err := report.WriteSuppliersMarkdown(&b, report.SuppliersResult{ScannedAt: sample().ScannedAt}, lang); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), want) {
			t.Errorf("[%s] supplier report: the statement is missing", lang)
		}
		for _, s := range catalog.SupplierAssessmentSources {
			if !strings.Contains(b.String(), s.Quote) {
				t.Errorf("[%s] supplier report lacks %q", lang, s.Ref)
			}
		}
	}
}
