package report_test

import (
	"strings"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/report"
)

// Decree-law 125/2025, art. 10(2), delays some provisions of the regime. The
// report must say so and must not state a date, which no official text gives.
var deferredNote = map[catalog.Lang][]string{
	catalog.PT: {"adia os efeitos", "artigo 27.º, n.os 1 e 2", "artigo 33.º", "art. 10.º, n.º 2", "confirme a partir de quando"},
	catalog.EN: {"delays the effect", "article 27(1) and (2)", "article 33", "art. 10(2)", "check from when"},
}

func TestReportsSayThatPartOfTheLawIsNotYetInEffect(t *testing.T) {
	for lang, parts := range deferredNote {
		var suppliers strings.Builder
		if err := report.WriteSuppliersMarkdown(&suppliers, report.SuppliersResult{ScannedAt: sample().ScannedAt}, lang); err != nil {
			t.Fatal(err)
		}
		for name, out := range map[string]string{"scan": renderIn(t, twoTLSFindings(), lang), "suppliers": suppliers.String()} {
			var line string
			for _, l := range strings.Split(out, "\n") {
				if strings.Contains(l, parts[0]) {
					line = l
				}
			}
			for _, part := range parts {
				if !strings.Contains(line, part) {
					t.Errorf("[%s] %s report: the deferred-effect note lacks %q: %q", lang, name, part, line)
				}
			}
			if strings.Contains(line, "2028") {
				t.Errorf("[%s] %s report: no official text states a date: %q", lang, name, line)
			}
		}
	}
}

func suppliersReport(t *testing.T, lang catalog.Lang) string {
	t.Helper()
	var b strings.Builder
	if err := report.WriteSuppliersMarkdown(&b, report.SuppliersResult{ScannedAt: sample().ScannedAt}, lang); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// The supplier report is about the supply chain, so it names the delayed article on it.
func TestSupplierReportNamesTheDelayedSupplyChainProvisions(t *testing.T) {
	for lang, parts := range map[catalog.Lang][]string{
		catalog.PT: {"artigo 28.º (cadeia de abastecimento)", "artigo 27.º, n.º 1", "alínea c)"},
		catalog.EN: {"article 28 (supply chain)", "article 27(1)", "point (c)"},
	} {
		out, scan := suppliersReport(t, lang), renderIn(t, twoTLSFindings(), lang)
		for _, part := range parts {
			if !strings.Contains(out, part) {
				t.Errorf("[%s] suppliers report lacks %q", lang, part)
			}
		}
		if strings.Contains(scan, parts[0]) {
			t.Errorf("[%s] the sentence belongs to the supplier report only", lang)
		}
	}
}

// Regulation 756/2026 calls its measures mandatory but, by its art. 35(1), does
// not override the delay in the decree-law. The report must say both together.
func TestMandatoryMeasuresAreTiedToTheDelay(t *testing.T) {
	for lang, c := range map[catalog.Lang]struct {
		anchor string
		parts  []string
	}{
		catalog.PT: {"medidas mínimas obrigatórias", []string{"art. 35.º, n.º 1", "ressalva o adiamento", "art. 10.º, n.º 2", "anexos III e IV"}},
		catalog.EN: {"mandatory minimum measures", []string{"Art. 35(1)", "without prejudice to the delay", "art. 10(2)", "annexes III and IV"}},
	} {
		var line string
		for _, l := range strings.Split(renderIn(t, twoTLSFindings(), lang), "\n") {
			if strings.Contains(l, c.anchor) && strings.HasPrefix(l, "- ") {
				line = l
			}
		}
		for _, part := range c.parts {
			if !strings.Contains(line, part) {
				t.Errorf("[%s] the note on mandatory measures lacks %q: %q", lang, part, line)
			}
		}
	}
}

// The supplier report cites Regulation 756/2026 without the note that carries its
// art. 35(1) in the scan report, so it says it in a sentence of its own.
func TestSupplierReportSaysTheRegulationKeepsTheDelay(t *testing.T) {
	for lang, parts := range map[catalog.Lang][]string{
		catalog.PT: {"medidas sobre fornecedores", "art. 35.º, n.º 1", "ressalva", "art. 10.º, n.º 2", "confirme a partir de quando são exigíveis"},
		catalog.EN: {"supplier measures", "Art. 35(1)", "without prejudice to the delay", "art. 10(2)", "check from when they can be required"},
	} {
		var line string
		for _, l := range strings.Split(suppliersReport(t, lang), "\n") {
			if strings.HasPrefix(l, "- ") && strings.Contains(l, parts[0]) {
				line = l
			}
		}
		for _, part := range parts {
			if !strings.Contains(line, part) {
				t.Errorf("[%s] lacks %q: %q", lang, part, line)
			}
		}
	}
}
