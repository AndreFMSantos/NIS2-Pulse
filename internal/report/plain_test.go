package report_test

import (
	"strings"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/finding"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/report"
)

// twoTLSFindings share their legal framing, so the second one must point back to the first.
func twoTLSFindings() report.Result {
	r := sample()
	r.Findings = []finding.Finding{
		{ID: "transport.tls.legacy", Area: finding.AreaTransport, Status: finding.StatusFail, Severity: finding.SeverityHigh},
		{ID: "transport.tls.weakciphers", Area: finding.AreaTransport, Status: finding.StatusFail, Severity: finding.SeverityMedium},
	}
	return r
}

type labels struct{ plain, shows, glossary, ownWords string }

var plainLabels = map[catalog.Lang]labels{
	catalog.PT: {"**Em palavras simples:**", "**O que o scan mostra:**", "## Glossário", "explicações nossas"},
	catalog.EN: {"**In plain words:**", "**What the scan shows:**", "## Glossary", "our own explanations"},
}

func TestEachQuoteIsFollowedByItsPlainExplanationOnce(t *testing.T) {
	for lang, l := range plainLabels {
		out := renderIn(t, twoTLSFindings(), lang)
		e, _ := catalog.Lookup(lang, "transport.tls.legacy")
		dl := e.Legal[0]
		p, _ := catalog.Explain(lang, dl)
		want := "«" + dl.Quote + "»\n  - " + l.plain + " " + p.Meaning + "\n  - " + l.shows + " " + p.Shows + "\n"
		if !strings.Contains(out, want) {
			t.Errorf("[%s] the quote is not followed by its explanation:\n%s", lang, want)
		}
		if n := strings.Count(out, p.Meaning); n != 1 {
			t.Errorf("[%s] a shared explanation is printed %d times, want once", lang, n)
		}
		s := e.Sources[0]
		sp, _ := catalog.Explain(lang, s)
		if !strings.Contains(out, "  - "+l.plain+" "+sp.Meaning+"\n") {
			t.Errorf("[%s] a technical source has no explanation", lang)
		}
	}
}

func TestReportSaysTheExplanationsAreOurs(t *testing.T) {
	for lang, l := range plainLabels {
		out := renderIn(t, twoTLSFindings(), lang)
		if !strings.Contains(out, l.ownWords) {
			t.Errorf("[%s] the notes must say that the plain explanations are ours and not legal advice", lang)
		}
	}
}

func TestGlossaryListsOnlyTheTermsTheReportUses(t *testing.T) {
	for lang, l := range plainLabels {
		out := renderIn(t, twoTLSFindings(), lang)
		i := strings.Index(out, l.glossary)
		if i < 0 {
			t.Fatalf("[%s] no glossary section", lang)
		}
		g := out[i:]
		if j := strings.Index(g[3:], "\n## "); j >= 0 {
			g = g[:j+3]
		}
		if !strings.Contains(g, "- **TLS**") {
			t.Errorf("[%s] TLS is used but not defined:\n%s", lang, g)
		}
		// The reference of a cited source is printed too, so its words are defined.
		for _, term := range []string{"CNCS", "NIS2"} {
			if !strings.Contains(g, "- **"+term+"**") {
				t.Errorf("[%s] %s appears in a source reference but is not defined:\n%s", lang, term, g)
			}
		}
		if strings.Contains(g, "- **DKIM**") {
			t.Errorf("[%s] DKIM is defined but this report never uses it", lang)
		}
	}
}

// Titles and statements quoted from the network must not choose glossary entries.
func TestNetworkTextDoesNotAddGlossaryTerms(t *testing.T) {
	r := twoTLSFindings()
	r.Findings[0].Evidence = []string{"DKIM RPKI CAA"}
	r.Findings[0].Detail = "DKIM"
	out := renderIn(t, r, catalog.EN)
	if strings.Contains(out, "- **DKIM**") || strings.Contains(out, "- **RPKI**") {
		t.Error("evidence from the network added a glossary term")
	}
}

func TestSupplierReportExplainsItsFraming(t *testing.T) {
	for lang, l := range plainLabels {
		var b strings.Builder
		if err := report.WriteSuppliersMarkdown(&b, report.SuppliersResult{ScannedAt: sample().ScannedAt}, lang); err != nil {
			t.Fatal(err)
		}
		for _, src := range catalog.SupplierAssessmentSources {
			p, ok := catalog.Explain(lang, src)
			if !ok || !strings.Contains(b.String(), l.plain+" "+p.Meaning) || !strings.Contains(b.String(), l.shows+" "+p.Shows) {
				t.Errorf("[%s] no plain explanation for %s", lang, src.Ref)
			}
		}
		if !strings.Contains(b.String(), l.ownWords) {
			t.Errorf("[%s] the supplier report must say that the explanations are ours", lang)
		}
	}
}
