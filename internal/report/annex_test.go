package report_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/finding"
)

type annexWords struct {
	toFix, passed, heading, pointer, legal, ourReading, citedIn, plain, notes, technical, law string
}

var annexIn = map[catalog.Lang]annexWords{
	catalog.PT: {"## Pontos a corrigir", "## Resultados positivos", "## Anexo A: fontes e enquadramento", "**Fontes e enquadramento (anexo A):**",
		"enquadramento legal", "a ligação é uma leitura nossa", "Citado em:", "**Em palavras simples:**", "## Notas e limites", "### A.1 ", "Enquadramento legal"},
	catalog.EN: {"## Items to fix", "## Positive results", "## Annex A: sources and framing", "**Sources and framing (annex A):**",
		"legal framing", "the connection is our reading", "Cited in:", "**In plain words:**", "## Notes and limits", "### A.1 ", "Legal framing"},
}

// threeFindings share sources: the two TLS ones the legal framing, and the mail
// one cites a technical standard, guidance and Regulation 2024/2690.
func threeFindings() []finding.Finding {
	return append(twoTLSFindings().Findings, finding.Finding{ID: "email.dmarc.present", Area: finding.AreaEmail, Status: finding.StatusFail, Severity: finding.SeverityLow})
}

func between(t *testing.T, s, from, to string) string {
	t.Helper()
	i := strings.Index(s, from)
	if i < 0 {
		t.Fatalf("no %q in:\n%s", from, s)
	}
	s = s[i:]
	if to != "" {
		if j := strings.Index(s, to); j >= 0 {
			s = s[:j]
		}
	}
	return s
}

// annexEntries returns the annex entries by their identifier (N1, O1, L1...).
func annexEntries(t *testing.T, annex string) (map[string]string, []string) {
	t.Helper()
	head := regexp.MustCompile(`(?m)^- \*\*([A-Z]\d+)\*\* · `)
	at := head.FindAllStringSubmatchIndex(annex, -1)
	out, order := map[string]string{}, []string{}
	for i, m := range at {
		end := len(annex)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		block := annex[m[0]:end]
		if j := strings.Index(block, "\n#"); j >= 0 {
			block = block[:j]
		}
		id := annex[m[2]:m[3]]
		if _, twice := out[id]; twice {
			t.Errorf("identifier %s is used twice", id)
		}
		out[id], order = block, append(order, id)
	}
	return out, order
}

var citationID = regexp.MustCompile(`\b[NSOGL]\d+\b`)

func itemBlocks(t *testing.T, out string, w annexWords) []string {
	t.Helper()
	return strings.Split(between(t, out, w.toFix, w.passed), "\n### ")[1:]
}

func TestFindingsPointToTheAnnexInsteadOfQuotingTheirSources(t *testing.T) {
	for lang, w := range annexIn {
		r := sample()
		r.Findings = threeFindings()
		out := renderIn(t, r, lang)
		fix := between(t, out, w.toFix, w.passed)
		for _, never := range []string{"«", "<https://", w.plain} {
			if strings.Contains(fix, never) {
				t.Errorf("[%s] the items to fix still carry %q", lang, never)
			}
		}
		if n := strings.Count(fix, w.pointer); n != 3 {
			t.Errorf("[%s] %d pointer lines for 3 findings", lang, n)
		}
		if strings.Index(out, w.heading) < strings.Index(out, w.notes) {
			t.Errorf("[%s] the annex comes after the notes", lang)
		}
	}
}

// Every identifier a finding gives leads to the quote of one of its sources, and
// no source of a finding is left out.
func TestEveryPointerLeadsToTheSourcesOfItsFinding(t *testing.T) {
	for lang, w := range annexIn {
		for _, profile := range []catalog.Profile{{}, {Entity: "public"}, {Entity: "eei", Reg2690: "no"}} {
			r := sample()
			r.Findings = threeFindings()
			p := profile
			r.Profile = &p
			out := renderIn(t, r, lang)
			entries, _ := annexEntries(t, between(t, out, w.heading, ""))
			used := map[string]bool{}
			for _, block := range itemBlocks(t, out, w) {
				var e catalog.Entry
				title := strings.SplitN(block, "\n", 2)[0]
				for _, f := range r.Findings {
					x, _ := catalog.Lookup(lang, f.ID)
					if x = catalog.Render(x, r.Target); strings.Contains(block, f.ID) {
						e = x.ForProfile(p)
					}
				}
				line := between(t, block, w.pointer, "\n")
				want := append(append(append([]catalog.Source{}, e.Sources...), e.Guidance...), e.Legal...)
				ids := citationID.FindAllString(strings.TrimPrefix(line, w.pointer), -1)
				if len(ids) != len(want) {
					t.Fatalf("[%s] %+v %s: %d identifiers for %d sources: %s", lang, p, title, len(ids), len(want), line)
				}
				for _, s := range want {
					found := false
					for _, id := range ids {
						used[id] = true
						if strings.Contains(entries[id], s.Label(lang)) && (s.Quote == "" || strings.Contains(entries[id], "«"+s.Quote+"»")) {
							found = true
							if !strings.Contains(between(t, entries[id], w.citedIn, "\n"), "«"+title+"»") {
								t.Errorf("[%s] %s does not say it is cited in %q", lang, id, title)
							}
						}
					}
					if !found {
						t.Errorf("[%s] %+v %s: no identifier leads to %s", lang, p, title, s.Ref)
					}
				}
				if hasLaw := len(e.Legal) > 0; hasLaw != strings.Contains(line, w.legal) || hasLaw != strings.Contains(line, w.ourReading) {
					t.Errorf("[%s] %+v %s: legal framing %v, line %q", lang, p, title, hasLaw, line)
				}
			}
			for id := range entries {
				if !used[id] {
					t.Errorf("[%s] %+v: %s is in the annex and no finding cites it", lang, p, id)
				}
			}
		}
	}
}

func TestEachSourceIsInTheAnnexOnceWithEveryFindingThatCitesIt(t *testing.T) {
	for lang, w := range annexIn {
		r := twoTLSFindings()
		out := renderIn(t, r, lang)
		annex := between(t, out, w.heading, "")
		entries, order := annexEntries(t, annex)
		dl, _ := catalog.Lookup(lang, "transport.tls.legacy")
		shared := dl.Legal[0]
		count := 0
		for _, block := range entries {
			if strings.Contains(block, shared.Label(lang)) {
				count++
				for _, f := range r.Findings {
					x, _ := catalog.Lookup(lang, f.ID)
					if !strings.Contains(between(t, block, w.citedIn, "\n"), "«"+x.Title+"»") {
						t.Errorf("[%s] %q is missing from «cited in»: %s", lang, x.Title, block)
					}
				}
			}
		}
		if count != 1 {
			t.Errorf("[%s] a shared provision has %d entries", lang, count)
		}
		// Identifiers are numbered in order within each part of the annex.
		next := map[byte]int{}
		for _, id := range order {
			next[id[0]]++
			if want := string(id[0]) + itoa(next[id[0]]); id != want {
				t.Errorf("[%s] %s, want %s", lang, id, want)
			}
		}
		if !strings.Contains(annex, w.ourReading) {
			t.Errorf("[%s] the legal part of the annex must say the connection is our reading", lang)
		}
	}
}

func TestNoAnnexAndNoEmptyPartsWhenThereIsNothingToCite(t *testing.T) {
	for lang, w := range annexIn {
		clean := sample()
		clean.Findings = nil
		if out := renderIn(t, clean, lang); strings.Contains(out, w.heading) {
			t.Errorf("[%s] nothing to fix, yet there is an annex", lang)
		}
		r := sample()
		r.Findings = []finding.Finding{{ID: "dns.caa.present", Area: finding.AreaDNS, Status: finding.StatusWarn, Severity: finding.SeverityLow}}
		out := renderIn(t, r, lang)
		if strings.Contains(between(t, out, w.heading, ""), w.law) {
			t.Errorf("[%s] CAA has no provision that names it: the annex must have no legal part", lang)
		}
	}
}

func itoa(n int) string {
	if n >= 10 {
		return itoa(n/10) + itoa(n%10)
	}
	return string(rune('0' + n))
}

// A shared source keeps the number of its first citation, so a later finding
// would list its identifiers out of order unless they are sorted.
func TestIdentifiersInAPointerLineAreInOrder(t *testing.T) {
	for lang, w := range annexIn {
		r := sample()
		for _, id := range []string{"email.dmarc.policy", "email.mtasts.record", "email.starttls.cert", "transport.csp.header"} {
			r.Findings = append(r.Findings, finding.Finding{ID: id, Area: finding.AreaEmail, Status: finding.StatusWarn, Severity: finding.SeverityMedium})
		}
		for _, block := range itemBlocks(t, renderIn(t, r, lang), w) {
			if !strings.Contains(block, w.pointer) {
				continue
			}
			line := strings.TrimPrefix(between(t, block, w.pointer, "\n"), w.pointer)
			for _, group := range strings.Split(line, " · ") {
				last := 0
				for _, id := range citationID.FindAllString(group, -1) {
					n := 0
					for _, c := range id[1:] {
						n = n*10 + int(c-'0')
					}
					if n <= last {
						t.Errorf("[%s] out of order: %s", lang, line)
					}
					last = n
				}
			}
		}
	}
}
