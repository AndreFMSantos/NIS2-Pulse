package catalog_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
)

func names(ts []catalog.Term) string {
	var out []string
	for _, t := range ts {
		out = append(out, t.Name)
	}
	return strings.Join(out, "|")
}

func TestGlossaryOnlyReturnsTermsThatAppearAsWholeWords(t *testing.T) {
	got := names(catalog.GlossaryFor(catalog.EN, "Publish a DMARC record."))
	if !strings.Contains(got, "DMARC") {
		t.Errorf("DMARC not found: %q", got)
	}
	if strings.Contains(got, "RPKI") || strings.Contains(got, "HSTS") {
		t.Errorf("terms that are not in the text: %q", got)
	}
	// "mx" inside another word is not the term MX.
	if got := names(catalog.GlossaryFor(catalog.EN, "the emxample")); got != "" {
		t.Errorf("matched inside a word: %q", got)
	}
	if got := catalog.GlossaryFor(catalog.EN, ""); len(got) != 0 {
		t.Errorf("empty text returned %d terms", len(got))
	}
}

func TestGlossaryIsSortedAndHasNoDuplicates(t *testing.T) {
	ts := catalog.GlossaryFor(catalog.PT, "SPF, DKIM, DMARC, TLS, DNS, DNSSEC e TLS outra vez")
	seen := map[string]bool{}
	for i, x := range ts {
		if seen[x.Name] {
			t.Errorf("duplicate %q", x.Name)
		}
		seen[x.Name] = true
		if i > 0 && strings.ToLower(ts[i-1].Name) > strings.ToLower(x.Name) {
			t.Errorf("not sorted: %q before %q", ts[i-1].Name, x.Name)
		}
	}
}

func catalogProse(lang catalog.Lang) string {
	var b strings.Builder
	for _, id := range catalog.IDs(lang) {
		e, _ := catalog.Lookup(lang, id)
		b.WriteString(e.Title + "\n" + e.Why + "\n" + e.Fix + "\n")
		for _, list := range [][]catalog.Source{e.Sources, e.Legal, e.Guidance} {
			for _, s := range list {
				b.WriteString(s.Label(lang) + "\n")
				if p, ok := catalog.Explain(lang, s); ok {
					b.WriteString(p.Meaning + "\n" + p.Shows + "\n")
				}
			}
		}
	}
	return b.String()
}

// The core vocabulary of the reports must be defined, in both languages.
func TestGlossaryCoversTheCoreVocabulary(t *testing.T) {
	core := []string{"DNS", "DNSSEC", "SPF", "DKIM", "DMARC", "MX", "TLS", "STARTTLS", "MTA-STS", "TLS-RPT", "DANE", "TLSA", "CAA", "HSTS", "CSP", "XSS", "BGP", "RPKI", "ROA", "RIPEstat", "SMTP", "CDN"}
	for _, lang := range []catalog.Lang{catalog.PT, catalog.EN} {
		for _, term := range core {
			if got := catalog.GlossaryFor(lang, "x "+term+" y"); len(got) == 0 {
				t.Errorf("[%s] %q is not defined", lang, term)
			}
		}
	}
}

func TestEveryGlossaryTermIsUsedAndWellWritten(t *testing.T) {
	accents := regexp.MustCompile(`[ãõçáéíóúâêôàÃÕÇÁÉÍÓÚÂÊÔ]`)
	for _, lang := range []catalog.Lang{catalog.PT, catalog.EN} {
		used := map[string]bool{}
		for _, x := range catalog.GlossaryFor(lang, catalogProse(lang)) {
			used[x.Name] = true
		}
		for _, x := range catalog.Glossary(lang) {
			if strings.TrimSpace(x.Name) == "" || strings.TrimSpace(x.Definition) == "" {
				t.Errorf("[%s] incomplete term %+v", lang, x)
			}
			if !used[x.Name] {
				t.Errorf("[%s] %q is defined but never appears in the catalog", lang, x.Name)
			}
			if strings.ContainsAny(x.Definition, "\n\r`<>") || len([]rune(x.Definition)) > 300 {
				t.Errorf("[%s] %q: a definition is one short line (max 300 runes)", lang, x.Name)
			}
			if lang == catalog.EN && accents.MatchString(x.Name+x.Definition) {
				t.Errorf("Portuguese letters in English term %q", x.Name)
			}
		}
	}
	if len(catalog.Glossary(catalog.PT)) != len(catalog.Glossary(catalog.EN)) {
		t.Errorf("PT has %d terms, EN %d", len(catalog.Glossary(catalog.PT)), len(catalog.Glossary(catalog.EN)))
	}
}
