package catalog_test

import (
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
)

// citedSource is a source as some report can print it. Framing is true for law and
// guidance, where the reader also needs to be told what a scan does and does not show.
type citedSource struct {
	src     catalog.Source
	framing bool
	ids     []string
}

func citedSources() map[string]*citedSource {
	out := map[string]*citedSource{}
	add := func(id string, framing bool, list []catalog.Source) {
		for _, s := range list {
			k := catalog.SourceKey(s)
			if out[k] == nil {
				out[k] = &citedSource{src: s, framing: framing}
			}
			out[k].ids = append(out[k].ids, id)
		}
	}
	for _, id := range catalog.IDs(catalog.PT) {
		e, _ := catalog.Lookup(catalog.PT, id)
		add(id, false, e.Sources)
		add(id, true, e.Legal)
		add(id, true, e.Guidance)
	}
	add("supplier report", true, catalog.SupplierAssessmentSources)
	return out
}

func sortedKeys(m map[string]*citedSource) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func TestEveryCitedSourceHasAPlainExplanation(t *testing.T) {
	cited := citedSources()
	for _, k := range sortedKeys(cited) {
		c := cited[k]
		for _, lang := range []catalog.Lang{catalog.PT, catalog.EN} {
			p, ok := catalog.Explain(lang, c.src)
			if !ok || strings.TrimSpace(p.Meaning) == "" {
				t.Errorf("[%s] no plain explanation for %q (used by %s)", lang, k, c.ids[0])
				continue
			}
			if c.framing && strings.TrimSpace(p.Shows) == "" {
				t.Errorf("[%s] %q is law or guidance: it must say what the scan does and does not show", lang, k)
			}
			if !c.framing && p.Shows != "" {
				t.Errorf("[%s] %q is a technical standard: leave Shows empty", lang, k)
			}
			for _, v := range []string{p.Meaning, p.Shows} {
				if strings.ContainsAny(v, "\n\r`<>") {
					t.Errorf("[%s] %q: explanations are one line of plain prose, got %q", lang, k, v)
				}
				if len([]rune(v)) > 400 {
					t.Errorf("[%s] %q: %d runes; a plain explanation must stay short (max 400)", lang, k, len([]rune(v)))
				}
			}
			if c.src.Quote != "" && strings.EqualFold(p.Meaning, c.src.Quote) {
				t.Errorf("[%s] %q: the explanation repeats the quote", lang, k)
			}
		}
	}
}

func TestNoPlainExplanationForASourceThatIsNotCited(t *testing.T) {
	cited := citedSources()
	for _, k := range catalog.ExplainedKeys() {
		if cited[k] == nil {
			t.Errorf("explanation for %q, which no report cites (typo in the key, or stale entry)", k)
		}
	}
}

func TestPlainExplanationsDoNotMixLanguagesOrClaimCompliance(t *testing.T) {
	accents := regexp.MustCompile(`[ãõçáéíóúâêôàÃÕÇÁÉÍÓÚÂÊÔ]`)
	forbiddenEN := []string{"is compliant", "are compliant", "complies with", "fully compliant", "compliance score", "certified", "meets the requirements"}
	forbiddenPT := []string{"está conforme", "em conformidade com a lei", "cumpre a lei", "cumpre o artigo", "certificado de conformidade", "100% conforme"}
	cited := citedSources()
	for _, k := range sortedKeys(cited) {
		pt, ok1 := catalog.Explain(catalog.PT, cited[k].src)
		en, ok2 := catalog.Explain(catalog.EN, cited[k].src)
		if !ok1 || !ok2 {
			continue
		}
		if pt.Meaning == en.Meaning {
			t.Errorf("%q: identical in both languages (untranslated?)", k)
		}
		// Quoted official wording («…») may stay in its own language.
		prose := regexp.MustCompile(`«[^»]*»`).ReplaceAllString(en.Meaning+" "+en.Shows, "")
		if accents.MatchString(prose) {
			t.Errorf("%q: Portuguese letters in the English explanation: %q", k, prose)
		}
		for _, w := range forbiddenEN {
			if strings.Contains(strings.ToLower(en.Meaning+" "+en.Shows), w) {
				t.Errorf("%q: English explanation uses %q", k, w)
			}
		}
		for _, w := range forbiddenPT {
			if strings.Contains(strings.ToLower(pt.Meaning+" "+pt.Shows), w) {
				t.Errorf("%q: Portuguese explanation uses %q", k, w)
			}
		}
	}
}
