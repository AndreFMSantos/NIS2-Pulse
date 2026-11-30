package catalog

import (
	"regexp"
	"sort"
	"strings"
)

// Term is a word of the reports that a reader may not know.
type Term struct {
	// Name is how the term is listed.
	Name string
	// Definition says what it is in everyday words.
	Definition string
}

// glossaryEntry is a term in both languages. Aliases are other written forms that
// also bring the term into a report; the name always does.
type glossaryEntry struct {
	PT, EN               Term
	AliasesPT, AliasesEN []string
}

func (g glossaryEntry) in(lang Lang) (Term, []string) {
	if lang == EN {
		return g.EN, g.AliasesEN
	}
	return g.PT, g.AliasesPT
}

// Glossary returns every term in lang, sorted by name.
func Glossary(lang Lang) []Term {
	out := make([]Term, 0, len(glossary))
	for _, g := range glossary {
		t, _ := g.in(lang)
		out = append(out, t)
	}
	sortTerms(out)
	return out
}

// GlossaryFor returns the terms that appear in prose as whole words, ignoring case.
// Pass only text written by us: text from the network must not choose definitions.
func GlossaryFor(lang Lang, prose string) []Term {
	var out []Term
	for _, g := range glossary {
		t, aliases := g.in(lang)
		for _, form := range append([]string{t.Name}, aliases...) {
			if containsWord(prose, form) {
				out = append(out, t)
				break
			}
		}
	}
	sortTerms(out)
	return out
}

func containsWord(text, word string) bool {
	if word == "" || !strings.Contains(strings.ToLower(text), strings.ToLower(word)) {
		return false
	}
	return regexp.MustCompile(`(?i)(^|[^\pL\pN])` + regexp.QuoteMeta(word) + `($|[^\pL\pN])`).MatchString(text)
}

func sortTerms(ts []Term) {
	sort.Slice(ts, func(i, j int) bool { return strings.ToLower(ts[i].Name) < strings.ToLower(ts[j].Name) })
}
