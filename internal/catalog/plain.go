package catalog

import "sort"

// Plain is our own plain-language explanation of what a cited source says. It never
// replaces the quote or the official text: reports print it after the verbatim quote
// and say that it is our wording, not a translation of record or legal advice.
type Plain struct {
	// Meaning says what the quoted text asks for or states, in everyday words.
	Meaning string
	// Shows says what an external scan can and cannot show about it. Only law and
	// guidance have it; it is empty for technical standards.
	Shows string
}

type bilingual struct{ PT, EN Plain }

// SourceKey identifies a cited source: its reference and the quote (two laws can
// share a quote, and one document is quoted more than once).
func SourceKey(s Source) string { return s.Ref + " | " + s.Quote }

// Explain returns the plain-language explanation of s in lang.
func Explain(lang Lang, s Source) (Plain, bool) {
	k := SourceKey(s)
	for _, table := range []map[string]bilingual{plainStandards, plainFraming} {
		if b, ok := table[k]; ok {
			if lang == EN {
				return b.EN, true
			}
			return b.PT, lang == PT
		}
	}
	return Plain{}, false
}

// ExplainedKeys returns the keys that have an explanation, sorted.
func ExplainedKeys() []string {
	var keys []string
	for _, table := range []map[string]bilingual{plainStandards, plainFraming} {
		for k := range table {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}
