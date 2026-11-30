package report

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
)

// reading collects our own prose in one report, to choose the glossary. Text
// from the network never goes through it.
type reading struct {
	lang  catalog.Lang
	prose strings.Builder
}

func newReading(lang catalog.Lang) *reading { return &reading{lang: lang} }

func (w *reading) read(ours ...string) {
	for _, s := range ours {
		w.prose.WriteString(s)
		w.prose.WriteString("\n")
	}
}

// title is titleOf for a finding listed by name only.
func (w *reading) title(id, domain string) string {
	if e, ok := catalog.Lookup(w.lang, id); ok {
		w.read(catalog.Render(e, domain).Title)
	}
	return titleOf(w.lang, id, domain)
}

func (w *reading) writeGlossary(b *bytes.Buffer, heading string) {
	terms := catalog.GlossaryFor(w.lang, w.prose.String())
	if len(terms) == 0 {
		return
	}
	fmt.Fprintf(b, "## %s\n\n", heading)
	for _, t := range terms {
		fmt.Fprintf(b, "- **%s**: %s\n", t.Name, text(t.Definition))
	}
	b.WriteString("\n")
}
