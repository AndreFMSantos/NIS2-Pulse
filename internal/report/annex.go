package report

import (
	"bytes"
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
)

// The three parts of the annex, in the order they are printed.
const (
	annexTechnical = iota
	annexGuidance
	annexLegal
	annexParts
)

type annexEntry struct {
	id      string
	source  catalog.Source
	citedIn []string
}

// annex collects what the findings cite, so that each source, its quote and our
// explanation of it are printed once, at the end of the report, and each finding
// carries only the identifiers that lead there.
type annex struct {
	lang    catalog.Lang
	ui      ui
	profile catalog.Profile
	parts   [annexParts][]*annexEntry
	known   map[string]*annexEntry
}

func newAnnex(lang catalog.Lang, u ui, profile catalog.Profile) *annex {
	return &annex{lang: lang, ui: u, profile: profile, known: map[string]*annexEntry{}}
}

// cite records that the finding called title cites the sources of one part and
// returns their identifiers.
func (a *annex) cite(part int, title string, sources []catalog.Source) []string {
	ids := make([]string, 0, len(sources))
	for _, s := range sources {
		key := fmt.Sprint(part) + "\x00" + catalog.SourceKey(s) + "\x00" + s.URL
		e := a.known[key]
		if e == nil {
			e = &annexEntry{id: fmt.Sprintf("%s%d", a.ui.annexLetters[part], len(a.parts[part])+1), source: s}
			a.known[key] = e
			a.parts[part] = append(a.parts[part], e)
		}
		if len(e.citedIn) == 0 || e.citedIn[len(e.citedIn)-1] != title {
			e.citedIn = append(e.citedIn, title)
		}
		ids = append(ids, e.id)
	}
	return ids
}

// pointer is the one line under a finding. It is empty when the finding cites nothing.
func (a *annex) pointer(title string, e catalog.Entry) string {
	var groups []string
	for part, sources := range [annexParts][]catalog.Source{e.Sources, e.Guidance, e.Legal} {
		if len(sources) == 0 {
			continue
		}
		ids := a.cite(part, title, sources)
		// The same letter in all of them, so by length and then text is by number.
		slices.SortFunc(ids, func(x, y string) int { return cmp.Or(cmp.Compare(len(x), len(y)), strings.Compare(x, y)) })
		g := a.ui.annexGroups[part] + " " + strings.Join(ids, ", ")
		if part == annexLegal {
			g += " (" + a.ui.annexOurReading + ")"
		}
		groups = append(groups, g)
	}
	if len(groups) == 0 {
		return ""
	}
	return "**" + a.ui.annexPointer + ":** " + strings.Join(groups, " · ")
}

// write prints the annex. What it prints of our own prose goes to words, which
// chooses the glossary, so it must run before the glossary is written.
func (a *annex) write(b *bytes.Buffer, words *reading) {
	if len(a.known) == 0 {
		return
	}
	p := func(format string, args ...any) { fmt.Fprintf(b, format, args...) }
	p("\n## %s\n\n%s\n\n", a.ui.annexTitle, a.ui.annexIntro)
	n := 0
	for part, entries := range a.parts {
		if len(entries) == 0 {
			continue
		}
		n++
		p("### A.%d %s\n\n", n, a.ui.annexHeadings[part])
		if part == annexLegal {
			p("%s\n\n", a.ui.framing)
		}
		for _, e := range entries {
			s := e.source
			words.read(s.Label(a.lang))
			p("- **%s** · %s: <%s>%s\n", e.id, text(s.Label(a.lang)), s.URL, quote(s.Quote))
			if x, ok := catalog.Explain(a.lang, s); ok {
				words.read(x.Meaning, x.Shows)
				p("  - **%s:** %s\n", a.ui.plain, text(x.Meaning))
				if x.Shows != "" {
					p("  - **%s:** %s\n", a.ui.shows, text(x.Shows))
				}
			}
			// The reader who has not said whether Regulation 2024/2690 covers the
			// entity is told so next to every provision of it.
			if s.Scope == catalog.ScopeReg2690 && a.profile.Reg2690 != "yes" {
				words.read(a.ui.reg2690Caveat)
				p("  - **%s**\n", a.ui.reg2690Caveat)
			}
			titles := make([]string, len(e.citedIn))
			for i, t := range e.citedIn {
				titles[i] = "«" + text(t) + "»"
			}
			p("  - %s: %s\n", a.ui.annexCitedIn, strings.Join(titles, ", "))
		}
		p("\n")
	}
}
