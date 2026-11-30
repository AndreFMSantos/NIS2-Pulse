package report_test

import (
	"strings"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
)

// Printing a provision can read as saying it applies. Both reports say that the
// tool does not decide coverage, with or without an entity profile.
func TestReportsSayTheToolDoesNotDecideCoverage(t *testing.T) {
	for lang, parts := range map[catalog.Lang][]string{
		catalog.PT: {"A ferramenta não decide se a entidade está abrangida pelo regime nem em que categoria", "arts. 3.º, 4.º, 6.º e 7.º", "art. 8.º", "não significa que se aplique a esta entidade"},
		catalog.EN: {"The tool does not decide whether the entity is covered by the regime, or in which category", "arts. 3, 4, 6 and 7", "art. 8", "does not mean it applies to this entity"},
	} {
		withProfile := twoTLSFindings()
		withProfile.Profile = &catalog.Profile{Entity: "eei"}
		for name, out := range map[string]string{
			"scan": renderIn(t, twoTLSFindings(), lang), "scan with a profile": renderIn(t, withProfile, lang), "suppliers": suppliersReport(t, lang),
		} {
			for _, part := range parts {
				if !strings.Contains(out, part) {
					t.Errorf("[%s] %s report lacks %q", lang, name, part)
				}
			}
		}
	}
}

// The law defines "vulnerability" widely and the report does point at
// weaknesses, so the note says what the tool does not do.
func TestScopeNoteSaysWhatWasNotDone(t *testing.T) {
	for lang, c := range map[catalog.Lang]struct{ want, never string }{
		catalog.PT: {"Não houve varrimento de portas nem qualquer tentativa de explorar falhas.", "de vulnerabilidades ou de exploração"},
		catalog.EN: {"No port scanning was done and no attempt was made to exploit any flaw.", "vulnerability probing"},
	} {
		out := renderIn(t, twoTLSFindings(), lang)
		if !strings.Contains(out, c.want) || strings.Contains(out, c.never) {
			t.Errorf("[%s] want %q and not %q:\n%s", lang, c.want, c.never, out)
		}
	}
}

// The report names public relevant entities, so the glossary explains the term.
func TestGlossaryExplainsPublicRelevantEntities(t *testing.T) {
	for lang, name := range map[catalog.Lang]string{catalog.PT: "Entidades públicas relevantes", catalog.EN: "Public relevant entities"} {
		if out := renderIn(t, twoTLSFindings(), lang); !strings.Contains(out, "- **"+name+"**") {
			t.Errorf("[%s] the report names them and the glossary has no %q", lang, name)
		}
	}
}

// The note on compliance levels also covers the two groups of public relevant
// entities, and where an entity learns what applies to it.
func TestLevelsNoteAlsoCoversPublicRelevantEntities(t *testing.T) {
	for lang, c := range map[catalog.Lang]struct {
		anchor string
		parts  []string
	}{
		catalog.PT: {"medidas mínimas obrigatórias", []string{"anexo IV", "dois grupos, A e B", "o Grupo A aplica também as do B (art. 30.º, n.º 3)", "notificação final de qualificação indica, quando aplicável, o nível de conformidade e as medidas obrigatórias (art. 9.º, n.º 5)"}},
		catalog.EN: {"mandatory minimum measures", []string{"Annex IV", "two groups, A and B", "group A also applies those of group B (art. 30(3))", "final qualification notice states, where applicable, the compliance level and the mandatory measures (art. 9(5))"}},
	} {
		var line string
		for _, l := range strings.Split(renderIn(t, twoTLSFindings(), lang), "\n") {
			if strings.HasPrefix(l, "- ") && strings.Contains(l, c.anchor) {
				line = l
			}
		}
		for _, part := range c.parts {
			if !strings.Contains(line, part) {
				t.Errorf("[%s] the note on levels lacks %q: %q", lang, part, line)
			}
		}
	}
}

// That the Regulation is a useful reference for others is not in its text.
func TestUsingRegulation2690ElsewhereIsMarkedAsOurReading(t *testing.T) {
	for lang, c := range map[catalog.Lang]struct{ want, never string }{
		catalog.PT: {"Usá-lo como referência para outras entidades é uma leitura nossa", "serve de referência europeia"},
		catalog.EN: {"Using it as a reference for other entities is our reading", "it is a European reference"},
	} {
		out := renderIn(t, twoTLSFindings(), lang)
		if !strings.Contains(out, c.want) || strings.Contains(out, c.never) {
			t.Errorf("[%s] want %q and not %q", lang, c.want, c.never)
		}
	}
}
