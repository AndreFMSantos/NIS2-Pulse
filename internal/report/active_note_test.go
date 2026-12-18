package report_test

import (
	"strings"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
)

// The tool does not check who asked for the active checks, so the report must
// not state that the holder authorised them.
func TestActiveReportDoesNotAttestAnAuthorisation(t *testing.T) {
	r := twoTLSFindings()
	r.Active = true
	for lang, c := range map[catalog.Lang]struct{ want, never string }{
		catalog.PT: {"A ferramenta não verifica se quem as pediu tinha autorização do titular.", "com autorização do titular"},
		catalog.EN: {"The tool does not check whether whoever asked for them had the holder's authorisation.", "with the holder's authorisation"},
	} {
		out := renderIn(t, r, lang)
		if !strings.Contains(out, c.want) || strings.Contains(out, c.never) {
			t.Errorf("[%s] the note on active checks must say %q and not %q:\n%s", lang, c.want, c.never, out)
		}
	}
}

func TestReportNotesClarifyToolDoesNotClassifyVulnerabilities(t *testing.T) {
	r := twoTLSFindings()
	for lang, want := range map[catalog.Lang]string{
		catalog.PT: `não decide se algum deles é uma "vulnerabilidade" no sentido legal`,
		catalog.EN: `does not decide whether any of them is a "vulnerability" in the legal sense`,
	} {
		out := renderIn(t, r, lang)
		if !strings.Contains(out, want) {
			t.Errorf("[%s] report notes must contain %q:\n%s", lang, want, out)
		}
	}
}
