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
