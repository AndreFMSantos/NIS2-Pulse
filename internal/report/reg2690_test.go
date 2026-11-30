package report_test

import (
	"strings"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/finding"
)

var reg2690Caveats = map[catalog.Lang]string{
	catalog.PT: "Esta lei só obriga certos tipos de entidade. Se não sabe se é o seu caso, não assuma que se aplica nem que está dispensado: confirme.",
	catalog.EN: "This law only binds certain types of entity. If you do not know whether yours is one, assume neither that it applies nor that you are exempt: check.",
}

// The caveat sits under each provision of Regulation 2024/2690 in the annex, and
// is left out when the report does not need it.
func TestReg2690CaveatFollowsItsReference(t *testing.T) {
	cases := []struct {
		name    string
		id      string
		profile catalog.Profile
		want    int
	}{
		{"nothing declared", "email.mtasts.record", catalog.Profile{}, 1},
		{"another declaration only", "email.mtasts.record", catalog.Profile{Entity: "eei"}, 1},
		{"declared as covered", "email.mtasts.record", catalog.Profile{Reg2690: "yes"}, 0},
		{"declared as not covered", "email.mtasts.record", catalog.Profile{Reg2690: "no"}, 0},
		{"finding without that law", "email.mx.profile", catalog.Profile{}, 0},
	}
	for lang, caveat := range reg2690Caveats {
		for _, c := range cases {
			r := sample()
			r.Findings = []finding.Finding{{ID: c.id, Area: finding.AreaEmail, Status: finding.StatusFail, Severity: finding.SeverityLow}}
			profile := c.profile
			r.Profile = &profile
			out := renderIn(t, r, lang)
			if n := strings.Count(out, caveat); n != c.want {
				t.Errorf("[%s] %s: the caveat appears %d times, want %d", lang, c.name, n, c.want)
			}
		}
	}
}

func TestReg2690CaveatIsUnderEachProvisionOfThatLaw(t *testing.T) {
	for lang, caveat := range reg2690Caveats {
		r := sample()
		r.Findings = []finding.Finding{
			{ID: "email.mtasts.record", Area: finding.AreaEmail, Status: finding.StatusFail, Severity: finding.SeverityLow},
			{ID: "transport.tls.legacy", Area: finding.AreaTransport, Status: finding.StatusFail, Severity: finding.SeverityHigh},
		}
		out := renderIn(t, r, lang)
		if n := strings.Count(out, caveat); n != 2 {
			t.Errorf("[%s] two provisions of the law are cited, the caveat appears %d times", lang, n)
		}
		for _, block := range strings.Split(out, "\n### ")[1:] {
			before, _, found := strings.Cut(block, caveat)
			if !found {
				continue
			}
			last := before[strings.LastIndex(before, "\n- ")+1:]
			if !strings.Contains(last, "2024/2690") {
				t.Errorf("[%s] the caveat is not under the 2024/2690 reference:\n%s", lang, last)
			}
		}
	}
}
