package checks_test

import (
	"context"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/checks"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/dnsx/dnsxtest"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/engine"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/finding"
)

// A record that ends in -all still authorises the whole Internet when an
// earlier term already matches every address (RFC 7208 §5.2 and §5.6).
func TestSPFThatAuthorisesEveryoneFails(t *testing.T) {
	tests := []struct {
		name, record, other string
		want                finding.Status
	}{
		{"ip4 /0", "v=spf1 ip4:0.0.0.0/0 -all", "", finding.StatusFail},
		{"ip6 /0", "v=spf1 ip6:::/0 -all", "", finding.StatusFail},
		{"include of +all", "v=spf1 include:other.example.net -all", "v=spf1 +all", finding.StatusFail},
		{"include of /0", "v=spf1 include:other.example.net -all", "v=spf1 ip4:0.0.0.0/0 ~all", finding.StatusFail},
		{"redirect to /0", "v=spf1 redirect=other.example.net", "v=spf1 ip4:0.0.0.0/0 -all", finding.StatusFail},
		{"excluded /0", "v=spf1 -ip4:0.0.0.0/0 -all", "", finding.StatusPass},
		{"after all", "v=spf1 -all ip4:0.0.0.0/0", "", finding.StatusPass},
		{"excluded include", "v=spf1 -include:other.example.net -all", "v=spf1 +all", finding.StatusPass},
		{"include loop", "v=spf1 include:other.example.net -all", "v=spf1 include:other.example.net -all", finding.StatusPass},
		{"ordinary range", "v=spf1 ip4:192.0.2.0/24 -all", "", finding.StatusPass},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := dnsxtest.New()
			f.Add(dnsxtest.TXT("example.com", tt.record))
			if tt.other != "" {
				f.Add(dnsxtest.TXT("other.example.net", tt.other))
			}
			for _, got := range (checks.SPF{}).Run(context.Background(), engine.Target{Domain: "example.com"}, engine.Deps{DNS: f}) {
				if got.ID == "email.spf.policy" {
					if got.Status != tt.want {
						t.Fatalf("status = %s (%s), want %s", got.Status, got.Detail, tt.want)
					}
					return
				}
			}
			t.Fatal("no policy finding")
		})
	}
}

// A rua without a URI scheme is not a report address: receivers ignore it.
func TestDMARCReportingNeedsAURI(t *testing.T) {
	for rua, want := range map[string]finding.Status{
		"mailto:d@example.com": finding.StatusPass,
		"d@example.com":        finding.StatusWarn,
		"mailto:":              finding.StatusWarn,
	} {
		f := dnsxtest.New()
		f.Add(dnsxtest.TXT("_dmarc.example.com", "v=DMARC1; p=reject; rua="+rua))
		for _, got := range (checks.DMARC{}).Run(context.Background(), engine.Target{Domain: "example.com"}, engine.Deps{DNS: f}) {
			if got.ID == "email.dmarc.reporting" && got.Status != want {
				t.Errorf("rua=%s: status = %s, want %s", rua, got.Status, want)
			}
		}
	}
}
