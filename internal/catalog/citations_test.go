package catalog_test

import (
	"strings"
	"testing"
)

// Each finding must cite a sentence that supports its verdict. TestRFCQuotesExist
// checks that the quotes and sections exist in the RFC texts.
func TestFindingsCiteTheSentenceThatSettlesThem(t *testing.T) {
	want := map[string][]string{
		"dns.dnssec.algorithm":      {"MUST NOT be used when creating DNSKEY and RRSIG records", "MUST NOT be used when creating DS records"},
		"dns.caa.present":           {"up to, but not including, the DNS root"},
		"dns.caa.issue":             {"each issuewild Property takes precedence over each issue Property"},
		"transport.tls.weakciphers": {"less than 112 bits of security", "less than 128 bits of security"},
		"transport.cert.chain":      {"a prospective certification path"},
		"transport.cert.validity":   {"The certificate validity period includes the current time"},
		"transport.cert.lifetime":   {"from notBefore through notAfter, inclusive"},
		"email.dane.tlsa":           {"MUST employ TLS encryption and MUST authenticate the SMTP server"},
		"email.tlsrpt.record":       {"for sending domains to report on failures"},
		"email.starttls.cert":       {"sending MTAs are rarely configured with a comprehensive list of trusted CAs"},
	}
	for id, quotes := range want {
		e := entry(t, id)
		var all []string
		for _, s := range e.Sources {
			all = append(all, s.Quote)
		}
		for _, q := range quotes {
			if !strings.Contains(strings.Join(all, " | "), q) {
				t.Errorf("%s: no source quotes %q", id, q)
			}
		}
	}
}

// The routing check queries RIPEstat only, so no other data provider may be cited.
func TestRoutingCitesOnlyTheServiceItQueries(t *testing.T) {
	for _, s := range entry(t, "routing.origin").Sources {
		if strings.Contains(s.Ref, "Cymru") {
			t.Errorf("routing.origin cites %q, which the check never queries", s.Ref)
		}
	}
}
