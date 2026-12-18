package catalog_test

import (
	"strings"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
)

// Statements that a review against the source texts found wrong or overstated on
// 2026-11-26. Each case names the text that settles it.
func TestCatalogStatementsMatchTheirSources(t *testing.T) {
	cases := []struct {
		id, why     string
		lang        catalog.Lang
		must, never []string
	}{
		// Local reader on the reading queue (vault T04), checked by the coordinator on 2026-12-05.
		{id: "routing.rpki.roa", why: "RFC 6811 2: validation excludes a route only when explicitly configured to", lang: catalog.PT, must: []string{"configuradas"}, never: []string{"é descartado por redes que validam"}},
		{id: "routing.rpki.roa", why: "RFC 6811 2: validation excludes a route only when explicitly configured to", lang: catalog.EN, must: []string{"configured"}, never: []string{"is dropped by networks that validate"}},
		{id: "email.dane.tlsa", why: "RFC 7672 2.2: a bogus TLSA makes that server unreachable; mail waits only with no MX left", lang: catalog.PT, must: []string{"inalcançável"}, never: []string{"faz o correio ficar retido."}},
		{id: "email.dane.tlsa", why: "RFC 7672 2.2: a bogus TLSA makes that server unreachable; mail waits only with no MX left", lang: catalog.EN, must: []string{"unreachable"}, never: []string{"makes mail get held back."}},
		{id: "transport.hsts.header", why: "RFC 6797 6.1.1: the policy lasts for max-age", lang: catalog.PT, must: []string{"max-age"}, never: []string{"usar sempre HTTPS"}},
		{id: "transport.hsts.header", why: "RFC 6797 6.1.1: the policy lasts for max-age", lang: catalog.EN, must: []string{"max-age"}, never: []string{"always uses HTTPS"}},
		{id: "email.mx.profile", why: "RFC 7505 4.2: no null MX on a domain used as a sender", lang: catalog.PT, must: []string{"§4.2"}},
		{id: "email.mx.profile", why: "RFC 7505 4.2: no null MX on a domain used as a sender", lang: catalog.EN, must: []string{"§4.2"}},
		{id: "email.dkim.key", why: "RFC 6376 1.2 and 3.6.2.2: responsibility, not origin; several records are undefined", lang: catalog.PT, must: []string{"responsabilidade", "§3.6.2.2"}, never: []string{"provar a origem"}},
		{id: "email.dkim.key", why: "RFC 6376 1.2 and 3.6.2.2: responsibility, not origin; several records are undefined", lang: catalog.EN, must: []string{"responsibility", "§3.6.2.2"}, never: []string{"prove where they come from"}},
		{id: "email.tlsrpt.record", why: "RFC 8460 4.2.1: reports count successful sessions too", lang: catalog.PT, must: []string{"falhas incluídas"}},
		{id: "email.tlsrpt.record", why: "RFC 8460 4.2.1: reports count successful sessions too", lang: catalog.EN, must: []string{"failures included"}},
		{id: "transport.tls.legacy", why: "SSLv3 was retired by RFC 7568, TLS 1.0 and 1.1 by RFC 8996", lang: catalog.PT, must: []string{"RFC 7568", "RFC 8996"}},
		{id: "transport.tls.legacy", why: "SSLv3 was retired by RFC 7568, TLS 1.0 and 1.1 by RFC 8996", lang: catalog.EN, must: []string{"RFC 7568", "RFC 8996"}},
		{id: "transport.hsts.header", why: "RFC 6797 14.6: the first contact stays exposed", lang: catalog.PT, must: []string{"primeira visita"}, never: []string{"interceção na primeira ligação"}},
		{id: "transport.hsts.header", why: "RFC 6797 14.6: the first contact stays exposed", lang: catalog.EN, must: []string{"first visit"}, never: []string{"attacks on the first unencrypted"}},
		{id: "email.mx.profile", why: "RFC 5321 5.1: without MX, senders use the domain's address records", lang: catalog.PT, must: []string{"endereço"}, never: []string{"recebe mal"}},
		{id: "email.mx.profile", why: "RFC 5321 5.1: without MX, senders use the domain's address records", lang: catalog.EN, must: []string{"address"}, never: []string{"receives mail badly"}},
		{id: "email.dane.params", why: "RFC 7672 3.1 gives 2 0 1 as the second choice", lang: catalog.PT, must: []string{"2 0 1"}, never: []string{"2 1 1"}},
		{id: "email.dane.params", why: "RFC 7672 3.1 gives 2 0 1 as the second choice", lang: catalog.EN, must: []string{"2 0 1"}, never: []string{"2 1 1"}},
		{id: "email.dmarc.enforcement", why: "RFC 9989 4.7: t=y asks for one level lower; the pct tag was removed", lang: catalog.PT, must: []string{"um nível abaixo"}, never: []string{"parte das mensagens falsificadas escapa"}},
		{id: "email.dmarc.enforcement", why: "RFC 9989 4.7: t=y asks for one level lower; the pct tag was removed", lang: catalog.EN, must: []string{"one level below"}, never: []string{"part of the spoofed messages escapes"}},
		{id: "email.mtasts.record", why: "RFC 8461: only senders that implement MTA-STS act, and only enforce blocks delivery", lang: catalog.PT, must: []string{"suportam", "enforce"}, never: []string{"obriga os servidores"}},
		{id: "email.mtasts.record", why: "RFC 8461: only senders that implement MTA-STS act, and only enforce blocks delivery", lang: catalog.EN, must: []string{"support", "enforce"}, never: []string{"makes servers that send"}},
		{id: "email.mtasts.mx", why: "RFC 8461 5: only senders that apply the policy refuse the host", lang: catalog.PT, must: []string{"aplicam a política"}, never: []string{"deixa de receber email:"}},
		{id: "email.mtasts.mx", why: "RFC 8461 5: only senders that apply the policy refuse the host", lang: catalog.EN, must: []string{"apply the policy"}, never: []string{"stops receiving email:"}},
		{id: "dns.dnssec.algorithm", why: "RFC 9905 section 2: MUST NOT sign with SHA-1", lang: catalog.PT, must: []string{"não podem", "RFC 9905"}, never: []string{"desaconselhados"}},
		{id: "dns.dnssec.algorithm", why: "RFC 9905 section 2: MUST NOT sign with SHA-1", lang: catalog.EN, must: []string{"must not", "RFC 9905"}, never: []string{"discouraged"}},
		{id: "dns.caa.issue", why: "RFC 8659 4.3: issuewild takes precedence for wildcards", lang: catalog.PT, must: []string{"wildcard", "issuewild"}, never: []string{"restringe pouco"}},
		{id: "dns.caa.issue", why: "RFC 8659 4.3: issuewild takes precedence for wildcards", lang: catalog.EN, must: []string{"wildcard", "issuewild"}, never: []string{"restricts little"}},
		{id: "dns.caa.present", why: "RFC 8659 section 3: the search climbs towards the root", lang: catalog.PT, must: []string{"acima"}, never: []string{}},
		{id: "dns.caa.present", why: "RFC 8659 section 3: the search climbs towards the root", lang: catalog.EN, must: []string{"parent"}, never: []string{}},
		{id: "transport.tls.weakciphers", why: "RFC 9325 4.1: 3DES is SHOULD NOT, not MUST NOT", lang: catalog.PT, must: []string{"3DES", "aviso"}, never: []string{"RC4, DES ou 3DES não oferecem"}},
		{id: "transport.tls.weakciphers", why: "RFC 9325 4.1: 3DES is SHOULD NOT, not MUST NOT", lang: catalog.EN, must: []string{"3DES", "warning"}, never: []string{"RC4, DES or 3DES suites offer no"}},
		{id: "email.mtasts.fetch", why: "RFC 8461 3.2-3.3: text/plain is SHOULD and 64 KiB is a suggested limit", lang: catalog.PT, must: []string{"recomenda", "sugere"}, never: []string{"em texto simples e com menos de 64 KiB"}},
		{id: "email.mtasts.fetch", why: "RFC 8461 3.2-3.3: text/plain is SHOULD and 64 KiB is a suggested limit", lang: catalog.EN, must: []string{"recommends", "suggests"}, never: []string{"as plain text and under 64 KiB"}},
	}
	for _, c := range cases {
		e, ok := catalog.Lookup(c.lang, c.id)
		if !ok {
			t.Fatalf("no entry %s", c.id)
		}
		text := e.Why + " " + e.Fix
		for _, m := range c.must {
			if !strings.Contains(text, m) {
				t.Errorf("[%s] %s: should say %q (%s)", c.lang, c.id, m, c.why)
			}
		}
		for _, n := range c.never {
			if strings.Contains(text, n) {
				t.Errorf("[%s] %s: still says %q (%s)", c.lang, c.id, n, c.why)
			}
		}
	}
}

// DL 125/2025, art. 10(2) of the decree-law, defers art. 27(1) of the annexed regime.
func TestDecreeLawExplanationKeepsTheDeferredEffect(t *testing.T) {
	e, _ := catalog.Lookup(catalog.PT, "transport.tls.legacy")
	for lang, want := range map[catalog.Lang]string{catalog.PT: "24 meses", catalog.EN: "24 months"} {
		p, ok := catalog.Explain(lang, e.Legal[0])
		if !ok || !strings.Contains(p.Meaning, want) {
			t.Errorf("[%s] the explanation of %s must say that its effect is deferred (%s): %q", lang, e.Legal[0].Ref, want, p.Meaning)
		}
	}
}
