package catalog_test

import (
	"strings"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
)

// A legal quote must keep the words that limit what the measure covers.
func TestLegalQuotesKeepTheConditionsOfTheMeasure(t *testing.T) {
	cases := []struct{ id, ref, quote string }{
		{"transport.tls.modern", "nível Básico, controlo PR.SD-2, medida", "informação considerada crítica/ sensível"},
		{"transport.tls.modern", "nível Básico, controlo PR.SD-2, critério de verificação", "para os dados em trânsito"},
		{"transport.tls.modern", "nível Elevado, controlo PR.SD-2", "incluindo quando há recurso a suportes de armazenamento amovíveis"},
		{"transport.tls.legacy", "controlo PR.SP-1", "configurar os seus sistemas críticos"},
		{"email.spf.present", "ENISA", "(DMARC), DomainKeys identified mail (DKIM) and sender policy framework"},
	}
	for _, c := range cases {
		e := entry(t, c.id)
		found := false
		for _, s := range append(append([]catalog.Source{}, e.Legal...), e.Guidance...) {
			if strings.Contains(s.Ref, c.ref) && strings.Contains(s.Quote, c.quote) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no %q reference quotes %q", c.id, c.ref, c.quote)
		}
	}
}

// The ENISA guide prints page numbers one lower than the pages of the PDF file.
func TestENISAReferencesGiveBothPageNumbers(t *testing.T) {
	for id, want := range map[string]string{"email.spf.present": "p. 95 (96 do PDF)", "dns.dnssec.chain": "p. 95 (96 do PDF)", "routing.origin": "p. 96 (97 do PDF)"} {
		g := entry(t, id).Guidance
		if len(g) != 1 || !strings.Contains(g[0].Ref, want) {
			t.Errorf("%s: guidance should cite %q, got %+v", id, want, g)
		}
	}
}

// GR.CA-7 (essential and important entities) asks for something different at
// each of the three cumulative levels. Public relevant entities have their own
// supplier control, O.PSF in annex IV, one measure per group.
func TestSupplierFramingCitesBothKindsOfEntity(t *testing.T) {
	want := []struct {
		ref, quote string
		scope      catalog.Scope
	}{
		{"anexo III, nível Básico, controlo GR.CA-7 (p. 69", "pelo menos uma vez por ano", catalog.ScopeEEI},
		{"anexo III, nível Substancial, controlo GR.CA-7 (p. 75", "mitigar os riscos", catalog.ScopeEEI},
		{"anexo III, nível Elevado, controlo GR.CA-7 (p. 80", "avaliações da cibersegurança dos seus fornecedores", catalog.ScopeEEI},
		{"anexo IV, grupo B, controlo O.PSF (p. 86; só para entidades públicas relevantes", "A entidade deve inventariar os fornecedores com acesso a sistemas de informação e obter contactos para notificação de incidentes de cibersegurança", catalog.ScopePublic},
		{"anexo IV, grupo A, controlo O.PSF (p. 88; só para entidades públicas relevantes", "A entidade deve definir e implementar uma Política de Segurança de Fornecedores que determine os mecanismos de avaliação de risco da cadeia de abastecimento e os critérios de aceitação", catalog.ScopePublic},
	}
	got := catalog.SupplierAssessmentSources
	if len(got) != len(want) {
		t.Fatalf("want %d sources, got %d", len(want), len(got))
	}
	for i, w := range want {
		if !strings.Contains(got[i].Ref, w.ref) || !strings.Contains(got[i].Quote, w.quote) || got[i].Scope != w.scope || !got[i].Manual || got[i].RefEN == "" {
			t.Errorf("source %d = %+v, want %q", i, got[i], w.ref)
		}
	}
}

// In the tables of annexes III and IV the measure and its verification criterion
// are different columns with different words. A reference to a quote from one of
// them says which, where the two could be confused.
func TestReferencesSayWhichColumnIsQuoted(t *testing.T) {
	e := entry(t, "transport.hsts.header")
	e2 := entry(t, "email.spf.present")
	want := map[string]string{ // Ref fragment -> words required next to it
		"controlo PR.SD-2, medida (p. 82":                "A entidade deve implementar controlos de segurança",
		"controlo T.PEW, critério de verificação (p. 88": "Evidência técnica",
		"controlo T.PEW, critério de verificação (p. 86": "Evidência técnica",
	}
	for ref, quote := range want {
		found := false
		for _, s := range append(append([]catalog.Source{}, e.Legal...), e2.Legal...) {
			if strings.Contains(s.Ref, ref) {
				found = true
				if !strings.HasPrefix(s.Quote, quote) {
					t.Errorf("%s quotes %q", ref, s.Quote)
				}
				if !strings.Contains(s.RefEN, "verification criterion") && !strings.Contains(s.RefEN, "measure (p.") {
					t.Errorf("%s: the English reference does not say the column: %s", ref, s.RefEN)
				}
			}
		}
		if !found {
			t.Errorf("no reference contains %q", ref)
		}
	}
}

// Public relevant entities get no framing for mail protected in transit from
// the criterion of T.PEW, which is about authentication and web pages. Its
// measure does name mail security, so those findings cite the measure.
func TestMailTransitFindingsCiteTheMeasureOfTPEW(t *testing.T) {
	const (
		b = "A entidade deve garantir que aplica as melhores práticas a nível de segurança de correio eletrónico e páginas de Internet"
		a = "A entidade deve garantir que são aplicadas as melhores práticas a nível de segurança de correio eletrónico e páginas de Internet"
	)
	with := map[string]bool{
		"email.starttls.offered": true, "email.starttls.tls": true, "email.starttls.cert": true,
		"email.mtasts.record": true, "email.mtasts.mode": true, "email.mtasts.fetch": true,
		"email.dane.tlsa": true, "email.dane.match": true,
	}
	for _, id := range catalog.IDs(catalog.PT) {
		e := entry(t, id)
		got := map[string]catalog.Source{}
		for _, s := range e.Legal {
			if strings.Contains(s.Ref, "controlo T.PEW, medida") {
				got[s.Quote] = s
			}
		}
		if !with[id] {
			if len(got) != 0 {
				t.Errorf("%s must not cite the measure of T.PEW", id)
			}
			continue
		}
		for quote, page := range map[string]string{b: "grupo B, controlo T.PEW, medida (p. 86", a: "grupo A, controlo T.PEW, medida (p. 88"} {
			s, ok := got[quote]
			if !ok || !strings.Contains(s.Ref, page) || s.Scope != catalog.ScopePublic || !s.Manual {
				t.Errorf("%s: missing or wrong measure %q: %+v", id, page, s)
				continue
			}
			for _, label := range []string{s.Ref, s.RefEN} {
				if !strings.Contains(label, "interpret") {
					t.Errorf("%s: the reference must say the link is an interpretation: %s", id, label)
				}
			}
			// The explanation says what the measure does not name.
			for lang, parts := range map[catalog.Lang][]string{catalog.PT: {"não nomeia", "STARTTLS", "MTA-STS", "DANE"}, catalog.EN: {"does not name", "STARTTLS", "MTA-STS", "DANE"}} {
				x, ok := catalog.Explain(lang, s)
				for _, part := range parts {
					if !ok || !strings.Contains(x.Shows, part) {
						t.Errorf("%s [%s]: the explanation of %s lacks %q: %q", id, lang, page, part, x.Shows)
					}
				}
			}
		}
		public := e.ForProfile(catalog.Profile{Entity: "public", Reg2690: "no"})
		if len(public.Legal) < 2 {
			t.Errorf("%s: a public relevant entity is left without framing", id)
		}
		for _, s := range e.ForProfile(catalog.Profile{Entity: "eei"}).Legal {
			if strings.Contains(s.Ref, "T.PEW") {
				t.Errorf("%s: T.PEW shown to an essential or important entity", id)
			}
		}
	}
}

// A quote may be an excerpt, but one that drops the start of a point or a second
// duty without saying so changes what the reader thinks the point asks.
func TestRegulation2690QuotesAreNotCutShort(t *testing.T) {
	for id, quote := range map[string]string{
		"transport.tls.modern": "Em conformidade com a classificação de ativos das entidades pertinentes, o tipo, a força e a qualidade",
		"email.spf.present":    "associadas às ameaças relacionadas com o correio eletrónico, e estabelecem medidas para acelerar essa implantação",
	} {
		found := false
		for _, s := range entry(t, id).Legal {
			if strings.Contains(s.Ref, "2024/2690") && strings.Contains(s.Quote, quote) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no quote of Regulation 2024/2690 with %q", id, quote)
		}
	}
}

// Point 6.7.2(l) speaks of traffic from and to "the network": it neither says
// whose network it is nor names the practices, and the explanation must not.
func TestRegulation2690RoutingExplanationAddsNoOwner(t *testing.T) {
	for _, s := range entry(t, "routing.rpki.roa").Legal {
		if !strings.Contains(s.Ref, "6.7.2, al. l)") {
			continue
		}
		for lang, c := range map[catalog.Lang]struct{ never, want string }{
			catalog.PT: {"da sua rede", "higiene do encaminhamento do tráfego com origem e destino na rede"},
			catalog.EN: {"their network", "traffic from and to the network"},
		} {
			x, ok := catalog.Explain(lang, s)
			if !ok || strings.Contains(x.Meaning, c.never) || !strings.Contains(x.Meaning, c.want) {
				t.Errorf("[%s] %q", lang, x.Meaning)
			}
		}
		return
	}
	t.Fatal("no 6.7.2(l) reference")
}

// Art. 30(3) of Regulation 756/2026 makes group A apply the measures of group B.
// Saying that group A "meets" them reads as a statement about the entity.
func TestNoReferenceSaysThatGroupAMeetsGroupB(t *testing.T) {
	all := append([]catalog.Source{}, catalog.SupplierAssessmentSources...)
	for _, id := range catalog.IDs(catalog.PT) {
		all = append(all, entry(t, id).Legal...)
	}
	for _, s := range all {
		texts := []string{s.Ref, s.RefEN}
		for _, lang := range []catalog.Lang{catalog.PT, catalog.EN} {
			if x, ok := catalog.Explain(lang, s); ok {
				texts = append(texts, x.Meaning, x.Shows)
			}
		}
		for _, text := range texts {
			for _, never := range []string{"cumpre também", "cumprem também", "o grupo A também o cumpre", "also meets"} {
				if strings.Contains(text, never) {
					t.Errorf("%q in: %s", never, text)
				}
			}
		}
	}
}
