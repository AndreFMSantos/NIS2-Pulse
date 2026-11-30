package catalog

import (
	"strings"
	"testing"
)

// Art. 27 of the regime and art. 21 of the NIS2 Directive are addressed to
// essential and important entities. Public relevant entities (art. 7(1) of the
// regime: neither of those) follow arts. 26(7) and 33 of the regime.
func TestProvisionsForEssentialAndImportantEntitiesAreNotShownToPublicRelevantOnes(t *testing.T) {
	for name, source := range map[string]Source{"DL art. 27": legalDL, "NIS2 art. 21": legalNIS2} {
		for _, lang := range []Lang{PT, EN} {
			e, ok := Lookup(lang, "transport.tls.legacy")
			if !ok {
				t.Fatal("no entry")
			}
			has := func(p Profile) bool {
				for _, s := range e.ForProfile(p).Legal {
					if s.Ref == source.Ref {
						return true
					}
				}
				return false
			}
			for p, want := range map[Profile]bool{{}: true, {Entity: "eei"}: true, {Reg2690: "no"}: true, {Entity: "public"}: false} {
				if has(p) != want {
					t.Errorf("%s [%s] profile %+v: shown = %v, want %v", name, lang, p, !want, want)
				}
			}
		}
	}
}

// Art. 27 belongs to the regime approved in the annex: the decree-law itself has
// only 11 articles. The deferral of art. 10(2) counts from the publication of the
// rules it refers to.
func TestArticle27IsAttributedToTheAnnexedRegimeAndItsDelayCountsFromPublication(t *testing.T) {
	for _, c := range []struct {
		lang        Lang
		label, wait string
	}{
		{PT, "Regime jurídico da cibersegurança (anexo ao Decreto-Lei n.º 125/2025), art. 27.º, n.º 1, al. g)", "24 meses após a publicação da regulamentação"},
		{EN, "Cybersecurity legal regime (annex to Decree-Law no. 125/2025), art. 27(1)(g)", "24 months after publication of the regulation"},
	} {
		if got := legalDL.Label(c.lang); got != c.label {
			t.Errorf("[%s] label = %q", c.lang, got)
		}
		p, ok := Explain(c.lang, legalDL)
		if !ok || !strings.Contains(p.Meaning, c.wait) {
			t.Errorf("[%s] plain explanation (found %v) must say %q: %q", c.lang, ok, c.wait, p.Meaning)
		}
	}
}
