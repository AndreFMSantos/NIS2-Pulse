package sourcewatch_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/sourcewatch"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/watch"
)

func has(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			t.Errorf("missing %q in:\n%s", p, text)
		}
	}
}

func TestMessageIsSentEvenWhenNothingChanged(t *testing.T) {
	r := sourcewatch.Report{Unchanged: []string{"a.pdf", "b.txt"}, Manual: []string{"dr-modificacoes"}}
	for lang, parts := range map[catalog.Lang][]string{
		catalog.PT: {"sem alterações", "2 sem alterações", "Ver à mão (1)", "dr-modificacoes", "não muda sozinha"},
		catalog.EN: {"no changes", "2 unchanged", "Check by hand (1)", "dr-modificacoes", "does not change by itself"},
	} {
		m := r.Message(lang)
		has(t, m.Title+"\n"+m.Body, parts...)
		if m.Priority != 2 {
			t.Errorf("[%s] priority %d", lang, m.Priority)
		}
	}
}

func TestMessageLeadsWithWhatChanged(t *testing.T) {
	r := sourcewatch.Report{
		Changed:       []string{"law.pdf"},
		Failed:        []sourcewatch.Failure{{Name: "gone.pdf", Reason: "connection reset"}},
		RFCNews:       []sourcewatch.RFCNews{{Number: 7208, ObsoletedBy: []string{"RFC9999"}, UpdatedBy: []string{"RFC9998"}}},
		MissingQuotes: []sourcewatch.MissingQuote{{RFC: 7208, Quote: "x"}},
		Manual:        []string{"cncs"},
	}
	m := r.Message(catalog.PT)
	has(t, m.Title, "3 coisa(s) a rever")
	has(t, m.Body, "Mudaram", "law.pdf", "RFC 7208: substituído por RFC9999; atualizado por RFC9998", "Frases citadas que desapareceram: RFC 7208 (1)", "Não verificados", "gone.pdf: connection reset")
	if m.Priority != 4 || strings.Index(m.Body, "law.pdf") > strings.Index(m.Body, "cncs") {
		t.Errorf("priority %d, body:\n%s", m.Priority, m.Body)
	}
	has(t, r.Message(catalog.EN).Body, "RFC 7208: obsoleted by RFC9999; updated by RFC9998", "Not checked")
}

func TestFailuresAloneAreNotReportedAsNoChanges(t *testing.T) {
	m := sourcewatch.Report{Failed: []sourcewatch.Failure{{Name: "a.pdf", Reason: "no network"}}}.Message(catalog.PT)
	has(t, m.Title, "1 não verificado(s)")
	if strings.Contains(m.Title, "sem alterações") || m.Priority != 3 {
		t.Errorf("message = %+v", m)
	}
}

func TestMessageStaysWithinTheLimit(t *testing.T) {
	var r sourcewatch.Report
	for i := range 200 {
		r.Failed = append(r.Failed, sourcewatch.Failure{Name: fmt.Sprintf("document-%03d.pdf", i), Reason: strings.Repeat("é", 300)})
		r.Manual = append(r.Manual, fmt.Sprintf("page-%03d", i))
	}
	r.Changed = []string{"law.pdf"}
	m := r.Message(catalog.PT)
	if len(m.Body) > watch.MaxBody {
		t.Fatalf("%d bytes", len(m.Body))
	}
	has(t, m.Body, "law.pdf", "e mais", "não muda sozinha")
}
