package sourcewatch

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/watch"
)

type words struct {
	same, review, unchecked, counts, changed, rfc, obsoleted, updated, quotes, failed, manual, more, footer string
}

var texts = map[catalog.Lang]words{
	catalog.PT: {
		same: "nis2-pulse: fontes: sem alterações", review: "nis2-pulse: fontes: %d coisa(s) a rever",
		unchecked: "nis2-pulse: fontes: %d não verificado(s)",
		counts:    "%d sem alterações, %d mudaram, %d não verificados.", changed: "Mudaram", rfc: "RFC com novidades",
		obsoleted: "substituído por", updated: "atualizado por", quotes: "Frases citadas que desapareceram",
		failed: "Não verificados", manual: "Ver à mão", more: "… e mais %d",
		footer: "Isto é só um aviso: a data «fontes verificadas em» não muda sozinha.",
	},
	catalog.EN: {
		same: "nis2-pulse: sources: no changes", review: "nis2-pulse: sources: %d thing(s) to review",
		unchecked: "nis2-pulse: sources: %d not checked",
		counts:    "%d unchanged, %d changed, %d not checked.", changed: "Changed", rfc: "RFC news",
		obsoleted: "obsoleted by", updated: "updated by", quotes: "Quoted phrases that disappeared",
		failed: "Not checked", manual: "Check by hand", more: "… and %d more",
		footer: "This is only a notice: the \"sources checked on\" date does not change by itself.",
	},
}

const maxLine = 160

func clip(s string) string {
	if utf8.RuneCountInString(s) <= maxLine {
		return s
	}
	return string([]rune(s)[:maxLine]) + "…"
}

// Message is the summary of a check. It is meant to be sent every time, so that
// silence is never read as "all is well".
func (r Report) Message(lang catalog.Lang) watch.Msg {
	w, ok := texts[lang]
	if !ok {
		w = texts[catalog.EN]
	}
	var lines []string
	section := func(head string, items []string) {
		if len(items) == 0 {
			return
		}
		lines = append(lines, "", fmt.Sprintf("%s (%d):", head, len(items)))
		for _, it := range items {
			lines = append(lines, "- "+clip(it))
		}
	}
	var news, quotes, failed []string
	for _, n := range r.RFCNews {
		var parts []string
		if len(n.ObsoletedBy) > 0 {
			parts = append(parts, w.obsoleted+" "+strings.Join(n.ObsoletedBy, ", "))
		}
		if len(n.UpdatedBy) > 0 {
			parts = append(parts, w.updated+" "+strings.Join(n.UpdatedBy, ", "))
		}
		news = append(news, fmt.Sprintf("RFC %d: %s", n.Number, strings.Join(parts, "; ")))
	}
	perRFC := map[int]int{}
	var order []int
	for _, q := range r.MissingQuotes {
		if perRFC[q.RFC] == 0 {
			order = append(order, q.RFC)
		}
		perRFC[q.RFC]++
	}
	for _, n := range order {
		quotes = append(quotes, fmt.Sprintf("%s: RFC %d (%d)", w.quotes, n, perRFC[n]))
	}
	for _, f := range r.Failed {
		failed = append(failed, f.Name+": "+f.Reason)
	}
	lines = append(lines, fmt.Sprintf(w.counts, len(r.Unchanged), len(r.Changed), len(r.Failed)))
	section(w.changed, r.Changed)
	section(w.rfc, news)
	if len(quotes) > 0 {
		lines = append(lines, "")
		lines = append(lines, quotes...)
	}
	section(w.failed, failed)
	section(w.manual, r.Manual)

	// Room for the footer and for the line that says how much was left out.
	room := watch.MaxBody - len(w.footer) - len(w.more) - 16
	var body strings.Builder
	for i, l := range lines {
		if body.Len()+len(l)+1 > room {
			fmt.Fprintf(&body, w.more+"\n", len(lines)-i)
			break
		}
		body.WriteString(l + "\n")
	}
	body.WriteString("\n" + w.footer)

	review := len(r.Changed) + len(r.RFCNews) + len(order)
	m := watch.Msg{Title: w.same, Body: body.String(), Priority: 2, Tags: []string{"books"}}
	switch {
	case review > 0:
		m.Title, m.Priority, m.Tags = fmt.Sprintf(w.review, review), 4, []string{"warning"}
	case len(r.Failed) > 0:
		m.Title, m.Priority, m.Tags = fmt.Sprintf(w.unchecked, len(r.Failed)), 3, []string{"warning"}
	}
	return m
}
