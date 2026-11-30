// Package message holds the texts that explain one particular finding, the
// "detail" line of a report: why a verdict was given, with the values observed.
// Every message is defined once, with its text in each report language side by
// side. A check picks a message and supplies the values; the report writes it in
// the reader's language, while the JSON output stays in English.
package message

import (
	"fmt"
	"strings"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
)

// Template is one message in every report language. Both texts are fmt format
// strings over the same values; a translation may reorder them with %[n]s.
type Template struct {
	id, en, pt string
	// sameInEveryLanguage marks a template with no words of its own to translate.
	sameInEveryLanguage bool
}

var all []*Template

func def(id, en, pt string) *Template {
	t := &Template{id: id, en: en, pt: pt}
	all = append(all, t)
	return t
}

// defSame defines a template with no words of its own to translate.
func defSame(id, format string) *Template {
	t := def(id, format, format)
	t.sameInEveryLanguage = true
	return t
}

// Msg is a template with its values. A value that is itself a Msg or a List is
// written in the same language as the message around it. The zero Msg is empty.
type Msg struct {
	t    *Template
	args []any
}

// With fills the template.
func (t *Template) With(args ...any) Msg { return Msg{t: t, args: args} }

// IsZero reports an empty message.
func (m Msg) IsZero() bool { return m.t == nil }

// In writes the message in lang; English is used for any other language.
func (m Msg) In(lang catalog.Lang) string {
	if m.t == nil {
		return ""
	}
	format := m.t.en
	if lang == catalog.PT {
		format = m.t.pt
	}
	args := make([]any, len(m.args))
	for i, a := range m.args {
		switch v := a.(type) {
		case Msg:
			args[i] = v.In(lang)
		case List:
			args[i] = v.in(lang)
		default:
			args[i] = a
		}
	}
	return fmt.Sprintf(format, args...)
}

// String is the English text.
func (m Msg) String() string { return m.In(catalog.EN) }

// List is a sequence of messages written one after another, separated by "; ".
type List []Msg

func (l List) in(lang catalog.Lang) string {
	parts := make([]string, len(l))
	for i, m := range l {
		parts[i] = m.In(lang)
	}
	return strings.Join(parts, "; ")
}

// Msg turns the list into a single message.
func (l List) Msg() Msg {
	if len(l) == 0 {
		return Msg{}
	}
	return asIs.With(l)
}

var asIs = defSame("message.as_is", "%s")

// Verbatim is text that the tool did not write, such as the error of a library
// or of the operating system. It reads the same in every language.
func Verbatim(s string) Msg {
	if s == "" {
		return Msg{}
	}
	return asIs.With(s)
}

// Error is an error whose text is one of our messages.
type Error struct{ Msg Msg }

// Error returns the English text.
func (e *Error) Error() string { return e.Msg.String() }

// Err builds an error from the template.
func (t *Template) Err(args ...any) error { return &Error{Msg: t.With(args...)} }

// FromError returns the message of an error made by Err. Any other error,
// including one that wraps ours with more context, is kept verbatim.
func FromError(err error) Msg {
	if e, ok := err.(*Error); ok { //nolint:errorlint // wrapping context must not be lost
		return e.Msg
	}
	return Verbatim(err.Error())
}
