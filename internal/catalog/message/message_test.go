package message

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
)

var verbRE = regexp.MustCompile(`%(%|(?:\[(\d+)\])?[-+# 0]*\d*(?:\.\d+)?([a-zA-Z]))`)

// argVerbs maps each argument position of a format string to the verbs applied to it.
func argVerbs(format string) map[int]string {
	out := map[int]string{}
	next := 1
	for _, m := range verbRE.FindAllStringSubmatch(format, -1) {
		if m[1] == "%" {
			continue
		}
		if m[2] != "" {
			next, _ = strconv.Atoi(m[2])
		}
		out[next] += m[3]
		next++
	}
	return out
}

func TestEveryMessageHasBothLanguagesWithTheSameValues(t *testing.T) {
	if len(all) == 0 {
		t.Fatal("no message is registered")
	}
	seen := map[string]bool{}
	for _, tpl := range all {
		if seen[tpl.id] {
			t.Errorf("%s: id used twice", tpl.id)
		}
		seen[tpl.id] = true
		if tpl.en == "" || tpl.pt == "" {
			t.Errorf("%s: a language is missing", tpl.id)
			continue
		}
		if tpl.en == tpl.pt && !tpl.sameInEveryLanguage {
			t.Errorf("%s: the Portuguese text is the English one", tpl.id)
		}
		en, pt := argVerbs(tpl.en), argVerbs(tpl.pt)
		if fmt.Sprint(en) != fmt.Sprint(pt) {
			t.Errorf("%s: the two languages use different values: en %v, pt %v", tpl.id, en, pt)
		}
		for i := 1; i <= len(en); i++ {
			if en[i] == "" {
				t.Errorf("%s: value %d is never used", tpl.id, i)
			}
		}
	}
}

func TestNestedMessagesFollowTheLanguage(t *testing.T) {
	inner := def("test.inner", "inside %d", "dentro %d")
	outer := def("test.outer", "%s -> %s (100%%)", "%[2]s <- %[1]s (100%%)")
	defer func() { all = all[:len(all)-2] }()

	m := outer.With(List{inner.With(1), inner.With(2)}, inner.With(3))
	if got, want := m.In(catalog.EN), "inside 1; inside 2 -> inside 3 (100%)"; got != want {
		t.Errorf("EN = %q, want %q", got, want)
	}
	if got, want := m.In(catalog.PT), "dentro 3 <- dentro 1; dentro 2 (100%)"; got != want {
		t.Errorf("PT = %q, want %q", got, want)
	}
}

func TestVerbatimAndErrors(t *testing.T) {
	lib := Verbatim("dial tcp: 100% lost")
	if lib.In(catalog.PT) != "dial tcp: 100% lost" || lib.In(catalog.EN) != "dial tcp: 100% lost" {
		t.Errorf("verbatim text changed: %q / %q", lib.In(catalog.EN), lib.In(catalog.PT))
	}
	ours := def("test.err", "broken %s", "estragado %s")
	defer func() { all = all[:len(all)-1] }()
	err := ours.Err("x")
	if err.Error() != "broken x" {
		t.Errorf("Error() = %q", err.Error())
	}
	if got := FromError(err).In(catalog.PT); got != "estragado x" {
		t.Errorf("FromError of our own error = %q", got)
	}
	// An error that wraps ours carries context we cannot translate: keep it all.
	wrapped := fmt.Errorf("context: %w", err)
	if got := FromError(wrapped).In(catalog.PT); got != "context: broken x" {
		t.Errorf("FromError of a wrapped error = %q", got)
	}
	if got := FromError(errors.New("boom")).In(catalog.PT); got != "boom" {
		t.Errorf("FromError of a library error = %q", got)
	}
}

func TestZeroMessage(t *testing.T) {
	var m Msg
	if !m.IsZero() || m.In(catalog.PT) != "" {
		t.Errorf("the zero message must render nothing")
	}
}
