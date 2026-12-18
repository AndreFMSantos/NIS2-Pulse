package catalog

import (
	"regexp"
	"strings"
	"testing"
)

// A source that names a version must link that version, not a moving "latest" URL
// (K1, vault T04, 2026-12-07): the watcher in internal/sourcewatch follows "latest".
func TestVersionedSourcesLinkTheirVersion(t *testing.T) {
	version := regexp.MustCompile(`Mozilla Server Side TLS (\d+\.\d+)`)
	n := 0
	for id, list := range sources {
		for _, s := range list {
			m := version.FindStringSubmatch(s.Ref)
			if m == nil {
				continue
			}
			n++
			if !strings.HasSuffix(s.URL, "/"+m[1]+".json") {
				t.Errorf("%s: %q cites version %s but links %s", id, s.Ref, m[1], s.URL)
			}
		}
	}
	if n == 0 {
		t.Fatal("no Mozilla source found: the test checks nothing")
	}
}
