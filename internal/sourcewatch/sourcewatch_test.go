package sourcewatch_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/sourcewatch"
)

func digest(t *testing.T, mode, body string) string {
	t.Helper()
	d, err := sourcewatch.Digest(mode, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// server answers the URLs in pages; anything else is a network error.
func server(pages map[string]string, asked *[]string) sourcewatch.Getter {
	return func(_ context.Context, url string) ([]byte, error) {
		if asked != nil {
			*asked = append(*asked, url)
		}
		if body, ok := pages[url]; ok {
			return []byte(body), nil
		}
		return nil, errors.New("connection reset")
	}
}

const (
	pdf    = "%PDF-1.7 the law"
	page   = `<html><head><script>var token="a1"</script></head><body><!-- 1 --><p>Artigo 27.&ordm;  Medidas</p></body></html>`
	page2  = `<html><body data-id="b2"><div><p>Artigo 27.º Medidas</p></div><script>var token="zz"</script></body></html>`
	status = "https://www.rfc-editor.org/rfc/rfc7208.json"
)

func TestCheckComparesBytesOrVisibleText(t *testing.T) {
	list := sourcewatch.List{Sources: []sourcewatch.Source{
		{Name: "same.pdf", URL: "https://x/same", Mode: "bytes", SHA256: digest(t, "bytes", pdf)},
		{Name: "edited.pdf", URL: "https://x/edited", Mode: "bytes", SHA256: digest(t, "bytes", pdf)},
		{Name: "noisy.html", URL: "https://x/noisy", Mode: "text", SHA256: digest(t, "text", page)},
		{Name: "amended.html", URL: "https://x/amended", Mode: "text", SHA256: digest(t, "text", page)},
		{Name: "by-hand", URL: "https://x/hand", Mode: "manual", Why: "needs a browser"},
	}}
	var asked []string
	r := sourcewatch.Check(context.Background(), list, server(map[string]string{
		"https://x/same": pdf, "https://x/edited": pdf + ".", "https://x/noisy": page2,
		"https://x/amended": strings.Replace(page2, "Medidas", "Novas medidas", 1),
	}, &asked), nil)
	for got, want := range map[string]string{
		strings.Join(r.Unchanged, " "): "same.pdf noisy.html",
		strings.Join(r.Changed, " "):   "edited.pdf amended.html",
		strings.Join(r.Manual, " "):    "by-hand",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if len(r.Failed) != 0 || strings.Contains(strings.Join(asked, " "), "hand") {
		t.Errorf("failed = %+v, asked = %v", r.Failed, asked)
	}
}

// A challenge or error page served with status 200, and a network error, are
// failures: neither "unchanged" nor an ordinary change of the document.
func TestWhatDoesNotArriveIsAFailure(t *testing.T) {
	list := sourcewatch.List{Sources: []sourcewatch.Source{
		{Name: "blocked.pdf", URL: "https://x/blocked", Mode: "bytes", SHA256: digest(t, "bytes", pdf)},
		{Name: "gone.pdf", URL: "https://x/gone", Mode: "bytes", SHA256: digest(t, "bytes", pdf)},
		{Name: "empty.html", URL: "https://x/empty", Mode: "text", SHA256: digest(t, "text", page)},
	}, RFCs: []sourcewatch.RFC{{Number: 7208}}}
	r := sourcewatch.Check(context.Background(), list, server(map[string]string{
		"https://x/blocked": "<html><body>Please enable JavaScript</body></html>", "https://x/empty": "",
	}, nil), nil)
	var names []string
	for _, f := range r.Failed {
		names = append(names, f.Name)
		if f.Reason == "" {
			t.Errorf("%s: no reason", f.Name)
		}
	}
	if got := strings.Join(names, " "); got != "blocked.pdf gone.pdf empty.html RFC 7208" {
		t.Errorf("failed = %q", got)
	}
	if len(r.Unchanged)+len(r.Changed)+len(r.RFCNews) != 0 {
		t.Errorf("report = %+v", r)
	}
}

func TestOnlyNewRFCRelationsAreNews(t *testing.T) {
	list := sourcewatch.List{RFCs: []sourcewatch.RFC{{Number: 7208, UpdatedBy: []string{"RFC7372", "RFC8553"}}}}
	quiet := sourcewatch.Check(context.Background(), list, server(map[string]string{status: `{"obsoleted_by":[],"updated_by":["RFC8553","RFC7372"]}`}, nil), nil)
	if len(quiet.RFCNews)+len(quiet.Failed) != 0 {
		t.Fatalf("known relations are not news: %+v", quiet)
	}
	r := sourcewatch.Check(context.Background(), list, server(map[string]string{status: `{"obsoleted_by":["RFC9999"],"updated_by":["RFC7372","RFC8553","RFC9998"]}`}, nil), nil)
	if len(r.RFCNews) != 1 || strings.Join(r.RFCNews[0].ObsoletedBy, ",") != "RFC9999" || strings.Join(r.RFCNews[0].UpdatedBy, ",") != "RFC9998" {
		t.Errorf("news = %+v", r.RFCNews)
	}
	for _, bad := range []string{"<html>", `{}`} {
		if r := sourcewatch.Check(context.Background(), list, server(map[string]string{status: bad}, nil), nil); len(r.Failed) != 1 {
			t.Errorf("%q must be a failure: %+v", bad, r)
		}
	}
}

func TestAChangedRFCIsSearchedForItsQuotes(t *testing.T) {
	old := "Request for Comments: 7208\nThe check_host() function  takes\nthree arguments. Other words."
	list := sourcewatch.List{Sources: []sourcewatch.Source{{Name: "rfc7208.txt", URL: "https://x/7208", Mode: "bytes", SHA256: digest(t, "bytes", old), RFC: 7208}}}
	r := sourcewatch.Check(context.Background(), list, server(map[string]string{"https://x/7208": strings.Replace(old, "Other words.", "New words.", 1)}, nil),
		map[int][]string{7208: {"check_host() function takes three arguments", "Other words."}})
	if len(r.Changed) != 1 || len(r.MissingQuotes) != 1 || r.MissingQuotes[0].RFC != 7208 || r.MissingQuotes[0].Quote != "Other words." {
		t.Errorf("report = %+v", r)
	}
}

func TestEmbeddedListIsUsable(t *testing.T) {
	l, err := sourcewatch.Default()
	if err != nil {
		t.Fatal(err)
	}
	hex := regexp.MustCompile(`^[0-9a-f]{64}$`)
	seen, byRFC := map[string]bool{}, map[int]bool{}
	for _, s := range l.Sources {
		if s.Name == "" || seen[s.Name] || !strings.HasPrefix(s.URL, "https://") {
			t.Errorf("bad or repeated source %+v", s)
		}
		seen[s.Name] = true
		switch s.Mode {
		case "bytes", "text":
			if !hex.MatchString(s.SHA256) {
				t.Errorf("%s: no reference hash", s.Name)
			}
		case "manual":
			if s.Why == "" {
				t.Errorf("%s: say why it is checked by hand", s.Name)
			}
		default:
			t.Errorf("%s: mode %q", s.Name, s.Mode)
		}
	}
	for _, r := range l.RFCs {
		byRFC[r.Number] = true
	}
	ref := regexp.MustCompile(`RFC (\d+)`)
	for _, id := range catalog.IDs(catalog.PT) {
		e, _ := catalog.Lookup(catalog.PT, id)
		for _, s := range e.Sources {
			if m := ref.FindStringSubmatch(s.Ref); m != nil {
				var n int
				for _, c := range m[1] {
					n = n*10 + int(c-'0')
				}
				if !byRFC[n] {
					t.Errorf("RFC %d is cited by %s and not watched", n, id)
				}
			}
		}
	}
}

// The vault keeps its own library. With NIS2_VAULT_DOCS pointing at its
// official-docs directory, every download hash must be the one pinned there.
func TestEmbeddedHashesMatchTheVault(t *testing.T) {
	dir := os.Getenv("NIS2_VAULT_DOCS")
	if dir == "" {
		t.Skip("set NIS2_VAULT_DOCS to compare with the document library")
	}
	l, err := sourcewatch.Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range l.Sources {
		if s.Mode == "manual" {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, "files", s.Name))
		if err != nil {
			t.Errorf("%s: %v", s.Name, err)
			continue
		}
		if got := digest(t, s.Mode, string(body)); got != s.SHA256 {
			t.Errorf("%s: the library copy differs; run tools/gensources after checking the document", s.Name)
		}
	}
}
