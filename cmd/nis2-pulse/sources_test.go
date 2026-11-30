package main

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/dnsx"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/dnsx/dnsxtest"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/sourcewatch"
)

type pages map[string]string

func (p pages) RoundTrip(r *http.Request) (*http.Response, error) {
	if ua := r.Header.Get("User-Agent"); ua != "nis2-pulse-sources-check" {
		return nil, errors.New("unexpected User-Agent " + ua)
	}
	code, body := http.StatusOK, p[r.URL.String()]
	if body == "" {
		code = http.StatusNotFound
	}
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: r}, nil
}

func sourcesApp(t *testing.T, n *fakeNotifier, web pages) (*app, *strings.Builder, *strings.Builder) {
	t.Helper()
	a, _ := watchApp(t, dnsxtest.New(), n, withURL)
	var out, errb strings.Builder
	a.stdout, a.stderr = &out, &errb
	a.newHTTP = func(dnsx.Resolver, time.Duration) *http.Client { return &http.Client{Transport: web} }
	sum, err := sourcewatch.Digest("bytes", []byte("%PDF law"))
	if err != nil {
		t.Fatal(err)
	}
	a.sourceList = func() (sourcewatch.List, error) {
		return sourcewatch.List{Sources: []sourcewatch.Source{
			{Name: "law.pdf", URL: "https://example.org/law.pdf", Mode: "bytes", SHA256: sum},
			{Name: "missing.pdf", URL: "https://example.org/missing.pdf", Mode: "bytes", SHA256: sum},
		}}, nil
	}
	return a, &out, &errb
}

func TestSourcesCheckSendsTheSummary(t *testing.T) {
	n := &fakeNotifier{}
	a, out, errb := sourcesApp(t, n, pages{"https://example.org/law.pdf": "%PDF law, amended"})
	if code := a.run([]string{"sources", "check"}); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if len(n.sent) != 1 || !strings.Contains(n.sent[0].Body, "law.pdf") || !strings.Contains(n.sent[0].Body, "missing.pdf: HTTP 404") {
		t.Fatalf("sent = %+v", n.sent)
	}
	if strings.Contains(out.String()+errb.String(), "very-secret") {
		t.Error("the topic URL was printed")
	}
}

func TestSourcesCheckFailsWhenDeliveryFails(t *testing.T) {
	a, _, _ := sourcesApp(t, &fakeNotifier{err: errors.New("ntfy is down")}, pages{})
	if code := a.run([]string{"sources", "check"}); code != 1 {
		t.Errorf("exit %d", code)
	}
}

func TestSourcesUsage(t *testing.T) {
	for _, args := range [][]string{{"sources"}, {"sources", "fix"}, {"sources", "check", "extra"}, {"sources", "check", "--lang", "fr"}} {
		a, _, errb := sourcesApp(t, &fakeNotifier{}, pages{})
		if code := a.run(args); code != 2 || errb.Len() == 0 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}
