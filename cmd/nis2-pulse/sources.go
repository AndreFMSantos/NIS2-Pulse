package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/dnsx"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/sourcewatch"
)

const (
	sourcesUserAgent = "nis2-pulse-sources-check"
	maxSourceBytes   = 20 << 20
	sourceTimeout    = 60 * time.Second
)

var rfcRef = regexp.MustCompile(`^RFC (\d+)`)

// catalogQuotes returns, per RFC number, the phrases the report quotes from it.
func catalogQuotes() map[int][]string {
	out := map[int][]string{}
	seen := map[string]bool{}
	for _, id := range catalog.IDs(catalog.PT) {
		e, _ := catalog.Lookup(catalog.PT, id)
		for _, s := range e.Sources {
			m := rfcRef.FindStringSubmatch(s.Ref)
			if m == nil || s.Manual || seen[m[1]+s.Quote] {
				continue
			}
			seen[m[1]+s.Quote] = true
			n, _ := strconv.Atoi(m[1])
			out[n] = append(out[n], s.Quote)
		}
	}
	return out
}

// getter downloads with the safe client: public addresses only, certificates
// verified, no redirects. It sends nothing that identifies who is asking.
func (a *app) getter(resolver string) sourcewatch.Getter {
	client := a.newHTTP(a.newResolver(resolver), sourceTimeout)
	return func(ctx context.Context, url string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", sourcesUserAgent)
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxSourceBytes+1))
		if err != nil {
			return nil, err
		}
		if len(body) > maxSourceBytes {
			return nil, fmt.Errorf("larger than %d bytes", maxSourceBytes)
		}
		return body, nil
	}
}

// checkSources runs one check and delivers (or prints) its summary. It returns a
// non-zero code if the check could not run or the summary could not be delivered.
func (a *app) checkSources(ctx context.Context, w *watcher, resolver string) int {
	list := sourcewatch.Default
	if a.sourceList != nil {
		list = a.sourceList
	}
	l, err := list()
	if err != nil {
		a.printf(a.stderr, "nis2-pulse: %v\n", err)
		return 1
	}
	r := sourcewatch.Check(ctx, l, a.getter(resolver), catalogQuotes())
	if ctx.Err() != nil {
		return 1
	}
	if code := w.deliver(ctx, r.Message(w.lang)); code != 0 {
		return code
	}
	a.printf(a.stdout, "%s sources: %d unchanged, %d changed, %d RFC with news, %d not checked, %d by hand\n",
		a.now().UTC().Format(time.RFC3339), len(r.Unchanged), len(r.Changed), len(r.RFCNews), len(r.Failed), len(r.Manual))
	return 0
}

// sources implements `nis2-pulse sources check`.
//
// Exit codes: 0 the check ran and its summary was delivered or printed (changes
// are not errors), 1 runtime or delivery failure, 2 usage error.
func (a *app) sources(args []string) int {
	usage := func() int {
		a.printf(a.stderr, "nis2-pulse: usage: nis2-pulse sources check [flags]\n")
		return 2
	}
	if len(args) == 0 || args[0] != "check" {
		return usage()
	}
	fs := flag.NewFlagSet("sources check", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	urlFile := fs.String("ntfy-url-file", "", "file with the ntfy topic URL (otherwise the environment variable "+urlEnv+"); without either, the summary is only printed")
	lang := fs.String("lang", "pt", "language of the summary: pt or en")
	resolver := fs.String("resolver", dnsx.DefaultResolver, "recursive resolver used for DNS queries (host or host:port)")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		return usage()
	}
	nl := catalog.Lang(strings.ToLower(*lang))
	if nl != catalog.PT && nl != catalog.EN {
		a.printf(a.stderr, "nis2-pulse: unsupported language %q (supported: pt, en)\n", *lang)
		return 2
	}
	n, code := a.openNotifier(*urlFile)
	if code != 0 {
		return code
	}
	return a.checkSources(a.context(), &watcher{app: a, notifier: n, lang: nl}, *resolver)
}
