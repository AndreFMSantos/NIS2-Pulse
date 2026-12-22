package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/checks"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/dnsx"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/engine"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/watch"
)

const (
	serveTick    = time.Minute
	serveRetry   = time.Hour // before trying again a failed scan or an undelivered source summary
	maxDomains   = 50
	sourcesJob   = "sources"
	scheduleName = "schedule.json"
)

// serveConfig is the configuration file of `serve`.
type serveConfig struct {
	Lang             string        `json:"lang"`
	NtfyURLFile      string        `json:"ntfy_url_file"`
	StateDir         string        `json:"state_dir"`
	Resolver         string        `json:"resolver"`
	Domains          []serveDomain `json:"domains"`
	SourcesEveryDays int           `json:"sources_every_days"`
}

type serveDomain struct {
	Domain        string   `json:"domain"`
	Every         string   `json:"every"`
	Active        bool     `json:"active"`
	DKIMSelectors []string `json:"dkim_selectors"`
	Subdomains    []string `json:"subdomains"`
	RemindDays    int      `json:"remind_days"`
	NoRouting     bool     `json:"no_routing"`
}

type serveJob struct {
	name  string
	every time.Duration
	// run reports the exit code and whether the job counts as done.
	run func(ctx context.Context) (code int, done bool)
}

func loadServeConfig(path string) (serveConfig, error) {
	var c serveConfig
	raw, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return c, errors.New("text after the configuration object")
	}
	if c.Lang == "" {
		c.Lang = string(catalog.PT)
	}
	if c.Resolver == "" {
		c.Resolver = dnsx.DefaultResolver
	}
	switch {
	case c.Lang != string(catalog.PT) && c.Lang != string(catalog.EN):
		return c, fmt.Errorf("lang %q is not supported (pt, en)", c.Lang)
	case !filepath.IsAbs(c.StateDir):
		return c, errors.New("state_dir must be an absolute path")
	case c.SourcesEveryDays < 0 || c.SourcesEveryDays > maxRemindDays:
		return c, fmt.Errorf("sources_every_days must be between 0 (off) and %d", maxRemindDays)
	case len(c.Domains) == 0 && c.SourcesEveryDays == 0:
		return c, errors.New("nothing to do: no domains and no sources_every_days")
	case len(c.Domains) > maxDomains:
		return c, fmt.Errorf("at most %d domains", maxDomains)
	}
	return c, nil
}

// domainJobs validates the domains with the same limits as `watch`.
func (a *app) domainJobs(c serveConfig, base watcher) ([]serveJob, error) {
	var jobs []serveJob
	seen := map[string]bool{}
	for _, d := range c.Domains {
		target, err := engine.ParseTarget(d.Domain)
		if err != nil {
			return nil, err
		}
		fail := func(format string, args ...any) ([]serveJob, error) {
			return nil, fmt.Errorf("%s: "+format, append([]any{target.Domain}, args...)...)
		}
		if seen[target.Domain] {
			return fail("listed twice")
		}
		seen[target.Domain] = true
		every, err := time.ParseDuration(d.Every)
		if err != nil {
			return fail("every: %v", err)
		}
		minimum := minIntervalPassive
		if d.Active {
			minimum = minIntervalActive
		}
		if every < minimum {
			return fail("every must be at least %s", strings.TrimSuffix(minimum.String(), "0m0s"))
		}
		if d.RemindDays < 0 || d.RemindDays > maxRemindDays {
			return fail("remind_days must be between 0 (off) and %d", maxRemindDays)
		}
		if n := len(distinct(d.DKIMSelectors)); n > checks.MaxDKIMSelectors {
			return fail("dkim_selectors: at most %d, got %d", checks.MaxDKIMSelectors, n)
		}
		subs, err := checks.NormalizeSubdomains(target.Domain, d.Subdomains)
		if err != nil {
			return fail("subdomains: %v", err)
		}
		w := base
		w.opts = watch.Options{RemindDays: d.RemindDays}
		w.settings = scanSettings{target: target, resolver: c.Resolver, active: d.Active, noRouting: d.NoRouting, selectors: d.DKIMSelectors, subdomains: subs}
		jobs = append(jobs, serveJob{name: target.Domain, every: every, run: func(ctx context.Context) (int, bool) {
			code, _ := w.once(ctx)
			// A first failure is tried again after serveRetry: the usual cause is a
			// machine that is up before its network. From the second one on it
			// counts as done, and the watch keeps its own memory of failures and of
			// undelivered changes for the next period.
			if code != 0 {
				if st, err := watch.Load(w.dir, w.settings.target.Domain); err == nil && st != nil && st.ScanFailures == 1 {
					return code, false
				}
			}
			return code, true
		}})
	}
	return jobs, nil
}

// schedule remembers when each job last ran, so that a restart neither repeats
// nor skips one.
type schedule struct {
	Last map[string]time.Time `json:"last"`
}

func loadSchedule(path string, now time.Time) (schedule, error) {
	s := schedule{Last: map[string]time.Time{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("schedule %s is damaged: %w", path, err)
	}
	if s.Last == nil {
		s.Last = map[string]time.Time{}
	}
	for job, at := range s.Last {
		if at.After(now.Add(serveRetry)) {
			return s, fmt.Errorf("schedule %s says %s ran in the future (%s): check the clock", path, job, at.Format(time.RFC3339))
		}
	}
	return s, nil
}

func (s schedule) save(path string) error {
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// slot is the time recorded for a run at now. A run that starts a little late
// keeps the original slot, so that the hour does not drift from day to day.
func slot(last, now time.Time, every time.Duration) time.Time {
	if due := last.Add(every); !last.IsZero() && now.Sub(due) < every/2 {
		return due
	}
	return now
}

// serve implements `nis2-pulse serve`: the daily watch of the configured domains
// and the periodic check of the sources, in one long-running process.
//
// Exit codes: 0 clean stop (with --once, every job that was due worked), 1 a job
// failed with --once or the schedule is unusable, 2 usage or configuration error.
func (a *app) serve(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	configPath := fs.String("config", "", "JSON configuration file (required)")
	once := fs.Bool("once", false, "run what is due and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *configPath == "" || fs.NArg() != 0 {
		a.printf(a.stderr, "nis2-pulse: usage: nis2-pulse serve --config <file> [--once]\n")
		return 2
	}
	c, err := loadServeConfig(*configPath)
	if err != nil {
		a.printf(a.stderr, "nis2-pulse: configuration: %v\n", err)
		return 2
	}
	n, code := a.openNotifier(c.NtfyURLFile)
	if code != 0 {
		return code
	}
	base := watcher{app: a, dir: c.StateDir, notifier: n, lang: catalog.Lang(c.Lang)}
	jobs, err := a.domainJobs(c, base)
	if err != nil {
		a.printf(a.stderr, "nis2-pulse: configuration: %v\n", err)
		return 2
	}
	if c.SourcesEveryDays > 0 {
		jobs = append(jobs, serveJob{name: sourcesJob, every: time.Duration(c.SourcesEveryDays) * 24 * time.Hour, run: func(ctx context.Context) (int, bool) {
			code := a.checkSources(ctx, &base, c.Resolver)
			return code, code == 0
		}})
	}
	if n == nil {
		a.printf(a.stderr, "nis2-pulse: no ntfy URL configured: notifications are only printed\n")
	}
	for _, d := range c.Domains {
		if d.Active {
			a.warnActive(c.Lang)
			break
		}
	}

	path := filepath.Join(c.StateDir, "serve", scheduleName)
	s, err := loadSchedule(path, a.now())
	if err != nil {
		a.printf(a.stderr, "nis2-pulse: %v\n", err)
		return 1
	}
	ctx := a.context()
	for {
		failed := false
		for _, j := range jobs {
			now := a.now().UTC()
			last := s.Last[j.name]
			if !last.IsZero() && now.Before(last.Add(j.every)) {
				continue
			}
			code, done := j.run(ctx)
			if ctx.Err() != nil {
				return 0
			}
			failed = failed || code != 0
			if done {
				s.Last[j.name] = slot(last, now, j.every)
			} else {
				s.Last[j.name] = now.Add(serveRetry - j.every) // due again in one retry period
			}
			if err := s.save(path); err != nil {
				a.printf(a.stderr, "nis2-pulse: cannot save the schedule: %v\n", err)
				return 1
			}
		}
		if *once {
			if failed {
				return 1
			}
			return 0
		}
		if err := a.sleepFn(ctx, serveTick); err != nil {
			return 0 // cancelled: a clean stop
		}
	}
}
