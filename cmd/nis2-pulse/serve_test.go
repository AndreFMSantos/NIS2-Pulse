package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/dnsx"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/dnsx/dnsxtest"
)

type serveHarness struct {
	t      *testing.T
	state  string
	config string
	n      *fakeNotifier
}

func newServeHarness(t *testing.T, config string) *serveHarness {
	t.Helper()
	dir := t.TempDir()
	h := &serveHarness{t: t, state: filepath.Join(dir, "state"), config: filepath.Join(dir, "instance.json"), n: &fakeNotifier{}}
	if err := os.WriteFile(h.config, []byte(strings.ReplaceAll(config, "STATE", h.state)), 0o600); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *serveHarness) app(at time.Time) (*app, *strings.Builder, *strings.Builder) {
	a, out, errb := sourcesApp(h.t, h.n, pages{})
	f := dnsxtest.New()
	f.SetRcode("gone.example", dns.TypeA, dns.RcodeNameError)
	a.newResolver = func(string) dnsx.Resolver { return f }
	a.now = func() time.Time { return at }
	return a, out, errb
}

func (h *serveHarness) once(at time.Time) (int, string, string) {
	a, out, errb := h.app(at)
	code := a.run([]string{"serve", "--config", h.config, "--once"})
	return code, out.String(), errb.String()
}

const twoDomains = `{"lang":"pt","state_dir":"STATE","sources_every_days":30,
 "domains":[{"domain":"example.com","every":"24h"},{"domain":"example.org","every":"24h","remind_days":30}]}`

var day0 = time.Date(2026, 12, 1, 7, 0, 0, 0, time.UTC)

func ran(out string) (jobs []string) {
	for _, j := range []string{"example.com:", "example.org:", "sources:"} {
		if strings.Contains(out, " "+j) {
			jobs = append(jobs, strings.TrimSuffix(j, ":"))
		}
	}
	return jobs
}

func TestServeRunsOnlyWhatIsDueAcrossRestarts(t *testing.T) {
	h := newServeHarness(t, twoDomains)
	for _, c := range []struct {
		after time.Duration
		want  string
	}{
		{0, "example.com example.org sources"},
		{time.Minute, ""},
		{24 * time.Hour, "example.com example.org"},
		{30 * 24 * time.Hour, "example.com example.org sources"},
	} {
		code, out, errb := h.once(day0.Add(c.after))
		if code != 0 || strings.Join(ran(out), " ") != c.want {
			t.Fatalf("after %s: exit %d, ran %v, want %q\n%s%s", c.after, code, ran(out), c.want, out, errb)
		}
	}
	for _, f := range []string{"example.com.json", "example.org.json", "serve/schedule.json"} {
		if _, err := os.Stat(filepath.Join(h.state, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

// A job whose period is reached a little late must not drift later every day.
func TestServeKeepsTheDailySlot(t *testing.T) {
	h := newServeHarness(t, `{"state_dir":"STATE","domains":[{"domain":"example.com","every":"24h"}]}`)
	h.once(day0)
	h.once(day0.Add(24*time.Hour + 4*time.Minute))
	if _, out, _ := h.once(day0.Add(48 * time.Hour)); len(ran(out)) != 1 {
		t.Errorf("the third day must run at the original hour: %q", out)
	}
}

func TestServeAFailingDomainDoesNotStopTheNext(t *testing.T) {
	h := newServeHarness(t, `{"state_dir":"STATE","domains":[{"domain":"gone.example","every":"24h"},{"domain":"example.org","every":"24h"}]}`)
	code, out, errb := h.once(day0)
	if code != 1 || !strings.Contains(errb, "gone.example") || !strings.Contains(out, "example.org: baseline") {
		t.Errorf("exit %d\n%s%s", code, out, errb)
	}
}

func TestServeASummaryThatWasNotDeliveredIsTriedAgain(t *testing.T) {
	h := newServeHarness(t, `{"state_dir":"STATE","sources_every_days":30}`)
	h.n.err = context.DeadlineExceeded
	if code, _, _ := h.once(day0); code != 1 {
		t.Fatalf("exit %d", code)
	}
	h.n.err = nil
	if code, out, _ := h.once(day0.Add(time.Hour)); code != 0 || len(h.n.sent) != 1 || len(ran(out)) != 1 {
		t.Errorf("exit %d, %d sent, %q", code, len(h.n.sent), out)
	}
}

func TestServeRefusesADamagedOrFutureScheduleAndKeepsIt(t *testing.T) {
	for name, content := range map[string]string{"damaged": "{", "future": `{"last":{"sources":"2031-01-01T00:00:00Z"}}`} {
		h := newServeHarness(t, twoDomains)
		path := filepath.Join(h.state, "serve", "schedule.json")
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errb := h.once(day0)
		if raw, _ := os.ReadFile(path); code != 1 || len(ran(out)) != 0 || !strings.Contains(errb, "schedule") || string(raw) != content {
			t.Errorf("%s: exit %d, ran %v, %q, file %q", name, code, ran(out), errb, raw)
		}
	}
}

func TestServeRejectsABadConfiguration(t *testing.T) {
	for want, config := range map[string]string{
		"unknown field":      `{"state_dir":"STATE","domain":[]}`,
		"nothing to do":      `{"state_dir":"STATE"}`,
		"state_dir":          `{"sources_every_days":30}`,
		"lang":               `{"state_dir":"STATE","lang":"fr","sources_every_days":30}`,
		"every":              `{"state_dir":"STATE","domains":[{"domain":"example.com","every":"30m"}]}`,
		"at least 6h":        `{"state_dir":"STATE","domains":[{"domain":"example.com","every":"2h","active":true}]}`,
		"remind_days":        `{"state_dir":"STATE","domains":[{"domain":"example.com","every":"24h","remind_days":400}]}`,
		"listed twice":       `{"state_dir":"STATE","domains":[{"domain":"example.com","every":"24h"},{"domain":"EXAMPLE.com","every":"24h"}]}`,
		"dkim_selectors":     `{"state_dir":"STATE","domains":[{"domain":"example.com","every":"24h","dkim_selectors":["a","b","c","d","e","f","g","h","i","j","k"]}]}`,
		"sources_every_days": `{"state_dir":"STATE","sources_every_days":-1}`,
	} {
		h := newServeHarness(t, config)
		if code, _, errb := h.once(day0); code != 2 || !strings.Contains(errb, want) {
			t.Errorf("%s: exit %d, %q", want, code, errb)
		}
	}
}

func TestServeLoopStopsWhenCancelled(t *testing.T) {
	h := newServeHarness(t, `{"state_dir":"STATE","domains":[{"domain":"example.com","every":"24h"}]}`)
	a, out, errb := h.app(day0)
	waits := 0
	a.sleep = func(context.Context, time.Duration) error {
		if waits++; waits == 3 {
			return context.Canceled
		}
		return nil
	}
	if code := a.run([]string{"serve", "--config", h.config}); code != 0 || waits != 3 || strings.Count(out.String(), "example.com: baseline") != 1 {
		t.Errorf("exit %d after %d waits\n%s%s", code, waits, out.String(), errb.String())
	}
}

// The example shipped for Docker must stay a configuration that serve accepts.
func TestServeAcceptsTheDockerExample(t *testing.T) {
	raw, err := os.ReadFile("../../contrib/docker/instance.example.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := loadServeConfig(func() string {
		p := filepath.Join(t.TempDir(), "i.json")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}())
	if err != nil {
		t.Fatal(err)
	}
	a, _, _ := sourcesApp(t, &fakeNotifier{}, pages{})
	if _, err := a.domainJobs(c, watcher{app: a}); err != nil {
		t.Fatal(err)
	}
}

// A machine that wakes up without a network must not lose a whole period: the
// first failure is tried again after an hour. Only once, so that the alert for
// three failures in a row still means an outage that lasted.
func TestServeAFirstFailedScanIsTriedAgainOnce(t *testing.T) {
	h := newServeHarness(t, `{"state_dir":"STATE","domains":[{"domain":"gone.example","every":"24h"}]}`)
	for _, step := range []struct {
		after time.Duration
		runs  bool
	}{{0, true}, {30 * time.Minute, false}, {time.Hour, true}, {3 * time.Hour, false}, {26 * time.Hour, true}} {
		_, _, errb := h.once(day0.Add(step.after))
		if got := strings.Contains(errb, "gone.example"); got != step.runs {
			t.Errorf("after %s: ran=%v, want %v (%q)", step.after, got, step.runs, errb)
		}
	}
}
