package watch_test

import (
	"strings"
	"testing"
	"time"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/finding"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/report"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/watch"
)

var every30 = watch.Options{RemindDays: 30}

func at(day int, fs ...finding.Finding) report.Result {
	r := scan("1", false, fs...)
	r.ScannedAt = t0.AddDate(0, 0, day)
	return r
}

func openFail() finding.Finding {
	return f("email.dmarc.present", finding.StatusFail, finding.SeverityHigh)
}

func TestNoReminderUnlessAsked(t *testing.T) {
	st, _ := run(nil, at(0, openFail()), opts())
	_, ch := run(&st, at(400, openFail()), opts())
	if ch.Alert() || len(ch.Reminder) != 0 {
		t.Fatalf("reminders are off by default: %+v", ch)
	}
}

func TestReminderIsDueAfterTheNumberOfDaysAndRestartsTheClock(t *testing.T) {
	st, ch := run(nil, at(0, openFail()), every30)
	if ch.Alert() {
		t.Fatal("the baseline stays silent")
	}
	st, ch = run(&st, at(29, openFail()), every30)
	if ch.Alert() {
		t.Fatalf("too early: %+v", ch)
	}
	st, ch = run(&st, at(30, openFail()), every30)
	if !ch.Alert() || len(ch.Reminder) != 1 || ch.Reminder[0].ID != "email.dmarc.present" {
		t.Fatalf("day 30: %+v", ch)
	}
	st, ch = run(&st, at(31, openFail()), every30)
	if ch.Alert() {
		t.Fatalf("day 31: the clock must have restarted: %+v", ch)
	}
	if _, ch = run(&st, at(60, openFail()), every30); len(ch.Reminder) != 1 {
		t.Fatalf("day 60: %+v", ch)
	}
}

// A daily timer with a random delay does not run exactly 24 hours apart.
func TestReminderCountsCalendarDaysNotHours(t *testing.T) {
	st, _ := run(nil, at(0, openFail()), every30)
	r := at(30, openFail())
	r.ScannedAt = r.ScannedAt.Add(-19 * time.Minute)
	if _, ch := run(&st, r, every30); len(ch.Reminder) != 1 {
		t.Fatalf("19 minutes early on day 30 must count as day 30: %+v", ch)
	}
}

func TestReminderListsOnlyFailuresIncludingOneThatWentBlind(t *testing.T) {
	first := at(0, openFail(),
		f("email.spf.policy", finding.StatusWarn, finding.SeverityMedium),
		f("dns.caa.present", finding.StatusPass, ""),
		f("transport.tls.legacy", finding.StatusFail, finding.SeverityMedium))
	st, _ := run(nil, first, every30)
	second := at(30, openFail(),
		f("email.spf.policy", finding.StatusWarn, finding.SeverityMedium),
		f("dns.caa.present", finding.StatusPass, ""),
		f("transport.tls.legacy", finding.StatusUnknown, ""))
	_, ch := run(&st, second, every30)
	var ids []string
	for _, c := range ch.Reminder {
		ids = append(ids, c.ID+"="+string(c.To.Status))
	}
	if got := strings.Join(ids, " "); got != "email.dmarc.present=fail transport.tls.legacy=unknown" {
		t.Fatalf("reminder = %q", got)
	}
}

func TestReminderDoesNotRepeatWhatTheSameMessageReportsAsWorse(t *testing.T) {
	old := f("transport.tls.legacy", finding.StatusFail, finding.SeverityMedium)
	st, _ := run(nil, at(0, old, f("email.dmarc.present", finding.StatusPass, "")), every30)
	_, ch := run(&st, at(30, old, openFail()), every30)
	if len(ch.Degraded) != 1 || len(ch.Reminder) != 1 || ch.Reminder[0].ID != "transport.tls.legacy" {
		t.Fatalf("changes = %+v", ch)
	}
	m := watch.Message(catalog.PT, "example.pt", ch)
	if strings.Count(m.Body, "email.dmarc.present") != 1 || !strings.Contains(m.Body, "Ainda por resolver") || !strings.Contains(m.Body, "transport.tls.legacy") {
		t.Errorf("body = %q", m.Body)
	}
	if !strings.Contains(m.Title, "a piorar") || m.Priority != 4 {
		t.Errorf("a degradation still leads the message: %+v", m)
	}
}

func TestNothingOpenMeansNoReminderAndANewPeriod(t *testing.T) {
	st, _ := run(nil, at(0, f("a.b", finding.StatusPass, "")), every30)
	st, ch := run(&st, at(30, f("a.b", finding.StatusPass, "")), every30)
	if ch.Alert() {
		t.Fatalf("nothing to remind: %+v", ch)
	}
	if !st.RemindedAt.Equal(t0.AddDate(0, 0, 30)) {
		t.Errorf("the period did not restart: %v", st.RemindedAt)
	}
}

func TestTurningRemindersOnStartsTheClockSilently(t *testing.T) {
	st, _ := run(nil, at(0, openFail()), opts())
	st, ch := run(&st, at(100, openFail()), every30)
	if ch.Alert() {
		t.Fatalf("turning the option on must not send at once: %+v", ch)
	}
	st, _ = run(&st, at(101, openFail()), opts()) // turned off
	if !st.RemindedAt.IsZero() {
		t.Errorf("turning it off must forget the clock: %v", st.RemindedAt)
	}
}

func TestAFailedScanKeepsTheReminderClock(t *testing.T) {
	st, _ := run(nil, at(0, openFail()), every30)
	failed, _ := watch.RecordFailure(&st, "example.pt", t0.AddDate(0, 0, 10))
	if !failed.RemindedAt.Equal(st.RemindedAt) {
		t.Errorf("clock = %v, want %v", failed.RemindedAt, st.RemindedAt)
	}
}

func TestReminderOnlyMessage(t *testing.T) {
	st, _ := run(nil, at(0, openFail()), every30)
	_, ch := run(&st, at(30, openFail()), every30)
	for lang, want := range map[catalog.Lang][]string{
		catalog.PT: {"lembrete: 1 falha(s) por resolver", "Ainda por resolver:", "falha, alta"},
		catalog.EN: {"reminder: 1 open failure(s)", "Still open:", "failure, high"},
	} {
		m := watch.Message(lang, "example.pt", ch)
		all := m.Title + "\n" + m.Body
		for _, w := range want {
			if !strings.Contains(all, w) {
				t.Errorf("%s: missing %q in %q", lang, w, all)
			}
		}
		if m.Priority != 3 || strings.Contains(m.Body, "()") {
			t.Errorf("%s: %+v", lang, m)
		}
	}
}
