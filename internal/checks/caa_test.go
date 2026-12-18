package checks_test

import (
	"errors"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/checks"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/dnsx/dnsxtest"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/finding"
)

const (
	caaPresent = "dns.caa.present"
	caaIssue   = "dns.caa.issue"
	caaIodef   = "dns.caa.iodef"
)

func TestCAA(t *testing.T) {
	tests := []struct {
		name   string
		domain string
		setup  func(f *dnsxtest.Fake)
		want   map[string]finding.Status
	}{
		{
			name:   "no CAA anywhere",
			domain: "example.com",
			setup:  func(f *dnsxtest.Fake) {},
			want:   map[string]finding.Status{caaPresent: finding.StatusWarn},
		},
		{
			name:   "issue restricts issuance",
			domain: "example.com",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.CAA("example.com", 0, "issue", "letsencrypt.org"))
			},
			want: map[string]finding.Status{caaPresent: finding.StatusPass, caaIssue: finding.StatusPass, caaIodef: finding.StatusInfo},
		},
		{
			name:   "iodef gives CAs a contact",
			domain: "example.com",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.CAA("example.com", 0, "issue", "letsencrypt.org"))
				f.Add(dnsxtest.CAA("example.com", 0, "iodef", "mailto:security@example.com"))
			},
			want: map[string]finding.Status{caaIodef: finding.StatusPass},
		},
		{
			name:   "property tags are case-insensitive",
			domain: "example.com",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.CAA("example.com", 0, "ISSUE", "letsencrypt.org"))
			},
			want: map[string]finding.Status{caaIssue: finding.StatusPass},
		},
		{
			name:   "issue with an empty value forbids all issuance",
			domain: "example.com",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.CAA("example.com", 0, "issue", ";"))
			},
			want: map[string]finding.Status{caaPresent: finding.StatusPass, caaIssue: finding.StatusInfo},
		},
		{
			name:   "only iodef restricts nothing",
			domain: "example.com",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.CAA("example.com", 0, "iodef", "mailto:security@example.com"))
			},
			want: map[string]finding.Status{caaPresent: finding.StatusPass, caaIssue: finding.StatusWarn},
		},
		{
			name:   "only issuewild still leaves normal issuance open",
			domain: "example.com",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.CAA("example.com", 0, "issuewild", "letsencrypt.org"))
			},
			want: map[string]finding.Status{caaIssue: finding.StatusWarn},
		},
		{
			// RFC 8659 section 4.3: issuewild takes precedence over issue for wildcards.
			name:   "issue forbids but issuewild authorises wildcards",
			domain: "example.com",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.CAA("example.com", 0, "issue", ";"))
				f.Add(dnsxtest.CAA("example.com", 0, "issuewild", "letsencrypt.org"))
			},
			want: map[string]finding.Status{caaIssue: finding.StatusPass},
		},
		{
			name:   "both forbid: nothing may be issued",
			domain: "example.com",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.CAA("example.com", 0, "issue", ";"))
				f.Add(dnsxtest.CAA("example.com", 0, "issuewild", ";"))
			},
			want: map[string]finding.Status{caaIssue: finding.StatusInfo},
		},
		{
			name:   "climbs to the parent when the name has none",
			domain: "www.example.com",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.CAA("example.com", 0, "issue", "letsencrypt.org"))
			},
			want: map[string]finding.Status{caaPresent: finding.StatusPass, caaIssue: finding.StatusPass},
		},
		{
			name:   "closest CAA RRset wins over the parent's",
			domain: "www.example.com",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.CAA("www.example.com", 0, "issue", ";"))
				f.Add(dnsxtest.CAA("example.com", 0, "issue", "letsencrypt.org"))
			},
			want: map[string]finding.Status{caaIssue: finding.StatusInfo},
		},
		{
			name:   "resolver failure",
			domain: "example.com",
			setup: func(f *dnsxtest.Fake) {
				f.SetError("example.com", dns.TypeCAA, errors.New("timeout"))
			},
			want: map[string]finding.Status{caaPresent: finding.StatusUnknown, caaIssue: finding.StatusUnknown, caaIodef: finding.StatusUnknown},
		},
		{
			name:   "SERVFAIL",
			domain: "example.com",
			setup: func(f *dnsxtest.Fake) {
				f.SetRcode("example.com", dns.TypeCAA, dns.RcodeServerFailure)
			},
			want: map[string]finding.Status{caaPresent: finding.StatusUnknown},
		},
		{
			name:   "failure while climbing means we cannot say none exists",
			domain: "www.example.com",
			setup: func(f *dnsxtest.Fake) {
				f.SetError("example.com", dns.TypeCAA, errors.New("timeout"))
			},
			want: map[string]finding.Status{caaPresent: finding.StatusUnknown},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := dnsxtest.New()
			tt.setup(f)
			got := run(t, checks.CAA{}, f, tt.domain)
			wantStatuses(t, got, tt.want)
		})
	}
}

// RFC 8659 section 3: the search climbs up to, but not including, the root.
func TestCAAClimbsUpToButNotIncludingTheRoot(t *testing.T) {
	for domain, want := range map[string][]string{
		"b.example.com":      {"b.example.com./CAA", "example.com./CAA", "com./CAA"},
		"a.example.co.uk":    {"a.example.co.uk./CAA", "example.co.uk./CAA", "co.uk./CAA", "uk./CAA"},
		"example.pt":         {"example.pt./CAA", "pt./CAA"},
		"www.example.com.br": {"www.example.com.br./CAA", "example.com.br./CAA", "com.br./CAA", "br./CAA"},
	} {
		f := dnsxtest.New()
		_ = run(t, checks.CAA{}, f, domain)
		got := f.Queries()
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("%s: queries = %v, want %v", domain, got, want)
		}
	}
}

func TestCAAInheritedFromAboveTheOrganisationalDomain(t *testing.T) {
	f := dnsxtest.New()
	f.Add(dnsxtest.CAA("pt", 0, "issue", "ca.example.net"))
	got := run(t, checks.CAA{}, f, "example.pt")
	wantStatuses(t, got, map[string]finding.Status{caaPresent: finding.StatusPass, caaIssue: finding.StatusPass})
	if d := get(t, got, caaPresent).Detail; !strings.Contains(d, "found at pt ") {
		t.Errorf("the finding must say the records come from the parent, got %q", d)
	}
}

// What the detail says must match what a CA may do (RFC 8659 sections 4.2 and 4.3).
func TestCAAIssueDetailCoversWildcards(t *testing.T) {
	cases := map[string]struct {
		records   [][2]string
		want, not string
	}{
		"only issuewild":   {[][2]string{{"issuewild", "ca.example.net"}}, "only wildcard certificates are restricted", "no CA is authorised"},
		"issue ; and wild": {[][2]string{{"issue", ";"}, {"issuewild", "ca.example.net"}}, "only wildcard certificates may be issued", "no CA is authorised"},
		"both forbid":      {[][2]string{{"issue", ";"}, {"issuewild", ";"}}, "no CA is authorised", "wildcard certificates may be issued"},
	}
	for name, c := range cases {
		f := dnsxtest.New()
		for _, r := range c.records {
			f.Add(dnsxtest.CAA("example.com", 0, r[0], r[1]))
		}
		d := get(t, run(t, checks.CAA{}, f, "example.com"), caaIssue).Detail
		if !strings.Contains(d, c.want) || strings.Contains(d, c.not) {
			t.Errorf("%s: detail = %q, want %q and not %q", name, d, c.want, c.not)
		}
	}
}

func TestCAACriticalUnknownAndMalformedIssue(t *testing.T) {
	t.Run("critical unknown property fails", func(t *testing.T) {
		f := dnsxtest.New()
		f.Add(dnsxtest.CAA("example.com", 0, "issue", "letsencrypt.org"))
		f.Add(dnsxtest.CAA("example.com", 128, "futureprop", "val"))
		got := get(t, run(t, checks.CAA{}, f, "example.com"), caaIssue)
		if got.Status != finding.StatusFail || got.Severity != finding.SeverityMedium {
			t.Fatalf("expected fail/medium for critical unknown CAA property, got %+v", got)
		}
	})

	t.Run("non-critical unknown property is ignored when issue is valid", func(t *testing.T) {
		f := dnsxtest.New()
		f.Add(dnsxtest.CAA("example.com", 0, "issue", "letsencrypt.org"))
		f.Add(dnsxtest.CAA("example.com", 0, "futureprop", "val"))
		got := get(t, run(t, checks.CAA{}, f, "example.com"), caaIssue)
		if got.Status != finding.StatusPass {
			t.Fatalf("expected pass, got %+v", got)
		}
	})

	t.Run("malformed issue value fails", func(t *testing.T) {
		f := dnsxtest.New()
		f.Add(dnsxtest.CAA("example.com", 0, "issue", "not a valid domain!"))
		got := get(t, run(t, checks.CAA{}, f, "example.com"), caaIssue)
		if got.Status != finding.StatusFail || got.Severity != finding.SeverityMedium {
			t.Fatalf("expected fail/medium for malformed CAA issue, got %+v", got)
		}
	})

	t.Run("valid issue with parameters passes", func(t *testing.T) {
		f := dnsxtest.New()
		f.Add(dnsxtest.CAA("example.com", 0, "issue", "letsencrypt.org; accounturi=https://acme-v02.api.letsencrypt.org/acme/acct/123"))
		got := get(t, run(t, checks.CAA{}, f, "example.com"), caaIssue)
		if got.Status != finding.StatusPass {
			t.Fatalf("expected pass for valid CAA with parameters, got %+v", got)
		}
	})
}

func TestCAAStopsClimbingOnceFound(t *testing.T) {
	f := dnsxtest.New()
	f.Add(dnsxtest.CAA("b.example.com", 0, "issue", "letsencrypt.org"))
	_ = run(t, checks.CAA{}, f, "a.b.example.com")
	if got := f.Queries(); len(got) != 2 {
		t.Fatalf("expected 2 queries (a.b, b), got %v", got)
	}
}

func TestCAAReportsWhereTheRecordsWereFound(t *testing.T) {
	f := dnsxtest.New()
	f.Add(dnsxtest.CAA("example.com", 0, "issue", "letsencrypt.org"))
	got := run(t, checks.CAA{}, f, "www.example.com")

	present := get(t, got, caaPresent)
	if !strings.Contains(present.Detail, "example.com") || !strings.Contains(present.Detail, "www.example.com") {
		t.Errorf("an inherited RRset must say where it came from, got %q", present.Detail)
	}
	issue := get(t, got, caaIssue)
	if len(issue.Evidence) != 1 || issue.Evidence[0] != `0 issue "letsencrypt.org"` {
		t.Errorf("evidence should be the record in presentation form, got %v", issue.Evidence)
	}
}
