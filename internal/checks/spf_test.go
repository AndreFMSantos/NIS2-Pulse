package checks_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/checks"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/dnsx/dnsxtest"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/finding"
)

const (
	spfPresent = "email.spf.present"
	spfPolicy  = "email.spf.policy"
	spfLookups = "email.spf.lookups"
)

func TestSPF(t *testing.T) {
	tests := []struct {
		name  string
		setup func(f *dnsxtest.Fake)
		want  map[string]finding.Status
	}{
		{
			name:  "no TXT at all",
			setup: func(f *dnsxtest.Fake) {},
			want:  map[string]finding.Status{spfPresent: finding.StatusFail},
		},
		{
			name: "only unrelated TXT",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "google-site-verification=abc"))
			},
			want: map[string]finding.Status{spfPresent: finding.StatusFail},
		},
		{
			name: "multiple SPF records is a permerror",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf1 -all"))
				f.Add(dnsxtest.TXT("example.com", "v=spf1 ~all"))
			},
			want: map[string]finding.Status{spfPresent: finding.StatusFail},
		},
		{
			name: "hard fail only",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf1 -all"))
			},
			want: map[string]finding.Status{spfPresent: finding.StatusPass, spfPolicy: finding.StatusPass, spfLookups: finding.StatusPass},
		},
		{
			name: "policy comes from the top record, not from includes",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf1 include:_spf.example.net -all"))
				f.Add(dnsxtest.TXT("_spf.example.net", "v=spf1 ip4:192.0.2.0/24 ~all"))
			},
			want: map[string]finding.Status{spfPolicy: finding.StatusPass, spfLookups: finding.StatusPass},
		},
		{
			name: "soft fail is a warning",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf1 ip4:192.0.2.1 ~all"))
			},
			want: map[string]finding.Status{spfPolicy: finding.StatusWarn},
		},
		{
			name: "neutral all is not a policy",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf1 ip4:192.0.2.1 ?all"))
			},
			want: map[string]finding.Status{spfPolicy: finding.StatusFail},
		},
		{
			name: "plus all allows everyone",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf1 +all"))
			},
			want: map[string]finding.Status{spfPolicy: finding.StatusFail},
		},
		{
			name: "bare all means plus all",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf1 all"))
			},
			want: map[string]finding.Status{spfPolicy: finding.StatusFail},
		},
		{
			name: "no all mechanism",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf1 ip4:192.0.2.1"))
			},
			want: map[string]finding.Status{spfPolicy: finding.StatusFail},
		},
		{
			name: "redirect supplies the policy",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf1 redirect=_spf.example.net"))
				f.Add(dnsxtest.TXT("_spf.example.net", "v=spf1 -all"))
			},
			want: map[string]finding.Status{spfPolicy: finding.StatusPass, spfLookups: finding.StatusPass},
		},
		{
			name: "redirect is ignored when all is present",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf1 ~all redirect=_spf.example.net"))
				f.Add(dnsxtest.TXT("_spf.example.net", "v=spf1 -all"))
			},
			want: map[string]finding.Status{spfPolicy: finding.StatusWarn},
		},
		{
			name: "multi-string TXT is concatenated without spaces",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf1 ip4:192.0.2.1 -a", "ll"))
			},
			want: map[string]finding.Status{spfPolicy: finding.StatusPass},
		},
		{
			name: "version and mechanisms are case-insensitive",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "V=SPF1 IP4:192.0.2.1 -ALL"))
			},
			want: map[string]finding.Status{spfPresent: finding.StatusPass, spfPolicy: finding.StatusPass},
		},
		{
			name: "version must be followed by a space",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf10 -all"))
			},
			want: map[string]finding.Status{spfPresent: finding.StatusFail},
		},
		{
			name: "ten lookups is within the limit",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", spfWithIncludes(10)))
				addLeafSPF(f, 10)
			},
			want: map[string]finding.Status{spfLookups: finding.StatusPass},
		},
		{
			name: "eleven lookups exceeds the limit",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", spfWithIncludes(11)))
				addLeafSPF(f, 11)
			},
			want: map[string]finding.Status{spfLookups: finding.StatusFail},
		},
		{
			name: "nested includes count toward the same limit",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf1 include:a.example.net include:b.example.net -all"))
				f.Add(dnsxtest.TXT("a.example.net", "v=spf1 "+strings.Repeat("a ", 6)+"-all"))
				f.Add(dnsxtest.TXT("b.example.net", "v=spf1 "+strings.Repeat("mx ", 4)+"-all"))
			},
			// 2 includes + 6 a + 4 mx = 12
			want: map[string]finding.Status{spfLookups: finding.StatusFail},
		},
		{
			name: "include loop is a permerror, not an infinite loop",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf1 include:loop.example.net -all"))
				f.Add(dnsxtest.TXT("loop.example.net", "v=spf1 include:loop.example.net -all"))
			},
			want: map[string]finding.Status{spfLookups: finding.StatusFail},
		},
		{
			name: "include of a domain without SPF is a permerror",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf1 include:nospf.example.net -all"))
			},
			want: map[string]finding.Status{spfLookups: finding.StatusFail, spfPolicy: finding.StatusPass},
		},
		{
			name: "ptr is deprecated",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf1 ptr -all"))
			},
			want: map[string]finding.Status{spfLookups: finding.StatusWarn},
		},
		{
			name: "resolver failure on the domain",
			setup: func(f *dnsxtest.Fake) {
				f.SetError("example.com", dns.TypeTXT, errors.New("timeout"))
			},
			want: map[string]finding.Status{spfPresent: finding.StatusUnknown, spfPolicy: finding.StatusUnknown, spfLookups: finding.StatusUnknown},
		},
		{
			name: "SERVFAIL on the domain",
			setup: func(f *dnsxtest.Fake) {
				f.SetRcode("example.com", dns.TypeTXT, dns.RcodeServerFailure)
			},
			want: map[string]finding.Status{spfPresent: finding.StatusUnknown},
		},
		{
			name: "resolver failure inside an include",
			setup: func(f *dnsxtest.Fake) {
				f.Add(dnsxtest.TXT("example.com", "v=spf1 include:flaky.example.net -all"))
				f.SetError("flaky.example.net", dns.TypeTXT, errors.New("timeout"))
			},
			want: map[string]finding.Status{spfPresent: finding.StatusPass, spfPolicy: finding.StatusPass, spfLookups: finding.StatusUnknown},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := dnsxtest.New()
			withMail(f, "example.com")
			tt.setup(f)
			got := run(t, checks.SPF{}, f, "example.com")
			wantStatuses(t, got, tt.want)
		})
	}
}

func TestSPFSeverities(t *testing.T) {
	f := dnsxtest.New()
	f.Add(dnsxtest.TXT("example.com", "v=spf1 +all"))
	got := run(t, checks.SPF{}, f, "example.com")
	p := get(t, got, spfPolicy)
	if p.Severity != finding.SeverityCritical || p.Fixer != finding.FixerOrganization {
		t.Errorf("+all must be critical and fixable by the organisation, got %+v", p)
	}
	if len(p.Evidence) != 1 || p.Evidence[0] != "v=spf1 +all" {
		t.Errorf("evidence must carry the raw record, got %v", p.Evidence)
	}
}

func TestSPFStopsQueryingAtTheLimit(t *testing.T) {
	f := dnsxtest.New()
	f.Add(dnsxtest.TXT("example.com", spfWithIncludes(40)))
	addLeafSPF(f, 40)
	_ = run(t, checks.SPF{}, f, "example.com")
	// 1 TXT query for the domain + at most 10 includes (+1 that tips over the limit).
	var txt int
	for _, q := range f.Queries() {
		if strings.HasSuffix(q, "/TXT") {
			txt++
		}
	}
	if txt > 12 {
		t.Fatalf("SPF evaluation made %d TXT queries; it must stop shortly after exceeding 10 lookups", txt)
	}
}

func spfWithIncludes(n int) string {
	var b strings.Builder
	b.WriteString("v=spf1")
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&b, " include:i%d.example.net", i)
	}
	b.WriteString(" -all")
	return b.String()
}

func addLeafSPF(f *dnsxtest.Fake, n int) {
	for i := 1; i <= n; i++ {
		f.Add(dnsxtest.TXT(fmt.Sprintf("i%d.example.net", i), "v=spf1 ip4:192.0.2.1 -all"))
	}
}

// RFC 7208 §4.7: a record with no "all" and no redirect ends in an implicit ?all (neutral);
// §8.5: softfail is a weak statement, not "marking". The details must say what the RFC says.
func TestSPFPolicyDetailFollowsRFC7208(t *testing.T) {
	cases := []struct{ rec, want string }{
		{"v=spf1 mx", "neutral"},
		{"v=spf1 mx ~all", "§8.5"},
		{"v=spf1 mx ?all", "§8.2"},
	}
	for _, c := range cases {
		f := dnsxtest.New()
		withMail(f, "example.com")
		f.Add(dnsxtest.TXT("example.com", c.rec))
		p := get(t, run(t, checks.SPF{}, f, "example.com"), spfPolicy)
		if !strings.Contains(p.Detail, c.want) {
			t.Errorf("%q: detail must mention %q, got %q", c.rec, c.want, p.Detail)
		}
	}
}

// J1 (vault T04, RFC 7208 §4.6 and §6): a syntax error anywhere in the record is a
// permerror, so the record is reported as broken and names the offending term.
func TestSPFSyntaxErrorsArePermerrors(t *testing.T) {
	cases := []struct {
		rec, want string // want: "" = valid; otherwise a fragment of the detail
	}{
		{"v=spf1 ip4:192.0.2.1 foo -all", "foo"},
		{"v=spf1 redirect=a.example redirect=b.example", "redirect"},
		{"v=spf1 exp=a.example exp=b.example -all", "exp"},
		{"v=spf1 include -all", "include"},
		{"v=spf1 ip4:300.1.1.1 -all", "ip4:300.1.1.1"},
		{"v=spf1 ip4:192.0.2.0/33 -all", "ip4:192.0.2.0/33"},
		{"v=spf1 ip6:192.0.2.1 -all", "ip6:192.0.2.1"},
		{"v=spf1 all:example.com", "all:example.com"},
		{"v=spf1 -", "-"},
		{"v=spf1 foo=bar ip4:192.0.2.1 -all", ""}, // unknown modifiers are ignored (§6)
		{"v=spf1 IP4:192.0.2.1 ip6:2001:db8::/32 ~ALL", ""},
		{"v=spf1 a/24 a:mail.example.com//64 -all", ""},
	}
	for _, c := range cases {
		f := dnsxtest.New()
		withMail(f, "example.com")
		f.Add(dnsxtest.TXT("example.com", c.rec))
		f.Add(dnsxtest.A("example.com", "192.0.2.1"))
		f.Add(dnsxtest.A("mail.example.com", "192.0.2.2"))
		p := get(t, run(t, checks.SPF{}, f, "example.com"), spfPresent)
		switch {
		case c.want == "" && p.Status != finding.StatusPass:
			t.Errorf("%q: valid record, got %s (%s)", c.rec, p.Status, p.Detail)
		case c.want != "" && (p.Status != finding.StatusFail || p.Severity != finding.SeverityHigh):
			t.Errorf("%q: want high fail, got %s/%s (%s)", c.rec, p.Status, p.Severity, p.Detail)
		case c.want != "" && (!strings.Contains(p.Detail, c.want) || !strings.Contains(p.Detail, "§4.6")):
			t.Errorf("%q: detail must name %q and §4.6, got %q", c.rec, c.want, p.Detail)
		}
	}
}

func TestSPFSyntaxErrorInIncludeTarget(t *testing.T) {
	f := dnsxtest.New()
	withMail(f, "example.com")
	f.Add(dnsxtest.TXT("example.com", "v=spf1 include:_spf.example.net -all"))
	f.Add(dnsxtest.TXT("_spf.example.net", "v=spf1 ip4:192.0.2.0/24 bogus ~all"))
	l := get(t, run(t, checks.SPF{}, f, "example.com"), spfLookups)
	if l.Status != finding.StatusFail || !strings.Contains(l.Detail, "_spf.example.net") || !strings.Contains(l.Detail, "bogus") {
		t.Errorf("want fail naming the target and the term, got %s %q", l.Status, l.Detail)
	}
}

// J2 (RFC 7208 §4.6.4): more than two void lookups (no answer or NXDOMAIN) is a
// permerror for receivers that apply the SHOULD, and an mx mechanism must not need
// more than 10 address lookups.
func TestSPFVoidLookupsAndMXLimit(t *testing.T) {
	cases := []struct {
		name  string
		setup func(f *dnsxtest.Fake)
		want  string // "" = pass
	}{
		{"two void lookups are allowed", func(f *dnsxtest.Fake) {
			f.Add(dnsxtest.TXT("example.com", "v=spf1 a:x1.example.com mx:x2.example.com -all"))
		}, ""},
		{"three void lookups", func(f *dnsxtest.Fake) {
			f.Add(dnsxtest.TXT("example.com", "v=spf1 a:x1.example.com mx:x2.example.com a:x3.example.com -all"))
		}, "void"},
		{"void lookups count inside includes", func(f *dnsxtest.Fake) {
			f.Add(dnsxtest.TXT("example.com", "v=spf1 a:x1.example.com include:_spf.example.net -all"))
			f.Add(dnsxtest.TXT("_spf.example.net", "v=spf1 a:x2.example.com a:x3.example.com ~all"))
		}, "void"},
		{"a with addresses is not void", func(f *dnsxtest.Fake) {
			f.Add(dnsxtest.TXT("example.com", "v=spf1 a:x1.example.com a:x2.example.com a -all"))
			f.Add(dnsxtest.AAAA("x1.example.com", "2001:db8::1"))
			f.Add(dnsxtest.A("x2.example.com", "192.0.2.2"))
		}, ""},
		{"mx with 11 hosts", func(f *dnsxtest.Fake) {
			f.Add(dnsxtest.TXT("example.com", "v=spf1 mx:big.example.com -all"))
			for i := 1; i <= 11; i++ {
				f.Add(dnsxtest.MX("big.example.com", uint16(i), fmt.Sprintf("mx%d.example.com", i)))
			}
		}, "11"},
		{"mx with 10 hosts", func(f *dnsxtest.Fake) {
			f.Add(dnsxtest.TXT("example.com", "v=spf1 mx:big.example.com -all"))
			for i := 1; i <= 10; i++ {
				f.Add(dnsxtest.MX("big.example.com", uint16(i), fmt.Sprintf("mx%d.example.com", i)))
			}
		}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := dnsxtest.New()
			withMail(f, "example.com")
			f.Add(dnsxtest.A("example.com", "192.0.2.1"))
			c.setup(f)
			l := get(t, run(t, checks.SPF{}, f, "example.com"), spfLookups)
			if c.want == "" {
				if l.Status != finding.StatusPass {
					t.Errorf("want pass, got %s %q", l.Status, l.Detail)
				}
				return
			}
			if l.Status != finding.StatusFail || !strings.Contains(l.Detail, c.want) || !strings.Contains(l.Detail, "§4.6.4") {
				t.Errorf("want fail with %q and §4.6.4, got %s %q", c.want, l.Status, l.Detail)
			}
		})
	}
}
