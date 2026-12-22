package checks

import (
	"context"
	"strings"

	"codeberg.org/miekg/dns"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog/message"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/dnsx"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/engine"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/finding"
)

// Finding IDs produced by the SPF check.
const (
	idSPFPresent = "email.spf.present"
	idSPFPolicy  = "email.spf.policy"
	idSPFLookups = "email.spf.lookups"
	idSPFNullMX  = "email.spf.nullmx"
)

// spfLookupLimit is the maximum number of DNS-querying terms per evaluation
// (RFC 7208 §4.6.4).
const spfLookupLimit = 10

// spfVoidLimit is the number of void lookups (NODATA or NXDOMAIN) that RFC 7208
// §4.6.4 recommends to allow; spfMXHostLimit bounds the hosts of one mx mechanism.
const (
	spfVoidLimit   = 2
	spfMXHostLimit = 10
)

// SPF checks the Sender Policy Framework record (RFC 7208): that exactly one
// exists, that it ends in a restrictive default policy, and that evaluating it
// stays within the 10-lookup limit.
type SPF struct{}

// ID implements engine.Check.
func (SPF) ID() string { return "email.spf" }

// Area implements engine.Check.
func (SPF) Area() finding.Area { return finding.AreaEmail }

// Tier implements engine.Check.
func (SPF) Tier() finding.Tier { return finding.TierPassive }

// Run implements engine.Check.
func (SPF) Run(ctx context.Context, t engine.Target, d engine.Deps) []finding.Finding {
	s := &spfEval{ctx: ctx, r: d.DNS, cache: map[string]txtResult{}}

	recs, err := s.txt(t.Domain)
	if err != nil {
		return spfUnknown(err)
	}
	var spfs []string
	for _, r := range recs {
		if isSPF(r) {
			spfs = append(spfs, r)
		}
	}

	switch len(spfs) {
	case 0:
		return []finding.Finding{missingSPF(detectMail(ctx, d.DNS, t.Domain))}
	case 1:
	default:
		return []finding.Finding{spfFail(idSPFPresent, finding.SeverityHigh, spfs, message.SPFMultiple.With())}
	}

	rec := spfs[0]
	if _, why, ok := spfSyntaxError(rec); !ok {
		return []finding.Finding{spfFail(idSPFPresent, finding.SeverityHigh, []string{rec}, why)}
	}
	out := []finding.Finding{
		{ID: idSPFPresent, Area: finding.AreaEmail, Tier: finding.TierPassive,
			Status: finding.StatusPass, Severity: finding.SeverityHigh, Fixer: finding.FixerOrganization,
			Evidence: []string{rec}},
		s.policyFinding(t.Domain, rec),
		s.lookupsFinding(t.Domain, rec),
	}
	if f, ok := spfIP4Finding(ctx, d.DNS, t.Domain, rec); ok {
		out = append(out, f)
	}
	if spfAuthorizesSenders(rec) {
		if m := detectMail(ctx, d.DNS, t.Domain); m.nullMX {
			f := finding.Finding{ID: idSPFNullMX, Area: finding.AreaEmail, Tier: finding.TierPassive,
				Status: finding.StatusWarn, Severity: finding.SeverityLow, Fixer: finding.FixerOrganization,
				Evidence: []string{rec}}
			f.Explain(message.SPFNullMXConflict.With())
			out = append(out, f)
		}
	}
	return out
}

// spfAuthorizesSenders reports whether a syntactically valid SPF record
// authorises at least one sender (any positive mechanism, non-restrictive all,
// or redirect modifier). Used to flag a null MX published on a sending domain.
func spfAuthorizesSenders(rec string) bool {
	for _, t := range parseSPF(rec) {
		if t.modifier {
			if t.name == "redirect" {
				return true
			}
			continue
		}
		if t.qual == "+"[0] || t.qual == "?"[0] {
			return true
		}
	}
	return false
}

// missingSPF judges the absence of an SPF record. A domain that receives mail
// fails with high severity. A domain that is known not to receive mail gets a
// recommendation: it can still be spoofed, but we cannot tell whether it also
// sends mail, so the verdict is softer.
func missingSPF(m mailProfile) finding.Finding {
	if m.noMail() {
		f := finding.Finding{ID: idSPFPresent, Area: finding.AreaEmail, Tier: finding.TierPassive,
			Status: finding.StatusWarn, Severity: finding.SeverityMedium, Fixer: finding.FixerOrganization}
		f.Explain(message.SPFAbsentNoMail.With())
		return f
	}
	return spfFail(idSPFPresent, finding.SeverityHigh, nil, message.SPFAbsent.With())
}

func spfUnknown(err error) []finding.Finding {
	var out []finding.Finding
	for _, id := range []string{idSPFPresent, idSPFPolicy, idSPFLookups} {
		out = append(out, finding.Unknown(id, finding.AreaEmail, finding.TierPassive, message.FromError(err)))
	}
	return out
}

func spfFail(id string, sev finding.Severity, evidence []string, why message.Msg) finding.Finding {
	f := finding.Finding{ID: id, Area: finding.AreaEmail, Tier: finding.TierPassive,
		Status: finding.StatusFail, Severity: sev, Fixer: finding.FixerOrganization,
		Evidence: evidence}
	f.Explain(why)
	return f
}

// isSPF reports whether a TXT record is an SPF record: it starts with the
// version "v=spf1" (case-insensitive) followed by a space or the end.
func isSPF(rec string) bool {
	if len(rec) < 6 || !strings.EqualFold(rec[:6], "v=spf1") {
		return false
	}
	return len(rec) == 6 || rec[6] == ' '
}

type spfTerm struct {
	modifier bool
	name     string // modifier name, or mechanism name; lowercase
	qual     byte   // mechanisms only: '+', '-', '~' or '?'
	arg      string // domain-spec for include, a, mx, exists, redirect
}

// parseSPF splits a record into terms. Records reach it after spfSyntaxError,
// so every mechanism name is known.
func parseSPF(rec string) []spfTerm {
	fields := strings.Fields(rec)
	if len(fields) == 0 {
		return nil
	}
	var terms []spfTerm
	for _, f := range fields[1:] {
		if i := strings.IndexAny(f, "=:/"); i > 0 && f[i] == '=' {
			terms = append(terms, spfTerm{modifier: true, name: strings.ToLower(f[:i]), arg: f[i+1:]})
			continue
		}
		qual := byte('+')
		if strings.IndexByte("+-~?", f[0]) >= 0 {
			qual, f = f[0], f[1:]
		}
		name, arg := f, ""
		if i := strings.IndexAny(f, ":/"); i >= 0 {
			name = f[:i]
			if f[i] == ':' {
				arg = f[i+1:]
			}
		}
		terms = append(terms, spfTerm{name: strings.ToLower(name), qual: qual, arg: arg})
	}
	return terms
}

type txtResult struct {
	recs []string
	err  error
}

// spfEval evaluates one SPF record tree. TXT lookups are cached, so the policy
// and lookup-count passes never ask the same question twice.
type spfEval struct {
	ctx   context.Context
	r     dnsx.Resolver
	cache map[string]txtResult
}

func (s *spfEval) txt(name string) ([]string, error) {
	if c, ok := s.cache[name]; ok {
		return c.recs, c.err
	}
	recs, err := lookupTXT(s.ctx, s.r, name)
	s.cache[name] = txtResult{recs, err}
	return recs, err
}

type spfStatus int

const (
	spfOK spfStatus = iota
	spfNone
	spfMultiple
)

// spfRecord fetches the single SPF record published at name.
func (s *spfEval) spfRecord(name string) (string, spfStatus, error) {
	recs, err := s.txt(name)
	if err != nil {
		return "", spfNone, err
	}
	var spfs []string
	for _, r := range recs {
		if isSPF(r) {
			spfs = append(spfs, r)
		}
	}
	switch len(spfs) {
	case 0:
		return "", spfNone, nil
	case 1:
		return spfs[0], spfOK, nil
	default:
		return "", spfMultiple, nil
	}
}

// policyFinding classifies the default policy: the "all" mechanism of the top
// record, or of its redirect target when the top record has no "all".
func (s *spfEval) policyFinding(domain, rec string) finding.Finding {
	qual, found, err := s.policyAll(rec, map[string]bool{domain: true})
	if err != nil {
		return finding.Unknown(idSPFPolicy, finding.AreaEmail, finding.TierPassive, message.FromError(err))
	}
	f := finding.Finding{ID: idSPFPolicy, Area: finding.AreaEmail, Tier: finding.TierPassive,
		Severity: finding.SeverityHigh, Fixer: finding.FixerOrganization, Evidence: []string{rec}}
	if term := s.everyAddress(rec, map[string]bool{domain: true}); term != "" {
		f.Status, f.Severity = finding.StatusFail, finding.SeverityCritical
		f.Explain(message.SPFEveryAddress.With(term))
		return f
	}
	switch {
	case !found:
		f.Status, f.Severity = finding.StatusFail, finding.SeverityMedium
		f.Explain(message.SPFNoAll.With())
	case qual == '-':
		f.Status = finding.StatusPass
		f.Explain(message.SPFHardFail.With())
	case qual == '~':
		f.Status, f.Severity = finding.StatusWarn, finding.SeverityLow
		f.Explain(message.SPFSoftFail.With())
	case qual == '?':
		f.Status, f.Severity = finding.StatusFail, finding.SeverityMedium
		f.Explain(message.SPFNeutral.With())
	default:
		f.Status, f.Severity = finding.StatusFail, finding.SeverityCritical
		f.Explain(message.SPFPassAll.With())
	}
	return f
}

// policyAll returns the qualifier of the "all" mechanism that decides the
// default policy. RFC 7208 §6.1: redirect is ignored when "all" is present.
func (s *spfEval) policyAll(rec string, seen map[string]bool) (qual byte, found bool, err error) {
	redirect := ""
	for _, tm := range parseSPF(rec) {
		if !tm.modifier && tm.name == "all" {
			return tm.qual, true, nil
		}
		if tm.modifier && tm.name == "redirect" {
			redirect = normalizeName(tm.arg)
		}
	}
	if redirect == "" || strings.Contains(redirect, "%") || seen[redirect] {
		return 0, false, nil
	}
	seen[redirect] = true
	target, st, err := s.spfRecord(redirect)
	if err != nil {
		return 0, false, err
	}
	if st != spfOK {
		return 0, false, nil
	}
	return s.policyAll(target, seen)
}

// everyAddress returns the first term, evaluated before "all", that makes the
// record pass any sender: an ip4 or ip6 range of length 0, or an include (or
// redirect) of a record that does. It returns "" when there is none.
func (s *spfEval) everyAddress(rec string, seen map[string]bool) string {
	redirect := ""
	for _, tm := range parseSPF(rec) {
		switch {
		case tm.modifier:
			if tm.name == "redirect" {
				redirect = tm.arg
			}
		case tm.name == "all":
			return ""
		case tm.qual != '+':
		case (tm.name == "ip4" || tm.name == "ip6") && strings.HasSuffix(tm.arg, "/0"):
			return tm.name + ":" + tm.arg
		case tm.name == "include" && s.passesEveryone(tm.arg, seen):
			return "include:" + tm.arg
		}
	}
	if redirect != "" && s.passesEveryone(redirect, seen) {
		return "redirect=" + redirect
	}
	return ""
}

// passesEveryone reports whether the record at name passes any sender. Lookup
// errors, macros, loops and targets without one SPF record are left to the
// lookups finding.
func (s *spfEval) passesEveryone(name string, seen map[string]bool) bool {
	name = normalizeName(name)
	if name == "" || strings.Contains(name, "%") || seen[name] || len(seen) > spfLookupLimit {
		return false
	}
	seen[name] = true
	rec, st, err := s.spfRecord(name)
	if err != nil || st != spfOK {
		return false
	}
	if s.everyAddress(rec, seen) != "" {
		return true
	}
	qual, found, err := s.policyAll(rec, map[string]bool{name: true})
	return err == nil && found && qual == '+'
}

func normalizeName(n string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
}

// lookupsFinding walks include/redirect targets counting DNS-querying terms
// (RFC 7208 §4.6.4) and stops querying as soon as the limit is exceeded.
func (s *spfEval) lookupsFinding(domain, rec string) finding.Finding {
	w := &spfWalk{s: s}
	w.walk(domain, rec, map[string]bool{domain: true})

	f := finding.Finding{ID: idSPFLookups, Area: finding.AreaEmail, Tier: finding.TierPassive,
		Severity: finding.SeverityMedium, Fixer: finding.FixerOrganization, Evidence: []string{rec}}
	switch {
	case w.err != nil:
		return finding.Unknown(idSPFLookups, finding.AreaEmail, finding.TierPassive, message.FromError(w.err))
	case w.exceeded:
		f.Status = finding.StatusFail
		f.Explain(message.SPFTooManyLookups.With(spfLookupLimit))
	case !w.permerr.IsZero():
		f.Status = finding.StatusFail
		f.Explain(w.permerr)
	case w.voids > spfVoidLimit:
		f.Status = finding.StatusFail
		f.Explain(message.SPFVoidLookups.With(w.voids, spfVoidLimit))
	case w.hasPtr:
		f.Status, f.Severity = finding.StatusWarn, finding.SeverityLow
		f.Explain(message.SPFPtr.With())
	default:
		f.Status = finding.StatusPass
		f.Explain(message.SPFLookupCount.With(w.lookups, spfLookupLimit))
	}
	return f
}

type spfWalk struct {
	s        *spfEval
	lookups  int
	voids    int // DNS-querying terms whose lookups returned nothing (§4.6.4)
	exceeded bool
	hasPtr   bool
	permerr  message.Msg
	err      error
}

func (w *spfWalk) count() bool {
	w.lookups++
	if w.lookups > spfLookupLimit {
		w.exceeded = true
		return false
	}
	return true
}

// walk reports whether evaluation may continue. domain is the name whose
// record rec is: the default target of "a" and "mx".
func (w *spfWalk) walk(domain, rec string, path map[string]bool) bool {
	hasAll, redirect := false, ""
	for _, tm := range parseSPF(rec) {
		if tm.modifier {
			if tm.name == "redirect" {
				redirect = tm.arg
			}
			continue
		}
		switch tm.name {
		case "all":
			hasAll = true
		case "a", "mx":
			if !w.count() || !w.resolve(tm, domain) {
				return false
			}
		case "exists":
			if !w.count() {
				return false
			}
		case "ptr":
			w.hasPtr = true
			if !w.count() {
				return false
			}
		case "include":
			if !w.follow(tm.arg, path) {
				return false
			}
		}
	}
	if !hasAll && redirect != "" {
		return w.follow(redirect, path)
	}
	return true
}

// follow counts one lookup and descends into an include or redirect target.
func (w *spfWalk) follow(target string, path map[string]bool) bool {
	if !w.count() {
		return false
	}
	target = normalizeName(target)
	if target == "" || strings.Contains(target, "%") {
		return true // macros cannot be expanded without a sender; count only
	}
	if path[target] {
		w.permerr = message.SPFLoop.With(target)
		return false
	}
	rec, st, err := w.s.spfRecord(target)
	switch {
	case err != nil:
		w.err = err
		return false
	case st == spfNone:
		w.permerr = message.SPFTargetAbsent.With(target)
		return false
	case st == spfMultiple:
		w.permerr = message.SPFTargetMultiple.With(target)
		return false
	}
	if term, _, ok := spfSyntaxError(rec); !ok {
		w.permerr = message.SPFTargetSyntax.With(target, term)
		return false
	}
	path[target] = true
	ok := w.walk(target, rec, path)
	delete(path, target)
	return ok
}

// resolve runs the lookup of an "a" or "mx" term to count void lookups and,
// for mx, the number of mail hosts (RFC 7208 §4.6.4). Targets with macros are
// skipped: they can only be expanded with a sender. Errors are not voids.
func (w *spfWalk) resolve(tm spfTerm, domain string) bool {
	target := domain
	if arg := strings.TrimSuffix(tm.arg, spfDualCIDR.FindString(tm.arg)); arg != "" {
		target = normalizeName(arg)
	}
	if target == "" || strings.Contains(target, "%") {
		return true
	}
	if tm.name == "a" {
		if addrVoid(w.s.ctx, w.s.r, target) {
			w.voids++
		}
		return true
	}
	hosts, nullMX, err := lookupMX(w.s.ctx, w.s.r, target)
	switch {
	case err != nil:
	case len(hosts) > spfMXHostLimit:
		w.permerr = message.SPFTooManyMX.With(target, len(hosts))
		return false
	case len(hosts) == 0 && !nullMX:
		w.voids++
	}
	return true
}

// addrVoid reports whether both the A and the AAAA lookups of name answer
// with no records (NODATA or NXDOMAIN). Any error or other response code is
// not counted as void.
func addrVoid(ctx context.Context, r dnsx.Resolver, name string) bool {
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		resp, err := r.Query(ctx, name, qt)
		if err != nil || (resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError) {
			return false
		}
		for _, rr := range resp.Answer {
			switch rr.(type) {
			case *dns.A, *dns.AAAA:
				return false
			}
		}
	}
	return true
}
