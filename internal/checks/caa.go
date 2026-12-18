package checks

import (
	"context"
	"fmt"
	"strings"

	"codeberg.org/miekg/dns"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog/message"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/engine"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/finding"
)

// Finding IDs produced by the CAA check.
const (
	idCAAPresent = "dns.caa.present"
	idCAAIssue   = "dns.caa.issue"
	idCAAIodef   = "dns.caa.iodef"
)

// CAA checks Certification Authority Authorization records (RFC 8659), which
// tell public CAs whether they may issue certificates for the domain.
//
// As RFC 8659 section 3 requires of a CA, the lookup climbs the tree from the
// domain up to, but not including, the root and stops at the first name that has
// a CAA RRset, which may be a public suffix such as the TLD.
type CAA struct{}

// ID implements engine.Check.
func (CAA) ID() string { return "dns.caa" }

// Area implements engine.Check.
func (CAA) Area() finding.Area { return finding.AreaDNS }

// Tier implements engine.Check.
func (CAA) Tier() finding.Tier { return finding.TierPassive }

// Run implements engine.Check.
func (CAA) Run(ctx context.Context, t engine.Target, d engine.Deps) []finding.Finding {
	unknown := func(err error) []finding.Finding {
		var out []finding.Finding
		for _, id := range []string{idCAAPresent, idCAAIssue, idCAAIodef} {
			out = append(out, finding.Unknown(id, finding.AreaDNS, finding.TierPassive, message.FromError(err)))
		}
		return out
	}

	var records []*dns.CAA
	foundAt := ""
	for _, name := range climb(t.Domain) {
		resp, err := d.DNS.Query(ctx, name, dns.TypeCAA)
		if err != nil {
			return unknown(err)
		}
		if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
			return unknown(message.ResolverRcode.Err(resp.Rcode, name, "CAA"))
		}
		for _, rr := range resp.Answer {
			if c, ok := rr.(*dns.CAA); ok {
				records = append(records, c)
			}
		}
		if len(records) > 0 {
			foundAt = name
			break
		}
	}

	if len(records) == 0 {
		absent := caaFinding(idCAAPresent, finding.StatusWarn, nil)
		absent.Explain(message.CAAAbsent.With())
		return []finding.Finding{absent}
	}

	present := caaFinding(idCAAPresent, finding.StatusPass, nil)
	if foundAt != t.Domain {
		present.Explain(message.CAAInherited.With(foundAt, t.Domain))
	}
	return []finding.Finding{present, caaIssueFinding(records), caaIodefFinding(records)}
}

// climb lists the names to query: the domain and all its ancestors below the root.
func climb(domain string) []string {
	var names []string
	for cur := strings.TrimSuffix(domain, "."); cur != ""; {
		names = append(names, cur)
		_, rest, ok := strings.Cut(cur, ".")
		if !ok {
			break
		}
		cur = rest
	}
	return names
}

func caaFinding(id string, status finding.Status, evidence []string) finding.Finding {
	return finding.Finding{ID: id, Area: finding.AreaDNS, Tier: finding.TierPassive,
		Status: status, Severity: finding.SeverityLow, Fixer: finding.FixerOrganization, Evidence: evidence}
}

func present(c *dns.CAA) string { return fmt.Sprintf("%d %s %q", c.Flag, c.Tag, c.Value) }

// caaIssueFinding applies RFC 8659 sections 4.1, 4.2 and 4.3: a critical unknown
// tag blocks all issuance, malformed issue/issuewild values authorise nobody,
// and issuewild replaces issue only for wildcard names.
func caaIssueFinding(records []*dns.CAA) finding.Finding {
	var restricting, all, criticalUnknown, malformed []string
	var issue, wild int
	var issueAllows, wildAllows bool
	for _, c := range records {
		all = append(all, present(c))
		tag := strings.ToLower(c.Tag)
		if (c.Flag&0x80) != 0 && tag != "issue" && tag != "issuewild" && tag != "iodef" {
			criticalUnknown = append(criticalUnknown, present(c))
			continue
		}
		switch tag {
		case "issue":
			issue++
			restricting = append(restricting, present(c))
			named, ok := parseCAAIssueValue(c.Value)
			if !ok {
				malformed = append(malformed, present(c))
			}
			issueAllows = issueAllows || named
		case "issuewild":
			wild++
			restricting = append(restricting, present(c))
			named, ok := parseCAAIssueValue(c.Value)
			if !ok {
				malformed = append(malformed, present(c))
			}
			wildAllows = wildAllows || named
		}
	}

	result := func(status finding.Status, sev finding.Severity, evidence []string, why message.Msg) finding.Finding {
		f := caaFinding(idCAAIssue, status, evidence)
		if sev != "" {
			f.Severity = sev
		}
		f.Explain(why)
		return f
	}
	switch {
	case len(criticalUnknown) > 0:
		return result(finding.StatusFail, finding.SeverityMedium, all,
			message.CAACriticalUnknown.With(strings.Join(criticalUnknown, ", ")))
	case len(malformed) > 0:
		return result(finding.StatusFail, finding.SeverityMedium, restricting,
			message.CAAMalformedIssue.With(strings.Join(malformed, ", ")))
	case issue == 0 && wild == 0:
		return result(finding.StatusWarn, "", all, message.CAANoIssueProperty.With())
	case issue == 0:
		return result(finding.StatusWarn, "", all, message.CAAOnlyIssuewild.With())
	case issueAllows:
		return result(finding.StatusPass, "", restricting, message.Msg{})
	case wildAllows:
		return result(finding.StatusPass, "", restricting, message.CAAOnlyWildcard.With())
	default:
		return result(finding.StatusInfo, "", restricting, message.CAANobody.With())
	}
}

// parseCAAIssueValue validates the ABNF of RFC 8659 §4.2:
// issue-value = *WSP [issuer-domain-name *WSP [";" *WSP [parameters *WSP]]] *WSP
// When invalid, named is false (treated as empty issuer-domain-name).
func parseCAAIssueValue(v string) (named, ok bool) {
	v = strings.Trim(v, " \t")
	if v == "" {
		return false, true
	}
	domPart, paramPart, hasSemi := strings.Cut(v, ";")
	domPart = strings.Trim(domPart, " \t")
	if domPart != "" {
		if !isValidCAADomain(domPart) {
			return false, false
		}
		named = true
	}
	if !hasSemi {
		return named, true
	}
	paramPart = strings.Trim(paramPart, " \t")
	if paramPart == "" {
		return named, true
	}
	for _, seg := range strings.Split(paramPart, ";") {
		seg = strings.Trim(seg, " \t")
		if seg == "" {
			return false, false
		}
		k, val, hasEq := strings.Cut(seg, "=")
		if !hasEq || !isCAAAlphaNum(k) || !isCAAParamVal(val) {
			return false, false
		}
	}
	return named, true
}

func isValidCAADomain(d string) bool {
	labels := strings.Split(d, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			alnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if i == 0 || i == len(lbl)-1 {
				if !alnum {
					return false
				}
			} else if !alnum && c != '-' {
				return false
			}
		}
	}
	return true
}

func isCAAAlphaNum(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

func isCAAParamVal(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x21 || c > 0x7E || c == ';' {
			return false
		}
	}
	return true
}

func caaIodefFinding(records []*dns.CAA) finding.Finding {
	var iodef []string
	for _, c := range records {
		if strings.EqualFold(c.Tag, "iodef") {
			iodef = append(iodef, present(c))
		}
	}
	if len(iodef) == 0 {
		f := caaFinding(idCAAIodef, finding.StatusInfo, nil)
		f.Explain(message.CAANoIodef.With())
		return f
	}
	return caaFinding(idCAAIodef, finding.StatusPass, iodef)
}
