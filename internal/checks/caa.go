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

// caaIssueFinding applies RFC 8659 sections 4.2 and 4.3: issuewild is ignored
// for plain names and, when present, replaces issue for wildcard names.
func caaIssueFinding(records []*dns.CAA) finding.Finding {
	var restricting, all []string
	var issue, wild int
	var issueAllows, wildAllows bool
	for _, c := range records {
		all = append(all, present(c))
		// The value is "[domain] [; parameters]"; an empty domain authorises nobody.
		ca, _, _ := strings.Cut(c.Value, ";")
		named := strings.TrimSpace(ca) != ""
		switch strings.ToLower(c.Tag) {
		case "issue":
			issue++
			restricting = append(restricting, present(c))
			issueAllows = issueAllows || named
		case "issuewild":
			wild++
			restricting = append(restricting, present(c))
			wildAllows = wildAllows || named
		}
	}

	result := func(status finding.Status, evidence []string, why message.Msg) finding.Finding {
		f := caaFinding(idCAAIssue, status, evidence)
		f.Explain(why)
		return f
	}
	switch {
	case issue == 0 && wild == 0:
		return result(finding.StatusWarn, all, message.CAANoIssueProperty.With())
	case issue == 0:
		return result(finding.StatusWarn, all, message.CAAOnlyIssuewild.With())
	case issueAllows:
		return result(finding.StatusPass, restricting, message.Msg{})
	case wildAllows:
		return result(finding.StatusPass, restricting, message.CAAOnlyWildcard.With())
	default:
		return result(finding.StatusInfo, restricting, message.CAANobody.With())
	}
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
