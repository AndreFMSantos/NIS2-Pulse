package checks

import (
	"context"
	"sort"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog/message"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/dnsx"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/engine"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/finding"
)

// idMXProfile is the finding produced by the MX check.
const idMXProfile = "email.mx.profile"

// mailProfile describes whether a domain receives email, as far as its MX
// records say. Receiving is not sending: a domain without MX may still send,
// so the profile only softens how a MISSING SPF or DMARC record is judged.
type mailProfile struct {
	known       bool     // the MX lookup succeeded
	hosts       []string // MX host names, lowercase, no trailing dot
	nullMX      bool     // an explicit null MX (RFC 7505): "this domain receives no mail"
	nullMXMixed bool     // a null MX "." published alongside real MX hosts (forbidden by RFC 7505 §3)
	err         error
}

// detectMail looks up the MX records of domain. A failed lookup leaves the
// profile unknown, and callers then keep their strict verdict.
func detectMail(ctx context.Context, r dnsx.Resolver, domain string) mailProfile {
	hosts, nullMX, nullMXMixed, err := lookupMXDetail(ctx, r, domain)
	return mailProfile{known: err == nil, hosts: hosts, nullMX: nullMX, nullMXMixed: nullMXMixed, err: err}
}

// noMail reports that the domain is known not to receive email: either it
// declares a null MX, or it has no MX at all.
func (m mailProfile) noMail() bool { return m.known && len(m.hosts) == 0 }

// MX describes how the domain receives email (RFC 5321 §5.1, RFC 7505).
type MX struct{}

// ID implements engine.Check.
func (MX) ID() string { return "email.mx" }

// Area implements engine.Check.
func (MX) Area() finding.Area { return finding.AreaEmail }

// Tier implements engine.Check.
func (MX) Tier() finding.Tier { return finding.TierPassive }

// Run implements engine.Check.
func (MX) Run(ctx context.Context, t engine.Target, d engine.Deps) []finding.Finding {
	m := detectMail(ctx, d.DNS, t.Domain)
	f := finding.Finding{ID: idMXProfile, Area: finding.AreaEmail, Tier: finding.TierPassive,
		Severity: finding.SeverityLow, Fixer: finding.FixerOrganization}

	switch {
	case !m.known:
		return []finding.Finding{finding.Unknown(idMXProfile, finding.AreaEmail, finding.TierPassive, message.FromError(m.err))}
	case m.nullMXMixed:
		hosts := append([]string(nil), m.hosts...)
		sort.Strings(hosts)
		f.Status, f.Severity = finding.StatusFail, finding.SeverityMedium
		f.Evidence = append([]string{"."}, hosts...)
		f.Explain(message.MXNullMixed.With())
		return []finding.Finding{f, mxResolvesFinding(ctx, d.DNS, hosts)}
	case len(m.hosts) > 0:
		hosts := append([]string(nil), m.hosts...)
		sort.Strings(hosts)
		f.Status, f.Severity, f.Evidence = finding.StatusInfo, "", hosts
		f.Explain(message.MXReceives.With())
		return []finding.Finding{f, mxResolvesFinding(ctx, d.DNS, hosts)}
	case m.nullMX:
		f.Status = finding.StatusPass
		f.Explain(message.MXNull.With())
	default:
		f.Status = finding.StatusWarn
		f.Explain(message.MXNone.With())
	}
	return []finding.Finding{f}
}
