package checks

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog/message"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/dnssec"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/engine"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/finding"
)

// Finding IDs produced by the DNSSEC check.
const (
	idDNSSECChain     = "dns.dnssec.chain"
	idDNSSECAlgorithm = "dns.dnssec.algorithm"
	idDNSSECExpiry    = "dns.dnssec.expiry"
)

// expiryWarning is how close to expiry the signatures of the domain's zone may
// get before the check warns. Zones normally re-sign long before this.
const expiryWarning = 48 * time.Hour

// DNSSEC validates the chain of trust from the root down to the domain's zone
// (RFC 4033-4035). It only reads public DNS data, so it is a passive check.
type DNSSEC struct {
	// Anchors are the trusted root DS records; nil means the built-in IANA anchors.
	Anchors []*dns.DS
}

// ID implements engine.Check.
func (DNSSEC) ID() string { return "dns.dnssec" }

// Area implements engine.Check.
func (DNSSEC) Area() finding.Area { return finding.AreaDNS }

// Tier implements engine.Check.
func (DNSSEC) Tier() finding.Tier { return finding.TierPassive }

// Run implements engine.Check.
func (c DNSSEC) Run(ctx context.Context, t engine.Target, d engine.Deps) []finding.Finding {
	now := time.Now
	if d.Now != nil {
		now = d.Now
	}
	v := &dnssec.Validator{Resolver: d.DNS, Anchors: c.Anchors, Now: now}
	res := v.Validate(ctx, t.Domain)

	out := []finding.Finding{chainFinding(res)}
	if res.Status != dnssec.StatusSecure {
		return out
	}

	last := res.Zones[len(res.Zones)-1]
	var algs []uint8
	for _, k := range last.Keys {
		if !slices.Contains(algs, k.Algorithm) {
			algs = append(algs, k.Algorithm)
		}
	}
	return append(out, AssessAlgorithms(algs, res.DSDigestTypes), expiryFinding(last, now()))
}

func chainFinding(res dnssec.Result) finding.Finding {
	f := finding.Finding{ID: idDNSSECChain, Area: finding.AreaDNS, Tier: finding.TierPassive}
	// Problems in the root or in a TLD are not something the domain owner can fix.
	fixer := finding.FixerOrganization
	if zoneDepth(res.Zone) <= 1 {
		fixer = finding.FixerProvider
	}

	switch res.Status {
	case dnssec.StatusSecure:
		f.Status, f.Severity, f.Fixer = finding.StatusPass, finding.SeverityHigh, finding.FixerOrganization
		f.Explain(message.DNSSECChainValid.With())
		for _, z := range res.Zones {
			f.Evidence = append(f.Evidence, z.Name+" keys: "+describeKeys(z.Keys))
		}
	case dnssec.StatusInsecure:
		if zoneDepth(res.Zone) <= 1 {
			f.Status, f.Fixer = finding.StatusInfo, finding.FixerProvider
			f.Explain(message.DNSSECUnsignedTLD.With(res.Zone, res.Why))
		} else {
			f.Status, f.Severity, f.Fixer = finding.StatusFail, finding.SeverityMedium, finding.FixerOrganization
			f.Explain(res.Why)
		}
	case dnssec.StatusBogus:
		f.Status, f.Severity, f.Fixer = finding.StatusFail, finding.SeverityCritical, fixer
		f.Explain(message.DNSSECReason.With(res.Code, res.Why))
	default:
		return finding.Unknown(idDNSSECChain, finding.AreaDNS, finding.TierPassive, message.DNSSECReason.With(res.Code, res.Why))
	}
	return f
}

// zoneDepth is the number of labels of a zone name; the root has depth 0.
func zoneDepth(zone string) int {
	z := strings.TrimSuffix(zone, ".")
	if z == "" {
		return 0
	}
	return strings.Count(z, ".") + 1
}

func describeKeys(keys []dnssec.KeyInfo) string {
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		role := "ZSK"
		if k.SEP {
			role = "KSK"
		}
		parts = append(parts, fmt.Sprintf("%d/%s/%s", k.Tag, algName(k.Algorithm), role))
	}
	return strings.Join(parts, " ")
}

func algName(a uint8) string {
	if n, ok := dns.AlgorithmToString[a]; ok {
		return n
	}
	return fmt.Sprintf("ALG%d", a)
}

// Values of the IANA "DNS Security Algorithm Numbers" and "Digest Algorithms"
// registries (recommendation columns from RFC 9904; RFC 9905 updated the SHA-1
// entries) that must not be used to sign a zone or to delegate to it.
var (
	forbiddenSigning = map[uint8]string{
		1:                    "RSAMD5",
		3:                    "DSA",
		dns.RSASHA1:          "RSASHA1",
		6:                    "DSA-NSEC3-SHA1",
		dns.RSASHA1NSEC3SHA1: "RSASHA1-NSEC3-SHA1",
		12:                   "ECC-GOST",
	}
	forbiddenDigest = map[uint8]string{dns.SHA1: "SHA-1", 3: "GOST R 34.11-94"}
)

// AssessAlgorithms judges the signing algorithms of the domain's zone and the
// digest types of the DS records that vouch for it. A value the registries say
// MUST NOT be used fails; RSASHA512, NOT RECOMMENDED for signing, warns. A
// forbidden digest published next to an accepted one only warns, since the
// accepted one still vouches for the zone.
func AssessAlgorithms(algs, digests []uint8) finding.Finding {
	f := finding.Finding{ID: idDNSSECAlgorithm, Area: finding.AreaDNS, Tier: finding.TierPassive,
		Severity: finding.SeverityMedium, Fixer: finding.FixerOrganization}
	var names []string
	var failures, warnings message.List
	for _, a := range algs {
		if name, bad := forbiddenSigning[a]; bad {
			names = append(names, name)
			failures = append(failures, message.DNSSECForbiddenSigning.With(name))
			continue
		}
		names = append(names, algName(a))
		if a == dns.RSASHA512 {
			warnings = append(warnings, message.DNSSECRSASHA512.With())
		}
	}
	accepted := slices.ContainsFunc(digests, func(h uint8) bool { _, bad := forbiddenDigest[h]; return !bad })
	for _, h := range digests {
		if name, bad := forbiddenDigest[h]; bad {
			names = append(names, "DS digest "+name)
			if accepted {
				warnings = append(warnings, message.DNSSECForbiddenDigestSpare.With(name))
			} else {
				failures = append(failures, message.DNSSECForbiddenDigest.With(name))
			}
			continue
		}
		if n, ok := dns.HashToString[h]; ok {
			names = append(names, "DS digest "+n)
		}
	}

	f.Evidence = names
	f.Explain(slices.Concat(failures, warnings).Msg())
	switch {
	case len(failures) > 0:
		f.Status = finding.StatusFail
	case len(warnings) > 0:
		f.Status = finding.StatusWarn
	default:
		f.Status = finding.StatusPass
	}
	return f
}

func expiryFinding(z dnssec.ZoneInfo, now time.Time) finding.Finding {
	f := finding.Finding{ID: idDNSSECExpiry, Area: finding.AreaDNS, Tier: finding.TierPassive,
		Severity: finding.SeverityMedium, Fixer: finding.FixerOrganization,
		Evidence: []string{z.Name + " earliest signature expiry " + z.Expires.UTC().Format(time.RFC3339)}}
	remaining := z.Expires.Sub(now)
	if remaining < expiryWarning {
		f.Status = finding.StatusWarn
		f.Explain(message.DNSSECExpiresSoon.With(remaining.Round(time.Minute)))
		return f
	}
	f.Status = finding.StatusPass
	f.Explain(message.DNSSECValidFor.With(int(remaining.Hours() / 24)))
	return f
}
