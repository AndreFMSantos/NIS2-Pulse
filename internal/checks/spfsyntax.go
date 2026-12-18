package checks

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog/message"
)

// spfModifierName is the ABNF of RFC 7208 §4.6.1: name = ALPHA *( ALPHA / DIGIT / "-" / "_" / "." ).
var spfModifierName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]*$`)

// spfSyntaxError validates the terms of an SPF record against the grammar of
// RFC 7208 (§4.6.1, §5, §6, §12). RFC 7208 §4.6: "if there are any syntax errors
// anywhere in the record, check_host() returns immediately with the result
// "permerror"". It returns the first offending term and the explanation, or
// ok when the record is valid. Unknown modifiers are valid and ignored (§6);
// unknown mechanism names are not. Macro strings are accepted as they are:
// they can only be expanded with a sender.
func spfSyntaxError(rec string) (term string, why message.Msg, ok bool) {
	fields := strings.Fields(rec)
	seen := map[string]bool{}
	for _, f := range fields[1:] {
		if i := strings.IndexAny(f, "=:/"); i > 0 && f[i] == '=' {
			name := strings.ToLower(f[:i])
			switch {
			case !spfModifierName.MatchString(f[:i]):
				return f, message.SPFBadTerm.With(f), false
			case name == "redirect" || name == "exp":
				if seen[name] {
					return f, message.SPFDuplicateModifier.With(name), false
				}
				seen[name] = true
				if f[i+1:] == "" {
					return f, message.SPFBadTerm.With(f), false
				}
			}
			continue
		}
		mech := f
		if mech != "" && strings.IndexByte("+-~?", mech[0]) >= 0 {
			mech = mech[1:]
		}
		name, rest := mech, ""
		if i := strings.IndexAny(mech, ":/"); i >= 0 {
			name, rest = mech[:i], mech[i:]
		}
		if !validMechanism(strings.ToLower(name), rest) {
			if _, known := spfMechanisms[strings.ToLower(name)]; !known {
				return f, message.SPFUnknownMechanism.With(f), false
			}
			return f, message.SPFBadTerm.With(f), false
		}
	}
	return "", message.Msg{}, true
}

var spfMechanisms = map[string]struct{}{
	"all": {}, "include": {}, "a": {}, "mx": {}, "ptr": {}, "ip4": {}, "ip6": {}, "exists": {},
}

// spfDualCIDR matches the optional dual-cidr-length of "a" and "mx" (§5.3, §5.4).
var spfDualCIDR = regexp.MustCompile(`(/([0-9]|[12][0-9]|3[0-2]))?(//([0-9]{1,2}|1[01][0-9]|12[0-8]))?$`)

func validMechanism(name, rest string) bool {
	switch name {
	case "all":
		return rest == ""
	case "include", "exists":
		return len(rest) > 1 && rest[0] == ':'
	case "ptr":
		return rest == "" || (len(rest) > 1 && rest[0] == ':')
	case "a", "mx":
		cidr := spfDualCIDR.FindString(rest)
		domain := strings.TrimSuffix(rest, cidr)
		return domain == "" || (len(domain) > 1 && domain[0] == ':')
	case "ip4":
		return validIPNetwork(rest, true)
	case "ip6":
		return validIPNetwork(rest, false)
	}
	return false
}

// validIPNetwork checks ":" address [ "/" prefix ] for ip4 (§5.6) or ip6.
func validIPNetwork(rest string, v4 bool) bool {
	if len(rest) < 2 || rest[0] != ':' {
		return false
	}
	addr, prefix, hasPrefix := strings.Cut(rest[1:], "/")
	ip, err := netip.ParseAddr(addr)
	if err != nil || ip.Zone() != "" || ip.Is4() != v4 {
		return false
	}
	if !hasPrefix {
		return true
	}
	n, err := strconv.Atoi(prefix)
	return err == nil && prefix == strconv.Itoa(n) && n >= 0 && n <= ip.BitLen()
}
