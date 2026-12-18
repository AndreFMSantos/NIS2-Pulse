package checks

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"syscall"

	"github.com/AndreFMSantos/NIS2-Pulse/internal/catalog/message"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/engine"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/finding"
	"github.com/AndreFMSantos/NIS2-Pulse/internal/safenet"
)

const idHTTPRedirect = "transport.http.redirect"

// HTTPRedirect checks whether plain HTTP on port 80 redirects to HTTPS and
// confirms that HSTS is not sent over unencrypted HTTP (RFC 6797 §7.2).
//
// It is ACTIVE and makes a single GET request to http://<domain>/ through the
// safe HTTP client (no redirects followed, body never read).
type HTTPRedirect struct{}

// ID implements engine.Check.
func (HTTPRedirect) ID() string { return idHTTPRedirect }

// Area implements engine.Check.
func (HTTPRedirect) Area() finding.Area { return finding.AreaTransport }

// Tier implements engine.Check.
func (HTTPRedirect) Tier() finding.Tier { return finding.TierActive }

// Run implements engine.Check.
func (HTTPRedirect) Run(ctx context.Context, t engine.Target, d engine.Deps) []finding.Finding {
	if d.HTTP == nil {
		return []finding.Finding{finding.Unknown(idHTTPRedirect, finding.AreaTransport, finding.TierActive, message.NoHTTPClient.With())}
	}
	url := "http://" + t.Domain + "/"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return []finding.Finding{finding.Unknown(idHTTPRedirect, finding.AreaTransport, finding.TierActive, message.FromError(err))}
	}
	req.Header.Set("User-Agent", "nis2-pulse")

	resp, err := d.HTTP.Do(req)
	if err != nil {
		return []finding.Finding{httpRedirectError(err, t.Domain)}
	}
	_ = resp.Body.Close()

	f := finding.Finding{
		ID: idHTTPRedirect, Area: finding.AreaTransport, Tier: finding.TierActive,
		Severity: finding.SeverityLow, Fixer: finding.FixerOrganization,
		Evidence: []string{fmt.Sprintf("GET %s -> HTTP %d", url, resp.StatusCode)},
	}
	if hsts := resp.Header.Get("Strict-Transport-Security"); hsts != "" {
		f.Status = finding.StatusFail
		f.Evidence = append(f.Evidence, "Strict-Transport-Security: "+hsts)
		f.Explain(message.HTTPHSTSOverHTTP.With())
		return []finding.Finding{f}
	}
	loc := resp.Header.Get("Location")
	if isRedirectCode(resp.StatusCode) && hasHTTPSPrefix(loc) {
		f.Status = finding.StatusPass
		f.Evidence = []string{fmt.Sprintf("GET %s -> HTTP %d -> %s", url, resp.StatusCode, loc)}
		return []finding.Finding{f}
	}
	f.Status = finding.StatusWarn
	f.Explain(message.HTTPNoHTTPSRedirect.With(resp.StatusCode))
	return []finding.Finding{f}
}

func isRedirectCode(code int) bool {
	return code == http.StatusMovedPermanently || code == http.StatusFound ||
		code == http.StatusTemporaryRedirect || code == http.StatusPermanentRedirect
}

func hasHTTPSPrefix(loc string) bool {
	return len(loc) >= len("https://") && strings.EqualFold(loc[:len("https://")], "https://")
}

func httpRedirectError(err error, domain string) finding.Finding {
	addr := domain + ":80"
	var dnsErr *net.DNSError
	switch {
	case errors.Is(err, safenet.ErrNonPublicAddress):
		return finding.Unknown(idHTTPRedirect, finding.AreaTransport, finding.TierActive, message.ConnNonPublic.With(addr))
	case errors.Is(err, syscall.ECONNREFUSED) || (errors.As(err, &dnsErr) && dnsErr.IsNotFound):
		f := finding.Finding{ID: idHTTPRedirect, Area: finding.AreaTransport, Tier: finding.TierActive, Status: finding.StatusInfo}
		f.Explain(message.HTTPPort80Closed.With(domain))
		return f
	case isTimeout(err):
		return finding.Unknown(idHTTPRedirect, finding.AreaTransport, finding.TierActive, message.ConnTimedOut.With(addr))
	default:
		return finding.Unknown(idHTTPRedirect, finding.AreaTransport, finding.TierActive, message.ConnFailed.With(addr, err))
	}
}
