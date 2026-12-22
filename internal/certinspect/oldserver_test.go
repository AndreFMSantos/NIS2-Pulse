package certinspect

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
)

// A server limited to suites Go no longer offers by default still has a
// certificate to judge: without them it would be reported as unreadable.
func TestInspectReadsServersWithoutForwardSecrecy(t *testing.T) {
	for name, suite := range map[string]uint16{
		"static RSA": tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		"3DES":       tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
	} {
		t.Run(name, func(t *testing.T) {
			ca := newRoot(t, "Root")
			rsaLeaf := goodLeaf()
			rsaLeaf.rsaBits = 2048
			cfg := &tls.Config{Certificates: []tls.Certificate{ca.issue(t, rsaLeaf)}, MaxVersion: tls.VersionTLS12,
				CipherSuites: []uint16{suite}}
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = l.Close() })
			go func() {
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer func() { _ = c.Close() }()
				_ = tls.Server(c, cfg).Handshake()
			}()
			res, err := Inspect(context.Background(), Options{ServerName: "example.com", Roots: pool(ca),
				Dial: func(ctx context.Context) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", l.Addr().String())
				}})
			if err != nil {
				t.Fatal(err)
			}
			if res.CipherSuite != suite {
				t.Fatalf("suite = %#x, want %#x", res.CipherSuite, suite)
			}
		})
	}
}
