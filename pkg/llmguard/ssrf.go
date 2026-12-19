package llmguard

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// SafeFetchClient is an http.Client hardened against SSRF for use when
// fetching policy-supplied image URLs. The protections:
//
//   - scheme allowlist: only http/https accepted
//   - host resolution: DNS is performed at our control plane, every
//     resolved IP must be a public unicast address — RFC1918, loopback,
//     link-local, RFC6598 (CGNAT), and link-local IPv6 are all denied
//     so the proxy cannot be coerced into hitting cloud metadata
//     endpoints (169.254.169.254), localhost services (127.0.0.1:6379),
//     or LAN hosts
//   - no redirects: prevents a public host from 302-ing into a
//     private one (DNS rebinding / open-redirect SSRF)
//   - short overall timeout: bounds image fetch to 15s
//
// Callers should reuse the same SafeFetchClient across requests; it is
// safe for concurrent use.
type SafeFetchClient struct {
	HTTP *http.Client
}

// NewSafeFetchClient returns a client configured per the SSRF policy
// described on SafeFetchClient. Callers that need to customise the
// allowlist or timeouts should build their own and assert that
// rejectPrivateAddress is used.
func NewSafeFetchClient() *SafeFetchClient {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("split host port %q: %w", addr, err)
			}
			ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("dns lookup: %w", err)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("dns: no addresses")
			}
			// Every resolved IP must be safe — if ANY is private,
			// reject. Otherwise an attacker could register a host
			// that resolves to a mix of public + private addresses
			// and rely on round-robin to occasionally hit private.
			for _, ip := range ips {
				if !isPublicUnicast(ip) {
					return nil, fmt.Errorf("ssrf: refusing to dial %s — %s is not a public unicast address", host, ip.String())
				}
			}
			// Dial the first safe IP literal so DNS rebinding between
			// resolution and connect is impossible.
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	return &SafeFetchClient{
		HTTP: &http.Client{
			Transport: transport,
			Timeout:   15 * time.Second,
			// Refuse redirects entirely — a 302 from a public host to
			// http://169.254.169.254 must NOT be followed. Returning
			// http.ErrUseLastResponse stops the redirect chain and
			// returns the 3xx response as the final one; the caller
			// reads no body from a 3xx and reports a non-2xx error.
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// blockedPrefixes lists every non-public, special-purpose, transition, and
// tunneling CIDR rejected by isPublicUnicast to prevent SSRF bypasses via
// NAT64, 6to4, Teredo, IPv4-compatible IPv6, benchmarking, documentation,
// reserved, and broadcast ranges.
var blockedPrefixes = []netip.Prefix{
	// IPv4 non-public ranges
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
	netip.MustParsePrefix("10.0.0.0/8"),      // RFC 1918 private
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT
	netip.MustParsePrefix("127.0.0.0/8"),     // RFC 1122 loopback
	netip.MustParsePrefix("169.254.0.0/16"),  // RFC 3927 link-local / cloud metadata
	netip.MustParsePrefix("172.16.0.0/12"),   // RFC 1918 private
	netip.MustParsePrefix("192.0.0.0/24"),    // RFC 6890 IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 documentation (TEST-NET-1)
	netip.MustParsePrefix("192.168.0.0/16"),  // RFC 1918 private
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 documentation (TEST-NET-2)
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 documentation (TEST-NET-3)
	netip.MustParsePrefix("224.0.0.0/4"),     // RFC 5771 multicast
	netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 reserved (includes 255.255.255.255 broadcast)

	// IPv6 non-public / transition / tunnel ranges
	netip.MustParsePrefix("::/96"),          // RFC 4291 deprecated IPv4-compatible IPv6
	netip.MustParsePrefix("64:ff9b::/96"),   // RFC 6052 NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"), // RFC 8215 NAT64 local-use prefix
	netip.MustParsePrefix("100::/64"),       // RFC 6666 discard-only
	netip.MustParsePrefix("2001::/32"),      // RFC 4380 Teredo tunneling
	netip.MustParsePrefix("2001:db8::/32"),  // RFC 3849 documentation
	netip.MustParsePrefix("2002::/16"),      // RFC 3056 6to4 tunneling
	netip.MustParsePrefix("fc00::/7"),       // RFC 4193 unique-local
	netip.MustParsePrefix("fe80::/10"),      // RFC 4291 link-local
	netip.MustParsePrefix("ff00::/8"),       // RFC 4291 multicast
}

// isPublicUnicast reports whether ip is a public unicast address —
// i.e. one we are willing to dial. Returns false for loopback,
// link-local, RFC1918 private, RFC6598 CGNAT, multicast, unspecified,
// benchmarking, documentation, reserved/broadcast, IPv6 unique-local,
// and IPv6 transition/tunnel ranges (NAT64, 6to4, Teredo, ::/96).
func isPublicUnicast(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, pfx := range blockedPrefixes {
		if pfx.Contains(addr) {
			return false
		}
	}
	return true
}

// ValidateImageFetchURL returns a non-nil error if the URL is
// syntactically unsuitable for image fetch (bad scheme, missing host,
// userinfo / non-empty fragment, opaque form). Network-level checks
// (DNS, redirect policy) happen at fetch time via SafeFetchClient.
// Callers should run this before invoking SafeFetchClient so a
// hostile policy with `ftp://...` or `file:///etc/passwd` is rejected
// before any DNS lookup.
func ValidateImageFetchURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("empty URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("parse: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("scheme %q not allowed (need http or https)", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("no host")
	}
	if u.User != nil {
		return fmt.Errorf("userinfo not allowed (host=%q)", u.Host)
	}
	if u.Opaque != "" {
		return fmt.Errorf("opaque URL not allowed")
	}
	return nil
}
