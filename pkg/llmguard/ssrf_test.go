package llmguard

import (
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestIsPublicUnicast_RejectsPrivateLoopbackLinkLocal(t *testing.T) {
	denied := []string{
		"127.0.0.1",                // loopback
		"127.255.255.254",          // loopback range
		"10.0.0.5",                 // RFC1918
		"10.255.255.255",           // RFC1918 boundary
		"172.16.0.1",               // RFC1918
		"172.31.255.254",           // RFC1918 boundary
		"192.168.1.1",              // RFC1918
		"169.254.169.254",          // AWS metadata (link-local)
		"100.64.0.1",               // RFC6598 CGNAT
		"100.127.255.254",          // CGNAT boundary
		"0.0.0.0",                  // unspecified
		"224.0.0.1",                // multicast
		"::1",                      // IPv6 loopback
		"fe80::1",                  // IPv6 link-local
		"fc00::1",                  // IPv6 unique-local
		"fd00::1",                  // IPv6 unique-local
		"64:ff9b::169.254.169.254", // NAT64 well-known (64:ff9b::/96)
		"64:ff9b::127.0.0.1",       // NAT64 well-known loopback
		"64:ff9b:1::10.0.0.1",      // NAT64 local-use (64:ff9b:1::/48)
		"2002:7f00:0001::",         // 6to4 (2002::/16)
		"2002:a9fe:a9fe::1",        // 6to4 metadata
		"2001:0000:4136:e378:8000:63bf:3fff:fdd2", // Teredo (2001::/32)
		"::127.0.0.1",       // IPv4-compatible IPv6 (::/96)
		"::10.0.0.1",        // IPv4-compatible IPv6 (::/96)
		"::ffff:127.0.0.1",  // IPv4-mapped IPv6 loopback
		"::ffff:198.18.0.1", // IPv4-mapped IPv6 benchmarking
		"198.18.0.1",        // benchmarking (198.18.0.0/15)
		"198.19.255.254",    // benchmarking upper bound
		"240.0.0.1",         // reserved (240.0.0.0/4)
		"255.255.255.255",   // limited broadcast
		"192.0.2.1",         // documentation TEST-NET-1
		"198.51.100.1",      // documentation TEST-NET-2
		"203.0.113.1",       // documentation TEST-NET-3
		"2001:db8::1",       // IPv6 documentation (2001:db8::/32)
		"100::1",            // IPv6 discard-only (100::/64)
	}
	for _, s := range denied {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("test data malformed: %s", s)
		}
		if isPublicUnicast(ip) {
			t.Errorf("expected %s to be REJECTED as non-public-unicast", s)
		}
	}

	allowed := []string{
		"8.8.8.8",
		"1.1.1.1",
		"172.15.0.1",           // just outside RFC1918
		"172.32.0.1",           // just outside RFC1918
		"100.128.0.1",          // just outside CGNAT
		"192.169.0.1",          // just outside 192.168/16
		"2001:4860:4860::8888", // public IPv6
	}
	for _, s := range allowed {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("test data malformed: %s", s)
		}
		if !isPublicUnicast(ip) {
			t.Errorf("expected %s to be ALLOWED as public unicast", s)
		}
	}
}

// The first and the last address of every IANA special-purpose range is
// rejected, and the public addresses next to a range are not.
func TestIsPublicUnicast_SpecialPurposeRanges(t *testing.T) {
	for _, r := range []struct {
		prefix        string
		before, after string // public neighbors, if any
	}{
		// https://www.iana.org/assignments/iana-ipv4-special-registry
		{"0.0.0.0/8", "", "1.0.0.0"},
		{"10.0.0.0/8", "9.255.255.255", "11.0.0.0"},
		{"100.64.0.0/10", "100.63.255.255", "100.128.0.0"},
		{"127.0.0.0/8", "126.255.255.255", "128.0.0.0"},
		{"169.254.0.0/16", "169.253.255.255", "169.255.0.0"},
		{"172.16.0.0/12", "172.15.255.255", "172.32.0.0"},
		{"192.0.0.0/24", "191.255.255.255", "192.0.1.0"},
		{"192.0.2.0/24", "192.0.1.255", "192.0.3.0"},
		{"192.31.196.0/24", "192.31.195.255", "192.31.197.0"},
		{"192.52.193.0/24", "192.52.192.255", "192.52.194.0"},
		{"192.88.99.0/24", "192.88.98.255", "192.88.100.0"},
		{"192.168.0.0/16", "192.167.255.255", "192.169.0.0"},
		{"192.175.48.0/24", "192.175.47.255", "192.175.49.0"},
		{"198.18.0.0/15", "198.17.255.255", "198.20.0.0"},
		{"198.51.100.0/24", "198.51.99.255", "198.51.101.0"},
		{"203.0.113.0/24", "203.0.112.255", "203.0.114.0"},
		{"224.0.0.0/4", "223.255.255.255", ""},
		{"240.0.0.0/4", "", ""},

		// https://www.iana.org/assignments/iana-ipv6-special-registry
		{"::1/128", "", ""},
		{"::/128", "", ""},
		{"::/96", "", ""},
		{"::ffff:0:0:0/96", "", ""}, // IPv4-translated, RFC 2765
		{"64:ff9b::/96", "", ""},
		{"64:ff9b:1::/48", "", ""},
		{"100::/64", "", ""},
		{"100:0:0:1::/64", "", ""},
		{"2001::/23", "2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:200::"},
		{"2001::/32", "", ""},
		{"2001:1::1/128", "", ""},
		{"2001:1::2/128", "", ""},
		{"2001:1::3/128", "", ""},
		{"2001:2::/48", "", ""},
		{"2001:3::/32", "", ""},
		{"2001:4:112::/48", "", ""},
		{"2001:10::/28", "", ""},
		{"2001:20::/28", "", ""},
		{"2001:30::/28", "", ""},
		{"2001:db8::/32", "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db9::"},
		{"2002::/16", "2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2003::"},
		{"2620:4f:8000::/48", "2620:4f:7fff:ffff:ffff:ffff:ffff:ffff", "2620:4f:8001::"},
		{"3fff::/20", "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "3fff:1000::"},
		{"4000::/3", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ""}, // not allocated
		{"5f00::/16", "", ""},
		{"fc00::/7", "", ""},
		{"fe80::/10", "", ""},
		{"fec0::/10", "", ""}, // site-local, RFC 3879
		{"ff00::/8", "", ""},
	} {
		p := netip.MustParsePrefix(r.prefix)
		first, last := p.Addr().AsSlice(), p.Addr().AsSlice()
		for bit := p.Bits(); bit < p.Addr().BitLen(); bit++ {
			last[bit/8] |= 1 << (7 - bit%8)
		}
		for _, ip := range []net.IP{first, last} {
			if isPublicUnicast(ip) {
				t.Errorf("%s: %s is accepted", r.prefix, ip)
			}
			if ip.To4() != nil && isPublicUnicast(ip.To16()) {
				t.Errorf("%s: %s is accepted as an IPv4-mapped address", r.prefix, ip)
			}
		}
		for _, s := range []string{r.before, r.after} {
			if s != "" && !isPublicUnicast(net.ParseIP(s)) {
				t.Errorf("%s: the public address %s is rejected", r.prefix, s)
			}
		}
	}
}

func TestValidateImageFetchURL(t *testing.T) {
	bad := map[string]string{
		"":                            "empty",
		"ftp://example.com/x.png":     "scheme",
		"file:///etc/passwd":          "scheme",
		"javascript:alert(1)":         "scheme",
		"data:image/png;base64,XXX":   "scheme",
		"http://user:pass@host/x.png": "userinfo",
	}
	for raw, wantSub := range bad {
		err := ValidateImageFetchURL(raw)
		if err == nil {
			t.Errorf("expected error for %q", raw)
			continue
		}
		if !strings.Contains(err.Error(), wantSub) {
			t.Errorf("expected %q error to mention %q, got %q", raw, wantSub, err.Error())
		}
	}
	good := []string{
		"http://example.com/image.png",
		"https://cdn.example.com/img.jpg?w=64",
	}
	for _, raw := range good {
		if err := ValidateImageFetchURL(raw); err != nil {
			t.Errorf("expected no error for %q, got %v", raw, err)
		}
	}
}
