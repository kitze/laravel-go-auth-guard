package authguard

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"go.laravel.com/web"
)

// ProxyTrustMode determines whether forwarding headers are trusted from the
// immediate peer address.
type ProxyTrustMode int

const (
	// ProxyTrustNone ignores all forwarding headers (fail-closed default).
	ProxyTrustNone ProxyTrustMode = iota
	// ProxyTrustAll trusts any immediate peer (only safe when direct traffic
	// cannot bypass the edge proxy).
	ProxyTrustAll
	// ProxyTrustNetworks trusts peers within configured IP/CIDR prefixes.
	ProxyTrustNetworks
)

// TrustedProxyConfig controls trusted-proxy-aware client IP extraction.
type TrustedProxyConfig struct {
	Mode                ProxyTrustMode
	Networks            []netip.Prefix
	TrustCFConnectingIP bool
	TrustXRealIP        bool
	TrustXForwardedFor  bool
}

// TrustedProxyConfigNone returns the fail-closed default that ignores all
// forwarding headers.
func TrustedProxyConfigNone() TrustedProxyConfig {
	return TrustedProxyConfig{
		Mode:                ProxyTrustNone,
		TrustCFConnectingIP: true,
		TrustXRealIP:        true,
		TrustXForwardedFor:  true,
	}
}

// TrustedProxyConfigLoopback trusts loopback proxy peers (127.0.0.0/8, ::1/128).
func TrustedProxyConfigLoopback() TrustedProxyConfig {
	return TrustedProxyConfigFromNetworks(loopbackPrefixes())
}

// TrustedProxyConfigPrivate trusts loopback and RFC 1918 / CGNAT / ULA private
// networks.
func TrustedProxyConfigPrivate() TrustedProxyConfig {
	return TrustedProxyConfigFromNetworks(privateAndLoopbackPrefixes())
}

// TrustedProxyConfigAll trusts any immediate peer ("*").
func TrustedProxyConfigAll() TrustedProxyConfig {
	return TrustedProxyConfig{
		Mode:                ProxyTrustAll,
		TrustCFConnectingIP: true,
		TrustXRealIP:        true,
		TrustXForwardedFor:  true,
	}
}

// TrustedProxyConfigFromNetworks constructs a config trusting the given prefixes.
func TrustedProxyConfigFromNetworks(networks []netip.Prefix) TrustedProxyConfig {
	if len(networks) == 0 {
		return TrustedProxyConfigNone()
	}
	copied := make([]netip.Prefix, len(networks))
	copy(copied, networks)
	return TrustedProxyConfig{
		Mode:                ProxyTrustNetworks,
		Networks:            copied,
		TrustCFConnectingIP: true,
		TrustXRealIP:        true,
		TrustXForwardedFor:  true,
	}
}

// ParseTrustedProxies parses a comma-separated trusted proxy list supporting
// presets ("none", "loopback", "private", "*") and explicit IPs or CIDRs.
func ParseTrustedProxies(raw string) (TrustedProxyConfig, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return TrustedProxyConfigNone(), nil
	}

	var networks []netip.Prefix
	for _, part := range strings.Split(trimmed, ",") {
		entry := strings.TrimSpace(part)
		if entry == "" || strings.EqualFold(entry, "none") {
			continue
		}
		if entry == "*" {
			return TrustedProxyConfigAll(), nil
		}
		if strings.EqualFold(entry, "loopback") {
			networks = append(networks, loopbackPrefixes()...)
			continue
		}
		if strings.EqualFold(entry, "private") {
			networks = append(networks, privateAndLoopbackPrefixes()...)
			continue
		}
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			networks = append(networks, prefix.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil {
			unmapped := addr.Unmap()
			networks = append(networks, netip.PrefixFrom(unmapped, unmapped.BitLen()))
			continue
		}
		return TrustedProxyConfig{}, fmt.Errorf(
			"authguard: invalid trusted proxy entry %q: expected IP, CIDR, none, loopback, private, or *",
			entry,
		)
	}

	return TrustedProxyConfigFromNetworks(networks), nil
}

// IsTrustedProxy reports whether ip belongs to a configured trusted proxy.
func (c TrustedProxyConfig) IsTrustedProxy(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	canonical := ip.Unmap()
	switch c.Mode {
	case ProxyTrustNone:
		return false
	case ProxyTrustAll:
		return true
	case ProxyTrustNetworks:
		for _, prefix := range c.Networks {
			if prefix.Contains(canonical) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// RealClientIP extracts the real client IP from a standard *http.Request using
// the provided trusted proxy configuration.
func RealClientIP(r *http.Request, cfg TrustedProxyConfig) netip.Addr {
	if r == nil {
		return netip.IPv4Unspecified()
	}
	peer, _ := ParseForwardedIP(r.RemoteAddr)
	return RealClientIPFromHeaders(r.Header, peer, cfg)
}

// RealClientIPFromWeb extracts the real client IP from a Laravel *web.Request.
func RealClientIPFromWeb(r *web.Request, cfg TrustedProxyConfig) netip.Addr {
	if r == nil {
		return netip.IPv4Unspecified()
	}
	peer, ok := ParseForwardedIP(r.RemoteAddr)
	if !ok {
		peer, _ = ParseForwardedIP(r.IP())
	}
	return RealClientIPFromHeaders(r.Header, peer, cfg)
}

// RealClientIPFromHeaders resolves the real client IP from raw HTTP headers and
// an optional direct peer address.
//
// Forwarding headers (CF-Connecting-IP, X-Real-IP, X-Forwarded-For) are ignored
// unless the immediate peer is trusted. X-Forwarded-For is walked right-to-left
// to pick the rightmost non-proxy hop so client-injected left-hand entries
// cannot spoof the caller's IP.
func RealClientIPFromHeaders(headers http.Header, peer netip.Addr, cfg TrustedProxyConfig) netip.Addr {
	if peer.IsValid() {
		peer = peer.Unmap()
	}

	var peerTrusted bool
	switch cfg.Mode {
	case ProxyTrustNone:
		peerTrusted = false
	case ProxyTrustAll:
		peerTrusted = true
	case ProxyTrustNetworks:
		peerTrusted = peer.IsValid() && cfg.IsTrustedProxy(peer)
	}

	if !peerTrusted {
		if peer.IsValid() {
			return peer
		}
		return netip.IPv4Unspecified()
	}

	if cfg.TrustCFConnectingIP {
		if ip, ok := singleHeaderIP(headers, "Cf-Connecting-Ip"); ok {
			return ip
		}
	}
	if cfg.TrustXRealIP {
		if ip, ok := singleHeaderIP(headers, "X-Real-Ip"); ok {
			return ip
		}
	}
	if cfg.TrustXForwardedFor {
		if ip, ok := resolveXForwardedFor(headers, peer, cfg); ok {
			return ip
		}
	}

	if peer.IsValid() {
		return peer
	}
	return netip.IPv4Unspecified()
}

// ParseForwardedIP parses an IP address from a proxy header or RemoteAddr value,
// tolerating optional ports (203.0.113.5:1234, [2001:db8::1]:443) and unmapping
// IPv4-mapped IPv6 addresses (::ffff:203.0.113.5).
func ParseForwardedIP(raw string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 64 {
		return netip.Addr{}, false
	}

	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(trimmed); err == nil {
		return ap.Addr().Unmap(), true
	}
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		if addr, err := netip.ParseAddr(trimmed[1 : len(trimmed)-1]); err == nil {
			return addr.Unmap(), true
		}
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

func singleHeaderIP(headers http.Header, canonicalName string) (netip.Addr, bool) {
	values := headers.Values(canonicalName)
	// Reject ambiguous duplicate single-value headers to prevent smuggling.
	if len(values) != 1 {
		return netip.Addr{}, false
	}
	raw := strings.TrimSpace(values[0])
	if strings.Contains(raw, ",") {
		return netip.Addr{}, false
	}
	return ParseForwardedIP(raw)
}

func resolveXForwardedFor(headers http.Header, peer netip.Addr, cfg TrustedProxyConfig) (netip.Addr, bool) {
	values := headers.Values("X-Forwarded-For")
	if len(values) == 0 {
		return netip.Addr{}, false
	}
	var entries []netip.Addr
	for _, headerVal := range values {
		for _, part := range strings.Split(headerVal, ",") {
			if ip, ok := ParseForwardedIP(part); ok {
				entries = append(entries, ip)
			}
		}
	}
	if len(entries) == 0 {
		return netip.Addr{}, false
	}

	isProxyHop := func(candidate netip.Addr) bool {
		if cfg.Mode == ProxyTrustAll {
			return peer.IsValid() && candidate == peer
		}
		return cfg.IsTrustedProxy(candidate)
	}

	for i := len(entries) - 1; i >= 0; i-- {
		if !isProxyHop(entries[i]) {
			return entries[i], true
		}
	}
	return entries[0], true
}

func loopbackPrefixes() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
	}
}

func privateAndLoopbackPrefixes() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fc00::/7"),
	}
}
