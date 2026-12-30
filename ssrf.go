package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

var (
	errBlockedTarget = errors.New("target blocked by SSRF policy")
	errInvalidPort   = errors.New("port not allowed")
)

type netIPResolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type dialContextFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Static non-global/special-purpose IP prefixes that must always be blocked.
var reservedPrefixes = mustParsePrefixes([]string{
	// IPv4 special ranges
	"0.0.0.0/8",       // This host on this network
	"10.0.0.0/8",      // RFC1918
	"100.64.0.0/10",   // Shared Address Space / CGNAT (RFC6598)
	"127.0.0.0/8",     // Loopback
	"169.254.0.0/16",  // Link-Local / Cloud metadata
	"172.16.0.0/12",   // RFC1918
	"192.0.0.0/24",    // IETF Protocol Assignments
	"192.0.2.0/24",    // TEST-NET-1
	"192.88.99.0/24",  // 6to4 Relay Anycast
	"192.168.0.0/16",  // RFC1918
	"198.18.0.0/15",   // Benchmarking
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"224.0.0.0/4",     // Multicast
	"240.0.0.0/4",     // Reserved & Broadcast (includes 255.255.255.255/32)
	// IPv6 special ranges
	"::/96",          // Unspecified, Loopback, and deprecated IPv4-compatible IPv6
	"64:ff9b::/96",   // NAT64 well-known
	"64:ff9b:1::/48", // NAT64 local-use
	"100::/64",       // Discard-Only
	"2001::/32",      // Teredo
	"2001:2::/48",    // Benchmarking
	"2001:10::/28",   // Deprecated ORCHID
	"2001:20::/28",   // ORCHIDv2
	"2001:db8::/32",  // Documentation
	"2002::/16",      // 6to4
	"fc00::/7",       // Unique Local Address (ULA)
	"fe80::/10",      // Link-Local
	"fec0::/10",      // Deprecated Site-Local
	"ff00::/8",       // Multicast
})

func mustParsePrefixes(list []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// SSRFGuard enforces DNS resolution and IP/port allowlisting to prevent SSRF and DNS rebinding.
type SSRFGuard struct {
	allowIPv6       bool
	blockedPrefixes []netip.Prefix
	dialBudget      time.Duration
	resolver        netIPResolver
	dialFn          dialContextFunc
}

func newSSRFGuard(cfg *Config) *SSRFGuard {
	budget := cfg.DialTimeout
	if budget <= 0 {
		budget = 10 * time.Second
	}
	d := &net.Dialer{
		Timeout:   budget,
		KeepAlive: 30 * time.Second,
	}
	return &SSRFGuard{
		allowIPv6:       cfg.AllowIPv6,
		blockedPrefixes: cfg.BlockedPrefixes,
		dialBudget:      budget,
		resolver:        net.DefaultResolver,
		dialFn:          d.DialContext,
	}
}

// IsIPAllowed checks whether addr is a safe public IP according to policy.
func (g *SSRFGuard) IsIPAllowed(raw netip.Addr) bool {
	if !raw.IsValid() {
		return false
	}
	// Strip IPv4-mapped IPv6 wrapper (e.g. ::ffff:127.0.0.1 -> 127.0.0.1).
	addr := raw.Unmap()
	if addr.Zone() != "" {
		return false
	}
	if addr.Is6() && !g.allowIPv6 {
		return false
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, p := range reservedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	for _, p := range g.blockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// ValidateTargetHostPort checks scheme, hostname syntax, and strict port policy (http->80, https->443).
// Returns canonical host (without port) and port string.
func ValidateTargetHostPort(scheme, rawHost string) (host string, port string, err error) {
	scheme = strings.ToLower(scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", fmt.Errorf("%w: invalid scheme", errBlockedTarget)
	}
	if rawHost == "" || strings.ContainsAny(rawHost, " \t\r\n/@?\\#%") {
		return "", "", fmt.Errorf("%w: invalid host", errBlockedTarget)
	}

	h := rawHost
	p := ""
	if strings.HasPrefix(rawHost, "[") {
		hp, pp, splitErr := net.SplitHostPort(rawHost)
		if splitErr == nil {
			h, p = hp, pp
		} else if strings.HasSuffix(rawHost, "]") {
			h = strings.TrimSuffix(strings.TrimPrefix(rawHost, "["), "]")
		} else {
			return "", "", fmt.Errorf("%w: malformed ipv6 host", errBlockedTarget)
		}
	} else if strings.Contains(rawHost, ":") {
		hp, pp, splitErr := net.SplitHostPort(rawHost)
		if splitErr != nil {
			return "", "", fmt.Errorf("%w: malformed host:port", errBlockedTarget)
		}
		h, p = hp, pp
	}

	if h == "" {
		return "", "", fmt.Errorf("%w: empty host", errBlockedTarget)
	}

	expectedPort := "443"
	if scheme == "http" {
		expectedPort = "80"
	}
	if p == "" {
		p = expectedPort
	} else if p != expectedPort {
		return "", "", fmt.Errorf("%w: %s only allows port %s", errInvalidPort, scheme, expectedPort)
	}

	lower := strings.ToLower(strings.TrimRight(h, "."))
	if lower == "" || lower == "localhost" || strings.HasSuffix(lower, ".localhost") ||
		strings.HasSuffix(lower, ".local") || strings.HasSuffix(lower, ".internal") {
		return "", "", fmt.Errorf("%w: blocked hostname", errBlockedTarget)
	}

	for i := 0; i < len(h); i++ {
		c := h[i]
		if c <= 0x20 || c >= 0x7f {
			return "", "", fmt.Errorf("%w: invalid host char", errBlockedTarget)
		}
	}

	return h, p, nil
}

// DialContext resolves the hostname once under a bounded budget, verifies every resolved IP
// against SSRF policy, and dials the validated literal IP directly to prevent DNS rebinding.
func (g *SSRFGuard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: bad dial address", errBlockedTarget)
	}
	if port != "80" && port != "443" {
		return nil, fmt.Errorf("%w: port %s blocked", errInvalidPort, port)
	}

	dialCtx, cancel := context.WithTimeout(ctx, g.dialBudget)
	defer cancel()

	// Fast path: literal IP address.
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		if !g.IsIPAllowed(ip) {
			return nil, fmt.Errorf("%w: literal ip", errBlockedTarget)
		}
		uip := ip.Unmap()
		dialNet := "tcp4"
		if uip.Is6() {
			dialNet = "tcp6"
		}
		return g.dialFn(dialCtx, dialNet, net.JoinHostPort(uip.String(), port))
	}

	lookupNet := "ip4"
	if g.allowIPv6 {
		lookupNet = "ip"
	}
	ips, err := g.resolver.LookupNetIP(dialCtx, lookupNet, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%w: no DNS records", errBlockedTarget)
	}

	// Strict policy: every returned IP must be allowed (prevents split-horizon/mixed-record probes).
	allowed := make([]netip.Addr, 0, len(ips))
	for _, rawIP := range ips {
		ip := rawIP.Unmap()
		if !g.IsIPAllowed(ip) {
			return nil, fmt.Errorf("%w: resolved disallowed ip", errBlockedTarget)
		}
		allowed = append(allowed, ip)
	}

	var lastErr error
	for _, ip := range allowed {
		dialNet := "tcp4"
		if ip.Is6() {
			dialNet = "tcp6"
		}
		conn, dialErr := g.dialFn(dialCtx, dialNet, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr == nil {
		lastErr = errBlockedTarget
	}
	return nil, lastErr
}
