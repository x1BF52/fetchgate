package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds all runtime settings for fetchgate (token-authenticated generic HTTP proxy).
type Config struct {
	ListenAddr            string
	HealthListenAddr      string
	ProxyTokenHashes      [][sha256.Size]byte
	AllowPathToken        bool
	BlockedPrefixes       []netip.Prefix
	AllowIPv6             bool
	MaxRedirects          int
	MaxConcurrent         int
	MaxRequestBodyBytes   int64
	DialTimeout           time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
	IdleConnTimeout       time.Duration
}

func loadConfig() (*Config, error) {
	cfg := &Config{
		ListenAddr:            envString("LISTEN_ADDR", ":8081"),
		HealthListenAddr:      envString("HEALTH_LISTEN_ADDR", "127.0.0.1:18081"),
		AllowPathToken:        envBool("ALLOW_PATH_TOKEN", false),
		AllowIPv6:             envBool("ALLOW_IPV6", false),
		MaxRedirects:          envInt("MAX_REDIRECTS", 5),
		MaxConcurrent:         envInt("MAX_CONCURRENT", 64),
		MaxRequestBodyBytes:   envInt64("MAX_REQUEST_BODY_BYTES", 100<<20), // 100 MiB (matches CF Tunnel)
		DialTimeout:           envDuration("DIAL_TIMEOUT", 10*time.Second),
		TLSHandshakeTimeout:   envDuration("TLS_HANDSHAKE_TIMEOUT", 10*time.Second),
		ResponseHeaderTimeout: envDuration("RESPONSE_HEADER_TIMEOUT", 120*time.Second),
		IdleConnTimeout:       envDuration("IDLE_CONN_TIMEOUT", 60*time.Second),
	}

	if cfg.MaxRedirects < 0 || cfg.MaxRedirects > 10 {
		return nil, fmt.Errorf("MAX_REDIRECTS must be between 0 and 10, got %d", cfg.MaxRedirects)
	}
	if cfg.MaxConcurrent < 1 {
		return nil, fmt.Errorf("MAX_CONCURRENT must be >= 1, got %d", cfg.MaxConcurrent)
	}

	// Hash tokens to fixed 32-byte SHA-256 digests to prevent length timing leaks.
	addToken := func(tok string) {
		tok = strings.TrimSpace(tok)
		if tok != "" {
			cfg.ProxyTokenHashes = append(cfg.ProxyTokenHashes, sha256.Sum256([]byte(tok)))
		}
	}
	if rawTokens := strings.TrimSpace(os.Getenv("PROXY_TOKENS")); rawTokens != "" {
		for _, part := range strings.Split(rawTokens, ",") {
			addToken(part)
		}
	}
	if single := strings.TrimSpace(os.Getenv("PROXY_TOKEN")); single != "" {
		addToken(single)
	}

	// Parse explicit BLOCKED_IPS (IP or CIDR, e.g. host's own public IPv4/IPv6).
	if rawBlocked := strings.TrimSpace(os.Getenv("BLOCKED_IPS")); rawBlocked != "" {
		for _, item := range strings.Split(rawBlocked, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			pfx, err := parseIPOrPrefix(item)
			if err != nil {
				return nil, fmt.Errorf("invalid BLOCKED_IPS entry %q: %w", item, err)
			}
			cfg.BlockedPrefixes = append(cfg.BlockedPrefixes, pfx)
		}
	}

	// Auto-collect local interface addresses into BlockedPrefixes.
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			if addr, ok := netip.AddrFromSlice(ip); ok {
				addr = addr.Unmap()
				cfg.BlockedPrefixes = append(cfg.BlockedPrefixes, netip.PrefixFrom(addr, addr.BitLen()))
			}
		}
	}

	return cfg, nil
}

func parseIPOrPrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		addr := p.Addr().Unmap()
		bits := p.Bits()
		if p.Addr().Is4In6() {
			bits -= 96
			if bits < 0 {
				bits = 0
			}
		}
		return netip.PrefixFrom(addr, bits).Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// VerifyToken hashes candidate to 32 bytes and compares against all configured token hashes in constant time.
func (c *Config) VerifyToken(candidate string) bool {
	if candidate == "" || len(c.ProxyTokenHashes) == 0 {
		return false
	}
	candHash := sha256.Sum256([]byte(candidate))
	matched := 0
	for i := range c.ProxyTokenHashes {
		if subtle.ConstantTimeCompare(candHash[:], c.ProxyTokenHashes[i][:]) == 1 {
			matched = 1
		}
	}
	return matched == 1
}

func envString(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return strings.TrimSpace(v)
	}
	return def
}

func envBool(key string, def bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}

func envInt(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func envInt64(key string, def int64) int64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return def
	}
	return n
}

func envDuration(key string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def
	}
	return d
}
