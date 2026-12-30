package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

const minTokenLen = 24

var disallowedTokenPlaceholders = []string{
	"replace-with",
	"changeme",
	"your-token",
	"your_token",
	"example",
	"placeholder",
}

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
	allowPathToken, err := envBoolStrict("ALLOW_PATH_TOKEN", false)
	if err != nil {
		return nil, err
	}
	allowIPv6, err := envBoolStrict("ALLOW_IPV6", false)
	if err != nil {
		return nil, err
	}
	maxRedirects, err := envIntStrict("MAX_REDIRECTS", 5)
	if err != nil {
		return nil, err
	}
	maxConcurrent, err := envIntStrict("MAX_CONCURRENT", 16)
	if err != nil {
		return nil, err
	}
	maxRequestBodyBytes, err := envInt64Strict("MAX_REQUEST_BODY_BYTES", 100<<20)
	if err != nil {
		return nil, err
	}
	dialTimeout, err := envDurationStrict("DIAL_TIMEOUT", 10*time.Second)
	if err != nil {
		return nil, err
	}
	tlsTimeout, err := envDurationStrict("TLS_HANDSHAKE_TIMEOUT", 10*time.Second)
	if err != nil {
		return nil, err
	}
	respHeaderTimeout, err := envDurationStrict("RESPONSE_HEADER_TIMEOUT", 120*time.Second)
	if err != nil {
		return nil, err
	}
	idleConnTimeout, err := envDurationStrict("IDLE_CONN_TIMEOUT", 60*time.Second)
	if err != nil {
		return nil, err
	}

	cfg := &Config{
		ListenAddr:            envString("LISTEN_ADDR", ":8081"),
		HealthListenAddr:      envString("HEALTH_LISTEN_ADDR", "127.0.0.1:18081"),
		AllowPathToken:        allowPathToken,
		AllowIPv6:             allowIPv6,
		MaxRedirects:          maxRedirects,
		MaxConcurrent:         maxConcurrent,
		MaxRequestBodyBytes:   maxRequestBodyBytes,
		DialTimeout:           dialTimeout,
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: respHeaderTimeout,
		IdleConnTimeout:       idleConnTimeout,
	}

	if cfg.ListenAddr == "" {
		return nil, errors.New("LISTEN_ADDR must not be empty")
	}
	if cfg.MaxRedirects < 0 || cfg.MaxRedirects > 10 {
		return nil, fmt.Errorf("MAX_REDIRECTS must be between 0 and 10, got %d", cfg.MaxRedirects)
	}
	if cfg.MaxConcurrent < 1 || cfg.MaxConcurrent > 1024 {
		return nil, fmt.Errorf("MAX_CONCURRENT must be between 1 and 1024, got %d", cfg.MaxConcurrent)
	}
	if cfg.MaxRequestBodyBytes <= 0 {
		return nil, fmt.Errorf("MAX_REQUEST_BODY_BYTES must be > 0, got %d", cfg.MaxRequestBodyBytes)
	}
	if cfg.DialTimeout <= 0 {
		return nil, errors.New("DIAL_TIMEOUT must be > 0")
	}
	if cfg.TLSHandshakeTimeout <= 0 {
		return nil, errors.New("TLS_HANDSHAKE_TIMEOUT must be > 0")
	}
	if cfg.ResponseHeaderTimeout <= 0 {
		return nil, errors.New("RESPONSE_HEADER_TIMEOUT must be > 0")
	}
	if cfg.IdleConnTimeout <= 0 {
		return nil, errors.New("IDLE_CONN_TIMEOUT must be > 0")
	}

	// Hash tokens to fixed 32-byte SHA-256 digests to prevent length timing leaks.
	addToken := func(envName, raw string) error {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			return nil
		}
		if err := validateTokenStrength(tok); err != nil {
			return fmt.Errorf("invalid %s: %w", envName, err)
		}
		cfg.ProxyTokenHashes = append(cfg.ProxyTokenHashes, sha256.Sum256([]byte(tok)))
		return nil
	}
	if rawTokens := strings.TrimSpace(os.Getenv("PROXY_TOKENS")); rawTokens != "" {
		for _, part := range strings.Split(rawTokens, ",") {
			if err := addToken("PROXY_TOKENS", part); err != nil {
				return nil, err
			}
		}
	}
	if single := strings.TrimSpace(os.Getenv("PROXY_TOKEN")); single != "" {
		if err := addToken("PROXY_TOKEN", single); err != nil {
			return nil, err
		}
	}
	if len(cfg.ProxyTokenHashes) == 0 {
		return nil, errors.New("PROXY_TOKEN or PROXY_TOKENS must be configured with at least one secret token")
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

func validateTokenStrength(tok string) error {
	if len(tok) < minTokenLen {
		return fmt.Errorf("token must be at least %d characters", minTokenLen)
	}
	lower := strings.ToLower(tok)
	for _, p := range disallowedTokenPlaceholders {
		if strings.Contains(lower, p) {
			return errors.New("placeholder token value is not allowed")
		}
	}
	return nil
}

func parseIPOrPrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
		}
		return p.Masked(), nil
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

func envBoolStrict(key string, def bool) (bool, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("invalid boolean %s=%q", key, v)
	}
	return b, nil
}

func envIntStrict(key string, def int) (int, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("invalid integer %s=%q", key, v)
	}
	return n, nil
}

func envInt64Strict(key string, def int64) (int64, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid int64 %s=%q", key, v)
	}
	return n, nil
}

func envDurationStrict(key string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %s=%q", key, v)
	}
	return d, nil
}
