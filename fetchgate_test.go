package main

import (
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func testConfig() *Config {
	pfx4, _ := parseIPOrPrefix("93.184.216.34")
	pfx6, _ := parseIPOrPrefix("2606:2800:220:1:248:1893:25c8:1946")
	return &Config{
		ProxyTokenHashes:    [][sha256.Size]byte{sha256.Sum256([]byte("secret-token-1234567890abcdef"))},
		AllowPathToken:      true,
		BlockedPrefixes:     []netip.Prefix{pfx4, pfx6},
		AllowIPv6:           false,
		MaxRedirects:        5,
		MaxConcurrent:       16,
		MaxRequestBodyBytes: 10 << 20,
	}
}

func TestSSRFGuardIsIPAllowed(t *testing.T) {
	cfg := testConfig()
	g := newSSRFGuard(cfg)

	blocked := []string{
		"0.0.0.0",
		"127.0.0.1",
		"127.255.255.254",
		"10.0.0.1",
		"100.64.0.1",
		"169.254.169.254",
		"172.16.0.1",
		"172.18.0.1",
		"192.168.1.1",
		"192.0.2.1",
		"198.18.0.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"93.184.216.34",                        // blocked host public IPv4
		"::1",                                  // IPv6 loopback
		"::127.0.0.1",                          // IPv4-compatible IPv6
		"::ffff:127.0.0.1",                     // IPv4-mapped loopback
		"::ffff:172.18.0.1",                    // IPv4-mapped RFC1918
		"::ffff:93.184.216.34",                 // IPv4-mapped blocked public IP
		"2606:2800:220:1:248:1893:25c8:1946",   // blocked host public IPv6
		"2606:4700:4700::1111", // public IPv6 blocked when AllowIPv6=false
		"fc00::1",              // ULA
		"fe80::1",              // link-local
		"fec0::1",              // deprecated site-local
		"64:ff9b::1.1.1.1",     // NAT64
	}
	for _, s := range blocked {
		addr := netip.MustParseAddr(s)
		if g.IsIPAllowed(addr) {
			t.Errorf("expected IP %s to be BLOCKED, but was allowed", s)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"140.82.121.4",
		"::ffff:1.1.1.1",
	}
	for _, s := range allowed {
		addr := netip.MustParseAddr(s)
		if !g.IsIPAllowed(addr) {
			t.Errorf("expected IP %s to be ALLOWED, but was blocked", s)
		}
	}

	cfg.AllowIPv6 = true
	g6 := newSSRFGuard(cfg)
	if !g6.IsIPAllowed(netip.MustParseAddr("2606:4700:4700::1111")) {
		t.Errorf("expected public IPv6 allowed when AllowIPv6=true")
	}
	for _, stillBlocked := range []string{"2606:2800:220:1:248:1893:25c8:1946", "::127.0.0.1", "fec0::1"} {
		if g6.IsIPAllowed(netip.MustParseAddr(stillBlocked)) {
			t.Errorf("expected %s still blocked when AllowIPv6=true", stillBlocked)
		}
	}
}

func TestValidateTargetHostPort(t *testing.T) {
	bad := []struct{ scheme, host string }{
		{"ftp", "example.com"},
		{"https", "example.com:80"},
		{"https", "example.com:25244"},
		{"http", "example.com:443"},
		{"http", "example.com:8088"},
		{"https", "localhost"},
		{"https", "sub.localhost"},
		{"https", "mox.internal"},
		{"https", "user:pass@example.com"},
		{"https", "example.com/evil"},
		{"https", "example%2ecom"},
		{"https", ""},
	}
	for _, tc := range bad {
		if _, _, err := ValidateTargetHostPort(tc.scheme, tc.host); err == nil {
			t.Errorf("expected error for %s://%s, got nil", tc.scheme, tc.host)
		}
	}

	good := []struct {
		scheme, host, wantHost, wantPort string
	}{
		{"https", "example.com", "example.com", "443"},
		{"https", "example.com:443", "example.com", "443"},
		{"http", "example.com", "example.com", "80"},
		{"http", "example.com:80", "example.com", "80"},
	}
	for _, tc := range good {
		h, p, err := ValidateTargetHostPort(tc.scheme, tc.host)
		if err != nil || h != tc.wantHost || p != tc.wantPort {
			t.Errorf("ValidateTargetHostPort(%q,%q) = (%q,%q,%v), want (%q,%q,nil)",
				tc.scheme, tc.host, h, p, err, tc.wantHost, tc.wantPort)
		}
	}
}

func TestRouteResolution(t *testing.T) {
	cfg := testConfig()

	// Stealth 404 without token, bad token, root, or non-proxy paths
	for _, raw := range []string{
		"https://fetch.example.com/",
		"https://fetch.example.com/gh/org/repo",
		"https://fetch.example.com/p/https/example.com/foo",
	} {
		r := httptest.NewRequest("GET", raw, nil)
		if plan := resolveRoute(cfg, r); plan != nil {
			t.Fatalf("expected nil plan for %s, got %+v", raw, plan)
		}
	}

	rBadTok := httptest.NewRequest("GET", "https://fetch.example.com/p/https/example.com/foo", nil)
	rBadTok.Header.Set("X-Proxy-Token", "wrong")
	if plan := resolveRoute(cfg, rBadTok); plan != nil {
		t.Fatalf("expected nil plan with wrong token, got %+v", plan)
	}

	// Valid header token + RawPath %2F preservation
	rGood := httptest.NewRequest("GET", "https://fetch.example.com/p/https/example.com/a%2Fb/c?k=1&v=2", nil)
	rGood.Header.Set("X-Proxy-Token", "secret-token-1234567890abcdef")
	plan := resolveRoute(cfg, rGood)
	if plan == nil {
		t.Fatalf("expected valid plan, got nil")
	}
	if got := plan.TargetURL.String(); got != "https://example.com/a%2Fb/c?k=1&v=2" {
		t.Errorf("target URL = %q, want %q", got, "https://example.com/a%2Fb/c?k=1&v=2")
	}

	// Valid path token when enabled; rejected when disabled
	rPt := httptest.NewRequest("GET", "https://fetch.example.com/pt/secret-token-1234567890abcdef/https/example.com/file.bin", nil)
	if planPt := resolveRoute(cfg, rPt); planPt == nil || planPt.TargetURL.String() != "https://example.com/file.bin" {
		t.Fatalf("unexpected /pt/ plan: %+v", planPt)
	}
	cfg.AllowPathToken = false
	if planPt := resolveRoute(cfg, rPt); planPt != nil {
		t.Fatalf("expected /pt/ disabled when AllowPathToken=false")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestControlledRedirectsAndHeaderSanitization(t *testing.T) {
	cfg := testConfig()
	gw := newGateway(cfg, newSSRFGuard(cfg))

	type hopLog struct {
		host      string
		auth      string
		apiKey    string
		proxyTok  string
		cookie    string
		cfWarp    string
		customHop string
	}
	var hops []hopLog

	gw.roundTripper = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		hops = append(hops, hopLog{
			host:      req.URL.Host,
			auth:      req.Header.Get("Authorization"),
			apiKey:    req.Header.Get("X-Api-Key"),
			proxyTok:  req.Header.Get("X-Proxy-Token"),
			cookie:    req.Header.Get("Cookie"),
			cfWarp:    req.Header.Get("Cf-Warp-Tag-Id"),
			customHop: req.Header.Get("X-Secret-Hop"),
		})
		switch len(hops) {
		case 1:
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"https://cdn.other.example/step2"}},
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		case 2:
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"https://origin.example/final"}},
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		default:
			return &http.Response{
				StatusCode: http.StatusOK,
				Header: http.Header{
					"Content-Type": []string{"text/html"},
					"Set-Cookie":   []string{"sid=evil; Path=/"},
					"Vary":         []string{"Accept-Encoding"},
				},
				Body: io.NopCloser(strings.NewReader("<h1>ok</h1>")),
			}, nil
		}
	})

	req := httptest.NewRequest("GET", "https://fetch.example.com/p/https/origin.example/start", nil)
	req.Header.Set("X-Proxy-Token", "secret-token-1234567890abcdef")
	req.Header.Set("Authorization", "Bearer top-secret")
	req.Header.Set("X-Api-Key", "api-key-123")
	req.Header.Set("Cookie", "session=leak")
	req.Header.Set("Cf-Warp-Tag-Id", "should-strip")
	req.Header.Set("Connection", "X-Secret-Hop")
	req.Header.Set("X-Secret-Hop", "should-be-stripped")

	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if len(hops) != 3 {
		t.Fatalf("expected 3 hops, got %d", len(hops))
	}
	if hops[0].auth != "Bearer top-secret" || hops[0].apiKey != "api-key-123" {
		t.Errorf("hop 1 missing auth headers: %+v", hops[0])
	}
	if hops[0].proxyTok != "" || hops[0].cookie != "" || hops[0].cfWarp != "" || hops[0].customHop != "" {
		t.Errorf("hop 1 leaked stripped headers: %+v", hops[0])
	}
	if hops[1].auth != "" || hops[1].apiKey != "" {
		t.Errorf("hop 2 leaked auth cross-origin: %+v", hops[1])
	}
	if hops[2].auth != "" || hops[2].apiKey != "" {
		t.Errorf("hop 3 restored auth on A->B->A redirect: %+v", hops[2])
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Errorf("expected Set-Cookie stripped, got %q", rec.Header().Get("Set-Cookie"))
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != "sandbox; default-src 'none'" {
		t.Errorf("CSP = %q", got)
	}
	varyJoined := strings.Join(rec.Header().Values("Vary"), ", ")
	if !strings.Contains(varyJoined, "Accept-Encoding") || !strings.Contains(varyJoined, "X-Proxy-Token") {
		t.Errorf("Vary = %q, want both Accept-Encoding and X-Proxy-Token", varyJoined)
	}

	// Test HTTPS -> HTTP downgrade rejection.
	gw.roundTripper = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"http://origin.example/downgraded"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})
	recDown := httptest.NewRecorder()
	reqDown := httptest.NewRequest("GET", "https://fetch.example.com/p/https/origin.example/start", nil)
	reqDown.Header.Set("X-Proxy-Token", "secret-token-1234567890abcdef")
	gw.ServeHTTP(recDown, reqDown)
	if recDown.Code != http.StatusForbidden {
		t.Errorf("HTTPS->HTTP downgrade status = %d, want 403", recDown.Code)
	}

	// Test redirect to disallowed port.
	gw.roundTripper = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"https://origin.example:25244/secret"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})
	recPort := httptest.NewRecorder()
	reqPort := httptest.NewRequest("GET", "https://fetch.example.com/p/https/origin.example/start", nil)
	reqPort.Header.Set("X-Proxy-Token", "secret-token-1234567890abcdef")
	gw.ServeHTTP(recPort, reqPort)
	if recPort.Code != http.StatusForbidden {
		t.Errorf("redirect to port 25244 status = %d, want 403", recPort.Code)
	}
}
