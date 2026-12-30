package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func testConfig() *Config {
	pfx4, _ := parseIPOrPrefix("93.184.216.34")
	pfx6, _ := parseIPOrPrefix("2606:2800:220:1:248:1893:25c8:1946")
	return &Config{
		ListenAddr:            ":8081",
		HealthListenAddr:      "127.0.0.1:18081",
		ProxyTokenHashes:      [][sha256.Size]byte{sha256.Sum256([]byte("secret-token-1234567890abcdef"))},
		AllowPathToken:        true,
		BlockedPrefixes:       []netip.Prefix{pfx4, pfx6},
		AllowIPv6:             false,
		MaxRedirects:          5,
		MaxConcurrent:         16,
		MaxRequestBodyBytes:   1024,
		DialTimeout:           5 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       30 * time.Second,
	}
}

func TestLoadConfigStrictValidation(t *testing.T) {
	// Reject empty tokens
	t.Setenv("PROXY_TOKEN", "")
	t.Setenv("PROXY_TOKENS", "")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error when no token is configured")
	}

	// Reject placeholder token
	t.Setenv("PROXY_TOKEN", "replace-with-openssl-rand-hex-32")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error for placeholder token")
	}

	// Reject short token
	t.Setenv("PROXY_TOKEN", "too-short")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error for short token")
	}

	// Reject malformed integer instead of silent fallback
	t.Setenv("PROXY_TOKEN", "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6")
	t.Setenv("MAX_CONCURRENT", "not-a-number")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error for malformed MAX_CONCURRENT")
	}

	// Reject non-positive MAX_REQUEST_BODY_BYTES
	t.Setenv("MAX_CONCURRENT", "16")
	t.Setenv("MAX_REQUEST_BODY_BYTES", "0")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error for MAX_REQUEST_BODY_BYTES=0")
	}

	// Valid configuration loads cleanly with conservative default
	t.Setenv("MAX_CONCURRENT", "")
	t.Setenv("MAX_REQUEST_BODY_BYTES", "")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("unexpected loadConfig error: %v", err)
	}
	if cfg.MaxConcurrent != 16 {
		t.Errorf("default MaxConcurrent = %d, want 16", cfg.MaxConcurrent)
	}
	if cfg.AllowPathToken {
		t.Errorf("default AllowPathToken = true, want false")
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
		"93.184.216.34",                      // blocked host public IPv4
		"::1",                                // IPv6 loopback
		"::127.0.0.1",                        // IPv4-compatible IPv6
		"::ffff:127.0.0.1",                   // IPv4-mapped loopback
		"::ffff:172.18.0.1",                  // IPv4-mapped RFC1918
		"::ffff:93.184.216.34",               // IPv4-mapped blocked public IP
		"2606:2800:220:1:248:1893:25c8:1946", // blocked host public IPv6
		"2606:4700:4700::1111",               // public IPv6 blocked when AllowIPv6=false
		"fc00::1",                            // ULA
		"fe80::1",                            // link-local
		"fec0::1",                            // deprecated site-local
		"64:ff9b::1.1.1.1",                   // NAT64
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

type stubResolver struct {
	ips []netip.Addr
	err error
}

func (s stubResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return s.ips, s.err
}

func TestSSRFGuardDialContextOffline(t *testing.T) {
	cfg := testConfig()
	g := newSSRFGuard(cfg)

	var dialedAddr string
	g.dialFn = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialedAddr = address
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	// 1. Mixed public + private DNS records must be rejected entirely (no dial)
	g.resolver = stubResolver{ips: []netip.Addr{
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("127.0.0.1"),
	}}
	if _, err := g.DialContext(context.Background(), "tcp", "mixed.example:443"); !errors.Is(err, errBlockedTarget) {
		t.Fatalf("expected errBlockedTarget for mixed records, got %v", err)
	}
	if dialedAddr != "" {
		t.Fatalf("expected no dial attempt on blocked DNS, got %s", dialedAddr)
	}

	// 2. All-public DNS records dial the validated literal IP directly
	g.resolver = stubResolver{ips: []netip.Addr{netip.MustParseAddr("1.1.1.1")}}
	conn, err := g.DialContext(context.Background(), "tcp", "safe.example:443")
	if err != nil {
		t.Fatalf("unexpected dial error: %v", err)
	}
	_ = conn.Close()
	if dialedAddr != "1.1.1.1:443" {
		t.Errorf("dialedAddr = %q, want 1.1.1.1:443", dialedAddr)
	}

	// 3. Disallowed port is blocked even before DNS
	if _, err := g.DialContext(context.Background(), "tcp", "safe.example:8443"); !errors.Is(err, errInvalidPort) {
		t.Fatalf("expected errInvalidPort, got %v", err)
	}

	// 4. Literal public IP dials directly; literal private IP is blocked
	dialedAddr = ""
	connLit, err := g.DialContext(context.Background(), "tcp", "1.1.1.1:443")
	if err != nil {
		t.Fatalf("unexpected literal public IP dial error: %v", err)
	}
	_ = connLit.Close()
	if dialedAddr != "1.1.1.1:443" {
		t.Errorf("literal dialedAddr = %q, want 1.1.1.1:443", dialedAddr)
	}
	if _, err := g.DialContext(context.Background(), "tcp", "127.0.0.1:80"); !errors.Is(err, errBlockedTarget) {
		t.Fatalf("expected errBlockedTarget for literal 127.0.0.1, got %v", err)
	}

	// 5. parseIPOrPrefix on wide IPv4-mapped IPv6 CIDR must not collapse into 0.0.0.0/0
	pfx, err := parseIPOrPrefix("::ffff:0:0/80")
	if err != nil {
		t.Fatalf("parseIPOrPrefix failed: %v", err)
	}
	if pfx.Addr().Is4() {
		t.Fatalf("expected IPv6 prefix preserved for ::ffff:0:0/80, got IPv4 %s", pfx)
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

	// Valid header token + RawPath %2F preservation + duplicate query params
	rGood := httptest.NewRequest("GET", "https://fetch.example.com/p/https/example.com/a%2Fb/c?k=1&k=2&v=3", nil)
	rGood.Header.Set("X-Proxy-Token", "secret-token-1234567890abcdef")
	plan := resolveRoute(cfg, rGood)
	if plan == nil {
		t.Fatalf("expected valid plan, got nil")
	}
	if got := plan.TargetURL.String(); got != "https://example.com/a%2Fb/c?k=1&k=2&v=3" {
		t.Errorf("target URL = %q, want %q", got, "https://example.com/a%2Fb/c?k=1&k=2&v=3")
	}

	// ForceQuery preservation (trailing '?')
	rFQ := httptest.NewRequest("GET", "https://fetch.example.com/p/https/example.com/path?", nil)
	rFQ.Header.Set("X-Proxy-Token", "secret-token-1234567890abcdef")
	planFQ := resolveRoute(cfg, rFQ)
	if planFQ == nil || !planFQ.TargetURL.ForceQuery || planFQ.TargetURL.String() != "https://example.com/path?" {
		t.Fatalf("ForceQuery not preserved: %+v", planFQ)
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
		xFwdAny   string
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
			xFwdAny:   req.Header.Get("X-Forwarded-Custom"),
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
	req.Header.Set("X-Forwarded-Custom", "should-strip")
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
	if hops[0].proxyTok != "" || hops[0].cookie != "" || hops[0].cfWarp != "" || hops[0].xFwdAny != "" || hops[0].customHop != "" {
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

func TestEarly413OnOversizedBody(t *testing.T) {
	cfg := testConfig()
	cfg.MaxRequestBodyBytes = 100
	gw := newGateway(cfg, newSSRFGuard(cfg))

	called := false
	gw.roundTripper = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		called = true
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})

	req := httptest.NewRequest("POST", "https://fetch.example.com/p/https/origin.example/upload", bytes.NewReader(make([]byte, 200)))
	req.Header.Set("X-Proxy-Token", "secret-token-1234567890abcdef")
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
	if called {
		t.Fatal("upstream RoundTrip should not be called when known Content-Length exceeds limit")
	}
}

type failingReader struct {
	sent bool
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent {
		f.sent = true
		n := copy(p, "partial-data")
		return n, nil
	}
	return 0, io.ErrUnexpectedEOF
}

func TestStreamInterruptedAbortsHandler(t *testing.T) {
	cfg := testConfig()
	gw := newGateway(cfg, newSSRFGuard(cfg))
	gw.roundTripper = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/octet-stream"}},
			Body:       io.NopCloser(&failingReader{}),
		}, nil
	})

	req := httptest.NewRequest("GET", "https://fetch.example.com/p/https/origin.example/file.bin", nil)
	req.Header.Set("X-Proxy-Token", "secret-token-1234567890abcdef")
	rec := httptest.NewRecorder()

	defer func() {
		r := recover()
		if r != http.ErrAbortHandler {
			t.Fatalf("expected panic(http.ErrAbortHandler) on stream error, got %v", r)
		}
	}()
	gw.ServeHTTP(rec, req)
}

func TestRangeAndSSEPassthrough(t *testing.T) {
	cfg := testConfig()
	gw := newGateway(cfg, newSSRFGuard(cfg))

	// Range 206 passthrough
	var gotRange string
	gw.roundTripper = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		gotRange = req.Header.Get("Range")
		return &http.Response{
			StatusCode: http.StatusPartialContent,
			Header: http.Header{
				"Content-Type":  []string{"application/octet-stream"},
				"Content-Range": []string{"bytes 0-3/10"},
			},
			Body: io.NopCloser(strings.NewReader("0123")),
		}, nil
	})
	req := httptest.NewRequest("GET", "https://fetch.example.com/p/https/origin.example/file.bin", nil)
	req.Header.Set("X-Proxy-Token", "secret-token-1234567890abcdef")
	req.Header.Set("Range", "bytes=0-3")
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusPartialContent || gotRange != "bytes=0-3" || rec.Body.String() != "0123" {
		t.Fatalf("Range passthrough failed: code=%d range=%q body=%q", rec.Code, gotRange, rec.Body.String())
	}

	// SSE streaming flush
	gw.roundTripper = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader("data: hi\n\n")),
		}, nil
	})
	reqSSE := httptest.NewRequest("GET", "https://fetch.example.com/p/https/origin.example/events", nil)
	reqSSE.Header.Set("X-Proxy-Token", "secret-token-1234567890abcdef")
	recSSE := httptest.NewRecorder()
	gw.ServeHTTP(recSSE, reqSSE)
	if recSSE.Code != http.StatusOK || !recSSE.Flushed || recSSE.Body.String() != "data: hi\n\n" {
		t.Fatalf("SSE passthrough failed: code=%d flushed=%v body=%q", recSSE.Code, recSSE.Flushed, recSSE.Body.String())
	}
}

func TestRedirectEdgeCasesAndChunked413(t *testing.T) {
	// 1. MAX_REDIRECTS=0 passes 302 through without following or returning 502
	cfg0 := testConfig()
	cfg0.MaxRedirects = 0
	gw0 := newGateway(cfg0, newSSRFGuard(cfg0))
	gw0.roundTripper = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"https://next.example/target"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})
	req0 := httptest.NewRequest("GET", "https://fetch.example.com/p/https/origin.example/start", nil)
	req0.Header.Set("X-Proxy-Token", "secret-token-1234567890abcdef")
	rec0 := httptest.NewRecorder()
	gw0.ServeHTTP(rec0, req0)
	if rec0.Code != http.StatusFound || rec0.Header().Get("Location") != "https://next.example/target" {
		t.Fatalf("MAX_REDIRECTS=0 got status=%d loc=%q, want 302", rec0.Code, rec0.Header().Get("Location"))
	}

	// 2. Exceeding MAX_REDIRECTS returns 502
	cfg1 := testConfig()
	cfg1.MaxRedirects = 1
	gw1 := newGateway(cfg1, newSSRFGuard(cfg1))
	gw1.roundTripper = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"https://origin.example/loop"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})
	reqLoop := httptest.NewRequest("GET", "https://fetch.example.com/p/https/origin.example/start", nil)
	reqLoop.Header.Set("X-Proxy-Token", "secret-token-1234567890abcdef")
	recLoop := httptest.NewRecorder()
	gw1.ServeHTTP(recLoop, reqLoop)
	if recLoop.Code != http.StatusBadGateway {
		t.Fatalf("redirect loop got status=%d, want 502", recLoop.Code)
	}

	// 3. Non-GET/HEAD (POST) receiving 307 returns 307 without replaying body
	postCalls := 0
	gw1.roundTripper = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		postCalls++
		return &http.Response{
			StatusCode: http.StatusTemporaryRedirect,
			Header:     http.Header{"Location": []string{"https://origin.example/other"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})
	reqPost := httptest.NewRequest("POST", "https://fetch.example.com/p/https/origin.example/submit", strings.NewReader("payload"))
	reqPost.Header.Set("X-Proxy-Token", "secret-token-1234567890abcdef")
	recPost := httptest.NewRecorder()
	gw1.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusTemporaryRedirect || postCalls != 1 {
		t.Fatalf("POST 307 got status=%d calls=%d, want 307 and 1 call", recPost.Code, postCalls)
	}

	// 4. Chunked (unknown ContentLength=-1) upload exceeding MaxRequestBodyBytes returns 413 via MaxBytesReader
	cfgChunk := testConfig()
	cfgChunk.MaxRequestBodyBytes = 32
	gwChunk := newGateway(cfgChunk, newSSRFGuard(cfgChunk))
	gwChunk.roundTripper = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		_, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})
	reqChunk := httptest.NewRequest("POST", "https://fetch.example.com/p/https/origin.example/upload", strings.NewReader(strings.Repeat("x", 100)))
	reqChunk.ContentLength = -1 // simulate chunked transfer
	reqChunk.Header.Set("X-Proxy-Token", "secret-token-1234567890abcdef")
	recChunk := httptest.NewRecorder()
	gwChunk.ServeHTTP(recChunk, reqChunk)
	if recChunk.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked oversized upload got status=%d, want 413", recChunk.Code)
	}
}
