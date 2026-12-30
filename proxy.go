package main

import (
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
)

// Hop-by-hop headers removed on both requests and responses per RFC 9110.
var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Proxy-Connection":    {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailer":             {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

// Inbound gateway / CDN / client privacy headers stripped before forwarding upstream.
var strippedInboundHeaders = map[string]struct{}{
	"Host":              {},
	"X-Proxy-Token":     {},
	"Cookie":            {},
	"Origin":            {},
	"Referer":           {},
	"X-Forwarded-For":   {},
	"X-Forwarded-Host":  {},
	"X-Forwarded-Proto": {},
	"X-Forwarded-Port":  {},
	"X-Real-Ip":         {},
	"Forwarded":         {},
	"True-Client-Ip":    {},
	"Cdn-Loop":          {},
}

// Sensitive headers permanently stripped on cross-origin redirects (prevents A->B->A leakage).
var sensitiveRedirectHeaders = []string{
	"Authorization",
	"Proxy-Authorization",
	"Cookie",
	"X-Api-Key",
	"Api-Key",
	"Private-Token",
	"X-Gitlab-Token",
	"X-Goog-Api-Key",
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32<<10)
		return &b
	},
}

// Gateway implements http.Handler with SSRF-protected transport and controlled redirects.
type Gateway struct {
	cfg          *Config
	guard        *SSRFGuard
	transport    *http.Transport
	roundTripper http.RoundTripper
	sem          chan struct{}
}

func newGateway(cfg *Config, guard *SSRFGuard) *Gateway {
	tr := &http.Transport{
		Proxy:                 nil, // Never read HTTP_PROXY/HTTPS_PROXY from env
		DialContext:           guard.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		MaxConnsPerHost:       32,
		IdleConnTimeout:       cfg.IdleConnTimeout,
		TLSHandshakeTimeout:   cfg.TLSHandshakeTimeout,
		ResponseHeaderTimeout: cfg.ResponseHeaderTimeout,
		ExpectContinueTimeout: 2 * 1e9, // 2s
		DisableCompression:    true,    // Preserve upstream compression end-to-end
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	return &Gateway{
		cfg:          cfg,
		guard:        guard,
		transport:    tr,
		roundTripper: tr,
		sem:          make(chan struct{}, cfg.MaxConcurrent),
	}
}

func (g *Gateway) CloseIdleConnections() {
	g.transport.CloseIdleConnections()
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	plan := resolveRoute(g.cfg, r)
	if plan == nil {
		writeStealthNotFound(w)
		return
	}

	select {
	case g.sem <- struct{}{}:
		defer func() { <-g.sem }()
	default:
		http.Error(w, "service busy", http.StatusServiceUnavailable)
		return
	}

	resp, finalErr := g.doWithControlledRedirects(w, r, plan)
	if finalErr != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(finalErr, &maxBytesErr) {
			http.Error(w, "request entity too large", http.StatusRequestEntityTooLarge)
			return
		}
		if errors.Is(finalErr, errBlockedTarget) || errors.Is(finalErr, errInvalidPort) {
			log.Printf("blocked route=%s method=%s err=%v", plan.RouteTag, r.Method, finalErr)
			http.Error(w, "target blocked", http.StatusForbidden)
			return
		}
		if r.Context().Err() != nil {
			return
		}
		log.Printf("upstream_err route=%s method=%s err=%v", plan.RouteTag, r.Method, finalErr)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	dstHdr := w.Header()
	copySafeResponseHeaders(dstHdr, resp.Header)
	applySandboxHeaders(dstHdr)

	w.WriteHeader(resp.StatusCode)
	if r.Method == http.MethodHead || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		return
	}

	_ = streamCopy(w, resp.Body, isStreamingResponse(resp))
}

func (g *Gateway) doWithControlledRedirects(w http.ResponseWriter, r *http.Request, plan *RoutePlan) (*http.Response, error) {
	curURL := cloneURL(plan.TargetURL)
	method := r.Method
	canFollow := method == http.MethodGet || method == http.MethodHead
	strippedAuth := false

	for hop := 0; ; hop++ {
		var body io.ReadCloser
		var contentLen int64
		if hop == 0 && method != http.MethodGet && method != http.MethodHead {
			if g.cfg.MaxRequestBodyBytes > 0 && r.Body != nil {
				body = http.MaxBytesReader(w, r.Body, g.cfg.MaxRequestBodyBytes)
			} else {
				body = r.Body
			}
			contentLen = r.ContentLength
		}

		outReq, err := http.NewRequestWithContext(r.Context(), method, curURL.String(), body)
		if err != nil {
			return nil, err
		}
		outReq.URL = cloneURL(curURL)
		outReq.Host = curURL.Host
		if body != nil {
			outReq.ContentLength = contentLen
		}

		copySafeRequestHeaders(outReq.Header, r.Header, strippedAuth)

		resp, err := g.roundTripper.RoundTrip(outReq)
		if err != nil {
			return nil, err
		}

		if !canFollow || !isRedirectStatus(resp.StatusCode) {
			return resp, nil
		}

		loc := resp.Header.Get("Location")
		if loc == "" {
			return resp, nil
		}

		if hop >= g.cfg.MaxRedirects {
			drainAndClose(resp.Body)
			return nil, errors.New("too many redirects")
		}

		nextURL, parseErr := curURL.Parse(loc)
		if parseErr != nil {
			drainAndClose(resp.Body)
			return nil, errors.New("invalid redirect location")
		}
		nextURL.Scheme = strings.ToLower(nextURL.Scheme)
		hadUserInfo := nextURL.User != nil
		nextURL.User = nil

		// Never allow HTTPS -> HTTP downgrade on redirects.
		if curURL.Scheme == "https" && nextURL.Scheme != "https" {
			drainAndClose(resp.Body)
			return nil, errBlockedTarget
		}

		// Validate redirect host & strict port policy before dialing.
		canonHost, _, valErr := ValidateTargetHostPort(nextURL.Scheme, nextURL.Host)
		if valErr != nil {
			drainAndClose(resp.Body)
			return nil, valErr
		}
		if strings.Contains(canonHost, ":") {
			nextURL.Host = "[" + canonHost + "]"
		} else {
			nextURL.Host = canonHost
		}

		// Permanently strip auth headers once a redirect crosses origin or carries userinfo (guards A->B->A).
		if hadUserInfo || !sameOrigin(curURL, nextURL) {
			strippedAuth = true
		}

		drainAndClose(resp.Body)
		curURL = nextURL
	}
}

func copySafeRequestHeaders(dst, src http.Header, strippedAuth bool) {
	connTokens := parseConnectionTokens(src)

	for k, vals := range src {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		if _, isHop := hopByHopHeaders[ck]; isHop {
			continue
		}
		if _, isConnHop := connTokens[ck]; isConnHop {
			continue
		}
		if _, isStripped := strippedInboundHeaders[ck]; isStripped {
			continue
		}
		// Strip all Cloudflare edge/tunnel headers (Cf-Connecting-Ip, Cf-Ray, Cf-Warp-Tag-Id, etc.).
		if strings.HasPrefix(ck, "Cf-") {
			continue
		}
		dst[ck] = append([]string(nil), vals...)
	}

	if strippedAuth {
		for _, h := range sensitiveRedirectHeaders {
			dst.Del(h)
		}
	}

	if dst.Get("User-Agent") == "" {
		dst.Set("User-Agent", "fetchgate/1.0")
	}
}

func copySafeResponseHeaders(dst, src http.Header) {
	connTokens := parseConnectionTokens(src)

	for k, vals := range src {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		if _, isHop := hopByHopHeaders[ck]; isHop {
			continue
		}
		if _, isConnHop := connTokens[ck]; isConnHop {
			continue
		}
		if ck == "Set-Cookie" || ck == "Set-Cookie2" || ck == "Strict-Transport-Security" || ck == "Public-Key-Pins" {
			continue
		}
		dst[ck] = append([]string(nil), vals...)
	}
}

func applySandboxHeaders(h http.Header) {
	h.Set("Cache-Control", "private, no-store")
	h.Set("Pragma", "no-cache")
	appendVary(h, "X-Proxy-Token")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
}

func appendVary(h http.Header, token string) {
	for _, existing := range h.Values("Vary") {
		for _, part := range strings.Split(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return
			}
		}
	}
	h.Add("Vary", token)
}

func isStreamingResponse(resp *http.Response) bool {
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "text/event-stream") || strings.Contains(ct, "application/x-ndjson")
}

func streamCopy(w http.ResponseWriter, src io.Reader, flushEachChunk bool) error {
	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	buf := *bufPtr

	if !flushEachChunk {
		_, err := io.CopyBuffer(w, src, buf)
		return err
	}

	rc := http.NewResponseController(w)
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			if _, wErr := w.Write(buf[:n]); wErr != nil {
				return wErr
			}
			_ = rc.Flush()
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				return nil
			}
			return rErr
		}
	}
}

func parseConnectionTokens(h http.Header) map[string]struct{} {
	var tokens map[string]struct{}
	for _, v := range h.Values("Connection") {
		for _, field := range strings.Split(v, ",") {
			name := strings.TrimSpace(field)
			if name == "" {
				continue
			}
			if tokens == nil {
				tokens = make(map[string]struct{}, 4)
			}
			tokens[textproto.CanonicalMIMEHeaderKey(name)] = struct{}{}
		}
	}
	return tokens
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func sameOrigin(a, b *url.URL) bool {
	sa := strings.ToLower(a.Scheme)
	sb := strings.ToLower(b.Scheme)
	if sa != sb {
		return false
	}
	ha, pa, errA := ValidateTargetHostPort(sa, a.Host)
	hb, pb, errB := ValidateTargetHostPort(sb, b.Host)
	if errA != nil || errB != nil {
		return false
	}
	ha = strings.TrimRight(strings.ToLower(ha), ".")
	hb = strings.TrimRight(strings.ToLower(hb), ".")
	return ha == hb && pa == pb
}

func cloneURL(u *url.URL) *url.URL {
	if u == nil {
		return nil
	}
	c := *u
	return &c
}

func drainAndClose(rc io.ReadCloser) {
	if rc == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(rc, 4096))
	_ = rc.Close()
}

func writeStealthNotFound(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("404 page not found\n"))
}
