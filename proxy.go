package main

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"time"
)

var (
	errTooManyRedirects = errors.New("too many redirects")
	errInvalidRedirect  = errors.New("invalid redirect location")
	errBodyTooLarge     = errors.New("request body exceeds limit")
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
// Prefix rules also strip all X-Forwarded-* and Cf-* headers.
var strippedInboundHeaders = map[string]struct{}{
	"Host":           {},
	"X-Proxy-Token":  {},
	"Cookie":         {},
	"Origin":         {},
	"Referer":        {},
	"X-Real-Ip":      {},
	"Forwarded":      {},
	"True-Client-Ip": {},
	"Cdn-Loop":       {},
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
		Proxy:                  nil, // Never read HTTP_PROXY/HTTPS_PROXY from env
		DialContext:            guard.DialContext,
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           16,
		MaxIdleConnsPerHost:    4,
		MaxConnsPerHost:        8,
		MaxResponseHeaderBytes: 128 << 10, // 128 KiB ceiling for upstream response headers
		IdleConnTimeout:        cfg.IdleConnTimeout,
		TLSHandshakeTimeout:    cfg.TLSHandshakeTimeout,
		ResponseHeaderTimeout:  cfg.ResponseHeaderTimeout,
		ExpectContinueTimeout:  2 * time.Second,
		DisableCompression:     true, // Preserve upstream compression end-to-end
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

	start := time.Now()
	resp, finalErr := g.doWithControlledRedirects(w, r, plan)
	if finalErr != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.Is(finalErr, errBodyTooLarge) || errors.As(finalErr, &maxBytesErr) {
			log.Printf("err=body_too_large route=%s method=%s dur=%s", plan.RouteTag, r.Method, time.Since(start).Round(time.Millisecond))
			http.Error(w, "request entity too large", http.StatusRequestEntityTooLarge)
			return
		}
		if errors.Is(finalErr, errBlockedTarget) || errors.Is(finalErr, errInvalidPort) {
			log.Printf("err=blocked_target route=%s method=%s dur=%s", plan.RouteTag, r.Method, time.Since(start).Round(time.Millisecond))
			http.Error(w, "target blocked", http.StatusForbidden)
			return
		}
		if r.Context().Err() != nil {
			log.Printf("err=client_cancelled route=%s method=%s dur=%s", plan.RouteTag, r.Method, time.Since(start).Round(time.Millisecond))
			return
		}
		log.Printf("err=%s route=%s method=%s dur=%s", classifyError(finalErr), plan.RouteTag, r.Method, time.Since(start).Round(time.Millisecond))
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

	written, copyErr := streamCopy(w, resp.Body, isStreamingResponse(resp))
	if copyErr != nil {
		if r.Context().Err() != nil {
			log.Printf("err=client_cancelled route=%s method=%s bytes=%d dur=%s",
				plan.RouteTag, r.Method, written, time.Since(start).Round(time.Millisecond))
			return
		}
		log.Printf("err=stream_interrupted route=%s method=%s bytes=%d dur=%s",
			plan.RouteTag, r.Method, written, time.Since(start).Round(time.Millisecond))
		// Response headers were already flushed; abort the stream so clients do not mistake
		// a truncated transfer for a clean 200 EOF.
		panic(http.ErrAbortHandler)
	}
}

func (g *Gateway) doWithControlledRedirects(w http.ResponseWriter, r *http.Request, plan *RoutePlan) (*http.Response, error) {
	curURL := cloneURL(plan.TargetURL)
	method := r.Method
	canFollow := (method == http.MethodGet || method == http.MethodHead) && g.cfg.MaxRedirects > 0
	strippedAuth := false

	// Fast-reject known oversized request bodies before dialing upstream.
	if method != http.MethodGet && method != http.MethodHead && g.cfg.MaxRequestBodyBytes > 0 {
		if r.ContentLength > g.cfg.MaxRequestBodyBytes {
			return nil, errBodyTooLarge
		}
	}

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
			_ = resp.Body.Close()
			return nil, errTooManyRedirects
		}

		nextURL, parseErr := curURL.Parse(loc)
		if parseErr != nil {
			_ = resp.Body.Close()
			return nil, errInvalidRedirect
		}
		nextURL.Scheme = strings.ToLower(nextURL.Scheme)
		hadUserInfo := nextURL.User != nil
		nextURL.User = nil

		// Never allow HTTPS -> HTTP downgrade on redirects.
		if curURL.Scheme == "https" && nextURL.Scheme != "https" {
			_ = resp.Body.Close()
			return nil, errBlockedTarget
		}

		// Validate redirect host & strict port policy before dialing.
		canonHost, _, valErr := ValidateTargetHostPort(nextURL.Scheme, nextURL.Host)
		if valErr != nil {
			_ = resp.Body.Close()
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

		// Close immediately without unbounded body draining to prevent slow-redirect stalls.
		_ = resp.Body.Close()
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
		// Strip all Cloudflare edge/tunnel and proxy-forwarding prefix headers.
		if strings.HasPrefix(ck, "Cf-") || strings.HasPrefix(ck, "X-Forwarded-") {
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

func streamCopy(w http.ResponseWriter, src io.Reader, flushEachChunk bool) (int64, error) {
	bufPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(bufPtr)
	buf := *bufPtr

	if !flushEachChunk {
		return io.CopyBuffer(w, src, buf)
	}

	rc := http.NewResponseController(w)
	var total int64
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			wn, wErr := w.Write(buf[:n])
			total += int64(wn)
			if wErr != nil {
				return total, wErr
			}
			if wn != n {
				return total, io.ErrShortWrite
			}
			if fErr := rc.Flush(); fErr != nil && !errors.Is(fErr, http.ErrNotSupported) {
				return total, fErr
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				return total, nil
			}
			return total, rErr
		}
	}
}

func classifyError(err error) string {
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, errBlockedTarget), errors.Is(err, errInvalidPort):
		return "blocked_target"
	case errors.Is(err, errTooManyRedirects):
		return "too_many_redirects"
	case errors.Is(err, errInvalidRedirect):
		return "invalid_redirect"
	case errors.Is(err, errBodyTooLarge):
		return "body_too_large"
	case errors.Is(err, context.Canceled):
		return "client_cancelled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns_error"
	}
	var tlsErr *tls.RecordHeaderError
	if errors.As(err, &tlsErr) {
		return "tls_error"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "dial_or_header_timeout"
	}
	return "upstream_error"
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

func writeStealthNotFound(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write([]byte("404 page not found\n"))
}
