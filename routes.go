package main

import (
	"net/http"
	"net/url"
	"strings"
)

// RoutePlan describes the resolved upstream target for an authenticated generic proxy request.
type RoutePlan struct {
	TargetURL *url.URL
	RouteTag  string // sanitized label for logs (never contains token)
}

// resolveRoute parses /p/<scheme>/<host>[/<rest>] (with X-Proxy-Token header)
// and optionally /pt/<token>/<scheme>/<host>[/<rest>] (when ALLOW_PATH_TOKEN=true).
// Returns nil on auth failure or invalid route (caller replies with stealth 404).
func resolveRoute(cfg *Config, r *http.Request) *RoutePlan {
	escPath := r.URL.EscapedPath()
	if escPath == "" || escPath == "/" {
		return nil
	}

	// 1. Header token mode (primary): /p/<scheme>/<host>[/<rest>]
	if strings.HasPrefix(escPath, "/p/") {
		if !cfg.VerifyToken(r.Header.Get("X-Proxy-Token")) {
			return nil
		}
		target := parseGenericTarget(escPath[len("/p/"):], r.URL.RawQuery, r.URL.ForceQuery)
		if target == nil {
			return nil
		}
		return &RoutePlan{
			TargetURL: target,
			RouteTag:  "p:" + target.Host,
		}
	}

	// 2. Optional path token mode: /pt/<token>/<scheme>/<host>[/<rest>]
	if cfg.AllowPathToken && strings.HasPrefix(escPath, "/pt/") {
		after := escPath[len("/pt/"):]
		slash := strings.IndexByte(after, '/')
		if slash <= 0 {
			return nil
		}
		tok, err := url.PathUnescape(after[:slash])
		if err != nil || !cfg.VerifyToken(tok) {
			return nil
		}
		target := parseGenericTarget(after[slash+1:], r.URL.RawQuery, r.URL.ForceQuery)
		if target == nil {
			return nil
		}
		return &RoutePlan{
			TargetURL: target,
			RouteTag:  "pt:" + target.Host,
		}
	}

	return nil
}

// parseGenericTarget parses "<scheme>/<host>[/<escapedRest>]" into a validated upstream URL.
func parseGenericTarget(afterPrefix, rawQuery string, forceQuery bool) *url.URL {
	slash1 := strings.IndexByte(afterPrefix, '/')
	if slash1 <= 0 {
		return nil
	}
	scheme := strings.ToLower(afterPrefix[:slash1])
	rem := afterPrefix[slash1+1:]
	if rem == "" {
		return nil
	}

	var rawHost, escapedRest string
	if slash2 := strings.IndexByte(rem, '/'); slash2 >= 0 {
		rawHost = rem[:slash2]
		escapedRest = rem[slash2+1:]
	} else {
		rawHost = rem
		escapedRest = ""
	}

	canonHost, _, err := ValidateTargetHostPort(scheme, rawHost)
	if err != nil {
		return nil
	}

	hostOut := canonHost
	if strings.Contains(canonHost, ":") {
		hostOut = "[" + canonHost + "]"
	}

	u := &url.URL{
		Scheme:     scheme,
		Host:       hostOut,
		RawQuery:   rawQuery,
		ForceQuery: forceQuery,
	}
	if !setEscapedPath(u, escapedRest) {
		return nil
	}
	return u
}

// setEscapedPath sets u.Path and u.RawPath while preserving percent-encoded slashes (%2F).
func setEscapedPath(u *url.URL, escapedRest string) bool {
	if escapedRest == "" {
		u.Path = "/"
		u.RawPath = ""
		return true
	}
	fullEsc := "/" + escapedRest
	decoded, err := url.PathUnescape(fullEsc)
	if err != nil {
		return false
	}
	for i := 0; i < len(decoded); i++ {
		if decoded[i] < 0x20 || decoded[i] == 0x7f {
			return false
		}
	}
	u.Path = decoded
	u.RawPath = fullEsc
	return true
}
