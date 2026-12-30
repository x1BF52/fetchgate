# fetchgate

A minimal, zero-dependency Go HTTP reverse-fetch gateway designed for CLI tools, `git`, SDKs, and AI agents running in restricted network environments.

Runs as a hardened `FROM scratch` read-only container (~5 MiB idle RSS, ~6 MB static binary). Not intended for interactive browser rendering.

## Features

- **Zero external dependencies**: pure Go standard library (`net/http`, `net/netip`, `crypto/sha256`, `crypto/subtle`).
- **Stealth authentication**:
  - Primary route: `/p/<http|https>/<host>/<path>` authenticated via `X-Proxy-Token` header (does not conflict with upstream `Authorization`).
  - Optional route: `/pt/<token>/<http|https>/<host>/<path>` (disabled by default via `ALLOW_PATH_TOKEN=false`).
  - Constant-time comparison on fixed 32-byte SHA-256 digests; supports multiple comma-separated tokens (`PROXY_TOKENS`) for per-client revocation.
  - Rejects empty, short (<24 chars), or placeholder tokens on startup; unauthenticated or malformed requests always return an identical stealth `404`.
- **Defense-in-depth SSRF protection**:
  - Strict port allowlist (`http` → `80`, `https` → `443`).
  - Single DNS resolution under a bounded timeout budget with all returned IPs verified before dialing the validated literal IP directly (prevents DNS rebinding & split-horizon probes).
  - Unmaps IPv4-mapped IPv6 (`::ffff:0:0/96`), blocks RFC1918, loopback, link-local / cloud metadata, CGNAT, ULA, NAT64, IPv4-compatible IPv6 (`::/96`), local interface addresses, and user-configured `BLOCKED_IPS`.
  - IPv6 egress disabled by default (`ALLOW_IPV6=false`).
- **Controlled server-side redirects**:
  - Follows up to `MAX_REDIRECTS` (default `5`) on **`GET` / `HEAD` only** (non-`GET`/`HEAD` requests return `3xx` as-is without buffering/replaying request bodies).
  - Rejects `HTTPS → HTTP` downgrades and non-standard redirect ports.
  - Strips `Authorization`, `Cookie`, `X-Api-Key`, etc. permanently on cross-origin redirects (prevents `A → B → A` credential replay).
- **Header sanitization & CLI sandboxing**:
  - Strips inbound `X-Proxy-Token`, `Cookie`, `Origin`, `Referer`, all `X-Forwarded-*` and `Cf-*` headers, `Forwarded`, `X-Real-Ip`, `True-Client-Ip`, `Cdn-Loop`, and dynamic `Connection`-listed hop-by-hop headers.
  - Strips outbound `Set-Cookie` / `HSTS` / `HPKP` and enforces `Content-Security-Policy: sandbox; default-src 'none'`, `X-Content-Type-Options: nosniff`, `Cache-Control: private, no-store`, and `Vary: X-Proxy-Token`.
- **Streaming & resource bounds**:
  - Conservative defaults tuned for 64 MiB containers (`MAX_CONCURRENT=16`, `MaxIdleConns=16`, `MaxConnsPerHost=8`, `MaxResponseHeaderBytes=128 KiB`).
  - Early `413` rejection when `Content-Length` exceeds `MAX_REQUEST_BODY_BYTES`, plus `http.MaxBytesReader` for chunked uploads.
  - Preserves upstream compression (`DisableCompression: true`), auto-flushes `text/event-stream` / `application/x-ndjson`, and aborts the HTTP stream (`http.ErrAbortHandler`) on mid-stream upstream errors instead of silently returning truncated `200` responses.

## Quick Start (Docker Compose)

```bash
git clone https://github.com/x1BF52/fetchgate.git
cd fetchgate

cp env.example env
chmod 600 env
# Set PROXY_TOKEN (e.g. `openssl rand -hex 32`) and BLOCKED_IPS (your host's public IPv4/IPv6)
```

> **Deployment checklist**: Inside a Docker network namespace, `net.InterfaceAddrs()` only sees container interfaces. Always add your server's own public IPv4/IPv6 addresses to `BLOCKED_IPS` in `./env`.

```bash
docker compose up -d --build
```

The container binds to `127.0.0.1:8081` only. Expose it behind Cloudflare Tunnel, Nginx, or Caddy with HTTPS, and configure **Bypass Cache** on your CDN/edge for the gateway hostname.

## Configuration

All numeric, boolean, and duration variables are strictly validated (invalid values fail fast at startup rather than silently falling back).

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PROXY_TOKEN` / `PROXY_TOKENS` | *(required)* | Secret token(s), comma-separated, ≥24 chars each. |
| `BLOCKED_IPS` | *(empty)* | Extra blocked IPv4/IPv6 addresses or CIDRs (add your host's public IPs). |
| `ALLOW_PATH_TOKEN` | `false` | Enable `/pt/<token>/<scheme>/<host>/<path>` path-token route. |
| `ALLOW_IPV6` | `false` | Allow dialing validated public IPv6 addresses. |
| `LISTEN_ADDR` | `:8081` | Main HTTP listen address. |
| `HEALTH_LISTEN_ADDR` | `127.0.0.1:18081` | Container-local `/healthz` listener used by `-healthcheck`. |
| `MAX_REDIRECTS` | `5` | Maximum server-side redirects for `GET`/`HEAD` (`0–10`). |
| `MAX_CONCURRENT` | `16` | Maximum in-flight requests (`503` when exceeded). |
| `MAX_REQUEST_BODY_BYTES` | `104857600` | Request body size limit (100 MiB, must be `> 0`). |
| `DIAL_TIMEOUT` | `10s` | Total budget for DNS lookup + TCP dial per upstream attempt. |
| `TLS_HANDSHAKE_TIMEOUT` | `10s` | Upstream TLS handshake timeout. |
| `RESPONSE_HEADER_TIMEOUT` | `120s` | Upstream response header timeout. |
| `IDLE_CONN_TIMEOUT` | `60s` | Upstream idle keep-alive connection timeout. |

## Usage

### `curl`

Do **not** pass `-L`; redirects for `GET`/`HEAD` are followed server-side with SSRF checks.

```bash
curl -sS -H "X-Proxy-Token: <TOKEN>" \
  "https://fetch.example.com/p/https/api.github.com/zen"

# Download a file
curl -sS -H "X-Proxy-Token: <TOKEN>" -o release.tar.gz \
  "https://fetch.example.com/p/https/github.com/owner/repo/releases/download/v1.0.0/app.tar.gz"
```

### Portable CLI wrapper (`scripts/xfetch`)

```bash
chmod +x scripts/xfetch
echo "https://fetch.example.com" > scripts/xfetch.gateway
echo "<TOKEN>" > scripts/xfetch.token && chmod 600 scripts/xfetch.token
ln -sf "$(pwd)/scripts/xfetch" /usr/local/bin/xfetch

xfetch https://api.github.com/zen
xfetch -o out.bin https://example.com/file.bin
```

`xfetch` enforces a strict option allowlist (`-s/-S/-f/-i/-I/-O/-N/-H/-X/-d/--data*/--json/-F/-o/-D/-u/-A/-r/-C/-m/--connect-timeout/-w/-T/--url/--compressed`), requires exactly one `http(s)://` target URL, requires an `https://` gateway URL, disables `~/.curlrc` (`curl -q`), forces `proto = "=https"` and `no-location`, strips `-L`/`-sSL`, and injects `X-Proxy-Token` via process substitution (`-K <(...)`) so the token stays out of `ps`/argv while keeping `stdin` free for `POST -d @-`.

### Git integration (`~/.gitconfig`)

Use a **dedicated gateway token** (via `PROXY_TOKENS`) for Git so it can be rotated independently from CLI/AI tokens, and keep `useHttpPath = true` to avoid sharing credentials across different upstream hosts behind the same gateway:

```ini
[http "https://fetch.example.com/"]
	extraHeader = X-Proxy-Token: <GIT_DEDICATED_TOKEN>
[url "https://fetch.example.com/p/https/github.com/"]
	insteadOf = https://github.com/
[url "https://fetch.example.com/p/https/gitlab.com/"]
	insteadOf = https://gitlab.com/
[url "https://fetch.example.com/p/https/huggingface.co/"]
	insteadOf = https://huggingface.co/
[credential]
	useHttpPath = true
```

> Note: Public HTTPS clone/fetch works out of the box. Private repositories, large pushes, and Git LFS depend on your credential helper, `MAX_REQUEST_BODY_BYTES`, and upstream redirect behavior; keep your `.gitconfig` mode `600` and never commit it to public dotfiles.

## Development

```bash
go vet ./...
go test -v -race ./...
bash scripts/test_xfetch.sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o fetchgate .
```

## License

[MIT](LICENSE)
