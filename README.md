# fetchgate

A minimal, zero-dependency Go HTTP reverse-fetch gateway designed for CLI tools, `git`, SDKs, and AI agents running in restricted network environments.

Runs as a hardened `FROM scratch` read-only container (~5 MiB idle RSS, ~6 MB static binary).

## Features

- **Zero external dependencies**: pure Go standard library (`net/http`, `net/netip`, `crypto/sha256`, `crypto/subtle`).
- **Stealth authentication**:
  - Primary route: `/p/<http|https>/<host>/<path>` authenticated via `X-Proxy-Token` header (does not conflict with upstream `Authorization`).
  - Optional route: `/pt/<token>/<http|https>/<host>/<path>` (disabled by default via `ALLOW_PATH_TOKEN=false`).
  - Constant-time comparison on fixed 32-byte SHA-256 digests; unauthenticated or invalid requests always return an identical stealth `404`.
- **Defense-in-depth SSRF protection**:
  - Strict port allowlist (`http` → `80`, `https` → `443`).
  - Single DNS resolution with all returned IPs verified before dialing the validated literal IP directly (prevents DNS rebinding & split-horizon probes).
  - Unmaps IPv4-mapped IPv6 (`::ffff:0:0/96`), blocks RFC1918, loopback, link-local / cloud metadata, CGNAT, ULA, NAT64, IPv4-compatible IPv6 (`::/96`), local interface addresses, and user-configured `BLOCKED_IPS` (e.g., host's own public IPs).
  - IPv6 egress disabled by default (`ALLOW_IPV6=false`).
- **Controlled server-side redirects**:
  - Follows up to `MAX_REDIRECTS` (default `5`) on `GET`/`HEAD` requests.
  - Rejects `HTTPS → HTTP` downgrades and non-standard redirect ports.
  - Strips `Authorization`, `Cookie`, `X-Api-Key`, etc. permanently on cross-origin redirects (prevents `A → B → A` credential replay).
- **Header sanitization & CLI sandboxing**:
  - Strips inbound `X-Proxy-Token`, `Cookie`, `Origin`, `Referer`, `X-Forwarded-*`, all `Cf-*` edge headers, and dynamic `Connection`-listed hop-by-hop headers.
  - Strips outbound `Set-Cookie` / `HSTS` / `HPKP` and enforces `Content-Security-Policy: sandbox; default-src 'none'`, `X-Content-Type-Options: nosniff`, `Cache-Control: private, no-store`, and `Vary: X-Proxy-Token`.
- **Streaming-ready**: preserves upstream compression (`DisableCompression: true`), streams large downloads with pooled 32 KiB buffers, and auto-flushes `text/event-stream` / `application/x-ndjson`.

## Quick Start (Docker Compose)

```bash
git clone https://github.com/x1BF52/fetchgate.git
cd fetchgate

cp env.example env
chmod 600 env
# Edit ./env: set PROXY_TOKEN (openssl rand -hex 32) and BLOCKED_IPS (your server's public IP)

docker compose up -d --build
```

The container binds to `127.0.0.1:8081` only. Expose it behind Cloudflare Tunnel, Nginx, or Caddy with HTTPS, and configure **Bypass Cache** on your CDN/edge for the gateway hostname.

## Configuration

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PROXY_TOKEN` / `PROXY_TOKENS` | *(empty)* | Secret token(s), comma-separated. Required to enable `/p/`. |
| `ALLOW_PATH_TOKEN` | `false` | Enable `/pt/<token>/<scheme>/<host>/<path>` path-token route. |
| `BLOCKED_IPS` | *(empty)* | Extra blocked IPv4/IPv6 addresses or CIDRs (add your host's own public IPs). |
| `ALLOW_IPV6` | `false` | Allow dialing validated public IPv6 addresses. |
| `LISTEN_ADDR` | `:8081` | Main HTTP listen address. |
| `HEALTH_LISTEN_ADDR` | `127.0.0.1:18081` | Container-local `/healthz` listener used by `-healthcheck`. |
| `MAX_REDIRECTS` | `5` | Maximum server-side redirects for `GET`/`HEAD` (`0–10`). |
| `MAX_CONCURRENT` | `64` | Maximum in-flight requests (`503` when exceeded). |
| `MAX_REQUEST_BODY_BYTES` | `104857600` | Request body size limit (100 MiB). |
| `DIAL_TIMEOUT` | `10s` | Upstream TCP dial timeout. |
| `TLS_HANDSHAKE_TIMEOUT` | `10s` | Upstream TLS handshake timeout. |
| `RESPONSE_HEADER_TIMEOUT` | `120s` | Upstream response header timeout. |
| `IDLE_CONN_TIMEOUT` | `60s` | Upstream idle keep-alive connection timeout. |

## Usage

### `curl`

Do **not** pass `-L`; redirects are followed server-side with SSRF checks.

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

`xfetch` rewrites `http(s)://` target URLs automatically (the gateway URL itself must use `https://`), strips `-L`/`-sSL` flags, blocks proxy/config leak options, and injects `X-Proxy-Token` via process substitution (`-K <(...)`) so the token stays out of `ps`/argv while keeping `stdin` free for `POST -d @-`.

### Git integration (`~/.gitconfig`)

```ini
[http "https://fetch.example.com/"]
	extraHeader = X-Proxy-Token: <TOKEN>
[url "https://fetch.example.com/p/https/github.com/"]
	insteadOf = https://github.com/
[url "https://fetch.example.com/p/https/gitlab.com/"]
	insteadOf = https://gitlab.com/
[url "https://fetch.example.com/p/https/huggingface.co/"]
	insteadOf = https://huggingface.co/
[credential]
	helper = store
	useHttpPath = true
[credential "https://fetch.example.com/p/https/github.com/"]
	useHttpPath = false
```

## Development

```bash
go vet ./...
go test -v -race ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o fetchgate .
```

## License

[MIT](LICENSE)
