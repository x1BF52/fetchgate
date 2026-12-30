#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
XFETCH="${SCRIPT_DIR}/xfetch"

TMP_BIN="$(mktemp -d)"
trap 'rm -rf "$TMP_BIN"' EXIT

# Fake curl records argv and -K config content without making network calls.
cat > "${TMP_BIN}/fake-curl" << 'EOF'
#!/usr/bin/env bash
echo "ARGV: $*"
for ((i=1; i<=$#; i++)); do
  if [ "${!i}" = "-K" ]; then
    next=$((i+1))
    echo "CFG:"
    cat "${!next}"
  fi
done
EOF
chmod +x "${TMP_BIN}/fake-curl"

export XFETCH_GATEWAY="https://fetch.example.com"
export XFETCH_TOKEN="test-token-1234567890abcdef123456"
export XFETCH_CURL_BIN="${TMP_BIN}/fake-curl"

# 1. Valid simple GET + -fsSL stripping + -q first + config directives
out="$("$XFETCH" -fsSL https://api.github.com/zen)"
grep -q 'ARGV: -q -sS -K .* -fsS https://fetch.example.com/p/https/api.github.com/zen' <<< "$out"
grep -q 'header = "X-Proxy-Token: test-token-1234567890abcdef123456"' <<< "$out"
grep -q 'proto = "=https"' <<< "$out"
grep -q '^no-location$' <<< "$out"
grep -q '^globoff$' <<< "$out"

# 2. Allowlisted value option with URL inside header is not rewritten
out="$("$XFETCH" -X POST -H "X-Origin: https://untouched.example" --data-raw '{"a":1}' -- https://httpbin.org/post)"
grep -q 'X-Origin: https://untouched.example' <<< "$out"
grep -q 'https://fetch.example.com/p/https/httpbin.org/post' <<< "$out"

# 3. --url= form rewritten
out="$("$XFETCH" --url=https://go.dev/VERSION?m=text)"
grep -q -- '--url=https://fetch.example.com/p/https/go.dev/VERSION?m=text' <<< "$out"

# 4. Reject disallowed/unknown options and multi-URL / non-http(s) schemes
for bad_cmd in \
  "-v https://example.com" \
  "-K /etc/passwd https://example.com" \
  "-sK /etc/passwd https://example.com" \
  "-x http://127.0.0.1:8080 https://example.com" \
  "-xL http://127.0.0.1:8080 https://example.com" \
  "--next https://a.example https://b.example" \
  "https://a.example https://b.example" \
  "file:///etc/passwd" \
  "--url=file:///etc/passwd"; do
  # shellcheck disable=SC2086
  if "$XFETCH" $bad_cmd >/dev/null 2>&1; then
    echo "FAIL: expected rejection for: $bad_cmd" >&2
    exit 1
  fi
done

# 5. Reject non-https gateway URL
if XFETCH_GATEWAY="http://fetch.example.com" "$XFETCH" https://example.com >/dev/null 2>&1; then
  echo "FAIL: expected rejection for http:// XFETCH_GATEWAY" >&2
  exit 1
fi

echo "PASS: all xfetch allowlist regression tests passed"
