# ntlm-proxy

A lightweight, zero-dependency local proxy that handles NTLMv2 authentication with corporate proxy servers. Written in pure Python 3 — runs on macOS, Linux, and Windows with no `pip install` required.

## Problem

Corporate proxies often use NTLMv2 authentication. Many developer tools (`curl`, `git`, `npm`, `pip`, `brew`, `docker`, etc.) don't natively support NTLM. This proxy sits between your tools and the corporate proxy, injecting NTLMv2 credentials transparently.

```
┌──────────┐       ┌────────────┐       ┌──────────────┐       ┌──────────┐
│ curl/git │──────>│ ntlm-proxy │──────>│ Corp Proxy   │──────>│ Internet │
│ npm/pip  │:3128  │ (local)    │ NTLM  │ (upstream)   │       │          │
└──────────┘       └────────────┘       └──────────────┘       └──────────┘
```

## Features

- **Zero dependencies** — Python 3 standard library only
- **macOS native** — includes pure-Python MD4 (OpenSSL 3.0+ dropped MD4)
- **HTTP + HTTPS** — handles both plain HTTP and CONNECT tunneling
- **Connection pooling** — reuses authenticated upstream connections with TTL and health checks
- **Upstream failover** — comma-separated proxy list with automatic health tracking and recovery
- **No-proxy bypass** — domain wildcards, IP addresses, and CIDR ranges (e.g. `.corp.com,10.0.0.0/8`)
- **Response streaming** — memory-efficient body forwarding (Content-Length, chunked, connection-close)
- **Buffered I/O** — 8 KB socket read buffer replaces byte-by-byte reads
- **Thread pool** — bounded concurrency via `ThreadPoolExecutor` (default 128 workers)
- **Safety limits** — header count/size caps, request smuggling detection, client timeouts
- **Daemon mode** — background operation with PID file and log file (macOS/Linux)
- **Multiple config sources** — CLI args, config file, environment variables
- **Self-test** — built-in crypto verification with RFC 1320 test vectors (20 checks)
- **Probe** — single-shot connectivity test before launching the full proxy
- **Graceful shutdown** — responds to SIGINT/SIGTERM, cleans up connection pool

## Requirements

- Python 3.6+
- No external packages

## Quick Start

```bash
# Clone the repo
git clone https://github.com/YOUR_ORG/proxy-ntlm.git
cd proxy-ntlm

# Verify crypto is working
python3 ntlm_proxy.py --test

# Start the proxy (will prompt for password)
python3 ntlm_proxy.py \
  --proxy proxy.corp.com:8080 \
  --domain CORP \
  --username jsmith
```

In another terminal:

```bash
export http_proxy=http://127.0.0.1:3128
export https_proxy=http://127.0.0.1:3128
export no_proxy=localhost,127.0.0.1,.corp.com

# Now use tools normally
curl https://example.com
pip install requests
npm install express
brew update
git clone https://github.com/user/repo
```

## Installation

No installation needed. Copy `ntlm_proxy.py` anywhere and run it with Python 3.

Optionally, make it executable:

```bash
chmod +x ntlm_proxy.py
./ntlm_proxy.py --proxy proxy.corp.com:8080 --domain CORP --username jsmith
```

## Configuration

Settings are merged in order of precedence (highest last):

1. Defaults
2. Config file (`--config`)
3. Environment variables
4. CLI arguments

### CLI Arguments

```
Usage: ntlm_proxy.py [OPTIONS]

Options:
  --proxy HOST:PORT    Upstream corporate proxy (required; comma-separated for failover)
  --domain DOMAIN      NTLM domain, e.g. CORP (required)
  --username USER      Domain username (required)
  --password PASS      Password (prompted interactively if omitted)
  --listen PORT        Local listen port (default: 3128)
  --bind ADDR          Local bind address (default: 127.0.0.1)
  --no-proxy LIST      Comma-separated bypass list (e.g. localhost,.corp.com,10.0.0.0/8)
  --max-workers N      Max concurrent connections (default: 128)
  --config FILE        Path to INI config file
  --test               Run self-tests and exit
  --probe [URL]        Test connectivity through the proxy and exit
                       (default: https://www.google.com)
  --daemon             Run in background (macOS/Linux)
  --pid-file PATH      PID file path (used with --daemon)
  --log-file PATH      Log file path (used with --daemon)
  --version            Show version and exit
  -v, --verbose        Enable debug logging
```

### Config File

Create a config file (e.g. `ntlm_proxy.ini` or `ntlm_proxy.conf` — both work,
since `ConfigParser` is format-agnostic on file extension):

```ini
[proxy]
server = proxy.corp.com:8080
domain = CORP
username = jsmith
# password = secret       # Optional — omit to be prompted
listen = 3128
bind = 127.0.0.1
# no_proxy = localhost,127.0.0.1,.corp.com,10.0.0.0/8
# max_workers = 128
```

Then run:

```bash
python3 ntlm_proxy.py --config ntlm_proxy.ini
```

### Environment Variables

| Variable | Description |
|---|---|
| `NTLM_PROXY_SERVER` | Upstream proxy (`HOST:PORT`, comma-separated for failover) |
| `NTLM_PROXY_DOMAIN` | NTLM domain |
| `NTLM_PROXY_USERNAME` | Domain username |
| `NTLM_PROXY_PASSWORD` | Password |
| `NO_PROXY` | Comma-separated bypass list (domains, IPs, CIDR ranges) |

```bash
export NTLM_PROXY_SERVER=proxy.corp.com:8080
export NTLM_PROXY_DOMAIN=CORP
export NTLM_PROXY_USERNAME=jsmith
export NTLM_PROXY_PASSWORD=secret
python3 ntlm_proxy.py
```

## Self-Test

Verify the cryptographic primitives before connecting to your corporate proxy:

```bash
python3 ntlm_proxy.py --test
```

This validates:
- MD4 hash against RFC 1320 test vectors
- NT password hash
- NTLMv2 hash computation
- NTLM Type 1/2/3 message structure
- SocketBuffer buffered I/O

Expected output:

```
MD4 (RFC 1320):
  [PASS] MD4(b'')
  [PASS] MD4(b'a')
  ...
NT Hash:
  [PASS] nt_hash('Password')
  ...
SocketBuffer:
  [PASS] readline
  ...
Results: 20 passed, 0 failed
```

## Probe (Connectivity Test)

Before launching the full proxy, verify your credentials and connectivity with `--probe`:

```bash
# Default target (https://www.google.com)
python3 ntlm_proxy.py \
  --proxy proxy.corp.com:8080 \
  --domain CORP \
  --username jsmith \
  --probe

# Custom HTTPS target
python3 ntlm_proxy.py \
  --proxy proxy.corp.com:8080 \
  --domain CORP \
  --username jsmith \
  --probe https://pypi.org

# Plain HTTP target
python3 ntlm_proxy.py \
  --proxy proxy.corp.com:8080 \
  --domain CORP \
  --username jsmith \
  --probe http://example.com
```

The probe performs a single request through the upstream proxy, showing each step:

```
Probe target : https://www.google.com
Upstream proxy: proxy.corp.com:8080
Auth          : CORP\jsmith

[1] Connecting to upstream proxy proxy.corp.com:8080 ...
    Connected.

[2] Sending NTLM Type 1 (Negotiate) via CONNECT ...
    Received 407 with NTLM Type 2 challenge.

[3] Sending NTLM Type 3 (Authenticate) ...
    NTLM authentication successful — tunnel established.

[4] TLS handshake with www.google.com ...
    TLSv1.3, TLS_AES_256_GCM_SHA384

[5] GET / over HTTPS ...
    HTTP/1.1 200 OK
    Body: 16384 bytes received

==================================================
PROBE PASSED
NTLM authentication and proxy tunneling work correctly.
You are ready to run the proxy.
```

## Upstream Failover

Specify multiple upstream proxies for automatic failover:

```bash
python3 ntlm_proxy.py \
  --proxy proxy1.corp.com:8080,proxy2.corp.com:8080 \
  --domain CORP \
  --username jsmith
```

The proxy tracks upstream health and automatically fails over to the next server. Failed servers are retried after a recovery interval (60 seconds).

## No-Proxy Bypass

Skip the upstream proxy for internal resources:

```bash
python3 ntlm_proxy.py \
  --proxy proxy.corp.com:8080 \
  --domain CORP \
  --username jsmith \
  --no-proxy "localhost,127.0.0.1,.corp.com,10.0.0.0/8"
```

Supported patterns:
- **Domain wildcards** — `.corp.com` matches `anything.corp.com`
- **Exact domains** — `intranet.local`
- **IP addresses** — `192.168.1.100`
- **CIDR ranges** — `10.0.0.0/8`, `172.16.0.0/12`

The `NO_PROXY` environment variable is also respected.

## Daemon Mode (macOS / Linux)

Run the proxy in the background:

```bash
python3 ntlm_proxy.py \
  --proxy proxy.corp.com:8080 \
  --domain CORP \
  --username jsmith \
  --daemon \
  --pid-file ~/.ntlm-proxy.pid \
  --log-file ~/.ntlm-proxy.log
```

Stop the daemon:

```bash
kill $(cat ~/.ntlm-proxy.pid)
```

## Shell Integration

### macOS / Linux — add to `~/.zshrc` or `~/.bashrc`

```bash
# Start ntlm-proxy as a daemon on login
ntlm-proxy-start() {
  python3 /path/to/ntlm_proxy.py \
    --config ~/.ntlm_proxy.conf \
    --daemon --pid-file ~/.ntlm-proxy.pid --log-file ~/.ntlm-proxy.log
  export http_proxy=http://127.0.0.1:3128
  export https_proxy=http://127.0.0.1:3128
  export no_proxy=localhost,127.0.0.1,.corp.com
}

ntlm-proxy-stop() {
  [ -f ~/.ntlm-proxy.pid ] && kill $(cat ~/.ntlm-proxy.pid) && rm -f ~/.ntlm-proxy.pid
}
```

### Per-tool configuration

Some tools use their own proxy settings:

```bash
# Git
git config --global http.proxy http://127.0.0.1:3128
git config --global https.proxy http://127.0.0.1:3128

# npm
npm config set proxy http://127.0.0.1:3128
npm config set https-proxy http://127.0.0.1:3128

# pip (pip.conf / pip.ini)
# [global]
# proxy = http://127.0.0.1:3128
```

## Troubleshooting

### Authentication fails (407 errors)

- Verify domain name is correct (usually uppercase, e.g. `CORP` not `corp.com`)
- Confirm username doesn't include the domain prefix (use `jsmith`, not `CORP\jsmith`)
- Run with `-v` for debug output to see the NTLM handshake
- Run `--test` to verify crypto primitives work on your system

### Connection timeouts

- Verify the upstream proxy address and port are correct
- Check that your machine can reach the proxy: `nc -zv proxy.corp.com 8080`
- Some proxies require specific ports — check with your IT department

### Tools still can't connect

- Ensure `http_proxy` and `https_proxy` are exported (not just set)
- Some tools need lowercase, some uppercase — set both:
  ```bash
  export http_proxy=http://127.0.0.1:3128
  export HTTP_PROXY=http://127.0.0.1:3128
  export https_proxy=http://127.0.0.1:3128
  export HTTPS_PROXY=http://127.0.0.1:3128
  ```
- Add internal domains to `no_proxy` to avoid routing intranet traffic through the proxy

### Port already in use (bind error)

If you see `Cannot bind to 127.0.0.1:3128 — [Errno 98] Address already in use`:

- Check for an existing process: `lsof -i :3128` (macOS/Linux) or `netstat -ano | findstr :3128` (Windows)
- Kill the old process or choose a different port with `--listen`
- On macOS the errno is 48, on Linux 98, on Windows 10048 — all mean the same thing

### macOS: MD4 not available in hashlib

This is expected on macOS with OpenSSL 3.0+. The proxy includes a pure-Python MD4 fallback that activates automatically. Run `--test` to confirm it works.

## How It Works

1. Your tool sends an HTTP request to `127.0.0.1:3128`
2. The proxy checks `--no-proxy` patterns — matching hosts connect directly without the upstream proxy
3. For proxied requests, the connection pool provides a cached upstream connection when available
4. For **HTTPS** (CONNECT): the proxy opens a tunnel through the upstream proxy with NTLM auth, then relays bytes bidirectionally
5. For **HTTP**: the proxy forwards the request with NTLM `Proxy-Authorization` headers and streams the response body back
6. The NTLM handshake is a 3-leg process on each new connection:
   - **Type 1** (Negotiate) — proxy sends capabilities
   - **Type 2** (Challenge) — upstream returns a challenge
   - **Type 3** (Authenticate) — proxy sends NTLMv2 response
7. If an upstream proxy fails, the failover manager switches to the next server automatically

## Security Notes

- Password is held in memory for the lifetime of the process (Python strings cannot be securely zeroed)
- Use the interactive prompt or environment variables instead of `--password` on the CLI (avoids shell history)
- The proxy binds to `127.0.0.1` by default — only accessible from your machine
- Config files containing passwords should have restricted permissions (`chmod 600`)
- Safety limits protect against abuse: max 200 headers, 128 KB header size, 64 KB line length, 10 MB chunk size
- Duplicate `Content-Length` headers are rejected (request smuggling protection)
- Client connections time out after 120 seconds of inactivity
- NTLM is considered legacy — this tool is a pragmatic bridge for environments that haven't migrated to modern auth

## Testing

The project includes a comprehensive pytest test suite with 98 tests covering unit tests, integration tests with a mock NTLM server, and error/edge case tests.

### Prerequisites

```bash
pip install pytest
```

### Running Tests

```bash
# Run all tests
python -m pytest tests/test_ntlm_proxy.py -v

# Run by category
python -m pytest tests/test_ntlm_proxy.py -v -k "TestMD4"
python -m pytest tests/test_ntlm_proxy.py -v -k "TestSocketBuffer"
python -m pytest tests/test_ntlm_proxy.py -v -k "TestConnectTunnel"
python -m pytest tests/test_ntlm_proxy.py -v -k "TestHTTPForwarding"

# Quick summary
python -m pytest tests/test_ntlm_proxy.py -q
```

### Test Categories

| Category | Class | Tests | Description |
|---|---|---|---|
| A | `TestMD4` | 7 | RFC 1320 vectors, digest idempotency |
| B-C | `TestNTHash`, `TestNTLMv2Hash` | 4 | `nt_hash`, `ntlmv2_hash`, `md4_digest` wrapper |
| D-E | `TestNTLMType1`, `TestNTLMType2Type3` | 11 | Type 1/2/3 creation, parsing, round-trip, NTLMv2 response |
| F | `TestSocketBuffer` | 11 | readline, read, read_some, drain, EOF, errors |
| G | `TestHTTPHelpers` | 10 | read_headers, consume_body, parse_status_code/phrase, limits |
| H | `TestStreamBody` | 3 | Content-Length, chunked, connection-close streaming |
| I | `TestNoProxyMatcher` | 10 | *, exact, .suffix, suffix, IP, CIDR, IPv6, multi-pattern |
| J | `TestUpstreamManager` | 7 | Selection, failover, recovery, mark_failed/healthy, thread safety |
| K | `TestConnectionPool` | 8 | get/put, TTL expiry, health check, eviction, close_all |
| L | `TestConnectTunnel` | 4 | Full NTLM CONNECT flow, data relay, auth failure, upstream down |
| M | `TestHTTPForwarding` | 4 | GET/POST flow, header forwarding, duplicate Content-Length rejection |
| N | `TestNoProxyBypass` | 3 | CONNECT bypass, HTTP bypass, proxy header stripping |
| O | `TestErrorEdgeCases` | 8 | Empty request, malformed request, header limits, timeouts, relay cleanup |
| P-Q | `TestInternals`, `TestMisc` | 8 | _security_buffer, NTLMv2 blob, run_self_test, constants |

## License

MIT License. See [LICENSE](LICENSE) for details.
