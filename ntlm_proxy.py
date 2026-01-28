#!/usr/bin/env python3
"""
ntlm_proxy.py - Local NTLMv2 authenticating proxy for corporate environments.

Listens on a local port and forwards requests to an upstream corporate proxy,
handling NTLMv2 authentication transparently. This allows tools that don't
support NTLM (curl, git, npm, pip, brew, etc.) to work through the proxy.

Usage:
    python3 ntlm_proxy.py --proxy PROXY_HOST:PORT --domain DOMAIN --username USER

Then configure your tools:
    export http_proxy=http://127.0.0.1:3128
    export https_proxy=http://127.0.0.1:3128
"""

__version__ = "0.9.0"

import socket
import select
import base64
import struct
import hashlib
import hmac
import errno
import os
import sys
import time
import threading
import argparse
import configparser
import getpass
import logging
import signal
import ssl
import ipaddress
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("ntlm-proxy")

# Note: Password is held in Python string memory for the process lifetime.
# Python strings are immutable and cannot be securely zeroed. This is an
# inherent limitation. Use the interactive prompt or environment variables
# instead of --password on the CLI to avoid shell history exposure.


# ============================================================================
# Pure Python MD4 (RFC 1320) — fallback when OpenSSL 3.0+ drops MD4
# ============================================================================

class MD4:
    """Minimal pure-Python MD4 implementation."""

    def __init__(self):
        self._state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
        self._buffer = b""
        self._count = 0

    @staticmethod
    def _left_rotate(n, b):
        return ((n << b) | (n >> (32 - b))) & 0xFFFFFFFF

    def _process_block(self, block):
        x = list(struct.unpack("<16I", block))
        a, b, c, d = self._state

        # Round 1 — F(X,Y,Z) = (X & Y) | (~X & Z)
        F = lambda x, y, z: (x & y) | ((x ^ 0xFFFFFFFF) & z)
        for i in range(16):
            s = [3, 7, 11, 19][i % 4]
            a = self._left_rotate((a + F(b, c, d) + x[i]) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c

        # Round 2 — G(X,Y,Z) = (X & Y) | (X & Z) | (Y & Z)
        G = lambda x, y, z: (x & y) | (x & z) | (y & z)
        for i in range(16):
            k = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15][i]
            s = [3, 5, 9, 13][i % 4]
            a = self._left_rotate((a + G(b, c, d) + x[k] + 0x5A827999) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c

        # Round 3 — H(X,Y,Z) = X ^ Y ^ Z
        H = lambda x, y, z: x ^ y ^ z
        for i in range(16):
            k = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15][i]
            s = [3, 9, 11, 15][i % 4]
            a = self._left_rotate((a + H(b, c, d) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c

        self._state[0] = (self._state[0] + a) & 0xFFFFFFFF
        self._state[1] = (self._state[1] + b) & 0xFFFFFFFF
        self._state[2] = (self._state[2] + c) & 0xFFFFFFFF
        self._state[3] = (self._state[3] + d) & 0xFFFFFFFF

    def update(self, data):
        self._buffer += data
        self._count += len(data)
        while len(self._buffer) >= 64:
            self._process_block(self._buffer[:64])
            self._buffer = self._buffer[64:]
        return self

    def digest(self):
        # Save original state to restore after (idempotent)
        orig_state = list(self._state)
        orig_buffer = self._buffer
        orig_count = self._count

        # Pad the remaining buffer
        pad = self._buffer + b"\x80"
        pad += b"\x00" * ((56 - len(pad) % 64) % 64)
        pad += struct.pack("<Q", self._count * 8)

        # Process padded blocks using a temporary state
        self._state = list(orig_state)
        for i in range(0, len(pad), 64):
            self._process_block(pad[i : i + 64])
        result = struct.pack("<4I", *self._state)

        # Restore original state
        self._state = orig_state
        self._buffer = orig_buffer
        self._count = orig_count
        return result


def md4_digest(data: bytes) -> bytes:
    """Compute MD4 hash, using OpenSSL if available, else pure Python."""
    try:
        return hashlib.new("md4", data).digest()
    except (ValueError, TypeError):
        return MD4().update(data).digest()


# ============================================================================
# NTLMv2 Protocol
# ============================================================================

NTLMSSP_NEGOTIATE_UNICODE = 0x00000001
NTLMSSP_NEGOTIATE_OEM = 0x00000002
NTLMSSP_REQUEST_TARGET = 0x00000004
NTLMSSP_NEGOTIATE_NTLM = 0x00000200
NTLMSSP_NEGOTIATE_ALWAYS_SIGN = 0x00008000
NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x00080000
NTLMSSP_NEGOTIATE_TARGET_INFO = 0x00800000
NTLMSSP_NEGOTIATE_128 = 0x20000000
NTLMSSP_NEGOTIATE_56 = 0x80000000

NEGOTIATE_FLAGS = (
    NTLMSSP_NEGOTIATE_UNICODE
    | NTLMSSP_NEGOTIATE_OEM
    | NTLMSSP_REQUEST_TARGET
    | NTLMSSP_NEGOTIATE_NTLM
    | NTLMSSP_NEGOTIATE_ALWAYS_SIGN
    | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
    | NTLMSSP_NEGOTIATE_TARGET_INFO
    | NTLMSSP_NEGOTIATE_128
    | NTLMSSP_NEGOTIATE_56
)

SIGNATURE = b"NTLMSSP\x00"


def _security_buffer(data_bytes: bytes, offset: int) -> bytes:
    length = len(data_bytes)
    return struct.pack("<HHI", length, length, offset)


def nt_hash(password: str) -> bytes:
    return md4_digest(password.encode("utf-16-le"))


def ntlmv2_hash(password: str, username: str, domain: str) -> bytes:
    key = nt_hash(password)
    identity = (username.upper() + domain).encode("utf-16-le")
    return hmac.new(key, identity, hashlib.md5).digest()


def create_type1_message(domain: str = "", workstation: str = "") -> bytes:
    domain_bytes = domain.encode("ascii")
    workstation_bytes = workstation.encode("ascii")
    payload_offset = 32
    domain_offset = payload_offset
    ws_offset = domain_offset + len(domain_bytes)
    msg = SIGNATURE
    msg += struct.pack("<I", 1)
    msg += struct.pack("<I", NEGOTIATE_FLAGS)
    msg += _security_buffer(domain_bytes, domain_offset)
    msg += _security_buffer(workstation_bytes, ws_offset)
    msg += domain_bytes + workstation_bytes
    return msg


def parse_type2_message(data: bytes) -> dict:
    if data[:8] != SIGNATURE:
        raise ValueError("Invalid NTLM signature")
    msg_type = struct.unpack("<I", data[8:12])[0]
    if msg_type != 2:
        raise ValueError(f"Expected Type 2, got Type {msg_type}")
    target_len, _, target_offset = struct.unpack("<HHI", data[12:20])
    flags = struct.unpack("<I", data[20:24])[0]
    challenge = data[24:32]
    target_name = data[target_offset : target_offset + target_len]
    target_info = b""
    if len(data) >= 48 and (flags & NTLMSSP_NEGOTIATE_TARGET_INFO):
        info_len, _, info_offset = struct.unpack("<HHI", data[40:48])
        target_info = data[info_offset : info_offset + info_len]
    return {
        "flags": flags,
        "challenge": challenge,
        "target_name": target_name,
        "target_info": target_info,
    }


def _create_ntlmv2_blob(timestamp, client_challenge, target_info):
    blob = struct.pack("<I", 0x00000101)
    blob += struct.pack("<HH", 0, 0)
    blob += struct.pack("<Q", timestamp)
    blob += client_challenge
    blob += struct.pack("<I", 0)
    blob += target_info
    blob += struct.pack("<I", 0)
    return blob


def compute_ntlmv2_response(password, username, domain, server_challenge, target_info):
    v2hash = ntlmv2_hash(password, username, domain)
    client_challenge = os.urandom(8)
    timestamp = int((time.time() + 11644473600) * 10_000_000)
    blob = _create_ntlmv2_blob(timestamp, client_challenge, target_info)
    nt_proof = hmac.new(v2hash, server_challenge + blob, hashlib.md5).digest()
    nt_response = nt_proof + blob
    lm_proof = hmac.new(v2hash, server_challenge + client_challenge, hashlib.md5).digest()
    lm_response = lm_proof + client_challenge
    return nt_response, lm_response


def create_type3_message(password, username, domain, server_challenge, target_info, flags):
    nt_response, lm_response = compute_ntlmv2_response(
        password, username, domain, server_challenge, target_info
    )
    use_unicode = flags & NTLMSSP_NEGOTIATE_UNICODE
    encoding = "utf-16-le" if use_unicode else "ascii"
    domain_bytes = domain.encode(encoding)
    username_bytes = username.encode(encoding)
    workstation_bytes = "WORKSTATION".encode(encoding)
    header_len = 72
    offset = header_len
    lm_offset = offset; offset += len(lm_response)
    nt_offset = offset; offset += len(nt_response)
    domain_offset = offset; offset += len(domain_bytes)
    user_offset = offset; offset += len(username_bytes)
    ws_offset = offset; offset += len(workstation_bytes)
    session_key_offset = offset

    msg = SIGNATURE
    msg += struct.pack("<I", 3)
    msg += _security_buffer(lm_response, lm_offset)
    msg += _security_buffer(nt_response, nt_offset)
    msg += _security_buffer(domain_bytes, domain_offset)
    msg += _security_buffer(username_bytes, user_offset)
    msg += _security_buffer(workstation_bytes, ws_offset)
    msg += _security_buffer(b"", session_key_offset)
    msg += struct.pack("<I", flags)
    msg += lm_response + nt_response + domain_bytes + username_bytes + workstation_bytes
    return msg


# ============================================================================
# Self-Test
# ============================================================================

def run_self_test() -> bool:
    passed = 0
    failed = 0

    def check(label, got, expected):
        nonlocal passed, failed
        ok = got == expected
        tag = "PASS" if ok else "FAIL"
        print(f"  [{tag}] {label}")
        if not ok:
            print(f"         expected: {expected}")
            print(f"         got:      {got}")
            failed += 1
        else:
            passed += 1

    print("MD4 (RFC 1320):")
    for data, expected_hex in [
        (b"", "31d6cfe0d16ae931b73c59d7e0c089c0"),
        (b"a", "bde52cb31de33e46245e05fbdbd6fb24"),
        (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
        (b"message digest", "d9130a8164549fe818874806e1c7014b"),
        (b"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"),
        (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
         "043f8582f241db351ce627e153e7f0e4"),
    ]:
        check(f"MD4({data!r})", MD4().update(data).digest().hex(), expected_hex)
    check("md4_digest wrapper", md4_digest(b"abc").hex(), "a448017aaf21d8525fc10ae87aa6729d")

    print("\nNT Hash:")
    check("nt_hash('Password')", nt_hash("Password").hex(), "a4f49c406510bdcab6824ee7c30fd852")
    check("nt_hash('')", nt_hash("").hex(), "31d6cfe0d16ae931b73c59d7e0c089c0")

    print("\nNTLMv2 Hash:")
    check("ntlmv2_hash('Password','User','Domain')",
          ntlmv2_hash("Password", "User", "Domain").hex(), "0c868a403bfd7a93a3001ef22ef02e3f")

    print("\nNTLM Messages:")
    type1 = create_type1_message("TESTDOMAIN")
    check("Type 1 signature", type1[:8], SIGNATURE)
    check("Type 1 type", struct.unpack("<I", type1[8:12])[0], 1)

    # Synthetic Type 2
    target = b"D\x00O\x00M\x00"
    challenge = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    target_info = b"\x02\x00\x06\x00D\x00O\x00M\x00\x00\x00\x00\x00"
    flags2 = NTLMSSP_NEGOTIATE_UNICODE | NTLMSSP_NEGOTIATE_NTLM | NTLMSSP_NEGOTIATE_TARGET_INFO
    target_name_offset = 48
    type2_hdr = SIGNATURE + struct.pack("<I", 2)
    type2_hdr += struct.pack("<HHI", len(target), len(target), target_name_offset)
    type2_hdr += struct.pack("<I", flags2) + challenge + b"\x00" * 8
    target_info_offset = target_name_offset + len(target)
    type2_hdr += struct.pack("<HHI", len(target_info), len(target_info), target_info_offset)
    type2_msg = type2_hdr + target + target_info

    parsed = parse_type2_message(type2_msg)
    check("Type 2 challenge", parsed["challenge"], challenge)
    check("Type 2 target_info", parsed["target_info"], target_info)

    type3 = create_type3_message("Password", "User", "Domain", challenge, target_info, flags2)
    check("Type 3 signature", type3[:8], SIGNATURE)
    check("Type 3 type", struct.unpack("<I", type3[8:12])[0], 3)

    # SocketBuffer tests
    print("\nSocketBuffer:")
    import io
    test_data = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
    mock_sock = io.BytesIO(test_data)
    # Simulate socket interface
    mock_sock.recv = mock_sock.read
    buf = SocketBuffer(mock_sock)
    check("readline", buf.readline(), b"HTTP/1.1 200 OK\r\n")
    check("readline 2", buf.readline(), b"Content-Length: 5\r\n")
    check("readline empty", buf.readline(), b"\r\n")
    check("read(5)", buf.read(5), b"hello")

    print(f"\n{'='*40}")
    print(f"Results: {passed} passed, {failed} failed")
    return failed == 0


# ============================================================================
# Buffered Socket Reader — replaces byte-by-byte recv(1)
# ============================================================================

MAX_LINE_LENGTH = 65536
MAX_HEADER_COUNT = 200
MAX_HEADER_BYTES = 131072  # 128KB
MAX_CHUNK_SIZE = 10 * 1024 * 1024  # 10MB

class SocketBuffer:
    """Buffered reader for sockets. Reads in large blocks, parses from buffer."""

    def __init__(self, sock, buf_size=8192):
        self.sock = sock
        self._buf = b""
        self._buf_size = buf_size
        self._eof = False

    def _fill(self):
        if self._eof:
            return
        try:
            data = self.sock.recv(self._buf_size)
        except (OSError, ConnectionError):
            data = b""
        if not data:
            self._eof = True
        else:
            self._buf += data

    def readline(self, max_len=MAX_LINE_LENGTH) -> bytes:
        """Read a CRLF-terminated line. Returns partial data on EOF."""
        while b"\r\n" not in self._buf:
            if self._eof:
                line = self._buf
                self._buf = b""
                return line
            if len(self._buf) > max_len:
                raise ValueError(f"Line exceeds {max_len} bytes")
            self._fill()
        idx = self._buf.index(b"\r\n") + 2
        line = self._buf[:idx]
        self._buf = self._buf[idx:]
        return line

    def read(self, n: int) -> bytes:
        """Read exactly n bytes (or fewer on EOF)."""
        while len(self._buf) < n and not self._eof:
            self._fill()
        data = self._buf[:n]
        self._buf = self._buf[n:]
        return data

    def read_some(self, n: int) -> bytes:
        """Read up to n bytes available (at least one fill attempt)."""
        if not self._buf and not self._eof:
            self._fill()
        data = self._buf[:n]
        self._buf = self._buf[n:]
        return data

    def drain(self) -> bytes:
        """Return and clear any buffered data. Used before switching to raw relay."""
        data = self._buf
        self._buf = b""
        return data

    @property
    def eof(self):
        return self._eof and not self._buf


# ============================================================================
# HTTP Helpers (using SocketBuffer)
# ============================================================================

def read_headers(buf: SocketBuffer) -> tuple:
    """Read HTTP status line + headers. Returns (status_line_str, header_dict)."""
    status_line = buf.readline()
    if not status_line:
        return "", {}

    headers = {}
    total_bytes = len(status_line)
    header_count = 0
    while True:
        line = buf.readline()
        total_bytes += len(line)
        if total_bytes > MAX_HEADER_BYTES:
            raise ValueError("Headers exceed size limit")
        header_count += 1
        if header_count > MAX_HEADER_COUNT:
            raise ValueError("Too many headers")
        if line in (b"\r\n", b"\n", b""):
            break
        if b":" in line:
            key, val = line.decode("latin-1").split(":", 1)
            headers[key.strip().lower()] = val.strip()

    return status_line.decode("latin-1").strip(), headers


def consume_body(buf: SocketBuffer, headers: dict) -> bytes:
    """Read HTTP body into memory (for auth handshake phases only)."""
    if "content-length" in headers:
        length = int(headers["content-length"])
        return buf.read(length)

    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = b""
        while True:
            size_line = buf.readline()
            size = int(size_line.strip(), 16)
            if size > MAX_CHUNK_SIZE:
                raise ValueError(f"Chunk too large: {size}")
            if size == 0:
                buf.readline()  # trailing CRLF
                break
            body += buf.read(size)
            buf.readline()  # CRLF after chunk
        return body

    # Connection close — read with timeout cap
    body = b""
    orig_timeout = None
    try:
        orig_timeout = buf.sock.gettimeout()
        buf.sock.settimeout(2)
        while len(body) < 1024 * 1024:
            chunk = buf.read_some(4096)
            if not chunk:
                break
            body += chunk
    except socket.timeout:
        pass
    finally:
        if orig_timeout is not None:
            buf.sock.settimeout(orig_timeout)
    return body


def stream_body(src_buf: SocketBuffer, dst_sock: socket.socket, headers: dict):
    """Stream body from src_buf to dst_sock without full buffering."""
    if "content-length" in headers:
        remaining = int(headers["content-length"])
        while remaining > 0:
            chunk = src_buf.read(min(remaining, 65536))
            if not chunk:
                break
            dst_sock.sendall(chunk)
            remaining -= len(chunk)
    elif headers.get("transfer-encoding", "").lower() == "chunked":
        while True:
            size_line = src_buf.readline()
            dst_sock.sendall(size_line)
            size = int(size_line.strip(), 16)
            if size > MAX_CHUNK_SIZE:
                raise ValueError(f"Chunk too large: {size}")
            if size == 0:
                trailer = src_buf.readline()
                dst_sock.sendall(trailer)
                break
            data = src_buf.read(size)
            dst_sock.sendall(data)
            crlf = src_buf.read(2)  # CRLF after chunk
            dst_sock.sendall(crlf)
    else:
        while True:
            chunk = src_buf.read_some(65536)
            if not chunk:
                break
            dst_sock.sendall(chunk)


def parse_status_code(status_line: str) -> int:
    parts = status_line.split(None, 2)
    return int(parts[1]) if len(parts) >= 2 else 0


def parse_status_phrase(status_line: str) -> str:
    """Extract the full status line (e.g. 'HTTP/1.1 200 OK')."""
    return status_line.strip()


# ============================================================================
# No-Proxy Matcher
# ============================================================================

class NoProxyMatcher:
    """Match hosts against no_proxy patterns to decide direct connections."""

    def __init__(self, no_proxy_str: str):
        self._patterns = []
        for p in no_proxy_str.split(","):
            p = p.strip().lower()
            if p:
                self._patterns.append(p)

    def should_bypass(self, host: str) -> bool:
        if not self._patterns:
            return False
        host = host.lower().strip("[]")
        for pat in self._patterns:
            if pat == "*":
                return True
            if host == pat:
                return True
            # .example.com matches sub.example.com and example.com
            if pat.startswith("."):
                if host.endswith(pat) or host == pat[1:]:
                    return True
            elif host.endswith("." + pat):
                return True
            # IP / CIDR matching
            try:
                if "/" in pat:
                    if ipaddress.ip_address(host) in ipaddress.ip_network(pat, strict=False):
                        return True
                else:
                    if ipaddress.ip_address(host) == ipaddress.ip_address(pat):
                        return True
            except ValueError:
                pass
        return False


# ============================================================================
# Upstream Proxy Manager (failover)
# ============================================================================

class UpstreamManager:
    """Manage multiple upstream proxies with failover."""

    def __init__(self, proxy_list):
        """proxy_list: list of (host, port) tuples."""
        self._proxies = list(proxy_list)
        self._healthy = {(h, p): True for h, p in self._proxies}
        self._lock = threading.Lock()
        self._last_check = {(h, p): 0.0 for h, p in self._proxies}
        self._recovery_interval = 30  # seconds before retrying failed proxy

    def get_proxy(self) -> tuple:
        """Return a (host, port) tuple for the next healthy proxy."""
        now = time.time()
        with self._lock:
            # Try healthy proxies first
            for hp in self._proxies:
                if self._healthy[hp]:
                    return hp
            # All down — try recovering the one that failed longest ago
            for hp in self._proxies:
                if now - self._last_check[hp] >= self._recovery_interval:
                    self._healthy[hp] = True
                    return hp
        raise RuntimeError("All upstream proxies are unreachable")

    def mark_failed(self, host, port):
        with self._lock:
            self._healthy[(host, port)] = False
            self._last_check[(host, port)] = time.time()
            healthy_count = sum(1 for v in self._healthy.values() if v)
            log.warning("Proxy %s:%d marked down (%d healthy)", host, port, healthy_count)

    def mark_healthy(self, host, port):
        with self._lock:
            if not self._healthy.get((host, port), True):
                log.info("Proxy %s:%d recovered", host, port)
            self._healthy[(host, port)] = True


# ============================================================================
# Connection Pool
# ============================================================================

class ConnectionPool:
    """Pool of authenticated upstream proxy connections for HTTP reuse."""

    def __init__(self, max_per_host=4, max_total=32, ttl=120):
        self._pool = {}  # (host, port) → deque of (sock, SocketBuffer, timestamp)
        self._lock = threading.Lock()
        self._max_per_host = max_per_host
        self._max_total = max_total
        self._ttl = ttl

    def get(self, host: str, port: int):
        """Get a pooled (sock, SocketBuffer) or None."""
        key = (host, port)
        now = time.time()
        with self._lock:
            q = self._pool.get(key)
            if not q:
                return None
            while q:
                sock, buf, ts = q.popleft()
                if now - ts > self._ttl:
                    try:
                        sock.close()
                    except Exception:
                        pass
                    continue
                # Check if socket is still alive (non-blocking peek)
                try:
                    sock.setblocking(False)
                    data = sock.recv(1, socket.MSG_PEEK)
                    sock.setblocking(True)
                    if not data:
                        sock.close()
                        continue
                except BlockingIOError:
                    sock.setblocking(True)
                    return sock, buf  # Socket alive, no data waiting
                except Exception:
                    try:
                        sock.close()
                    except Exception:
                        pass
                    continue
                sock.setblocking(True)
                return sock, buf
        return None

    def put(self, host: str, port: int, sock: socket.socket, buf: SocketBuffer):
        key = (host, port)
        with self._lock:
            if key not in self._pool:
                self._pool[key] = deque()
            q = self._pool[key]
            if len(q) >= self._max_per_host:
                old_sock, _, _ = q.popleft()
                try:
                    old_sock.close()
                except Exception:
                    pass
            q.append((sock, buf, time.time()))

    def close_all(self):
        with self._lock:
            for q in self._pool.values():
                for sock, _, _ in q:
                    try:
                        sock.close()
                    except Exception:
                        pass
            self._pool.clear()


# ============================================================================
# Proxy Server
# ============================================================================

BUFFER_SIZE = 65536
TUNNEL_TIMEOUT = 300  # 5 minutes for CONNECT tunnels
CLIENT_TIMEOUT = 30


class NTLMProxy:
    """Local proxy that adds NTLMv2 authentication for an upstream proxy."""

    def __init__(self, listen_host, listen_port, upstream_manager,
                 domain, username, password, no_proxy_matcher=None,
                 max_workers=128):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstream_mgr = upstream_manager
        self.domain = domain
        self.username = username
        self.password = password
        self.no_proxy = no_proxy_matcher or NoProxyMatcher("")
        self.max_workers = max_workers
        self._server_sock = None
        self._pool = ConnectionPool()

    def start(self):
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self._server_sock.bind((self.listen_host, self.listen_port))
        except OSError as e:
            log.error("Cannot bind to %s:%d — %s", self.listen_host, self.listen_port, e)
            if e.errno in (errno.EADDRINUSE, getattr(errno, "WSAEADDRINUSE", None)):
                log.error("Port %d is already in use. Check for another proxy instance "
                          "or choose a different port with --listen.", self.listen_port)
            self._server_sock.close()
            sys.exit(1)
        self._server_sock.listen(128)
        log.info("Listening on %s:%d", self.listen_host, self.listen_port)
        log.info("Set environment variables:")
        log.info("  export http_proxy=http://%s:%d", self.listen_host, self.listen_port)
        log.info("  export https_proxy=http://%s:%d", self.listen_host, self.listen_port)

        def _shutdown(_signum, _frame):
            log.info("Shutting down.")
            self._pool.close_all()
            if self._server_sock:
                self._server_sock.close()
            sys.exit(0)

        signal.signal(signal.SIGINT, _shutdown)
        signal.signal(signal.SIGTERM, _shutdown)

        executor = ThreadPoolExecutor(max_workers=self.max_workers,
                                      thread_name_prefix="proxy")
        try:
            while True:
                client_sock, addr = self._server_sock.accept()
                executor.submit(self._handle_client, client_sock, addr)
        except OSError:
            pass
        finally:
            executor.shutdown(wait=False)

    # ------------------------------------------------------------------
    # Upstream connection helpers
    # ------------------------------------------------------------------

    def _connect_upstream(self) -> tuple:
        """Connect to an upstream proxy. Returns (sock, SocketBuffer, host, port)."""
        host, port = self.upstream_mgr.get_proxy()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(30)
        try:
            sock.connect((host, port))
        except (OSError, ConnectionError) as e:
            self.upstream_mgr.mark_failed(host, port)
            sock.close()
            raise RuntimeError(f"Cannot connect to {host}:{port}: {e}")
        self.upstream_mgr.mark_healthy(host, port)
        return sock, SocketBuffer(sock), host, port

    def _ntlm_auth_header(self, msg_bytes: bytes) -> str:
        return "NTLM " + base64.b64encode(msg_bytes).decode("ascii")

    def _do_ntlm_handshake(self, upstream_sock, upstream_buf, request_builder):
        """3-leg NTLM handshake. Returns (status_line, headers) after auth."""
        # Leg 1: Type 1
        type1 = create_type1_message(self.domain)
        upstream_sock.sendall(request_builder(self._ntlm_auth_header(type1)))

        status_line, headers = read_headers(upstream_buf)
        code = parse_status_code(status_line)

        if code != 407:
            return status_line, headers

        consume_body(upstream_buf, headers)

        # Extract challenge
        auth_value = headers.get("proxy-authenticate", "")
        if not auth_value.upper().startswith("NTLM "):
            raise RuntimeError(f"No NTLM challenge: {auth_value}")

        try:
            type2_data = base64.b64decode(auth_value.split(None, 1)[1])
        except (ValueError, IndexError) as e:
            raise RuntimeError(f"Invalid NTLM Type 2: {e}")
        type2 = parse_type2_message(type2_data)

        # Leg 2: Type 3
        type3 = create_type3_message(
            self.password, self.username, self.domain,
            type2["challenge"], type2["target_info"], type2["flags"],
        )
        upstream_sock.sendall(request_builder(self._ntlm_auth_header(type3)))

        status_line, headers = read_headers(upstream_buf)
        return status_line, headers

    # ------------------------------------------------------------------
    # Direct connection (no_proxy bypass)
    # ------------------------------------------------------------------

    def _direct_connect(self, host, port):
        """Direct TCP connection bypassing the proxy."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(30)
        sock.connect((host, port))
        return sock

    # ------------------------------------------------------------------
    # Client handling
    # ------------------------------------------------------------------

    def _handle_client(self, client_sock, addr):
        try:
            client_sock.settimeout(CLIENT_TIMEOUT)
            self._process_request(client_sock)
        except socket.timeout:
            log.debug("Client %s timed out", addr)
        except Exception as e:
            log.debug("Error handling %s: %s", addr, e)
        finally:
            try:
                client_sock.close()
            except Exception:
                pass

    def _process_request(self, client_sock):
        client_buf = SocketBuffer(client_sock)
        request_line_bytes = client_buf.readline()
        if not request_line_bytes:
            return

        # Read remaining client headers
        header_lines = []
        total_bytes = len(request_line_bytes)
        while True:
            line = client_buf.readline()
            total_bytes += len(line)
            if total_bytes > MAX_HEADER_BYTES:
                client_sock.sendall(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")
                return
            if line in (b"\r\n", b"\n", b""):
                break
            header_lines.append(line)

        request_str = request_line_bytes.decode("latin-1").strip()
        parts = request_str.split()
        if len(parts) < 3:
            return

        method = parts[0].upper()
        target = parts[1]
        version = parts[2]

        log.info("%s %s", method, target)

        if method == "CONNECT":
            self._handle_connect(client_sock, client_buf, target)
        else:
            self._handle_http(client_sock, client_buf, method, target, version, header_lines)

    # ------------------------------------------------------------------
    # CONNECT (HTTPS tunneling)
    # ------------------------------------------------------------------

    def _handle_connect(self, client_sock, client_buf, target):
        # Parse host:port
        if ":" in target:
            host, port_str = target.rsplit(":", 1)
            port = int(port_str)
        else:
            host = target
            port = 443

        # no_proxy: direct connect
        if self.no_proxy.should_bypass(host):
            try:
                remote = self._direct_connect(host, port)
                client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self._relay(client_sock, remote)
            except Exception as e:
                log.error("Direct CONNECT to %s failed: %s", target, e)
                client_sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            return

        def build_request(auth_header):
            return (
                f"CONNECT {target} HTTP/1.1\r\n"
                f"Host: {target}\r\n"
                f"Proxy-Authorization: {auth_header}\r\n"
                f"Proxy-Connection: keep-alive\r\n"
                f"\r\n"
            ).encode("latin-1")

        try:
            upstream_sock, upstream_buf, _, _ = self._connect_upstream()
            status_line, headers = self._do_ntlm_handshake(
                upstream_sock, upstream_buf, build_request
            )
            code = parse_status_code(status_line)
        except Exception as e:
            log.error("CONNECT auth failed for %s: %s", target, e)
            client_sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            return

        if code != 200:
            consume_body(upstream_buf, headers)
            client_sock.sendall(f"HTTP/1.1 {code} Proxy Auth Failed\r\n\r\n".encode())
            upstream_sock.close()
            return

        client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

        # Flush any buffered data before raw relay
        leftover = upstream_buf.drain()
        if leftover:
            client_sock.sendall(leftover)

        self._relay(client_sock, upstream_sock)

    # ------------------------------------------------------------------
    # HTTP (plain)
    # ------------------------------------------------------------------

    def _handle_http(self, client_sock, client_buf, method, target, version, header_lines):
        # Parse client headers
        req_headers = {}
        cl_count = 0
        for line in header_lines:
            decoded = line.decode("latin-1")
            if ":" in decoded:
                k, v = decoded.split(":", 1)
                key_lower = k.strip().lower()
                if key_lower == "content-length":
                    cl_count += 1
                    if cl_count > 1:
                        client_sock.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\nDuplicate Content-Length\r\n")
                        return
                req_headers[key_lower] = v.strip()

        # Read client request body (if any)
        body = b""
        if "content-length" in req_headers:
            length = int(req_headers["content-length"])
            body = client_buf.read(length)

        # Extract target host for no_proxy check
        try:
            parsed_url = urlparse(target)
            target_host = parsed_url.hostname or ""
        except Exception:
            target_host = ""

        # no_proxy: direct connect
        if target_host and self.no_proxy.should_bypass(target_host):
            self._handle_http_direct(client_sock, method, target, version, header_lines, body)
            return

        def build_request(auth_header):
            req = f"{method} {target} {version}\r\n"
            wrote_proxy_conn = False
            for line in header_lines:
                decoded = line.decode("latin-1").strip()
                key_lower = decoded.split(":")[0].lower() if ":" in decoded else ""
                if key_lower == "proxy-authorization":
                    continue
                if key_lower == "proxy-connection":
                    wrote_proxy_conn = True
                req += decoded + "\r\n"
            req += f"Proxy-Authorization: {auth_header}\r\n"
            if not wrote_proxy_conn:
                req += "Proxy-Connection: keep-alive\r\n"
            req += "\r\n"
            return req.encode("latin-1") + body

        try:
            upstream_sock, upstream_buf, up_host, up_port = self._connect_upstream()
            status_line, resp_headers = self._do_ntlm_handshake(
                upstream_sock, upstream_buf, build_request
            )
            code = parse_status_code(status_line)
        except Exception as e:
            log.error("HTTP request failed for %s: %s", target, e)
            client_sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            return

        # Forward response status line (preserved, not hardcoded "OK")
        response_head = f"{parse_status_phrase(status_line)}\r\n"
        for k, v in resp_headers.items():
            if k in ("proxy-authenticate", "proxy-connection"):
                continue
            response_head += f"{k}: {v}\r\n"
        response_head += "\r\n"

        try:
            client_sock.sendall(response_head.encode("latin-1"))
            stream_body(upstream_buf, client_sock, resp_headers)
        except (OSError, ConnectionError):
            pass

        # Return connection to pool if keep-alive
        conn_header = resp_headers.get("connection", "").lower()
        proxy_conn = resp_headers.get("proxy-connection", "").lower()
        if "close" not in conn_header and "close" not in proxy_conn:
            self._pool.put(up_host, up_port, upstream_sock, upstream_buf)
        else:
            upstream_sock.close()

    def _handle_http_direct(self, client_sock, method, target, version, header_lines, body):
        """Forward HTTP request directly (no_proxy bypass)."""
        parsed = urlparse(target)
        host = parsed.hostname
        port = parsed.port or 80
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query

        try:
            remote = self._direct_connect(host, port)
            remote_buf = SocketBuffer(remote)
        except Exception as e:
            client_sock.sendall(f"HTTP/1.1 502 Bad Gateway\r\n\r\n{e}\r\n".encode())
            return

        req = f"{method} {path} {version}\r\n"
        for line in header_lines:
            decoded = line.decode("latin-1").strip()
            key_lower = decoded.split(":")[0].lower() if ":" in decoded else ""
            if key_lower in ("proxy-authorization", "proxy-connection"):
                continue
            req += decoded + "\r\n"
        req += "\r\n"
        remote.sendall(req.encode("latin-1") + body)

        status_line, resp_headers = read_headers(remote_buf)
        response_head = f"{parse_status_phrase(status_line)}\r\n"
        for k, v in resp_headers.items():
            response_head += f"{k}: {v}\r\n"
        response_head += "\r\n"

        try:
            client_sock.sendall(response_head.encode("latin-1"))
            stream_body(remote_buf, client_sock, resp_headers)
        except (OSError, ConnectionError):
            pass
        finally:
            remote.close()

    # ------------------------------------------------------------------
    # Bidirectional relay (CONNECT tunnels)
    # ------------------------------------------------------------------

    def _relay(self, sock1, sock2):
        sockets = [sock1, sock2]
        try:
            while True:
                readable, _, errored = select.select(sockets, [], sockets, TUNNEL_TIMEOUT)
                if errored:
                    break
                if not readable:
                    break
                for s in readable:
                    data = s.recv(BUFFER_SIZE)
                    if not data:
                        # Peer closed — exit relay cleanly
                        break
                    other = sock2 if s is sock1 else sock1
                    other.sendall(data)
                else:
                    continue
                break  # inner break → outer break (fix: return bypasses finally)
        except (OSError, ConnectionError):
            pass
        finally:
            for s in (sock1, sock2):
                try:
                    s.close()
                except Exception:
                    pass


# ============================================================================
# Probe — single-shot connectivity test
# ============================================================================

def run_probe(upstream_host, upstream_port, domain, username, password, target_url):
    parsed = urlparse(target_url)
    is_https = parsed.scheme == "https"
    host = parsed.hostname
    port = parsed.port or (443 if is_https else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    print(f"Probe target : {target_url}")
    print(f"Upstream proxy: {upstream_host}:{upstream_port}")
    print(f"Auth          : {domain}\\{username}")
    print()

    step = [0]
    def _step(msg):
        step[0] += 1
        print(f"[{step[0]}] {msg}")

    try:
        _step(f"Connecting to upstream proxy {upstream_host}:{upstream_port} ...")
        upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        upstream.settimeout(30)
        upstream.connect((upstream_host, upstream_port))
        upstream_buf = SocketBuffer(upstream)
        print("    Connected.\n")

        if is_https:
            target_authority = f"{host}:{port}"
            _step("Sending NTLM Type 1 (Negotiate) via CONNECT ...")
            type1 = create_type1_message(domain)
            auth1 = "NTLM " + base64.b64encode(type1).decode("ascii")
            req = (
                f"CONNECT {target_authority} HTTP/1.1\r\n"
                f"Host: {target_authority}\r\n"
                f"Proxy-Authorization: {auth1}\r\n"
                f"Proxy-Connection: keep-alive\r\n\r\n"
            )
            upstream.sendall(req.encode("latin-1"))

            status_line, headers = read_headers(upstream_buf)
            code = parse_status_code(status_line)

            if code == 200:
                print("    Proxy returned 200 — no NTLM auth required.\n")
            elif code != 407:
                print(f"    FAIL: Expected 407 challenge, got HTTP {code}.")
                upstream.close()
                return False
            else:
                consume_body(upstream_buf, headers)
                auth_value = headers.get("proxy-authenticate", "")
                if not auth_value.upper().startswith("NTLM "):
                    print(f"    FAIL: No NTLM challenge: {auth_value}")
                    upstream.close()
                    return False
                print("    Received 407 with NTLM Type 2 challenge.\n")

                _step("Sending NTLM Type 3 (Authenticate) ...")
                try:
                    type2_data = base64.b64decode(auth_value.split(None, 1)[1])
                except (ValueError, IndexError) as e:
                    print(f"    FAIL: Invalid Type 2 message: {e}")
                    upstream.close()
                    return False
                type2 = parse_type2_message(type2_data)
                type3 = create_type3_message(
                    password, username, domain,
                    type2["challenge"], type2["target_info"], type2["flags"],
                )
                auth3 = "NTLM " + base64.b64encode(type3).decode("ascii")
                req = (
                    f"CONNECT {target_authority} HTTP/1.1\r\n"
                    f"Host: {target_authority}\r\n"
                    f"Proxy-Authorization: {auth3}\r\n"
                    f"Proxy-Connection: keep-alive\r\n\r\n"
                )
                upstream.sendall(req.encode("latin-1"))

                status_line, headers = read_headers(upstream_buf)
                code = parse_status_code(status_line)
                if code != 200:
                    print(f"    FAIL: Authentication failed (HTTP {code}).")
                    if code == 407:
                        print("    Check domain, username, and password.")
                    upstream.close()
                    return False
                print("    NTLM authentication successful — tunnel established.\n")

            _step(f"TLS handshake with {host} ...")
            ctx = ssl.create_default_context()
            tls_sock = ctx.wrap_socket(upstream, server_hostname=host)
            print(f"    {tls_sock.version()}, {tls_sock.cipher()[0]}\n")

            _step(f"GET {path} over HTTPS ...")
            http_req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"Connection: close\r\n"
                f"User-Agent: ntlm-proxy-probe/{__version__}\r\n\r\n"
            )
            tls_sock.sendall(http_req.encode("ascii"))
            response = b""
            while True:
                chunk = tls_sock.recv(4096)
                if not chunk:
                    break
                response += chunk
                if len(response) > 16384:
                    break
            tls_sock.close()
        else:
            full_url = target_url if target_url.startswith("http") else f"http://{host}{path}"
            _step("Sending NTLM Type 1 (Negotiate) ...")
            type1 = create_type1_message(domain)
            auth1 = "NTLM " + base64.b64encode(type1).decode("ascii")
            req = (
                f"GET {full_url} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"Proxy-Authorization: {auth1}\r\n"
                f"Proxy-Connection: keep-alive\r\n\r\n"
            )
            upstream.sendall(req.encode("latin-1"))

            status_line, headers = read_headers(upstream_buf)
            code = parse_status_code(status_line)

            if code != 407:
                print(f"    Proxy returned HTTP {code} (no auth needed).\n")
                body = consume_body(upstream_buf, headers)
                response = status_line.encode("latin-1") + b"\r\n" + body
            else:
                consume_body(upstream_buf, headers)
                auth_value = headers.get("proxy-authenticate", "")
                if not auth_value.upper().startswith("NTLM "):
                    print(f"    FAIL: No NTLM challenge: {auth_value}")
                    upstream.close()
                    return False
                print("    Received 407 with NTLM Type 2 challenge.\n")

                _step("Sending NTLM Type 3 (Authenticate) ...")
                try:
                    type2_data = base64.b64decode(auth_value.split(None, 1)[1])
                except (ValueError, IndexError) as e:
                    print(f"    FAIL: Invalid Type 2: {e}")
                    upstream.close()
                    return False
                type2 = parse_type2_message(type2_data)
                type3 = create_type3_message(
                    password, username, domain,
                    type2["challenge"], type2["target_info"], type2["flags"],
                )
                auth3 = "NTLM " + base64.b64encode(type3).decode("ascii")
                req = (
                    f"GET {full_url} HTTP/1.1\r\n"
                    f"Host: {host}\r\n"
                    f"Proxy-Authorization: {auth3}\r\n"
                    f"Connection: close\r\n\r\n"
                )
                upstream.sendall(req.encode("latin-1"))

                status_line, headers = read_headers(upstream_buf)
                code = parse_status_code(status_line)
                if code == 407:
                    print("    FAIL: Authentication failed (still 407).")
                    print("    Check domain, username, and password.")
                    upstream.close()
                    return False
                print("    NTLM authentication successful.\n")
                body = consume_body(upstream_buf, headers)
                response = status_line.encode("latin-1") + b"\r\n" + body
            upstream.close()

        resp_first_line = response.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        resp_code = parse_status_code(resp_first_line)
        print(f"    {resp_first_line}")
        print(f"    Body: {len(response)} bytes received\n")

        print("=" * 50)
        if 200 <= resp_code < 400:
            print("PROBE PASSED")
            print("NTLM authentication and proxy tunneling work correctly.")
            return True
        elif resp_code >= 400:
            print("PROBE COMPLETED")
            print(f"Auth succeeded, but target returned HTTP {resp_code}.")
            return True
        else:
            print(f"PROBE RESULT: HTTP {resp_code}")
            return resp_code != 0

    except ssl.SSLCertVerificationError as e:
        print(f"\n    TLS ERROR: Certificate verification failed: {e}")
        print("    Your proxy may be performing TLS inspection (MITM).")
        print("    If expected, set SSL_CERT_FILE to your corporate CA bundle.")
        return False
    except ConnectionRefusedError:
        print(f"\n    FAIL: Connection refused by {upstream_host}:{upstream_port}")
        return False
    except socket.timeout:
        print("\n    FAIL: Connection timed out.")
        return False
    except Exception as e:
        print(f"\n    FAIL: {type(e).__name__}: {e}")
        return False


# ============================================================================
# Daemon Mode (macOS / Linux)
# ============================================================================

def daemonize(pid_file=None, log_file=None):
    """Fork into background. Unix/macOS only."""
    if os.name != "posix":
        raise SystemExit("Daemon mode requires macOS or Linux")

    # First fork
    pid = os.fork()
    if pid > 0:
        sys.exit(0)
    os.setsid()

    # Second fork
    pid = os.fork()
    if pid > 0:
        sys.exit(0)

    # Redirect stdio
    sys.stdout.flush()
    sys.stderr.flush()
    devnull_r = open(os.devnull, "r")
    os.dup2(devnull_r.fileno(), sys.stdin.fileno())

    if log_file:
        log_fd = open(log_file, "a")
        os.dup2(log_fd.fileno(), sys.stdout.fileno())
        os.dup2(log_fd.fileno(), sys.stderr.fileno())
        # Reconfigure logging to file
        for handler in logging.root.handlers[:]:
            logging.root.removeHandler(handler)
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
            filename=log_file,
        )
    else:
        devnull_w = open(os.devnull, "w")
        os.dup2(devnull_w.fileno(), sys.stdout.fileno())
        os.dup2(devnull_w.fileno(), sys.stderr.fileno())

    if pid_file:
        with open(pid_file, "w") as f:
            f.write(str(os.getpid()))
        import atexit
        atexit.register(lambda: os.remove(pid_file) if os.path.exists(pid_file) else None)


# ============================================================================
# Configuration
# ============================================================================

def load_config(path: str) -> dict:
    """Load proxy settings from an INI config file."""
    cfg = configparser.ConfigParser()
    cfg.read(path)
    if not cfg.has_section("proxy"):
        raise SystemExit(f"Config file {path} missing [proxy] section")

    section = cfg["proxy"]
    result = {}
    for key in ("server", "domain", "username", "password", "listen", "bind",
                "no_proxy", "max_workers"):
        if key in section:
            result[key] = section[key]

    # Warn if config file is world-readable
    try:
        mode = os.stat(path).st_mode
        if mode & 0o044:
            log.warning("Config file %s is readable by others. Consider: chmod 600 %s", path, path)
    except OSError:
        pass

    return result


# ============================================================================
# Entry Point
# ============================================================================

def main():
    parser = argparse.ArgumentParser(
        description=f"ntlm-proxy v{__version__} — Local NTLMv2 authenticating proxy",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
Examples:
  %(prog)s --proxy proxy.corp.com:8080 --domain CORP --username jsmith
  %(prog)s --proxy proxy1:8080,proxy2:8080 --domain CORP --username jsmith
  %(prog)s --config ntlm_proxy.ini
  %(prog)s --test
  %(prog)s --proxy proxy.corp.com:8080 --domain CORP --username jsmith --probe
  %(prog)s --proxy proxy.corp.com:8080 --domain CORP --username jsmith --probe https://pypi.org

Environment variables (override CLI args):
  NTLM_PROXY_SERVER    Upstream proxy (HOST:PORT or comma-separated list)
  NTLM_PROXY_DOMAIN    NTLM domain
  NTLM_PROXY_USERNAME  Domain username
  NTLM_PROXY_PASSWORD  Password
  NO_PROXY             Comma-separated bypass list (e.g. localhost,.corp.com,10.0.0.0/8)

After starting, configure your shell:
  export http_proxy=http://127.0.0.1:3128
  export https_proxy=http://127.0.0.1:3128
  export no_proxy=localhost,127.0.0.1,.corp.com
""",
    )
    parser.add_argument("--proxy", default=None,
                        help="Upstream proxy HOST:PORT (comma-separated for failover)")
    parser.add_argument("--domain", default=None, help="NTLM domain (e.g. CORP)")
    parser.add_argument("--username", default=None, help="Domain username")
    parser.add_argument("--password", default=None, help="Password (prompted if omitted)")
    parser.add_argument("--listen", type=int, default=None, help="Local listen port (default 3128)")
    parser.add_argument("--bind", default=None, help="Local bind address (default 127.0.0.1)")
    parser.add_argument("--no-proxy", default=None, dest="no_proxy",
                        help="Comma-separated no-proxy list (e.g. localhost,.corp.com)")
    parser.add_argument("--max-workers", type=int, default=None, dest="max_workers",
                        help="Max concurrent connections (default 128)")
    parser.add_argument("--config", default=None, metavar="FILE", help="INI config file path")
    parser.add_argument("--test", action="store_true", help="Run self-tests and exit")
    parser.add_argument("--probe", nargs="?", const="https://www.google.com", default=None,
                        metavar="URL", help="Test connectivity through proxy and exit")
    parser.add_argument("--daemon", action="store_true",
                        help="Run in background (macOS/Linux)")
    parser.add_argument("--pid-file", default=None, dest="pid_file",
                        help="PID file path (used with --daemon)")
    parser.add_argument("--log-file", default=None, dest="log_file",
                        help="Log file path (used with --daemon)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")

    args = parser.parse_args()

    if args.test:
        sys.exit(0 if run_self_test() else 1)

    if args.verbose:
        log.setLevel(logging.DEBUG)

    # Merge config: defaults < file < env < CLI
    conf = {
        "server": None, "domain": None, "username": None, "password": None,
        "listen": 3128, "bind": "127.0.0.1", "no_proxy": "", "max_workers": 128,
    }

    if args.config:
        conf.update(load_config(args.config))

    env_map = {
        "NTLM_PROXY_SERVER": "server", "NTLM_PROXY_DOMAIN": "domain",
        "NTLM_PROXY_USERNAME": "username", "NTLM_PROXY_PASSWORD": "password",
        "NO_PROXY": "no_proxy",
    }
    for env_key, conf_key in env_map.items():
        val = os.environ.get(env_key)
        if val:
            conf[conf_key] = val

    if args.proxy: conf["server"] = args.proxy
    if args.domain: conf["domain"] = args.domain
    if args.username: conf["username"] = args.username
    if args.password: conf["password"] = args.password
    if args.listen is not None: conf["listen"] = args.listen
    if args.bind is not None: conf["bind"] = args.bind
    if args.no_proxy is not None: conf["no_proxy"] = args.no_proxy
    if args.max_workers is not None: conf["max_workers"] = args.max_workers

    # Validate required fields
    missing = [k for k in ("server", "domain", "username") if not conf.get(k)]
    if missing:
        parser.error(
            f"Missing: {', '.join(missing)}. "
            "Provide via CLI, config file, or environment variables."
        )

    # Parse upstream proxy list (supports comma-separated for failover)
    proxy_list = []
    for entry in conf["server"].split(","):
        entry = entry.strip()
        parts = entry.rsplit(":", 1)
        if len(parts) != 2:
            parser.error(f"Invalid proxy format: {entry} (expected HOST:PORT)")
        try:
            proxy_list.append((parts[0], int(parts[1])))
        except ValueError:
            parser.error(f"Invalid port in: {entry}")

    # Resolve password
    password = conf.get("password")
    if not password:
        password = getpass.getpass(f"Password for {conf['domain']}\\{conf['username']}: ")

    # --probe
    if args.probe is not None:
        host, port = proxy_list[0]
        success = run_probe(host, port, conf["domain"], conf["username"], password, args.probe)
        sys.exit(0 if success else 1)

    # Warn about non-localhost bind
    if conf["bind"] not in ("127.0.0.1", "::1", "localhost"):
        log.warning("Binding to %s exposes the proxy to the network. "
                    "Credentials could be intercepted.", conf["bind"])

    # --daemon
    if args.daemon:
        pid_file = args.pid_file or os.path.expanduser("~/.ntlm-proxy.pid")
        log_file = args.log_file or os.path.expanduser("~/.ntlm-proxy.log")
        daemonize(pid_file=pid_file, log_file=log_file)
        log.info("Daemonized (PID %d)", os.getpid())

    upstream_mgr = UpstreamManager(proxy_list)
    no_proxy = NoProxyMatcher(str(conf.get("no_proxy", "")))

    proxy = NTLMProxy(
        listen_host=conf["bind"],
        listen_port=int(conf["listen"]),
        upstream_manager=upstream_mgr,
        domain=conf["domain"],
        username=conf["username"],
        password=password,
        no_proxy_matcher=no_proxy,
        max_workers=int(conf["max_workers"]),
    )
    proxy.start()


if __name__ == "__main__":
    main()
