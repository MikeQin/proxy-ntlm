"""
Comprehensive test suite for ntlm_proxy.py

Categories:
  A  TestMD4             — RFC 1320 vectors, digest idempotency
  B  TestNTHash          — nt_hash known vectors
  C  TestNTLMv2Hash      — ntlmv2_hash, md4_digest wrapper
  D  TestNTLMType1       — Type 1 creation/validation
  E  TestNTLMType2Type3  — Type 2 parsing, Type 3 creation, round-trip, NTLMv2 response
  F  TestSocketBuffer    — readline, read, read_some, drain, EOF, errors
  G  TestHTTPHelpers     — read_headers, consume_body, parse_status_code/phrase, limits
  H  TestStreamBody      — Content-Length, chunked, connection-close streaming
  I  TestNoProxyMatcher  — *, exact, .suffix, suffix, IP, CIDR, IPv6, multi-pattern
  J  TestUpstreamManager — Selection, failover, recovery, mark_failed/healthy, thread safety
  K  TestConnectionPool  — get/put, TTL expiry, health check, eviction, close_all
  L  TestConnectTunnel   — Full NTLM CONNECT flow, data relay, auth failure, upstream down
  M  TestHTTPForwarding  — GET/POST flow, header forwarding, duplicate Content-Length rejection
  N  TestNoProxyBypass   — CONNECT bypass, HTTP bypass, proxy header stripping
  O  TestErrorEdgeCases  — Empty request, malformed request, header limits, timeouts, relay cleanup
  P  TestInternals       — _security_buffer, NTLMv2 blob, run_self_test, constants
  Q  TestMisc            — Additional edge-case coverage
"""

import base64
import io
import os
import socket
import struct
import sys
import threading
import time

import pytest

# Add parent directory to sys.path so we can import ntlm_proxy
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ntlm_proxy  # noqa: E402


# ============================================================================
# Helpers & Mocks
# ============================================================================


class MockSocket:
    """BytesIO-backed mock socket with recv(), settimeout(), close()."""

    def __init__(self, data: bytes = b""):
        self._stream = io.BytesIO(data)
        self._closed = False
        self._timeout = None

    def recv(self, n: int) -> bytes:
        if self._closed:
            return b""
        return self._stream.read(n)

    def sendall(self, data: bytes):
        pass

    def settimeout(self, t):
        self._timeout = t

    def gettimeout(self):
        return self._timeout

    def setblocking(self, flag):
        pass

    def close(self):
        self._closed = True

    def fileno(self):
        return -1


class PoolMockSocket:
    """Mock socket for ConnectionPool tests that controls MSG_PEEK behavior."""

    def __init__(self, alive=True, has_data=False):
        self._alive = alive
        self._has_data = has_data
        self._closed = False
        self._blocking = True

    def setblocking(self, flag):
        self._blocking = flag

    def recv(self, n, flags=0):
        if self._closed:
            return b""
        if not self._alive:
            return b""  # peer closed
        if self._has_data:
            return b"x"  # data waiting
        if not self._blocking:
            raise BlockingIOError("no data yet")
        return b"x"

    def close(self):
        self._closed = True

    @property
    def closed(self):
        return self._closed


def build_type2_message(challenge=b"\x01\x02\x03\x04\x05\x06\x07\x08",
                        target_name=b"D\x00O\x00M\x00",
                        target_info=b"\x02\x00\x06\x00D\x00O\x00M\x00\x00\x00\x00\x00",
                        flags=None):
    """Build a structurally valid NTLM Type 2 message."""
    if flags is None:
        flags = (ntlm_proxy.NTLMSSP_NEGOTIATE_UNICODE
                 | ntlm_proxy.NTLMSSP_NEGOTIATE_NTLM
                 | ntlm_proxy.NTLMSSP_NEGOTIATE_TARGET_INFO)
    target_name_offset = 48
    hdr = ntlm_proxy.SIGNATURE + struct.pack("<I", 2)
    hdr += struct.pack("<HHI", len(target_name), len(target_name), target_name_offset)
    hdr += struct.pack("<I", flags)
    hdr += challenge
    hdr += b"\x00" * 8  # reserved
    ti_offset = target_name_offset + len(target_name)
    hdr += struct.pack("<HHI", len(target_info), len(target_info), ti_offset)
    return hdr + target_name + target_info


# ---------------------------------------------------------------------------
# TCP mock servers for integration tests
# ---------------------------------------------------------------------------


def _accept_loop(server_sock, handler, stop_event):
    """Accept connections on server_sock and dispatch to handler in threads."""
    server_sock.settimeout(0.5)
    while not stop_event.is_set():
        try:
            conn, addr = server_sock.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        t = threading.Thread(target=handler, args=(conn,), daemon=True)
        t.start()


@pytest.fixture()
def mock_target_addr():
    """TCP server on 127.0.0.1:0 returning canned HTTP 200 responses."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    addr = srv.getsockname()
    stop = threading.Event()

    def handler(conn):
        try:
            conn.settimeout(5)
            # read until blank line
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
            body = b"Hello from target"
            resp = (
                f"HTTP/1.1 200 OK\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n"
                f"\r\n"
            ).encode("latin-1") + body
            conn.sendall(resp)
        except Exception:
            pass
        finally:
            conn.close()

    thread = threading.Thread(target=_accept_loop, args=(srv, handler, stop), daemon=True)
    thread.start()
    yield addr
    stop.set()
    srv.close()
    thread.join(timeout=10)


@pytest.fixture()
def ntlm_upstream(mock_target_addr):
    """
    TCP server simulating NTLM corporate proxy:
    - Handles Type 1 -> 407 -> Type 3 -> 200 handshake
    - Logs requests
    - Relays CONNECT tunnels to mock_target_addr
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    addr = srv.getsockname()
    stop = threading.Event()
    request_log = []

    challenge = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    type2_msg = build_type2_message(challenge=challenge)
    type2_b64 = base64.b64encode(type2_msg).decode("ascii")

    def _read_request(conn):
        """Read request line + headers. Return (method, target, auth_type, headers_dict, raw)."""
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                return None
            buf += chunk
        hdr_end = buf.index(b"\r\n\r\n") + 4
        header_block = buf[:hdr_end].decode("latin-1")
        lines = header_block.split("\r\n")
        request_line = lines[0]
        parts = request_line.split()
        method = parts[0] if parts else ""
        target = parts[1] if len(parts) > 1 else ""
        headers = {}
        auth_type = None
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        pa = headers.get("proxy-authorization", "")
        if pa.upper().startswith("NTLM "):
            try:
                raw = base64.b64decode(pa.split(None, 1)[1])
                if len(raw) < 12:
                    auth_type = "NTLM-truncated"
                elif raw[:8] != ntlm_proxy.SIGNATURE:
                    auth_type = "NTLM-bad-signature"
                else:
                    msg_type = struct.unpack("<I", raw[8:12])[0]
                    # Type 3 minimum header is 72 bytes
                    if msg_type == 3 and len(raw) < 72:
                        auth_type = "Type3-truncated"
                    else:
                        auth_type = f"Type{msg_type}"
            except Exception:
                auth_type = "NTLM-unknown"
        body_after = buf[hdr_end:]
        # Consume body if content-length
        cl = headers.get("content-length")
        if cl:
            needed = int(cl) - len(body_after)
            while needed > 0:
                chunk = conn.recv(min(needed, 4096))
                if not chunk:
                    break
                body_after += chunk
                needed -= len(chunk)
        return method, target, auth_type, headers, body_after

    def handler(conn):
        try:
            conn.settimeout(10)
            # Read first request (should have Type1)
            req = _read_request(conn)
            if req is None:
                return
            method, target, auth_type, headers, body = req
            request_log.append({
                "method": method, "target": target,
                "auth_type": auth_type, "headers": headers,
            })

            if auth_type != "Type1":
                # No NTLM — return 407
                resp = (
                    "HTTP/1.1 407 Proxy Authentication Required\r\n"
                    "Proxy-Authenticate: NTLM\r\n"
                    "Content-Length: 0\r\n"
                    "\r\n"
                )
                conn.sendall(resp.encode("latin-1"))
                conn.close()
                return

            # Return 407 with Type2 challenge
            resp407 = (
                "HTTP/1.1 407 Proxy Authentication Required\r\n"
                f"Proxy-Authenticate: NTLM {type2_b64}\r\n"
                "Content-Length: 0\r\n"
                "Connection: keep-alive\r\n"
                "\r\n"
            )
            conn.sendall(resp407.encode("latin-1"))

            # Read second request (should have Type3)
            req2 = _read_request(conn)
            if req2 is None:
                return
            method2, target2, auth_type2, headers2, body2 = req2
            request_log.append({
                "method": method2, "target": target2,
                "auth_type": auth_type2, "headers": headers2,
            })

            if auth_type2 != "Type3":
                conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
                conn.close()
                return

            # Auth succeeded
            if method2 == "CONNECT":
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                # Relay to mock target
                tgt_host, tgt_port = mock_target_addr
                remote = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                remote.settimeout(5)
                try:
                    remote.connect((tgt_host, tgt_port))
                except Exception:
                    conn.close()
                    return
                # Simple bidirectional relay
                sockets = [conn, remote]
                try:
                    while True:
                        import select as _sel
                        readable, _, _ = _sel.select(sockets, [], sockets, 5)
                        if not readable:
                            break
                        for s in readable:
                            data = s.recv(65536)
                            if not data:
                                raise ConnectionError("closed")
                            other = remote if s is conn else conn
                            other.sendall(data)
                except Exception:
                    pass
                finally:
                    remote.close()
            else:
                # HTTP: return proxied response
                resp_body = b"Proxied OK"
                resp200 = (
                    "HTTP/1.1 200 OK\r\n"
                    f"Content-Length: {len(resp_body)}\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                ).encode("latin-1") + resp_body
                conn.sendall(resp200)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    thread = threading.Thread(target=_accept_loop, args=(srv, handler, stop), daemon=True)
    thread.start()
    yield addr, request_log
    stop.set()
    srv.close()
    thread.join(timeout=10)


@pytest.fixture()
def proxy_instance(ntlm_upstream):
    """Running NTLMProxy on 127.0.0.1:0 pointing at mock upstream."""
    upstream_addr, request_log = ntlm_upstream
    upstream_mgr = ntlm_proxy.UpstreamManager([(upstream_addr[0], upstream_addr[1])])
    proxy = ntlm_proxy.NTLMProxy(
        listen_host="127.0.0.1",
        listen_port=0,
        upstream_manager=upstream_mgr,
        domain="TESTDOMAIN",
        username="testuser",
        password="testpass",
    )
    proxy._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    proxy._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    proxy._server_sock.bind(("127.0.0.1", 0))
    proxy._server_sock.listen(8)
    proxy_addr = proxy._server_sock.getsockname()

    stop = threading.Event()

    def accept_loop():
        proxy._server_sock.settimeout(0.5)
        while not stop.is_set():
            try:
                client_sock, addr = proxy._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=proxy._handle_client, args=(client_sock, addr), daemon=True)
            t.start()

    srv_thread = threading.Thread(target=accept_loop, daemon=True)
    srv_thread.start()
    yield proxy, proxy_addr, request_log
    stop.set()
    proxy._server_sock.close()
    srv_thread.join(timeout=10)


# ============================================================================
# A. TestMD4 — RFC 1320 vectors, digest idempotency  (7 tests)
# ============================================================================


class TestMD4:
    """RFC 1320 test vectors and digest behavior."""

    def test_empty(self):
        assert ntlm_proxy.MD4().update(b"").digest().hex() == "31d6cfe0d16ae931b73c59d7e0c089c0"

    def test_a(self):
        assert ntlm_proxy.MD4().update(b"a").digest().hex() == "bde52cb31de33e46245e05fbdbd6fb24"

    def test_abc(self):
        assert ntlm_proxy.MD4().update(b"abc").digest().hex() == "a448017aaf21d8525fc10ae87aa6729d"

    def test_message_digest(self):
        assert ntlm_proxy.MD4().update(b"message digest").digest().hex() == "d9130a8164549fe818874806e1c7014b"

    def test_az(self):
        assert ntlm_proxy.MD4().update(b"abcdefghijklmnopqrstuvwxyz").digest().hex() == "d79e1c308aa5bbcdeea8ed63df412da9"

    def test_alphanum(self):
        data = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
        assert ntlm_proxy.MD4().update(data).digest().hex() == "043f8582f241db351ce627e153e7f0e4"

    def test_digest_idempotent(self):
        """Calling digest() twice returns the same result (state is restored)."""
        m = ntlm_proxy.MD4().update(b"abc")
        d1 = m.digest()
        d2 = m.digest()
        assert d1 == d2


# ============================================================================
# B. TestNTHash  (2 tests)
# ============================================================================


class TestNTHash:
    def test_password(self):
        assert ntlm_proxy.nt_hash("Password").hex() == "a4f49c406510bdcab6824ee7c30fd852"

    def test_empty(self):
        assert ntlm_proxy.nt_hash("").hex() == "31d6cfe0d16ae931b73c59d7e0c089c0"


# ============================================================================
# C. TestNTLMv2Hash  (2 tests)
# ============================================================================


class TestNTLMv2Hash:
    def test_known_vector(self):
        assert ntlm_proxy.ntlmv2_hash("Password", "User", "Domain").hex() == "0c868a403bfd7a93a3001ef22ef02e3f"

    def test_md4_digest_wrapper(self):
        """md4_digest produces same result as MD4 class."""
        assert ntlm_proxy.md4_digest(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"


# ============================================================================
# D. TestNTLMType1  (4 tests)
# ============================================================================


class TestNTLMType1:
    def test_signature(self):
        msg = ntlm_proxy.create_type1_message("DOMAIN")
        assert msg[:8] == ntlm_proxy.SIGNATURE

    def test_type_field(self):
        msg = ntlm_proxy.create_type1_message("DOMAIN")
        assert struct.unpack("<I", msg[8:12])[0] == 1

    def test_flags(self):
        msg = ntlm_proxy.create_type1_message("DOMAIN")
        flags = struct.unpack("<I", msg[12:16])[0]
        assert flags == ntlm_proxy.NEGOTIATE_FLAGS

    def test_domain_in_payload(self):
        msg = ntlm_proxy.create_type1_message("TESTDOM")
        # Domain should appear somewhere in the message payload
        assert b"TESTDOM" in msg


# ============================================================================
# E. TestNTLMType2Type3  (7 tests)
# ============================================================================


class TestNTLMType2Type3:
    def test_parse_type2_challenge(self):
        t2 = build_type2_message()
        parsed = ntlm_proxy.parse_type2_message(t2)
        assert parsed["challenge"] == b"\x01\x02\x03\x04\x05\x06\x07\x08"

    def test_parse_type2_target_info(self):
        target_info = b"\x02\x00\x06\x00D\x00O\x00M\x00\x00\x00\x00\x00"
        t2 = build_type2_message(target_info=target_info)
        parsed = ntlm_proxy.parse_type2_message(t2)
        assert parsed["target_info"] == target_info

    def test_parse_type2_invalid_signature(self):
        with pytest.raises(ValueError, match="Invalid NTLM signature"):
            ntlm_proxy.parse_type2_message(b"GARBAGE\x00" + b"\x00" * 40)

    def test_parse_type2_wrong_type(self):
        # Build a message with type=1 instead of type=2
        bad = ntlm_proxy.SIGNATURE + struct.pack("<I", 1) + b"\x00" * 40
        with pytest.raises(ValueError, match="Expected Type 2"):
            ntlm_proxy.parse_type2_message(bad)

    def test_type3_signature_and_type(self):
        challenge = b"\x01\x02\x03\x04\x05\x06\x07\x08"
        target_info = b"\x02\x00\x06\x00D\x00O\x00M\x00\x00\x00\x00\x00"
        flags = ntlm_proxy.NTLMSSP_NEGOTIATE_UNICODE | ntlm_proxy.NTLMSSP_NEGOTIATE_NTLM
        t3 = ntlm_proxy.create_type3_message("Pass", "User", "DOM", challenge, target_info, flags)
        assert t3[:8] == ntlm_proxy.SIGNATURE
        assert struct.unpack("<I", t3[8:12])[0] == 3

    def test_round_trip_type1_type2_type3(self):
        """Full round trip: create type1, parse synthetic type2, create type3."""
        type1 = ntlm_proxy.create_type1_message("CORP")
        assert struct.unpack("<I", type1[8:12])[0] == 1

        type2_raw = build_type2_message()
        parsed = ntlm_proxy.parse_type2_message(type2_raw)

        type3 = ntlm_proxy.create_type3_message(
            "Password", "User", "CORP",
            parsed["challenge"], parsed["target_info"], parsed["flags"],
        )
        assert struct.unpack("<I", type3[8:12])[0] == 3
        assert len(type3) > 72  # header_len = 72

    def test_ntlmv2_response_produces_nt_and_lm(self):
        challenge = b"\x01\x02\x03\x04\x05\x06\x07\x08"
        target_info = b"\x02\x00\x06\x00D\x00O\x00M\x00\x00\x00\x00\x00"
        nt_resp, lm_resp = ntlm_proxy.compute_ntlmv2_response(
            "Password", "User", "Domain", challenge, target_info,
        )
        assert len(nt_resp) > 16
        assert len(lm_resp) == 24  # 16 byte proof + 8 byte client challenge


# ============================================================================
# F. TestSocketBuffer  (11 tests)
# ============================================================================


class TestSocketBuffer:
    def test_readline_crlf(self):
        sock = MockSocket(b"Hello\r\nWorld\r\n")
        buf = ntlm_proxy.SocketBuffer(sock)
        assert buf.readline() == b"Hello\r\n"
        assert buf.readline() == b"World\r\n"

    def test_readline_eof(self):
        """Partial data without CRLF returns what's available on EOF."""
        sock = MockSocket(b"partial")
        buf = ntlm_proxy.SocketBuffer(sock)
        assert buf.readline() == b"partial"

    def test_readline_empty(self):
        sock = MockSocket(b"")
        buf = ntlm_proxy.SocketBuffer(sock)
        assert buf.readline() == b""

    def test_read_exact(self):
        sock = MockSocket(b"Hello World")
        buf = ntlm_proxy.SocketBuffer(sock)
        assert buf.read(5) == b"Hello"
        assert buf.read(6) == b" World"

    def test_read_beyond_eof(self):
        sock = MockSocket(b"short")
        buf = ntlm_proxy.SocketBuffer(sock)
        assert buf.read(100) == b"short"

    def test_read_some(self):
        sock = MockSocket(b"some data here")
        buf = ntlm_proxy.SocketBuffer(sock)
        data = buf.read_some(1000)
        assert len(data) > 0
        assert data == b"some data here"

    def test_read_some_empty(self):
        sock = MockSocket(b"")
        buf = ntlm_proxy.SocketBuffer(sock)
        assert buf.read_some(100) == b""

    def test_drain(self):
        sock = MockSocket(b"line1\r\nline2\r\nrest")
        buf = ntlm_proxy.SocketBuffer(sock)
        buf.readline()  # consumes "line1\r\n"
        leftover = buf.drain()
        # drain returns whatever is in the internal buffer
        assert isinstance(leftover, bytes)

    def test_eof_property(self):
        sock = MockSocket(b"data")
        buf = ntlm_proxy.SocketBuffer(sock)
        assert not buf.eof
        buf.read(100)
        assert buf.eof

    def test_readline_max_len(self):
        sock = MockSocket(b"x" * 200)
        buf = ntlm_proxy.SocketBuffer(sock, buf_size=50)
        with pytest.raises(ValueError, match="Line exceeds"):
            buf.readline(max_len=100)

    def test_fill_handles_oserror(self):
        """_fill catches OSError and sets _eof."""
        class BrokenSocket:
            def recv(self, n):
                raise OSError("broken pipe")
        buf = ntlm_proxy.SocketBuffer(BrokenSocket())
        result = buf.readline()
        assert result == b""
        assert buf.eof


# ============================================================================
# G. TestHTTPHelpers  (10 tests)
# ============================================================================


class TestHTTPHelpers:
    def _make_buf(self, data):
        return ntlm_proxy.SocketBuffer(MockSocket(data))

    def test_read_headers_basic(self):
        raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
        buf = self._make_buf(raw)
        status, headers = ntlm_proxy.read_headers(buf)
        assert "200 OK" in status
        assert headers["content-length"] == "5"

    def test_read_headers_empty_socket(self):
        buf = self._make_buf(b"")
        status, headers = ntlm_proxy.read_headers(buf)
        assert status == ""
        assert headers == {}

    def test_read_headers_multiple(self):
        raw = b"HTTP/1.1 200 OK\r\nX-Foo: bar\r\nX-Baz: qux\r\n\r\n"
        buf = self._make_buf(raw)
        status, headers = ntlm_proxy.read_headers(buf)
        assert headers["x-foo"] == "bar"
        assert headers["x-baz"] == "qux"

    def test_consume_body_content_length(self):
        raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
        buf = self._make_buf(raw)
        ntlm_proxy.read_headers(buf)
        body = ntlm_proxy.consume_body(buf, {"content-length": "5"})
        assert body == b"hello"

    def test_consume_body_chunked(self):
        raw = b"5\r\nhello\r\n0\r\n\r\n"
        buf = self._make_buf(raw)
        body = ntlm_proxy.consume_body(buf, {"transfer-encoding": "chunked"})
        assert body == b"hello"

    def test_consume_body_connection_close(self):
        raw = b"some body data"
        sock = MockSocket(raw)
        sock.settimeout(None)
        buf = ntlm_proxy.SocketBuffer(sock)
        body = ntlm_proxy.consume_body(buf, {})
        assert body == b"some body data"

    def test_parse_status_code(self):
        assert ntlm_proxy.parse_status_code("HTTP/1.1 200 OK") == 200
        assert ntlm_proxy.parse_status_code("HTTP/1.1 407 Proxy Authentication Required") == 407
        assert ntlm_proxy.parse_status_code("HTTP/1.0 502 Bad Gateway") == 502

    def test_parse_status_code_missing(self):
        assert ntlm_proxy.parse_status_code("GARBAGE") == 0

    def test_parse_status_phrase(self):
        assert ntlm_proxy.parse_status_phrase("HTTP/1.1 200 OK") == "HTTP/1.1 200 OK"
        assert ntlm_proxy.parse_status_phrase("  HTTP/1.1 404 Not Found  ") == "HTTP/1.1 404 Not Found"

    def test_read_headers_too_many(self):
        """Exceeding MAX_HEADER_COUNT raises ValueError."""
        lines = b"HTTP/1.1 200 OK\r\n"
        for i in range(ntlm_proxy.MAX_HEADER_COUNT + 5):
            lines += f"X-Header-{i}: value\r\n".encode()
        lines += b"\r\n"
        buf = self._make_buf(lines)
        with pytest.raises(ValueError, match="Too many headers"):
            ntlm_proxy.read_headers(buf)


# ============================================================================
# H. TestStreamBody  (3 tests)
# ============================================================================


def _make_socketpair():
    """Create a connected socket pair, with Windows fallback."""
    if hasattr(socket, "socketpair"):
        return socket.socketpair()
    # Windows fallback: loopback TCP connection
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    try:
        a = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        a.connect(srv.getsockname())
        b, _ = srv.accept()
    finally:
        srv.close()
    return a, b


class TestStreamBody:
    def test_content_length(self):
        src_data = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nfoobar"
        src_buf = ntlm_proxy.SocketBuffer(MockSocket(src_data))
        ntlm_proxy.read_headers(src_buf)
        a, b = _make_socketpair()
        try:
            ntlm_proxy.stream_body(src_buf, a, {"content-length": "6"})
            a.shutdown(socket.SHUT_WR)
            received = b""
            while True:
                chunk = b.recv(4096)
                if not chunk:
                    break
                received += chunk
            assert received == b"foobar"
        finally:
            a.close()
            b.close()

    def test_chunked(self):
        src_data = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        src_buf = ntlm_proxy.SocketBuffer(MockSocket(src_data))
        a, b = _make_socketpair()
        try:
            ntlm_proxy.stream_body(src_buf, a, {"transfer-encoding": "chunked"})
            a.shutdown(socket.SHUT_WR)
            received = b""
            while True:
                chunk = b.recv(4096)
                if not chunk:
                    break
                received += chunk
            # Chunked forwarding preserves the wire encoding (size + CRLF + data)
            assert b"5\r\nhello\r\n" in received
            assert b"6\r\n world\r\n" in received
            assert b"0\r\n" in received  # terminating zero chunk
        finally:
            a.close()
            b.close()

    def test_connection_close(self):
        src_data = b"all the data at once"
        src_buf = ntlm_proxy.SocketBuffer(MockSocket(src_data))
        a, b = _make_socketpair()
        try:
            ntlm_proxy.stream_body(src_buf, a, {})
            a.shutdown(socket.SHUT_WR)
            received = b""
            while True:
                chunk = b.recv(4096)
                if not chunk:
                    break
                received += chunk
            assert received == b"all the data at once"
        finally:
            a.close()
            b.close()


# ============================================================================
# I. TestNoProxyMatcher  (10 tests)
# ============================================================================


class TestNoProxyMatcher:
    def test_star(self):
        m = ntlm_proxy.NoProxyMatcher("*")
        assert m.should_bypass("anything.com") is True

    def test_exact_match(self):
        m = ntlm_proxy.NoProxyMatcher("localhost")
        assert m.should_bypass("localhost") is True
        assert m.should_bypass("other") is False

    def test_dot_suffix(self):
        m = ntlm_proxy.NoProxyMatcher(".corp.com")
        assert m.should_bypass("sub.corp.com") is True
        assert m.should_bypass("corp.com") is True
        assert m.should_bypass("notcorp.com") is False

    def test_suffix_without_dot(self):
        m = ntlm_proxy.NoProxyMatcher("corp.com")
        assert m.should_bypass("corp.com") is True
        assert m.should_bypass("sub.corp.com") is True
        assert m.should_bypass("notcorp.com") is False

    def test_ip_exact(self):
        m = ntlm_proxy.NoProxyMatcher("192.168.1.100")
        assert m.should_bypass("192.168.1.100") is True
        assert m.should_bypass("192.168.1.101") is False

    def test_cidr(self):
        m = ntlm_proxy.NoProxyMatcher("10.0.0.0/8")
        assert m.should_bypass("10.1.2.3") is True
        assert m.should_bypass("192.168.1.1") is False

    def test_ipv6(self):
        m = ntlm_proxy.NoProxyMatcher("::1")
        assert m.should_bypass("::1") is True

    def test_multi_pattern(self):
        m = ntlm_proxy.NoProxyMatcher("localhost,.corp.com,10.0.0.0/8")
        assert m.should_bypass("localhost") is True
        assert m.should_bypass("sub.corp.com") is True
        assert m.should_bypass("10.5.5.5") is True
        assert m.should_bypass("example.com") is False

    def test_empty(self):
        m = ntlm_proxy.NoProxyMatcher("")
        assert m.should_bypass("anything") is False

    def test_case_insensitive(self):
        m = ntlm_proxy.NoProxyMatcher("LOCALHOST")
        assert m.should_bypass("localhost") is True
        assert m.should_bypass("LOCALHOST") is True


# ============================================================================
# J. TestUpstreamManager  (7 tests)
# ============================================================================


class TestUpstreamManager:
    def test_single_proxy(self):
        mgr = ntlm_proxy.UpstreamManager([("proxy1", 8080)])
        assert mgr.get_proxy() == ("proxy1", 8080)

    def test_prefers_first_healthy(self):
        mgr = ntlm_proxy.UpstreamManager([("p1", 80), ("p2", 80)])
        assert mgr.get_proxy() == ("p1", 80)

    def test_failover(self):
        mgr = ntlm_proxy.UpstreamManager([("p1", 80), ("p2", 80)])
        mgr.mark_failed("p1", 80)
        assert mgr.get_proxy() == ("p2", 80)

    def test_all_down_recovery(self):
        mgr = ntlm_proxy.UpstreamManager([("p1", 80), ("p2", 80)])
        mgr.mark_failed("p1", 80)
        mgr.mark_failed("p2", 80)
        # Manipulate timestamps to simulate recovery interval
        with mgr._lock:
            mgr._last_check[("p1", 80)] = time.time() - mgr._recovery_interval - 1
        result = mgr.get_proxy()
        assert result == ("p1", 80)

    def test_all_down_no_recovery_yet(self):
        mgr = ntlm_proxy.UpstreamManager([("p1", 80)])
        mgr.mark_failed("p1", 80)
        with pytest.raises(RuntimeError, match="All upstream proxies"):
            mgr.get_proxy()

    def test_mark_healthy(self):
        mgr = ntlm_proxy.UpstreamManager([("p1", 80)])
        mgr.mark_failed("p1", 80)
        mgr.mark_healthy("p1", 80)
        assert mgr.get_proxy() == ("p1", 80)

    def test_thread_safety(self):
        """Concurrent access to get_proxy doesn't crash."""
        mgr = ntlm_proxy.UpstreamManager([("p1", 80), ("p2", 80), ("p3", 80)])
        results = []
        errors = []

        def worker():
            try:
                for _ in range(50):
                    results.append(mgr.get_proxy())
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=worker) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        assert not errors
        assert len(results) == 500


# ============================================================================
# K. TestConnectionPool  (8 tests)
# ============================================================================


class TestConnectionPool:
    def test_get_empty(self):
        pool = ntlm_proxy.ConnectionPool()
        assert pool.get("host", 80) is None

    def test_put_and_get(self):
        pool = ntlm_proxy.ConnectionPool()
        sock = PoolMockSocket(alive=True, has_data=False)
        buf = ntlm_proxy.SocketBuffer(MockSocket(b""))
        pool.put("host", 80, sock, buf)
        result = pool.get("host", 80)
        assert result is not None
        assert result[0] is sock

    def test_ttl_expiry(self):
        pool = ntlm_proxy.ConnectionPool(ttl=0)  # instant expiry
        sock = PoolMockSocket(alive=True)
        buf = ntlm_proxy.SocketBuffer(MockSocket(b""))
        pool.put("host", 80, sock, buf)
        time.sleep(0.01)
        assert pool.get("host", 80) is None
        assert sock.closed

    def test_health_check_peer_closed(self):
        pool = ntlm_proxy.ConnectionPool(ttl=120)
        sock = PoolMockSocket(alive=False)  # recv returns b"" → peer closed
        buf = ntlm_proxy.SocketBuffer(MockSocket(b""))
        pool.put("host", 80, sock, buf)
        assert pool.get("host", 80) is None

    def test_health_check_alive_no_data(self):
        pool = ntlm_proxy.ConnectionPool(ttl=120)
        sock = PoolMockSocket(alive=True, has_data=False)  # raises BlockingIOError
        buf = ntlm_proxy.SocketBuffer(MockSocket(b""))
        pool.put("host", 80, sock, buf)
        result = pool.get("host", 80)
        assert result is not None

    def test_health_check_alive_has_data(self):
        pool = ntlm_proxy.ConnectionPool(ttl=120)
        sock = PoolMockSocket(alive=True, has_data=True)  # returns data on peek
        buf = ntlm_proxy.SocketBuffer(MockSocket(b""))
        pool.put("host", 80, sock, buf)
        result = pool.get("host", 80)
        assert result is not None

    def test_eviction(self):
        pool = ntlm_proxy.ConnectionPool(max_per_host=2, ttl=120)
        socks = []
        for _ in range(3):
            s = PoolMockSocket(alive=True, has_data=False)
            socks.append(s)
            pool.put("host", 80, s, ntlm_proxy.SocketBuffer(MockSocket(b"")))
        # First socket should have been evicted (closed)
        assert socks[0].closed

    def test_close_all(self):
        pool = ntlm_proxy.ConnectionPool(ttl=120)
        socks = []
        for i in range(5):
            s = PoolMockSocket(alive=True)
            socks.append(s)
            pool.put("host", 80 + i, s, ntlm_proxy.SocketBuffer(MockSocket(b"")))
        pool.close_all()
        for s in socks:
            assert s.closed


# ============================================================================
# L. TestConnectTunnel  (4 tests)
# ============================================================================


class TestConnectTunnel:
    def _send_request(self, proxy_addr, request_bytes, timeout=10):
        """Send raw bytes to proxy, return response bytes."""
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(proxy_addr)
        s.sendall(request_bytes)
        response = b""
        try:
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                response += chunk
        except socket.timeout:
            pass
        finally:
            s.close()
        return response

    def test_connect_tunnel_full_flow(self, proxy_instance, mock_target_addr):
        """Full CONNECT tunnel: proxy → ntlm_upstream → mock_target."""
        proxy, proxy_addr, request_log = proxy_instance
        target = f"127.0.0.1:{mock_target_addr[1]}"
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect(proxy_addr)
        try:
            # Send CONNECT
            s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
            # Read 200 Connection Established
            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = s.recv(4096)
                if not chunk:
                    break
                resp += chunk
            assert b"200" in resp
            # Now send HTTP through the tunnel to the mock target
            s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            body = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                body += chunk
            assert b"Hello from target" in body
        finally:
            s.close()

    def test_connect_data_relay(self, proxy_instance, mock_target_addr):
        """CONNECT tunnel relays data both ways."""
        proxy, proxy_addr, request_log = proxy_instance
        target = f"127.0.0.1:{mock_target_addr[1]}"
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect(proxy_addr)
        try:
            s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = s.recv(4096)
                if not chunk:
                    break
                resp += chunk
            assert b"200" in resp
            # Send a simple request through the tunnel
            s.sendall(b"GET /test HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            body = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                body += chunk
            assert b"200 OK" in body
        finally:
            s.close()

    def test_connect_auth_failure(self):
        """Auth failure from upstream returns non-200 to client."""
        # Set up a fake upstream that always returns 407
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        fail_addr = srv.getsockname()
        stop = threading.Event()

        def always_407(conn):
            try:
                conn.settimeout(5)
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                conn.sendall(b"HTTP/1.1 407 Auth Required\r\nContent-Length: 0\r\n\r\n")
                # Read second request
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                conn.sendall(b"HTTP/1.1 407 Auth Required\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n")
            except Exception:
                pass
            finally:
                conn.close()

        thread = threading.Thread(target=_accept_loop, args=(srv, always_407, stop), daemon=True)
        thread.start()

        mgr = ntlm_proxy.UpstreamManager([(fail_addr[0], fail_addr[1])])
        proxy = ntlm_proxy.NTLMProxy("127.0.0.1", 0, mgr, "D", "U", "P")
        proxy._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        proxy._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        proxy._server_sock.bind(("127.0.0.1", 0))
        proxy._server_sock.listen(1)
        proxy_addr = proxy._server_sock.getsockname()

        pstop = threading.Event()

        def proxy_accept():
            proxy._server_sock.settimeout(0.5)
            while not pstop.is_set():
                try:
                    c, a = proxy._server_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=proxy._handle_client, args=(c, a), daemon=True).start()

        pt = threading.Thread(target=proxy_accept, daemon=True)
        pt.start()

        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(10)
            s.connect(proxy_addr)
            s.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            resp = b""
            try:
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
            except socket.timeout:
                pass
            s.close()
            # Expect 502 or 407 forwarded
            assert b"502" in resp or b"407" in resp
        finally:
            pstop.set()
            pt.join(timeout=10)
            proxy._server_sock.close()
            stop.set()
            thread.join(timeout=10)
            srv.close()

    def test_connect_upstream_down(self):
        """Upstream unreachable returns 502 to client."""
        # Use a port that nothing is listening on
        mgr = ntlm_proxy.UpstreamManager([("127.0.0.1", 1)])  # unlikely to be open
        proxy = ntlm_proxy.NTLMProxy("127.0.0.1", 0, mgr, "D", "U", "P")
        proxy._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        proxy._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        proxy._server_sock.bind(("127.0.0.1", 0))
        proxy._server_sock.listen(1)
        proxy_addr = proxy._server_sock.getsockname()
        stop = threading.Event()

        def proxy_accept():
            proxy._server_sock.settimeout(0.5)
            while not stop.is_set():
                try:
                    c, a = proxy._server_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=proxy._handle_client, args=(c, a), daemon=True).start()

        pt = threading.Thread(target=proxy_accept, daemon=True)
        pt.start()
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(10)
            s.connect(proxy_addr)
            s.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n")
            resp = b""
            try:
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
            except socket.timeout:
                pass
            s.close()
            assert b"502" in resp
        finally:
            stop.set()
            pt.join(timeout=10)
            proxy._server_sock.close()


# ============================================================================
# M. TestHTTPForwarding  (4 tests)
# ============================================================================


class TestHTTPForwarding:
    def _send_request(self, proxy_addr, request_bytes, timeout=10):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(proxy_addr)
        s.sendall(request_bytes)
        response = b""
        try:
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                response += chunk
        except socket.timeout:
            pass
        finally:
            s.close()
        return response

    def test_http_get(self, proxy_instance):
        """Plain HTTP GET through the proxy."""
        proxy, proxy_addr, request_log = proxy_instance
        resp = self._send_request(
            proxy_addr,
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        assert b"200" in resp
        assert b"Proxied OK" in resp

    def test_http_post(self, proxy_instance):
        """Plain HTTP POST with body."""
        proxy, proxy_addr, request_log = proxy_instance
        body = b"key=value"
        req = (
            f"POST http://example.com/api HTTP/1.1\r\n"
            f"Host: example.com\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"\r\n"
        ).encode("latin-1") + body
        resp = self._send_request(proxy_addr, req)
        assert b"200" in resp

    def test_http_header_forwarding(self, proxy_instance):
        """Custom headers are forwarded (proxy-authorization is replaced)."""
        proxy, proxy_addr, request_log = proxy_instance
        req = (
            b"GET http://example.com/ HTTP/1.1\r\n"
            b"Host: example.com\r\n"
            b"X-Custom: test-value\r\n"
            b"\r\n"
        )
        resp = self._send_request(proxy_addr, req)
        assert b"200" in resp
        # Poll request_log with timeout (handler appends asynchronously)
        deadline = time.monotonic() + 10
        found = False
        while time.monotonic() < deadline:
            for entry in list(request_log):
                if entry.get("headers", {}).get("x-custom") == "test-value":
                    found = True
                    break
            if found:
                break
            time.sleep(0.05)
        assert found, f"Custom header not forwarded. Log: {request_log}"

    def test_http_duplicate_content_length(self, proxy_instance):
        """Duplicate Content-Length headers are rejected as 400."""
        proxy, proxy_addr, request_log = proxy_instance
        req = (
            b"POST http://example.com/ HTTP/1.1\r\n"
            b"Host: example.com\r\n"
            b"Content-Length: 5\r\n"
            b"Content-Length: 5\r\n"
            b"\r\n"
            b"hello"
        )
        resp = self._send_request(proxy_addr, req)
        assert b"400" in resp


# ============================================================================
# N. TestNoProxyBypass  (3 tests)
# ============================================================================


class TestNoProxyBypass:
    def test_connect_bypass(self, mock_target_addr):
        """CONNECT to a no_proxy host goes directly to the target."""
        target_host, target_port = mock_target_addr
        no_proxy = ntlm_proxy.NoProxyMatcher(target_host)
        # Use a bogus upstream that would fail
        mgr = ntlm_proxy.UpstreamManager([("127.0.0.1", 1)])
        proxy = ntlm_proxy.NTLMProxy(
            "127.0.0.1", 0, mgr, "D", "U", "P",
            no_proxy_matcher=no_proxy,
        )
        proxy._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        proxy._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        proxy._server_sock.bind(("127.0.0.1", 0))
        proxy._server_sock.listen(1)
        proxy_addr = proxy._server_sock.getsockname()
        stop = threading.Event()

        def accept_loop():
            proxy._server_sock.settimeout(0.5)
            while not stop.is_set():
                try:
                    c, a = proxy._server_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=proxy._handle_client, args=(c, a), daemon=True).start()

        t = threading.Thread(target=accept_loop, daemon=True)
        t.start()
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(10)
            s.connect(proxy_addr)
            s.sendall(
                f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}\r\n\r\n".encode()
            )
            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = s.recv(4096)
                if not chunk:
                    break
                resp += chunk
            assert b"200" in resp
            # Now send HTTP through the tunnel
            s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            body = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                body += chunk
            assert b"Hello from target" in body
            s.close()
        finally:
            stop.set()
            proxy._server_sock.close()

    def test_http_bypass(self, mock_target_addr):
        """HTTP request to a no_proxy host goes directly."""
        target_host, target_port = mock_target_addr
        no_proxy = ntlm_proxy.NoProxyMatcher(target_host)
        mgr = ntlm_proxy.UpstreamManager([("127.0.0.1", 1)])
        proxy = ntlm_proxy.NTLMProxy(
            "127.0.0.1", 0, mgr, "D", "U", "P",
            no_proxy_matcher=no_proxy,
        )
        proxy._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        proxy._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        proxy._server_sock.bind(("127.0.0.1", 0))
        proxy._server_sock.listen(1)
        proxy_addr = proxy._server_sock.getsockname()
        stop = threading.Event()

        def accept_loop():
            proxy._server_sock.settimeout(0.5)
            while not stop.is_set():
                try:
                    c, a = proxy._server_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=proxy._handle_client, args=(c, a), daemon=True).start()

        t = threading.Thread(target=accept_loop, daemon=True)
        t.start()
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(10)
            s.connect(proxy_addr)
            url = f"http://{target_host}:{target_port}/"
            s.sendall(
                f"GET {url} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n".encode()
            )
            resp = b""
            try:
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
            except socket.timeout:
                pass
            s.close()
            assert b"200" in resp
            assert b"Hello from target" in resp
        finally:
            stop.set()
            proxy._server_sock.close()

    def test_proxy_header_stripping(self, mock_target_addr):
        """Proxy-Authorization and Proxy-Connection are stripped on direct."""
        target_host, target_port = mock_target_addr
        no_proxy = ntlm_proxy.NoProxyMatcher(target_host)
        mgr = ntlm_proxy.UpstreamManager([("127.0.0.1", 1)])
        proxy = ntlm_proxy.NTLMProxy(
            "127.0.0.1", 0, mgr, "D", "U", "P",
            no_proxy_matcher=no_proxy,
        )
        proxy._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        proxy._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        proxy._server_sock.bind(("127.0.0.1", 0))
        proxy._server_sock.listen(1)
        proxy_addr = proxy._server_sock.getsockname()
        stop = threading.Event()

        def accept_loop():
            proxy._server_sock.settimeout(0.5)
            while not stop.is_set():
                try:
                    c, a = proxy._server_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=proxy._handle_client, args=(c, a), daemon=True).start()

        t = threading.Thread(target=accept_loop, daemon=True)
        t.start()
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(10)
            s.connect(proxy_addr)
            url = f"http://{target_host}:{target_port}/"
            req = (
                f"GET {url} HTTP/1.1\r\n"
                f"Host: {target_host}:{target_port}\r\n"
                f"Proxy-Authorization: NTLM secret\r\n"
                f"Proxy-Connection: keep-alive\r\n"
                f"\r\n"
            ).encode()
            s.sendall(req)
            resp = b""
            try:
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
            except socket.timeout:
                pass
            s.close()
            # Should get 200 — proxy headers stripped, not sent to target
            assert b"200" in resp
        finally:
            stop.set()
            proxy._server_sock.close()


# ============================================================================
# O. TestErrorEdgeCases  (8 tests)
# ============================================================================


class TestErrorEdgeCases:
    def _make_proxy(self, upstream_addr=("127.0.0.1", 1)):
        mgr = ntlm_proxy.UpstreamManager([upstream_addr])
        proxy = ntlm_proxy.NTLMProxy("127.0.0.1", 0, mgr, "D", "U", "P")
        proxy._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        proxy._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        proxy._server_sock.bind(("127.0.0.1", 0))
        proxy._server_sock.listen(1)
        return proxy, proxy._server_sock.getsockname()

    def _run_proxy(self, proxy):
        stop = threading.Event()

        def accept_loop():
            proxy._server_sock.settimeout(0.5)
            while not stop.is_set():
                try:
                    c, a = proxy._server_sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=proxy._handle_client, args=(c, a), daemon=True).start()

        t = threading.Thread(target=accept_loop, daemon=True)
        t.start()
        return stop, t

    def test_empty_request(self):
        proxy, addr = self._make_proxy()
        stop, _ = self._run_proxy(proxy)
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect(addr)
            s.shutdown(socket.SHUT_WR)
            resp = s.recv(4096)
            s.close()
            # Empty request — proxy closes without sending an error response
            assert resp == b""
        finally:
            stop.set()
            proxy._server_sock.close()

    def test_malformed_request_line(self):
        proxy, addr = self._make_proxy()
        stop, _ = self._run_proxy(proxy)
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect(addr)
            s.sendall(b"GARBLED\r\n\r\n")
            resp = b""
            try:
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
            except socket.timeout:
                pass
            s.close()
            # Malformed single-word request — proxy silently closes
            assert resp == b""
        finally:
            stop.set()
            proxy._server_sock.close()

    def test_request_only_method_and_target(self):
        """Request line with only 2 parts (no HTTP version) is rejected."""
        proxy, addr = self._make_proxy()
        stop, _ = self._run_proxy(proxy)
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect(addr)
            s.sendall(b"GET /\r\n\r\n")
            resp = b""
            try:
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
            except socket.timeout:
                pass
            s.close()
            # Two-part request line (missing HTTP version) — proxy silently closes
            assert resp == b""
        finally:
            stop.set()
            proxy._server_sock.close()

    def test_header_size_limit(self):
        proxy, addr = self._make_proxy()
        stop, _ = self._run_proxy(proxy)
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect(addr)
            # Send a huge header block exceeding MAX_HEADER_BYTES (128KB)
            big = b"GET http://x/ HTTP/1.1\r\n"
            big += b"X-Big: " + b"A" * 140000 + b"\r\n\r\n"
            s.sendall(big)
            resp = b""
            got_reset = False
            try:
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
            except socket.timeout:
                pass
            except ConnectionResetError:
                got_reset = True
            s.close()
            # On Unix the proxy sends 431 before closing; on Windows the
            # connection may be reset before the response is readable.
            assert b"431" in resp or got_reset
        finally:
            stop.set()
            proxy._server_sock.close()

    def test_client_timeout(self, monkeypatch):
        """Client that sends nothing eventually times out."""
        monkeypatch.setattr(ntlm_proxy, "CLIENT_TIMEOUT", 1)
        proxy, addr = self._make_proxy()
        stop, _ = self._run_proxy(proxy)
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(10)
            s.connect(addr)
            # Don't send anything — proxy should timeout and close
            time.sleep(2)
            resp = b""
            try:
                resp = s.recv(4096)
            except (socket.timeout, ConnectionError):
                pass
            s.close()
            # Proxy timed out and closed the connection — no data sent back
            assert resp == b""
        finally:
            stop.set()
            proxy._server_sock.close()

    def test_relay_cleanup_on_close(self):
        """Relay loop exits cleanly when one side closes."""
        a, b = _make_socketpair()
        c, d = _make_socketpair()

        mgr = ntlm_proxy.UpstreamManager([("127.0.0.1", 1)])
        proxy = ntlm_proxy.NTLMProxy("127.0.0.1", 0, mgr, "D", "U", "P")

        relay_done = threading.Event()

        def do_relay():
            proxy._relay(a, c)
            relay_done.set()

        t = threading.Thread(target=do_relay, daemon=True)
        t.start()
        try:
            # Send some data through
            b.sendall(b"hello")
            time.sleep(0.2)
            data = d.recv(4096)
            assert data == b"hello"
            # Close one side to trigger relay exit
            b.close()
            relay_done.wait(timeout=10)
            assert relay_done.is_set()
            t.join(timeout=5)
            assert not t.is_alive(), "Relay thread did not terminate"
        finally:
            for sock in (b, c, d):
                try:
                    sock.close()
                except Exception:
                    pass

    def test_relay_cleanup_both_sides(self):
        """Both sockets are closed after relay exits."""
        a, b = _make_socketpair()
        c, d = _make_socketpair()

        mgr = ntlm_proxy.UpstreamManager([("127.0.0.1", 1)])
        proxy = ntlm_proxy.NTLMProxy("127.0.0.1", 0, mgr, "D", "U", "P")

        b.close()  # close one external side to trigger relay exit
        proxy._relay(a, c)
        # _relay closes both a and c
        # Verify by trying to send — should fail
        with pytest.raises(OSError):
            a.sendall(b"test")
        with pytest.raises(OSError):
            c.sendall(b"test")
        d.close()

    def test_connect_missing_port(self):
        """CONNECT with no port defaults to 443."""
        proxy, addr = self._make_proxy()
        stop, _ = self._run_proxy(proxy)
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect(addr)
            # CONNECT without port — should default to 443
            s.sendall(b"CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n")
            resp = b""
            try:
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
            except socket.timeout:
                pass
            s.close()
            # Will get 502 because upstream is down, but no crash
            assert b"502" in resp
        finally:
            stop.set()
            proxy._server_sock.close()

    def test_bind_port_in_use_exits_cleanly(self):
        """start() exits with SystemExit when the port is already in use."""
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # Do NOT set SO_REUSEADDR on the blocker: on macOS (BSD) SO_REUSEADDR
        # on both sockets allows a second bind to succeed, defeating the test.
        # On Windows, SO_EXCLUSIVEADDRUSE is needed to block a second bind
        # when the proxy socket sets SO_REUSEADDR.
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            blocker.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        port = blocker.getsockname()[1]
        try:
            mgr = ntlm_proxy.UpstreamManager([("127.0.0.1", 1)])
            proxy = ntlm_proxy.NTLMProxy("127.0.0.1", port, mgr, "D", "U", "P")
            with pytest.raises(SystemExit) as exc_info:
                proxy.start()
            assert exc_info.value.code == 1
        finally:
            blocker.close()


# ============================================================================
# P. TestInternals  (4 tests)
# ============================================================================


class TestInternals:
    def test_security_buffer(self):
        data = b"HELLO"
        offset = 42
        result = ntlm_proxy._security_buffer(data, offset)
        length, max_length, off = struct.unpack("<HHI", result)
        assert length == 5
        assert max_length == 5
        assert off == 42

    def test_ntlmv2_blob_structure(self):
        ts = 132456789012345678
        cc = b"\xaa" * 8
        ti = b"\x02\x00\x06\x00D\x00O\x00M\x00\x00\x00\x00\x00"
        blob = ntlm_proxy._create_ntlmv2_blob(ts, cc, ti)
        # Check magic header
        assert struct.unpack("<I", blob[:4])[0] == 0x00000101
        # Check reserved zeros
        assert struct.unpack("<HH", blob[4:8]) == (0, 0)
        # Check timestamp
        assert struct.unpack("<Q", blob[8:16])[0] == ts
        # Check client challenge
        assert blob[16:24] == cc

    def test_run_self_test(self):
        """Built-in self-test passes."""
        assert ntlm_proxy.run_self_test() is True

    def test_constants(self):
        """NTLM constants are set to expected values."""
        assert ntlm_proxy.NTLMSSP_NEGOTIATE_UNICODE == 0x00000001
        assert ntlm_proxy.NTLMSSP_NEGOTIATE_NTLM == 0x00000200
        assert ntlm_proxy.SIGNATURE == b"NTLMSSP\x00"
        assert ntlm_proxy.MAX_LINE_LENGTH == 65536
        assert ntlm_proxy.MAX_HEADER_COUNT == 200
        assert ntlm_proxy.MAX_HEADER_BYTES == 131072
        assert ntlm_proxy.MAX_CHUNK_SIZE == 10 * 1024 * 1024


# ============================================================================
# Q. TestMisc  (4 tests)
# ============================================================================


class TestMisc:
    def test_type1_empty_domain(self):
        """Type 1 with empty domain still produces valid message."""
        msg = ntlm_proxy.create_type1_message("")
        assert msg[:8] == ntlm_proxy.SIGNATURE
        assert struct.unpack("<I", msg[8:12])[0] == 1

    def test_type1_with_workstation(self):
        msg = ntlm_proxy.create_type1_message("DOM", "WS01")
        assert b"WS01" in msg

    def test_type3_ascii_encoding(self):
        """Type 3 with OEM (ASCII) flag uses ASCII encoding."""
        flags = ntlm_proxy.NTLMSSP_NEGOTIATE_OEM | ntlm_proxy.NTLMSSP_NEGOTIATE_NTLM
        challenge = b"\x01\x02\x03\x04\x05\x06\x07\x08"
        ti = b"\x02\x00\x06\x00D\x00O\x00M\x00\x00\x00\x00\x00"
        t3 = ntlm_proxy.create_type3_message("Pass", "User", "DOM", challenge, ti, flags)
        # ASCII: "User" should be 4 bytes, not 8 (UTF-16-LE)
        assert b"User" in t3
        assert struct.unpack("<I", t3[8:12])[0] == 3

    def test_ntlm_auth_header(self):
        """_ntlm_auth_header produces correct base64-encoded header."""
        mgr = ntlm_proxy.UpstreamManager([("127.0.0.1", 80)])
        proxy = ntlm_proxy.NTLMProxy("127.0.0.1", 0, mgr, "D", "U", "P")
        type1 = ntlm_proxy.create_type1_message("D")
        header = proxy._ntlm_auth_header(type1)
        assert header.startswith("NTLM ")
        decoded = base64.b64decode(header.split(None, 1)[1])
        assert decoded[:8] == ntlm_proxy.SIGNATURE
