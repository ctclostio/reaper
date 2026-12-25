"""Header, cookie, CORS, TLS and method checks of mcp_server.py, run against a throwaway localhost server."""

import asyncio
import importlib.util
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def mcp(monkeypatch):
    # Stand-ins for the MCP SDK: only _dispatch is exercised here
    passthrough = lambda self: lambda handler: handler
    fakes = {
        "mcp": {},
        "mcp.server": {"Server": type("Server", (), {
            "__init__": lambda self, name: None, "list_tools": passthrough, "call_tool": passthrough})},
        "mcp.server.stdio": {"stdio_server": None},
        "mcp.types": {"Tool": None, "TextContent": None},
    }
    for name, attrs in fakes.items():
        fake = types.ModuleType(name)
        vars(fake).update(attrs)
        monkeypatch.setitem(sys.modules, name, fake)
    module = _load("reaper_mcp_under_test", ROOT / "mcp_server.py")
    monkeypatch.setattr(module, "STATE_FILE", "")
    # Whatever port the local test server gets; tests/test_scope.py covers the real check
    monkeypatch.setattr(module, "is_in_scope", lambda url: "://127.0.0.1:" in url)
    monkeypatch.setattr(module, "request_count", 0)
    return module


@pytest.fixture
def serve():
    """serve(respond) starts a server; respond(method, headers) -> (status, headers, body)."""
    servers = []

    def start(respond):
        class Handler(BaseHTTPRequestHandler):
            def handle_any(self):
                status, headers, body = respond(self.command, self.headers)
                self.send_response_only(status)
                for key, value in headers:
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_OPTIONS = do_PUT = do_DELETE = do_TRACE = do_PATCH = handle_any

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_port}/"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def call_mcp(module, name, url):
    return asyncio.run(module._dispatch(name, {"url": url}))


# ── Cookies ──────────────────────────────────────────────────
COOKIES = [
    "good=1; Path=/; Secure; HttpOnly; SameSite=Lax",
    "__Secure-sid=httponly; Path=/secure; SameSite = None",
]


def test_mcp_cookies_all_reported_and_flags_read_from_attributes(mcp, serve):
    url = serve(lambda m, h: (200, [("Set-Cookie", c) for c in COOKIES], b""))
    assert call_mcp(mcp, "check_cookies", url)["cookies"] == [
        {"name": "good", "issues": []},
        {"name": "__Secure-sid", "issues": ["Missing Secure", "Missing HttpOnly", "SameSite issue"]},
    ]


def test_cookies_set_on_a_redirect_are_reported(mcp, serve):
    pages = [(200, [("Set-Cookie", "b=2")], b""), (302, [("Location", "/home"), ("Set-Cookie", "a=1")], b"")]
    url = serve(lambda m, h: pages.pop())
    assert [c["name"] for c in call_mcp(mcp, "check_cookies", url)["cookies"]] == ["a", "b"]


def test_repeated_headers_are_joined_not_dropped(mcp, serve):
    url = serve(lambda m, h: (200, [("X-Tag", "one"), ("X-Tag", "two")], b""))
    assert asyncio.run(mcp._make_request("GET", url))["headers"]["X-Tag"] == "one, two"


# ── CORS ─────────────────────────────────────────────────────
def test_mcp_cors_found_whatever_the_header_case(mcp, serve):
    url = serve(lambda m, h: (200, [("Access-Control-Allow-Origin", h["Origin"])], b""))
    tests = call_mcp(mcp, "check_cors", url)["cors_tests"]
    assert [t["issue"] for t in tests] == [f"Reflected: {t['origin']}" for t in tests]
    assert len(tests) == 3


def test_mcp_cors_says_what_was_not_tested(mcp, serve):
    cors = call_mcp(mcp, "check_cors", "http://out-of-scope.test/")
    assert [e["error"] for e in cors["errors"]] == ["URL out of scope: http://out-of-scope.test/"] * 3
    url = serve(lambda m, h: (302, [("Location", "http://out-of-scope.test/")], b""))
    assert len(call_mcp(mcp, "check_cors", url)["errors"]) == 3
    url = serve(lambda m, h: (200, [], b""))
    assert "errors" not in call_mcp(mcp, "check_cors", url)


# ── Methods ──────────────────────────────────────────────────
@pytest.mark.parametrize("ctype, body, enabled", [
    ("text/html", b"<h1>Home</h1>", False),
    ("message/http", b"TRACE / HTTP/1.1\r\n", True),
    ("text/plain", b"TRACE / HTTP/1.1\r\n", True),
])
def test_trace_reported_only_when_the_request_is_echoed(mcp, serve, ctype, body, enabled):
    url = serve(lambda m, h: (200, [("Content-Type", ctype)], body))
    assert ("TRACE enabled" in call_mcp(mcp, "check_methods", url)["issues"]) is enabled


def test_mcp_methods_say_what_was_not_tested(mcp):
    methods = call_mcp(mcp, "check_methods", "http://out-of-scope.test/")
    assert set(methods["errors"]) == {"OPTIONS", "PUT", "DELETE", "TRACE", "PATCH"}


# ── Security headers ─────────────────────────────────────────
GOOD_HEADERS = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'",
    "x-frame-options": "SAMEORIGIN",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=()",
}


@pytest.mark.parametrize("url, change, flagged", [
    ("https://app.test/", {}, []),
    ("https://app.test/", {"strict-transport-security": None}, ["strict-transport-security"]),
    ("https://app.test/", {"strict-transport-security": "max-age=0"}, ["strict-transport-security"]),
    # HSTS means nothing over plain HTTP
    ("http://app.test/", {"strict-transport-security": None}, []),
    ("https://app.test/", {"x-frame-options": None}, ["x-frame-options"]),
    ("https://app.test/", {"x-frame-options": "ALLOW-FROM https://a.test"}, ["x-frame-options"]),
    # frame-ancestors replaces X-Frame-Options, unless it lets everyone in
    ("https://app.test/", {"x-frame-options": None,
                           "content-security-policy": "default-src 'self'; frame-ancestors 'none'"}, []),
    ("https://app.test/", {"x-frame-options": None,
                           "content-security-policy": "default-src 'self', frame-ancestors 'self'"}, []),
    ("https://app.test/", {"x-frame-options": None,
                           "content-security-policy": "frame-ancestors *"}, ["x-frame-options"]),
    ("https://app.test/", {"x-content-type-options": "sniff"}, ["x-content-type-options"]),
])
def test_security_headers(mcp, monkeypatch, url, change, flagged):
    headers = {k: v for k, v in {**GOOD_HEADERS, **change}.items() if v is not None}

    async def fake_request(method, url, **kwargs):
        return {"url": url, "status_code": 200, "headers": headers, "body": ""}

    monkeypatch.setattr(mcp, "_make_request", fake_request)
    assert [i["header"] for i in call_mcp(mcp, "check_headers", url)["issues"]] == flagged


# ── TLS ──────────────────────────────────────────────────────
@pytest.fixture
def serve_tls(tmp_path):
    """serve_tls(version) starts a server with a self-signed certificate, on that version only."""
    openssl = shutil.which("openssl")
    if not openssl:
        pytest.skip("needs the openssl command to make a certificate")
    pem = tmp_path / "server.pem"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-keyout", str(pem), "-out", str(tmp_path / "cert.pem")],
                   check=True, capture_output=True)
    pem.write_text(pem.read_text() + (tmp_path / "cert.pem").read_text())
    listeners = []

    def start(version):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(pem)
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        ctx.minimum_version = ctx.maximum_version = version
        listener = socket.create_server(("127.0.0.1", 0))
        listeners.append(listener)

        def loop():
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                try:
                    with conn, ctx.wrap_socket(conn, server_side=True) as tls:
                        tls.recv(1)
                except OSError:
                    pass

        threading.Thread(target=loop, daemon=True).start()
        return f"https://127.0.0.1:{listener.getsockname()[1]}/"

    yield start
    for listener in listeners:
        listener.close()


@pytest.mark.filterwarnings("ignore:ssl.TLSVersion:DeprecationWarning")
@pytest.mark.parametrize("version, issue, connections", [
    (ssl.TLSVersion.TLSv1, "Outdated TLS version: TLSv1", 2),
    (ssl.TLSVersion.TLSv1_1, "Outdated TLS version: TLSv1.1", 2),
    (ssl.TLSVersion.TLSv1_2, "SSL certificate error: ", 1),
])
def test_tls_problems_are_issues_not_errors(mcp, serve_tls, version, issue, connections):
    url = serve_tls(version)
    result = call_mcp(mcp, "check_tls", url)
    assert result["issue"].startswith(issue)
    assert result["severity"] == "HIGH"
    assert mcp.request_count == connections  # the second look is a request too


def test_tls_handshake_with_a_plain_http_server_stays_an_error(mcp, serve):
    url = serve(lambda m, h: (200, [], b"")).replace("http:", "https:")
    assert set(call_mcp(mcp, "check_tls", url)) == {"error"}
