"""The MCP server's request budget, checked against a throwaway local server."""

import asyncio
import contextlib
import importlib.util
import json
import socket
import sys
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import pytest

SERVER_PY = Path(__file__).resolve().parent.parent / "mcp_server.py"


class _StubServer:
    """Stands in for mcp.server.Server; the tests call _dispatch directly."""

    def __init__(self, name):
        pass

    def list_tools(self):
        return lambda fn: fn

    call_tool = list_tools


def load_server(monkeypatch, scope, max_requests=100, timeout=5):
    """Import a fresh copy of mcp_server.py with its own counter and settings."""
    monkeypatch.setenv("REAPER_TARGET", scope)
    monkeypatch.setenv("REAPER_SCOPE", scope)
    monkeypatch.setenv("REAPER_MAX_REQUESTS", str(max_requests))
    monkeypatch.setenv("REAPER_TIMEOUT", str(timeout))
    monkeypatch.delenv("REAPER_STATE_FILE", raising=False)
    stubs = {
        "mcp": types.ModuleType("mcp"),
        "mcp.server": types.SimpleNamespace(Server=_StubServer),
        "mcp.server.stdio": types.SimpleNamespace(stdio_server=None),
        "mcp.types": types.SimpleNamespace(Tool=dict, TextContent=dict),
    }
    spec = importlib.util.spec_from_file_location("reaper_mcp_server_under_test", SERVER_PY)
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, stubs):
        spec.loader.exec_module(module)
    return module


def call(module, tool, **args):
    return asyncio.run(module._dispatch(tool, args))


@contextlib.contextmanager
def serve(respond):
    """Run respond(handler) for every request; yields (base_url, requests seen)."""
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def handle_one(self):
            seen.append((self.command, self.path))
            with contextlib.suppress(OSError):
                respond(self)

        do_GET = do_POST = do_PUT = do_DELETE = handle_one
        do_OPTIONS = do_TRACE = do_PATCH = do_HEAD = handle_one

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = True
    httpd.block_on_close = False
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}", seen
    finally:
        httpd.shutdown()
        httpd.server_close()


def reply(handler, status=200, body=b"ok", **headers):
    handler.send_response(status)
    for name, value in headers.items():
        handler.send_header(name.replace("_", "-"), value)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def redirect_chain(handler):
    """/3 -> /2 -> /1 -> /0, which answers."""
    left = int(handler.path.strip("/"))
    if left:
        reply(handler, 302, Location=f"/{left - 1}")
    else:
        reply(handler)


def test_each_redirect_hop_is_counted(monkeypatch):
    with serve(redirect_chain) as (base, seen):
        srv = load_server(monkeypatch, base)
        result = call(srv, "http_request", method="GET", url=f"{base}/3")
    assert result["status_code"] == 200
    assert result["url"] == f"{base}/0"
    assert len(seen) == 4
    assert srv.request_count == 4
    assert result["request_number"] == 4


def test_redirects_stop_when_the_budget_is_used_up(monkeypatch):
    with serve(redirect_chain) as (base, seen):
        srv = load_server(monkeypatch, base, max_requests=2)
        result = call(srv, "http_request", method="GET", url=f"{base}/3")
    assert len(seen) == 2
    assert result["status_code"] == 302
    assert "Request limit reached" in result["redirect_not_followed"]


def test_redirect_out_of_scope_is_not_followed(monkeypatch):
    with serve(reply) as (other, other_seen):
        with serve(lambda h: reply(h, 302, Location=f"{other}/x")) as (base, _):
            srv = load_server(monkeypatch, base)
            result = call(srv, "http_request", method="GET", url=f"{base}/")
    assert other_seen == []
    assert result["status_code"] == 302
    assert "out of scope" in result["redirect_not_followed"]


def test_redirect_loop_ends(monkeypatch):
    with serve(lambda h: reply(h, 302, Location="/")) as (base, seen):
        srv = load_server(monkeypatch, base)
        result = call(srv, "http_request", method="GET", url=f"{base}/")
    assert result["status_code"] == 302
    assert len(seen) == srv.request_count == srv.MAX_REDIRECTS + 1


def test_post_is_redirected_as_get_without_its_body(monkeypatch):
    got = {}

    def respond(handler):
        if handler.path == "/form":
            reply(handler, 303, Location="/done")
        else:
            got.update(method=handler.command, headers=dict(handler.headers))
            reply(handler)

    with serve(respond) as (base, _):
        srv = load_server(monkeypatch, base)
        call(srv, "http_request", method="POST", url=f"{base}/form", body="a=1",
             content_type="application/x-www-form-urlencoded")
    assert got["method"] == "GET"
    assert "Content-Length" not in got["headers"]
    assert "Content-Type" not in got["headers"]


def drip(handler, first, rest):
    """Send bytes slowly enough that no single read ever times out."""
    handler.wfile.write(first)
    for _ in range(60):
        handler.wfile.write(rest)
        threading.Event().wait(0.1)


@pytest.mark.parametrize("first, rest", [
    (b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n", b"x"),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", b"1\r\nx\r\n"),
    (b"HTTP/1.1 200 OK\r\n", b"X-A: b\r\n"),
    (b"HTTP/1.1 200 OK\r\nX-A: ", b"b"),
], ids=["body", "chunks", "headers", "one header"])
def test_timeout_covers_the_whole_response(monkeypatch, first, rest):
    with serve(lambda h: drip(h, first, rest)) as (base, _):
        srv = load_server(monkeypatch, base, timeout=1)
        start = time.monotonic()
        result = call(srv, "http_request", method="GET", url=f"{base}/")
        took = time.monotonic() - start
    assert result["error"] == "Timeout after 1s"
    assert took < 3


def test_endless_body_is_cut_off(monkeypatch):
    sent = []

    def respond(handler):
        handler.wfile.write(b"HTTP/1.1 200 OK\r\n\r\n")
        for _ in range(64):
            handler.wfile.write(b"x" * 1024 * 1024)
            sent.append(1)

    with serve(respond) as (base, _):
        srv = load_server(monkeypatch, base, timeout=30)
        result = call(srv, "http_request", method="GET", url=f"{base}/")
    assert result["status_code"] == 200
    assert result["body_truncated"] is True
    assert result["body_length"] == srv.MAX_READ
    assert len(sent) < 64


def test_ordinary_bodies_are_read_whole(monkeypatch):
    def respond(handler):
        if handler.path == "/chunked":
            handler.wfile.write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            for _ in range(3):
                handler.wfile.write(b"1000\r\n" + b"x" * 0x1000 + b"\r\n")
            handler.wfile.write(b"0\r\n\r\n")
        else:
            reply(handler, 500 if handler.path == "/error" else 200, b"x" * 200_000)

    with serve(respond) as (base, _):
        srv = load_server(monkeypatch, base)
        lengths = [call(srv, "http_request", method="GET", url=base + path)["body_length"]
                   for path in ("/", "/error", "/chunked")]
        head = call(srv, "http_request", method="HEAD", url=f"{base}/")
    assert lengths == [200_000, 200_000, 0x3000]
    assert (head["status_code"], head["body_length"]) == (200, 0)


@contextlib.contextmanager
def listener():
    """A plain TCP socket that hangs up on whoever connects; yields (port, connections)."""
    connections = []
    sock = socket.create_server(("127.0.0.1", 0))

    def run():
        while True:
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            connections.append(1)
            conn.close()

    threading.Thread(target=run, daemon=True).start()
    try:
        yield sock.getsockname()[1], connections
    finally:
        sock.close()


def test_check_tls_stays_in_scope(monkeypatch):
    with listener() as (port, connections):
        srv = load_server(monkeypatch, "https://in-scope.invalid")
        result = call(srv, "check_tls", url=f"https://127.0.0.1:{port}/")
    assert "out of scope" in result["error"]
    assert connections == []
    assert srv.request_count == 0


def test_check_tls_uses_the_budget(monkeypatch):
    with listener() as (port, connections):
        base = f"https://127.0.0.1:{port}"
        srv = load_server(monkeypatch, base, max_requests=1)
        call(srv, "check_tls", url=base)
        assert srv.request_count == 1
        result = call(srv, "check_tls", url=base)
    assert "Request limit reached" in result["error"]
    assert len(connections) == 1


def test_fuzz_counts_only_what_was_tested(monkeypatch):
    with serve(reply) as (base, seen):
        srv = load_server(monkeypatch, base, max_requests=3)
        result = call(srv, "fuzz_parameter", url=f"{base}/", method="GET", param_name="q",
                      payloads='["a", "b", "c", "d", "e"]')
    assert len(seen) == 3
    assert (result["tested"], result["not_tested"]) == (2, 3)  # one request went to the baseline
    assert "Request limit reached" in result["errors"][-1]["error"]


def test_fuzz_without_a_baseline_is_an_error(monkeypatch):
    with serve(reply) as (base, seen):
        srv = load_server(monkeypatch, base, max_requests=0)
        result = call(srv, "fuzz_parameter", url=f"{base}/", method="GET", param_name="q",
                      payloads='["a"]')
    assert seen == []
    assert "Request limit reached" in result["error"]


@pytest.mark.parametrize("tool", ["check_cors", "check_methods"])
def test_checks_say_when_the_budget_cut_them_short(monkeypatch, tool):
    with serve(reply) as (base, seen):
        srv = load_server(monkeypatch, base, max_requests=2)
        result = call(srv, tool, url=f"{base}/")
        assert len(seen) == 2
        assert "Request limit reached" in str(result["errors"])
        srv = load_server(monkeypatch, base)
        assert "errors" not in call(srv, tool, url=f"{base}/")


def test_crawl_says_when_it_saw_only_part_of_the_page(monkeypatch):
    def respond(handler):
        padding = b"" if handler.path == "/short" else b" " * 5000
        reply(handler, 200, b"<html>" + padding + b"<a href='/next'>next</a></html>")

    with serve(respond) as (base, _):
        srv = load_server(monkeypatch, base)
        assert call(srv, "crawl_page", url=f"{base}/short")["body_truncated"] is False
        assert call(srv, "crawl_page", url=f"{base}/long")["body_truncated"] is True


def test_fuzz_ignores_a_redirect_cut_off_by_the_budget(monkeypatch):
    def respond(handler):
        if handler.path.startswith("/start"):
            reply(handler, 302, Location="/end")
        else:
            reply(handler)

    with serve(respond) as (base, _):
        srv = load_server(monkeypatch, base, max_requests=3)
        result = call(srv, "fuzz_parameter", url=f"{base}/start", method="GET", param_name="q",
                      payloads='["zzz"]')
    assert result["baseline_status"] == 200
    assert result["interesting"] == []
    assert result["tested"] == 0
    assert "Request limit reached" in result["errors"][-1]["error"]


@pytest.mark.parametrize("payloads", ["[1, 2]", '"text"', '{"a": 1}'])
def test_fuzz_rejects_a_bad_list_before_sending(monkeypatch, payloads):
    with serve(reply) as (base, seen):
        srv = load_server(monkeypatch, base)
        result = call(srv, "fuzz_parameter", url=f"{base}/", method="GET", param_name="q", payloads=payloads)
    assert "array of strings" in result["error"]
    assert seen == []


@pytest.mark.parametrize("tool", ["crawl_page", "check_headers", "check_cookies"])
def test_checks_say_when_they_judged_only_a_redirect(monkeypatch, tool):
    with serve(lambda h: reply(h, 301, Location="https://other.invalid/")) as (base, _):
        srv = load_server(monkeypatch, base)
        assert "out of scope" in call(srv, tool, url=f"{base}/")["redirect_not_followed"]


@pytest.mark.parametrize("respond, answered", [
    (reply, True),
    (lambda h: reply(h, 404), True),
    (lambda h: reply(h, 500), True),
    (lambda h: reply(h, 503), False),
    (lambda h: reply(h, 302, Location="http://127.0.0.1:1/"), False),  # out of scope
    (lambda h: h.connection.close(), False),
    (lambda h: time.sleep(1.5), False),
], ids=["200", "404", "500", "503", "redirect", "hangs up", "silent"])
def test_state_says_whether_the_target_answered(monkeypatch, tmp_path, respond, answered):
    state = tmp_path / "state.json"
    state.write_text('{"request_count": 0, "target_answered": false}')
    with serve(respond) as (base, seen):
        srv = load_server(monkeypatch, base, timeout=1)
        srv.STATE_FILE = str(state)
        call(srv, "http_request", method="GET", url=f"{base}/")
    assert len(seen) == 1
    assert json.loads(state.read_text()) == {"request_count": 1, "target_answered": answered}
