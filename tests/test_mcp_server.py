"""Tests for the MCP server. Run with: pytest tests

Every request goes to a throwaway server on a random 127.0.0.1 port.
"""
import asyncio
import importlib.util
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

pytest.importorskip("mcp")
pytest.importorskip("bs4")

SERVER_PATH = Path(__file__).resolve().parent.parent / "mcp_server.py"


class LocalTarget:
    """Local HTTP server: `routes` maps a path to (status, header list, body)."""

    def __init__(self):
        self.routes = {}
        self.seen = []
        target = self

        class Handler(BaseHTTPRequestHandler):
            def _reply(self):
                target.seen.append((self.command, self.path))
                status, headers, body = target.routes.get(self.path.split("?")[0], (404, [], "missing"))
                data = body.encode()
                self.send_response(status)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_TRACE = _reply

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def make_target():
    started = []

    def make():
        started.append(LocalTarget())
        return started[-1]

    yield make
    for t in started:
        t.close()


@pytest.fixture
def target(make_target):
    return make_target()


@pytest.fixture
def reaper(target, tmp_path):
    """A fresh copy of the server module scoped to `target`."""
    spec = importlib.util.spec_from_file_location("reaper_mcp_server", SERVER_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.SCOPE = target.url
    mod.MAX_REQUESTS = 50
    mod.STATE_FILE = str(tmp_path / "state.json")
    return mod


def call(mod, name, **args):
    return json.loads(asyncio.run(mod.call_tool(name, args))[0].text)


# ── Protocol ─────────────────────────────────────────────────

def test_stdio_session_lists_and_calls_tools(tmp_path):
    def request(id_, method, params):
        return {"jsonrpc": "2.0", "id": id_, "method": method, "params": params}

    proc = subprocess.Popen(
        [sys.executable, str(SERVER_PATH)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=tmp_path,
    )
    killer = threading.Timer(30, proc.kill)
    killer.start()
    try:
        def ask(message):
            proc.stdin.write(json.dumps(message) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            assert line, proc.stderr.read()
            return json.loads(line)["result"]

        ask(request(1, "initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"},
        }))
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        tools = ask(request(2, "tools/list", {}))["tools"]
        assert len(tools) == 11
        assert all(t["inputSchema"]["type"] == "object" for t in tools)

        ok = ask(request(3, "tools/call", {"name": "http_request", "arguments": {"method": "GET", "url": "http://out.invalid/"}}))
        assert "out of scope" in json.loads(ok["content"][0]["text"])["error"]

        missing = ask(request(4, "tools/call", {"name": "http_request", "arguments": {"method": "GET"}}))
        assert missing["isError"] and "url" in missing["content"][0]["text"]

        broken = ask(request(5, "tools/call", {"name": "fuzz_parameter", "arguments": {
            "url": "http://out.invalid/", "method": "GET", "param_name": "q", "payloads": "not json"}}))
        assert broken["isError"]
    finally:
        killer.cancel()
        proc.kill()
        proc.communicate()


def test_handlers_register_through_mcp_1x_decorators(reaper, monkeypatch):
    registered = {}

    class DecoratorServer:  # stand-in for the mcp 1.x Server interface
        def __init__(self, name):
            self.name = name

        def list_tools(self):
            return lambda fn: registered.setdefault("list_tools", fn)

        def call_tool(self):
            return lambda fn: registered.setdefault("call_tool", fn)

    monkeypatch.setattr(reaper, "Server", DecoratorServer)
    assert reaper.build_server().name == "reaper"
    assert registered == {"list_tools": reaper.list_tools, "call_tool": reaper.call_tool}


def test_a_failed_write_keeps_what_was_recorded(reaper, monkeypatch):
    finding = dict(title="t", severity="LOW", owasp_category="A05", url="u", evidence="e",
                   reproduction_steps="r", remediation="m")
    assert call(reaper, "record_finding", **finding)["finding_number"] == 1
    findings = Path(reaper.STATE_FILE).with_name("findings.json")
    before = findings.read_text()

    def stopped_halfway(self, text, *args, **kwargs):
        with open(self, "w") as f:
            f.write(text[: len(text) // 2])
        raise OSError("stopped")

    with monkeypatch.context() as patch:
        patch.setattr(Path, "write_text", stopped_halfway)
        with pytest.raises(OSError):
            call(reaper, "record_finding", **finding)
    assert findings.read_text() == before
    assert call(reaper, "record_finding", **finding)["finding_number"] == 2
