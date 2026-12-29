"""Scope checks: which URLs may be requested, and where a response may lead."""

import asyncio
import importlib
import importlib.util
import sys
import threading
import types
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parent.parent

# The checkout is the package itself, whatever its folder is called.
if "reaper" not in sys.modules:
    _spec = importlib.util.spec_from_file_location(
        "reaper", ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    sys.modules["reaper"] = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(sys.modules["reaper"])

from reaper.config import ScanConfig  # noqa: E402
from reaper.models import ScanState  # noqa: E402
from reaper.scope import split_scope  # noqa: E402


def _load_mcp_server():
    """Import mcp_server with a stand-in for the MCP library, which these tests don't need."""
    pytest.importorskip("bs4")

    class Server:
        def __init__(self, name):
            pass

        def list_tools(self):
            return lambda fn: fn

        call_tool = list_tools

    stubs = {name: types.ModuleType(name) for name in ("mcp", "mcp.server", "mcp.server.stdio", "mcp.types")}
    stubs["mcp.server"].Server = Server
    stubs["mcp.server.stdio"].stdio_server = None
    stubs["mcp.types"].Tool = stubs["mcp.types"].TextContent = dict
    with mock.patch.dict(sys.modules, stubs):
        return importlib.import_module("reaper.mcp_server")


@pytest.fixture(params=["config", "mcp_server"])
def check(request, monkeypatch):
    """Both places that enforce scope: check(url, *scope_entries)."""
    if request.param == "config":
        return lambda url, *scope: ScanConfig("http://unused.test", allowed_scope=list(scope)).is_in_scope(url)
    mcp_server = _load_mcp_server()

    def run(url, *scope):
        monkeypatch.setattr(mcp_server, "SCOPE", ",".join(scope))
        return mcp_server.is_in_scope(url)
    return run


@pytest.mark.parametrize("url", [
    "http://target.test",
    "http://target.test/",
    "http://target.test?a=1",
    "http://target.test:80/x",
    "HTTP://Target.Test/x",
    "http://target.test/a/../b?next=http://other.test/..",
])
def test_whole_site_in_scope(check, url):
    assert check(url, "http://target.test")


@pytest.mark.parametrize("url", [
    "http://target.test.other.test/",
    "http://target.testing/",
    "http://target.test@other.test/",
    "http://target.test:80@other.test/",
    "http://target.test:8080/",
    "https://target.test/",
    "ftp://target.test/",
    "file:///etc/hosts",
    "http://other.test\\@target.test/",
    "http://target.test:99999/",
    "http://user:pw@target.test/",
    "http://target.test/\tx",
    "http://[target.test/",
    "http:///x",
    "/x",
    "",
])
def test_other_site_out_of_scope(check, url):
    assert not check(url, "http://target.test")


def test_port_is_matched_whole(check):
    assert check("http://localhost:3000/x", "http://localhost:3000")
    assert not check("http://localhost:30001/", "http://localhost:3000")
    assert not check("http://localhost/", "http://localhost:3000")


@pytest.mark.parametrize("url,expected", [
    ("http://t.test/api", True),
    ("http://t.test/api?x=../..", True),
    ("http://t.test/api/users/1%20a", True),
    ("http://t.test/apiary", False),
    ("http://t.test/api-internal/", False),
    ("http://t.test/", False),
    ("http://t.test/api/../admin", False),
    ("http://t.test/api/%2e%2e/admin", False),
    ("http://t.test/api/..%2Fadmin", False),
    ("http://t.test/api/%252e%252e/admin", False),
    ("http://t.test/api/..\\admin", False),
    ("http://t.test/api%2Fx", False),
])
def test_path_scope(check, url, expected):
    assert check(url, "http://t.test/api") is expected
    if url != "http://t.test/api" and "?" not in url:
        assert check(url, "http://t.test/api/") is expected


def test_query_in_scope_entry(check):
    entry = "http://t.test/index.php?app=1"
    assert check("http://t.test/index.php?app=1&x=2", entry)
    assert not check("http://t.test/index.php?app=12", entry)
    assert not check("http://t.test/index.php", entry)


def test_empty_scope_entry_allows_nothing(check):
    assert not check("http://other.test/", "")


def test_several_entries_and_commas(check):
    scope = ("http://t.test/a,b", "https://u.test")
    assert check("http://t.test/a,b/x", *scope)
    assert check("https://u.test/", *scope)
    assert not check("http://t.test/a", *scope)


def test_default_scope_is_the_target_site():
    cfg = ScanConfig("http://target.test:8000/app?x=1")
    assert cfg.is_in_scope("http://target.test:8000/other")
    assert not cfg.is_in_scope("http://target.test/")


class _Site:
    """Local HTTP server that records the paths it was asked for."""

    def __init__(self, routes):
        self.seen = []
        site = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                site.seen.append(self.path)
                location = routes.get(self.path)
                self.send_response(302 if location else 200)
                if location:
                    self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def sites():
    other = _Site({})
    target = _Site({"/out": other.url + "/landed", "/hop": "/out", "/in": "/page", "/up": "/app/../private",
                    "/fragment": "/page#/../private#x"})
    yield target, other
    target.close()
    other.close()


@pytest.fixture(params=["mcp_server", "http_tools"])
def fetch(request, monkeypatch):
    """Both request functions: fetch(url, scope, headers=None)."""
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    if request.param == "http_tools":
        pytest.importorskip("httpx")
        http_tools = importlib.import_module("reaper.tools.http_tools")

        def run(url, scope, headers=None):
            cfg = ScanConfig(url, allowed_scope=split_scope(scope))
            return asyncio.run(http_tools._make_request("GET", url, headers=headers, config=cfg, state=ScanState(url)))
        return run

    mcp_server = _load_mcp_server()

    def run(url, scope, headers=None):
        monkeypatch.setattr(mcp_server, "SCOPE", scope)
        return asyncio.run(mcp_server._make_request("GET", url, headers=headers))
    return run


@pytest.mark.parametrize("path", ["/out", "/hop"])
def test_redirect_to_other_site_is_not_followed(sites, fetch, path):
    target, other = sites
    result = fetch(target.url + path, target.url)
    assert other.seen == []
    assert result["status_code"] == 302
    assert other.url + "/landed" in result["redirect_not_followed"]


def test_redirect_within_scope_is_followed(sites, fetch):
    target, _ = sites
    result = fetch(target.url + "/in", target.url)
    assert target.seen == ["/in", "/page"]
    assert (result["status_code"], result["url"]) == (200, target.url + "/page")
    assert "redirect_not_followed" not in result


def test_unused_http_tools_count_redirect_hops(sites):
    pytest.importorskip("httpx")
    http_tools = importlib.import_module("reaper.tools.http_tools")
    target, _ = sites
    cfg, state = ScanConfig(target.url, max_requests=1), ScanState(target.url)
    result = asyncio.run(http_tools._make_request("GET", target.url + "/in", config=cfg, state=state))
    assert (target.seen, state.request_count) == (["/in"], 1)
    assert "Request limit reached" in result["redirect_not_followed"]


def test_redirect_out_of_path_scope_is_not_followed(sites, fetch):
    target, _ = sites
    result = fetch(target.url + "/up", target.url + "/up")
    assert target.seen == ["/up"]
    assert result["status_code"] == 302


# Header values only: every request in these tests goes to 127.0.0.1.
@pytest.mark.parametrize("name,value", [
    ("Host", "other.test"),
    ("hOST", "other.test"),
    ("Host", "other.test:{port}"),
    ("Host", "127.0.0.1:1"),
    ("Host", "127.0.0.1:{port}, other.test"),
    ("Host", ""),
    ("X-Forwarded-Host", "127.0.0.1, other.test"),
    ("X_Forwarded_Host", "other.test"),
    ("Forwarded", 'for=127.0.0.1;Host="other.test"'),
    ("X-Original-URL", "http://other.test/"),
    ("X-Rewrite-URL", "/private"),
    ("Destination", "/in/../private"),
])
def test_header_naming_something_out_of_scope_is_refused(sites, fetch, name, value):
    target, _ = sites
    value = value.format(port=target.server.server_port)
    result = fetch(target.url + "/in", target.url + "/in", {name: value})
    assert "out of scope" in result["error"]
    assert target.seen == []


@pytest.mark.parametrize("headers", [
    {"Host": "127.0.0.1"},
    {"Host": "Named.test:{port}"},
    {"X-Forwarded-Host": "named.test", "Forwarded": "for=192.0.2.1;host=named.test"},
    {"X-Original-URL": "/page"},
    {"Origin": "https://other.test", "Referer": "https://other.test/", "X-Test": "host=other.test"},
])
def test_other_headers_are_sent(sites, fetch, headers):
    target, _ = sites
    port = target.server.server_port
    headers = {k: v.format(port=port) for k, v in headers.items()}
    result = fetch(target.url + "/page", f"{target.url},http://named.test:{port}", headers)
    assert result["status_code"] == 200
    assert target.seen == ["/page"]


@pytest.mark.parametrize("headers", [
    {"Host ": "127.0.0.1"},
    {"X-Test\n": "a"},
    {"X-Test": "a\r\n b"},
    {"Content-Length": "5"},
    {"Transfer-Encoding": "chunked"},
])
def test_headers_cannot_change_where_the_request_ends(sites, fetch, headers):
    target, _ = sites
    assert "eader" in fetch(target.url + "/page", target.url, headers)["error"]
    assert target.seen == []


def test_a_correct_content_length_is_sent(sites, fetch):
    target, _ = sites
    assert fetch(target.url + "/page", target.url, {"Content-Length": "0"})["status_code"] == 200


def test_headers_are_checked_again_on_a_redirect(sites, fetch):
    target, _ = sites
    named = f"http://named.test:{target.server.server_port}/in"
    result = fetch(target.url + "/in", f"{target.url},{named}", {"Host": "named.test"})
    assert target.seen == ["/in"]
    assert "out of scope" in result["redirect_not_followed"]


@pytest.mark.parametrize("path,seen", [
    ("/page#/../private#x", ["/page"]),
    ("/fragment", ["/fragment", "/page"]),
])
def test_only_the_checked_part_of_a_url_is_sent(sites, fetch, path, seen):
    target, _ = sites
    assert fetch(target.url + path, f"{target.url}/page,{target.url}/fragment")["status_code"] == 200
    assert target.seen == seen


@pytest.mark.parametrize("where", ["mcp_server", "analysis_tools"])
def test_check_tls_does_not_connect_out_of_scope(monkeypatch, where):
    if where == "mcp_server":
        module = _load_mcp_server()
        monkeypatch.setattr(module, "SCOPE", "https://target.test")

        def run(url):
            return asyncio.run(module._dispatch("check_tls", {"url": url}))
    else:
        pytest.importorskip("httpx")
        module = importlib.import_module("reaper.tools.analysis_tools")
        cfg = ScanConfig("https://target.test")

        def run(url):
            return asyncio.run(module.check_tls({"url": url}, config=cfg, state=None))

    connect = mock.Mock(side_effect=OSError("no network in tests"))
    monkeypatch.setattr(module.socket, "create_connection", connect)

    for url in ("https://other.test/", "http://other.test/", "https://[x"):
        assert "out of scope" in run(url)["error"]
    assert not connect.called
    assert "no network" in run("https://target.test/")["error"]
    assert connect.call_args.args[0] == ("target.test", 443)


@pytest.mark.parametrize("where", ["mcp_server", "http_tools"])
def test_crawl_survives_unparsable_links(monkeypatch, where):
    page = '<a href="http://[x">a</a><a href="/ok">b</a><form action="http://[y"></form><script src="http://[z"></script>'

    async def fake_request(*args, **kwargs):
        return {"status_code": 200, "headers": {}, "body": page, "body_truncated": False, "url": "http://target.test/"}

    if where == "mcp_server":
        module = _load_mcp_server()
        monkeypatch.setattr(module, "SCOPE", "http://target.test")
        crawl = module._dispatch("crawl_page", {"url": "http://target.test/"})
    else:
        pytest.importorskip("httpx")
        module = importlib.import_module("reaper.tools.http_tools")
        crawl = module.crawl_page({"url": "http://target.test/"}, config=ScanConfig("http://target.test"), state=None)
    monkeypatch.setattr(module, "_make_request", fake_request)

    result = asyncio.run(crawl)
    assert result["links"] == ["http://target.test/ok"]
    assert result["forms"][0]["action"] == "http://[y"
    assert result["scripts"] == ["http://[z"]
