"""Scope checks: which URLs may be requested, and where a response may lead."""

import importlib
import importlib.util
import sys
import types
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
