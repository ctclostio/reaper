"""Scope matching shared by the scanner and the MCP server.

Standard library only: mcp_server.py runs as a plain script and imports this
module from its own directory.
"""

import re
from urllib.parse import unquote, urljoin, urlsplit

_DEFAULT_PORTS = {"http": 80, "https": 443}
_MAX_DECODES = 8


def split_scope(value: str) -> list[str]:
    """Split a comma-joined scope list, keeping commas that are part of a URL."""
    return [s.strip() for s in re.split(r",(?=\s*https?://)", value, flags=re.I) if s.strip()]


def join_url(base: str, ref: str) -> str:
    """urljoin for links found in a page; one that cannot be parsed is returned as it is."""
    try:
        return urljoin(base, ref)
    except ValueError:
        return ref


def url_in_scope(url: str, scope: list[str]) -> bool:
    """True if url is on the same scheme, host and port as a scope entry and under its path."""
    return any(_matches(url, entry) for entry in scope)


def _origin(parts):
    """(scheme, host, port), or None if it is not a plain http(s) address."""
    if parts.scheme not in _DEFAULT_PORTS or not parts.hostname:
        return None
    # HTTP clients disagree on where the host is when it holds these.
    if re.search(r"[@\\\s\x00-\x1f\x7f]", parts.netloc):
        return None
    port = parts.port  # ValueError when it is not a port number
    return parts.scheme, parts.hostname, _DEFAULT_PORTS[parts.scheme] if port is None else port


def _matches(url: str, entry: str) -> bool:
    if re.search(r"[\x00-\x1f\x7f]", url):
        return False  # urlsplit drops tabs and line breaks, so it would judge another URL
    try:
        u, e = urlsplit(url), urlsplit(entry.strip())
        origin = _origin(u)
        if origin is None or origin != _origin(e):
            return False
    except ValueError:
        return False
    if e.query:
        return u.path == e.path and (u.query == e.query or u.query.startswith(e.query + "&"))
    return e.path in ("", "/") or _path_under(u.path, e.path)


def _path_under(path: str, prefix: str) -> bool:
    """Segment-wise prefix check that must hold however often the server decodes the path."""
    for _ in range(_MAX_DECODES):
        path = path.replace("\\", "/")
        if any(seg.split(";")[0] == ".." for seg in path.split("/")):
            return False
        if path != prefix and not path.startswith(prefix.rstrip("/") + "/"):
            return False
        decoded = unquote(path), unquote(prefix)
        if decoded == (path, prefix):
            return True
        path, prefix = decoded
    return False
