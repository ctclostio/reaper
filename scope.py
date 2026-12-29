"""Scope matching shared by the scanner and the MCP server.

Standard library only: mcp_server.py runs as a plain script and imports this
module from its own directory.
"""

import re
from urllib.parse import unquote, urljoin, urlsplit

_DEFAULT_PORTS = {"http": 80, "https": 443}
_MAX_DECODES = 8

# Servers and proxies can pick the site, or the page on it, from these instead of the URL.
_HOST_HEADERS = {"host", "x-host", "x-original-host", "x-forwarded-host", "x-forwarded-server",
                 "x-http-host-override"}
_URL_HEADERS = {"x-original-url", "x-rewrite-url", "destination"}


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


def requested_urls(url: str, headers: dict) -> list[str]:
    """The URL and every other one the headers could turn the request into.

    All of them have to be in scope. A header that cannot be read gives "", which never is."""
    hosts, paths = [], []
    for name, value in headers.items():
        name, value = str(name).strip().lower().replace("_", "-"), str(value)
        if name in _HOST_HEADERS:
            hosts += value.split(",")
        elif name == "forwarded":
            hosts += re.findall(r'host\s*=\s*("[^"]*"?|[^;,]*)', value, flags=re.I)
        elif name in _URL_HEADERS:
            paths.append(value.strip())
    sites = [url] + [_with_host(url, host.strip().strip('"')) for host in hosts]
    return sites + [join_url(site, path) if site and path else "" for site in sites for path in paths]


def malformed_headers(headers: dict, body: str | None) -> str | None:
    """Why the headers could make a server read something else than one request, or None."""
    for name, value in headers.items():
        name, value = str(name), str(value)
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            return f"Not a header name: {name!r}"
        if re.search(r"[\r\n\x00]", value):
            return f"Line break in header {name}"
        key = name.lower().replace("_", "-")
        if key == "transfer-encoding" or (key == "content-length" and value.strip() != str(len((body or "").encode(errors="replace")))):
            return f"Header {name} does not match the body"
    return None


def _with_host(url: str, host: str) -> str:
    """url with another host. The port stays: it is the one the request connects to."""
    match = re.fullmatch(r"([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(?::([0-9]{1,5}))?", host)
    try:
        parts = urlsplit(url)
        port = parts.port or _DEFAULT_PORTS[parts.scheme]
    except (ValueError, KeyError):
        return ""
    if not match or (match[2] and int(match[2]) != port):
        return ""
    return parts._replace(netloc=f"{match[1]}:{port}").geturl()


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
