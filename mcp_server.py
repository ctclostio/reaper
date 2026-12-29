"""Reaper MCP Server — exposes pentesting tools via Model Context Protocol."""

import asyncio
import json
import sys
import os
import ssl
import socket
import threading
import http.client
from urllib.parse import urlencode, urlparse
from pathlib import Path

import urllib.request
import urllib.error
from bs4 import BeautifulSoup, Comment
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import Tool, TextContent

try:
    from .scope import join_url, malformed_headers, requested_urls, split_scope, url_in_scope
except ImportError:  # started as a script, the way agent.py does it
    from scope import join_url, malformed_headers, requested_urls, split_scope, url_in_scope

# ── Config from environment ──────────────────────────────────
TARGET_URL = os.environ.get("REAPER_TARGET", "")
SCOPE = os.environ.get("REAPER_SCOPE", TARGET_URL)
MAX_REQUESTS = int(os.environ.get("REAPER_MAX_REQUESTS", "500"))
REQUEST_TIMEOUT = int(os.environ.get("REAPER_TIMEOUT", "10"))
MAX_BODY = 5000  # characters of a body handed to the agent
MAX_READ = 1024 * 1024  # bytes of a body read from the target
MAX_REDIRECTS = 10
GATEWAY_ERRORS = (502, 503, 504)  # sent for a site that is down, by whatever stands in front of it

# State file for cross-process state sharing
STATE_FILE = os.environ.get("REAPER_STATE_FILE", "")

request_count = 0


def load_state():
    global request_count
    if STATE_FILE and Path(STATE_FILE).exists():
        data = json.loads(Path(STATE_FILE).read_text())
        request_count = data.get("request_count", 0)


def _write_json(path, data):
    """Replace the file in one step: the server can be stopped at any moment."""
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2))
    os.replace(tmp, path)


def save_state(**extra):
    if STATE_FILE:
        existing = {}
        if Path(STATE_FILE).exists():
            existing = json.loads(Path(STATE_FILE).read_text())
        existing.update(extra, request_count=request_count)
        _write_json(STATE_FILE, existing)


def is_in_scope(url: str) -> bool:
    return url_in_scope(url, split_scope(SCOPE))


_ssl_ctx = ssl.create_default_context()
_ssl_ctx.check_hostname = False
_ssl_ctx.verify_mode = ssl.CERT_NONE


def _header_dict(msg):
    """dict(msg) keeps only the first of several same-named headers; join them instead."""
    return {k: ", ".join(msg.get_all(k)) for k in msg.keys()}


def _parse_set_cookie(raw):
    """Split a Set-Cookie value into its cookie name and a dict of lower-cased attributes."""
    pair, *rest = raw.split(";")
    attrs = {}
    for part in rest:
        key, _, value = part.partition("=")
        attrs[key.strip().lower()] = value.strip().lower()
    return pair.split("=", 1)[0].strip(), attrs


def _framing_restricted(csp):
    """True if a CSP frame-ancestors directive limits who may frame the page.

    Browsers then ignore X-Frame-Options, so its absence is no issue.
    """
    for policy in csp.split(","):
        for directive in policy.split(";"):
            words = directive.lower().split()
            if words and words[0] == "frame-ancestors":
                if not {"*", "http:", "https:"} & set(words[1:]):
                    return True
                break  # only the first one in a policy counts
    return False


def _ineffective(header, value):
    """Why browsers ignore this security header although it is there, or None."""
    value = value.lower()
    if header == "strict-transport-security":
        if any(d.replace('"', "").replace(" ", "") == "max-age=0" for d in value.split(";")):
            return "HSTS switched off by max-age=0"
    elif header == "x-frame-options":
        if not {v.strip() for v in value.split(",")} & {"deny", "sameorigin"}:
            return "X-Frame-Options value is not DENY or SAMEORIGIN, browsers ignore it"
    elif header == "x-content-type-options":
        if value.split(",")[0].strip() != "nosniff":
            return "X-Content-Type-Options value is not nosniff, browsers ignore it"
    return None


def _unanswered(result):
    """Why a result is not the target's final answer: a failure, or a redirect the budget cut off."""
    refused = result.get("redirect_not_followed", "")
    return result.get("error") or (refused if refused.startswith("Request limit") else None)


def _redirect_note(result):
    """What a check has to pass on when it judged a redirect instead of the page behind it."""
    return {k: result[k] for k in ("redirect_not_followed",) if k in result}


def _is_trace_echo(result):
    """A real TRACE reply repeats the request; a 200 page for any method is not one."""
    h = {k.lower(): v for k, v in result["headers"].items()}
    return result["status_code"] == 200 and (
        h.get("content-type", "").lower().startswith("message/http")
        or result["body"].startswith("TRACE "))


def _without_fragment(url):
    """The part of a URL that is sent. urllib looks for its end at the last "#", not at the first."""
    return url.split("#", 1)[0]


class _RedirectRecorder(urllib.request.HTTPRedirectHandler):
    """Notes where a redirect leads instead of following it.

    urllib would follow up to 10 hops by itself, past the scope check and the
    request budget. _make_request checks and counts every hop instead.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        req.redirect = super().redirect_request(req, fp, code, msg, headers, _without_fragment(newurl))
        return None  # urllib then hands back the redirect response itself


class _Deadline:
    """Cuts a request's connection once REQUEST_TIMEOUT is up.

    The socket timeout limits each read only, so a target that keeps sending
    a byte now and then could hold a request open for ever."""

    def __init__(self):
        self.expired = False
        self._sock = None
        self._timer = threading.Timer(REQUEST_TIMEOUT, self._expire)
        self._timer.daemon = True

    def __enter__(self):
        self._timer.start()
        return self

    def __exit__(self, *exc):
        self._timer.cancel()

    def watch(self, sock):
        self._sock = sock
        if self.expired:
            self._expire()

    def _expire(self):
        self.expired = True
        if self._sock is not None:
            try:
                socket.socket.shutdown(self._sock, socket.SHUT_RDWR)
            except OSError:
                pass  # already closed


def _watched(connection_class, deadline):
    class Connection(connection_class):
        def connect(self):
            super().connect()
            deadline.watch(self.sock)

    return Connection


class _HTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_watched(http.client.HTTPConnection, req.deadline), req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_watched(http.client.HTTPSConnection, req.deadline), req, context=_ssl_ctx)


_opener = urllib.request.build_opener(_HTTPHandler, _HTTPSHandler, _RedirectRecorder)


def _sync_request(req):
    """Sync HTTP request using urllib — httpx has connectivity issues on Windows/WSL.

    Sends exactly one request. Returns the result and the request that a
    redirect asks for next, or None."""
    req.redirect = None
    with _Deadline() as req.deadline:
        try:
            try:
                resp = _opener.open(req, timeout=REQUEST_TIMEOUT)
                status_code = resp.status
            except urllib.error.HTTPError as e:
                resp = e
                status_code = e.code
            with resp:
                resp_headers = _header_dict(resp.headers)
                set_cookies = resp.headers.get_all("Set-Cookie") or []
                body_raw = resp.read(MAX_READ)
        except Exception:
            if req.deadline.expired:
                raise TimeoutError
            raise
    if req.deadline.expired:
        raise TimeoutError  # the cut connection can look like a normal end
    body_text = body_raw.decode("utf-8", errors="replace")
    return {
        "status_code": status_code,
        "headers": resp_headers,
        "set_cookies": set_cookies,
        "body": body_text[:MAX_BODY],
        "body_truncated": len(body_text) > MAX_BODY,
        "body_length": len(body_text),
        "url": req.full_url,
    }, req.redirect


def _sync_tls_info(host, port):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=REQUEST_TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
            return {"protocol": ssock.version(), "cipher": ssock.cipher(), "expires": cert.get("notAfter", "")}


def _outdated_tls_version(host, port):
    """The version negotiated when only TLS 1.0 and 1.1 are offered, or None."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")  # OpenSSL 3 refuses both versions otherwise
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        with socket.create_connection((host, port), timeout=REQUEST_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                return ssock.version()
    except (OSError, ValueError):
        return None


def _spend_request(url, headers=None):
    """Take one request from the budget. Returns why it may not be sent, or None."""
    global request_count
    if not is_in_scope(url):
        return f"URL out of scope: {url}"
    if not all(is_in_scope(u) for u in requested_urls(url, headers or {})):
        return "A request header names a site or page out of scope"
    if request_count >= MAX_REQUESTS:
        return f"Request limit reached ({MAX_REQUESTS})"
    request_count += 1
    save_state()
    return None


async def _make_request(method, url, *, headers=None, body=None, content_type=None):
    url = _without_fragment(url)
    refused = malformed_headers(headers or {}, body) or _spend_request(url, headers)
    if refused:
        return {"error": refused}
    req_headers = headers or {}
    if content_type:
        req_headers["Content-Type"] = content_type
    req_headers.setdefault("User-Agent", "Reaper/1.0 (Security Scanner)")
    try:
        body_bytes = body.encode() if body else None
        req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method.upper())
        hops = 0
        set_cookies = []
        while True:
            url = req.full_url
            result, req = await asyncio.to_thread(_sync_request, req)
            # A login usually sets its cookie on the redirect, not on the page after it
            set_cookies += result["set_cookies"]
            result["set_cookies"] = set_cookies
            if req is None:
                break
            refused = f"More than {MAX_REDIRECTS} redirects" if hops >= MAX_REDIRECTS else _spend_request(req.full_url, headers)
            if refused:
                result["redirect_not_followed"] = refused
                break
            hops += 1
        if "redirect_not_followed" not in result and result["status_code"] not in GATEWAY_ERRORS:
            save_state(target_answered=True)  # tells agent.py that there was something to test
        result["request_number"] = request_count
        result["requests_remaining"] = MAX_REQUESTS - request_count
        return result
    except urllib.error.URLError as e:
        return {"error": f"Connection error: {e.reason}", "url": url}
    except TimeoutError:
        return {"error": f"Timeout after {REQUEST_TIMEOUT}s", "url": url}
    except Exception as e:
        return {"error": str(e), "url": url}


# ── MCP Server Setup ─────────────────────────────────────────
async def list_tools():
    return [
        Tool(name="http_request", description="Make an HTTP request (GET/POST/PUT/DELETE). Returns status, headers, truncated body.",
             inputSchema={"type": "object", "properties": {"method": {"type": "string", "enum": ["GET","POST","PUT","DELETE","PATCH","OPTIONS","HEAD"]}, "url": {"type": "string"}, "headers": {"type": "string", "description": "JSON string of headers dict"}, "body": {"type": "string"}, "content_type": {"type": "string"}}, "required": ["method", "url"]}),
        Tool(name="crawl_page", description="Fetch a page and extract all links, forms, scripts, meta tags, comments.",
             inputSchema={"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}),
        Tool(name="check_headers", description="Analyze response headers for security issues (CSP, HSTS, X-Frame-Options, etc.)",
             inputSchema={"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}),
        Tool(name="check_cookies", description="Analyze cookies for Secure, HttpOnly, SameSite flags.",
             inputSchema={"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}),
        Tool(name="check_cors", description="Test CORS configuration with various Origin headers.",
             inputSchema={"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}),
        Tool(name="check_methods", description="Test which HTTP methods (PUT, DELETE, TRACE) are allowed.",
             inputSchema={"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}),
        Tool(name="check_tls", description="Check TLS/SSL configuration (protocol, cert details).",
             inputSchema={"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]}),
        Tool(name="test_payload", description="Inject a payload into a specific parameter. Returns full response for analysis.",
             inputSchema={"type": "object", "properties": {"url": {"type": "string"}, "method": {"type": "string"}, "param_name": {"type": "string"}, "payload": {"type": "string"}, "param_location": {"type": "string", "enum": ["query","body","header","cookie"]}, "extra_params": {"type": "string", "description": "JSON object of additional params"}}, "required": ["url","method","param_name","payload"]}),
        Tool(name="fuzz_parameter", description="Send multiple payloads to a parameter. Returns which caused interesting responses.",
             inputSchema={"type": "object", "properties": {"url": {"type": "string"}, "method": {"type": "string"}, "param_name": {"type": "string"}, "payloads": {"type": "string", "description": "JSON array of payload strings"}, "param_location": {"type": "string"}, "baseline_value": {"type": "string"}}, "required": ["url","method","param_name","payloads"]}),
        Tool(name="load_payloads", description="Load curated payload list by category (sqli, xss, ssti, traversal, ssrf).",
             inputSchema={"type": "object", "properties": {"category": {"type": "string", "enum": ["sqli","xss","ssti","traversal","ssrf"]}}, "required": ["category"]}),
        Tool(name="record_finding", description="Record a confirmed vulnerability. Only use when you have PROOF of exploitation.",
             inputSchema={"type": "object", "properties": {"title": {"type": "string"}, "severity": {"type": "string", "enum": ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]}, "owasp_category": {"type": "string"}, "url": {"type": "string"}, "evidence": {"type": "string"}, "reproduction_steps": {"type": "string"}, "remediation": {"type": "string"}}, "required": ["title","severity","owasp_category","url","evidence","reproduction_steps","remediation"]}),
    ]


async def call_tool(name: str, arguments: dict):
    load_state()
    result = await _dispatch(name, arguments)
    return [TextContent(type="text", text=json.dumps(result, default=str))]


async def _dispatch(name: str, args: dict):
    if name == "http_request":
        hdrs = json.loads(args.get("headers", "{}")) if args.get("headers") else None
        return await _make_request(args["method"], args["url"], headers=hdrs, body=args.get("body"), content_type=args.get("content_type"))

    elif name == "crawl_page":
        result = await _make_request("GET", args["url"])
        if "error" in result:
            return result
        soup = BeautifulSoup(result["body"], "html.parser")
        base_url = result["url"]
        links = sorted({join_url(base_url, a["href"]) for a in soup.find_all("a", href=True) if is_in_scope(join_url(base_url, a["href"]))})[:100]
        forms = []
        for form in soup.find_all("form"):
            fields = [{"name": i.get("name",""), "type": i.get("type","text"), "value": i.get("value","")} for i in form.find_all(["input","textarea","select"])]
            forms.append({"action": join_url(base_url, form.get("action","")), "method": form.get("method","GET").upper(), "fields": fields})
        scripts = [join_url(base_url, s["src"]) for s in soup.find_all("script", src=True)]
        meta = [{k:v for k,v in m.attrs.items()} for m in soup.find_all("meta")]
        comments = [str(c).strip() for c in soup.find_all(string=lambda t: isinstance(t, Comment))][:20]
        title = soup.title.string.strip() if soup.title and soup.title.string else ""
        return {"url": base_url, "status_code": result["status_code"], "title": title, "links": links, "forms": forms, "scripts": scripts, "meta_tags": meta, "comments": comments, "body_truncated": result["body_truncated"], **_redirect_note(result)}

    elif name == "check_headers":
        result = await _make_request("GET", args["url"])
        if "error" in result:
            return result
        h = {k.lower(): v for k, v in result["headers"].items()}
        issues = []
        for hdr, msg in {"strict-transport-security":"HSTS not set","content-security-policy":"CSP not set","x-frame-options":"X-Frame-Options not set","x-content-type-options":"X-Content-Type-Options not set"}.items():
            if hdr == "strict-transport-security" and not result["url"].lower().startswith("https:"):
                continue  # browsers ignore HSTS over plain HTTP; check_tls reports that
            if hdr == "x-frame-options" and _framing_restricted(h.get("content-security-policy", "")):
                continue
            if hdr in h:
                msg = _ineffective(hdr, h[hdr])
            if msg:
                issues.append({"header": hdr, "issue": msg})
        for hdr in ["server","x-powered-by"]:
            if hdr in h:
                issues.append({"header": hdr, "issue": f"Info disclosure: {h[hdr]}"})
        return {"url": args["url"], "issues": issues, "all_headers": result["headers"], **_redirect_note(result)}

    elif name == "check_cookies":
        result = await _make_request("GET", args["url"])
        if "error" in result:
            return result
        cookies = []
        for raw in result["set_cookies"]:
            cookie_name, attrs = _parse_set_cookie(raw)
            issues = []
            if "secure" not in attrs: issues.append("Missing Secure")
            if "httponly" not in attrs: issues.append("Missing HttpOnly")
            if attrs.get("samesite") not in ("strict", "lax"): issues.append("SameSite issue")
            cookies.append({"name": cookie_name, "issues": issues})
        return {"url": args["url"], "cookies": cookies, **_redirect_note(result)}

    elif name == "check_cors":
        url = args["url"]
        results, errors = [], []
        for origin in ["https://evil.com", "null", f"https://evil.{urlparse(url).hostname}"]:
            resp = await _make_request("GET", url, headers={"Origin": origin})
            if "error" in resp or "redirect_not_followed" in resp:
                errors.append({"origin": origin, "error": resp.get("error") or resp["redirect_not_followed"]})
            if "error" in resp:
                continue
            h = {k.lower(): v for k, v in resp["headers"].items()}
            acao = h.get("access-control-allow-origin","")
            if acao:
                issue = "Wildcard" if acao == "*" else f"Reflected: {origin}" if acao == origin else None
                results.append({"origin": origin, "acao": acao, "issue": issue})
        out = {"url": url, "cors_tests": results}
        if errors: out["errors"] = errors  # these origins were not (fully) tested
        return out

    elif name == "check_methods":
        url = args["url"]
        results, errors, issues = {}, {}, []
        for m in ["OPTIONS","PUT","DELETE","TRACE","PATCH"]:
            r = await _make_request(m, url)
            if "error" in r:
                errors[m] = r["error"]
                continue
            results[m] = r["status_code"]
            if m == "TRACE" and _is_trace_echo(r):
                issues.append("TRACE enabled")
        out = {"url": url, "methods": results, "issues": issues}
        if errors: out["errors"] = errors  # these methods were not tested
        return out

    elif name == "check_tls":
        url = args["url"]
        if is_in_scope(url) and urlparse(url).scheme != "https":
            return {"issue": "Not using HTTPS", "severity": "HIGH"}
        refused = _spend_request(url)
        if refused:
            return {"error": refused}
        parsed = urlparse(url)
        try:
            return await asyncio.to_thread(_sync_tls_info, parsed.hostname, parsed.port or 443)
        except ssl.SSLCertVerificationError as e:
            return {"issue": f"SSL certificate error: {e}", "severity": "HIGH"}
        except (ssl.SSLError, ConnectionResetError) as e:
            # The default context refuses anything below TLS 1.2, so look why the handshake failed
            if not _spend_request(url):
                outdated = await asyncio.to_thread(_outdated_tls_version, parsed.hostname, parsed.port or 443)
                if outdated:
                    return {"protocol": outdated, "issue": f"Outdated TLS version: {outdated}", "severity": "HIGH"}
            return {"error": str(e)}
        except Exception as e:
            return {"error": str(e)}

    elif name == "test_payload":
        url, method = args["url"], args["method"]
        loc = args.get("param_location") or ("query" if method.upper() == "GET" else "body")
        extras = json.loads(args.get("extra_params","{}")) if args.get("extra_params") else {}
        if loc == "query":
            full_url = url.split("?")[0] + "?" + urlencode({args["param_name"]: args["payload"], **extras})
            return await _make_request(method, full_url)
        elif loc == "body":
            return await _make_request(method, url, body=urlencode({args["param_name"]: args["payload"], **extras}), content_type="application/x-www-form-urlencoded")
        elif loc == "header":
            return await _make_request(method, url, headers={args["param_name"]: args["payload"]})
        elif loc == "cookie":
            return await _make_request(method, url, headers={"Cookie": f"{args['param_name']}={args['payload']}"})
        return {"error": f"Unknown location: {loc}"}

    elif name == "fuzz_parameter":
        payloads = json.loads(args["payloads"])
        if not isinstance(payloads, list) or not all(isinstance(p, str) for p in payloads):
            return {"error": "payloads must be a JSON array of strings"}
        loc = args.get("param_location") or ("query" if args["method"].upper() == "GET" else "body")
        bl = await _dispatch("test_payload", {"url": args["url"], "method": args["method"], "param_name": args["param_name"], "payload": args.get("baseline_value","test123"), "param_location": loc})
        failed = _unanswered(bl)
        if failed:
            return {"error": f"Baseline request failed, nothing tested: {failed}"}
        bl_status, bl_len = bl.get("status_code",0), bl.get("body_length",0)
        interesting, errors, tested = [], [], 0
        for p in payloads[:30]:
            r = await _dispatch("test_payload", {"url": args["url"], "method": args["method"], "param_name": args["param_name"], "payload": p, "param_location": loc})
            failed = _unanswered(r)
            if failed:
                errors.append({"payload": p, "error": failed})
                if "Request limit" in failed:
                    break
                continue
            tested += 1
            reasons = []
            if r.get("status_code") != bl_status: reasons.append(f"status:{bl_status}->{r['status_code']}")
            if abs(r.get("body_length",0) - bl_len) > max(100, bl_len*0.2): reasons.append(f"length:{bl_len}->{r['body_length']}")
            body = r.get("body","")
            if p in body: reasons.append("reflected")
            for sig in ["sql","syntax","error","exception","traceback","mysql","postgresql","sqlite"]:
                if sig in body.lower() and sig not in bl.get("body","").lower():
                    reasons.append(f"error:'{sig}'")
                    break
            if reasons:
                interesting.append({"payload": p, "status": r.get("status_code"), "reasons": reasons, "preview": body[:300]})
        out = {"baseline_status": bl_status, "tested": tested, "not_tested": len(payloads) - tested, "interesting": interesting, "requests_remaining": MAX_REQUESTS - request_count}
        if errors: out["errors"] = errors
        return out

    elif name == "load_payloads":
        pf = Path(__file__).parent / "payloads" / f"{args['category']}.txt"
        if not pf.exists():
            avail = [f.stem for f in (Path(__file__).parent / "payloads").glob("*.txt")]
            return {"error": f"Unknown: {args['category']}. Available: {avail}"}
        payloads = [l.strip() for l in pf.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")]
        return {"category": args["category"], "count": len(payloads), "payloads": payloads}

    elif name == "record_finding":
        # Append finding to state file
        findings_file = Path(STATE_FILE).parent / "findings.json" if STATE_FILE else Path("findings.json")
        existing = json.loads(findings_file.read_text()) if findings_file.exists() else []
        existing.append({"title": args["title"], "severity": args["severity"], "owasp_category": args["owasp_category"], "url": args["url"], "evidence": args["evidence"], "reproduction_steps": args["reproduction_steps"], "remediation": args["remediation"]})
        _write_json(findings_file, existing)
        return {"status": "recorded", "finding_number": len(existing), "title": args["title"]}

    return {"error": f"Unknown tool: {name}"}


def build_server():
    """Register the handlers with whichever mcp SDK generation is installed."""
    if hasattr(Server, "list_tools"):  # mcp 1.x: decorators, arguments checked by the SDK
        srv = Server("reaper")
        srv.list_tools()(list_tools)
        srv.call_tool()(call_tool)
        return srv

    # mcp 2.x: constructor handlers that build the whole result. The SDK no longer
    # checks arguments or turns exceptions into tool errors, so do both here.
    import jsonschema
    from mcp.types import CallToolResult, ListToolsResult

    async def on_list_tools(ctx, params):
        return ListToolsResult(tools=await list_tools())

    async def on_call_tool(ctx, params):
        args = params.arguments or {}
        try:
            schema = next((t.input_schema for t in await list_tools() if t.name == params.name), None)
            if schema is not None:
                jsonschema.validate(args, schema)
            return CallToolResult(content=await call_tool(params.name, args))
        except jsonschema.ValidationError as e:
            message = f"Input validation error: {e.message}"
        except Exception as e:
            message = f"{type(e).__name__}: {e}"
        return CallToolResult(content=[TextContent(type="text", text=message)], isError=True)

    return Server("reaper", on_list_tools=on_list_tools, on_call_tool=on_call_tool)


server = build_server()


async def main():
    from mcp.server.stdio import stdio_server
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
