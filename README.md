# Reaper

AI-powered black-box penetration testing tool. Autonomously discovers and exploits web application vulnerabilities using a 4-phase methodology mapped to the OWASP Top 10.

## How It Works

Reaper uses an AI agent backed by an MCP (Model Context Protocol) server that provides specialized pentesting tools. The agent reasons about the target, decides what to test, executes attacks, and reports only confirmed vulnerabilities with proof.

```
AI Agent → MCP Server → HTTP requests → Target
```

**4 Phases:**

1. **Reconnaissance** — Crawl and map the attack surface (endpoints, forms, tech stack, headers, cookies, TLS, CORS)
2. **Analysis** — Identify potential vulnerabilities across all OWASP Top 10 categories and plan exploitation
3. **Exploitation** — Execute attacks with curated payloads, confirm vulnerabilities with evidence
4. **Reporting** — Generate a markdown report with findings, reproduction steps, and remediation advice

## Requirements

- Python 3.10+
- [AI CLI](https://www.npmjs.com/package/@anthropic-ai/claude-code) installed and authenticated
- The Python packages in `requirements.txt` (see Install)

## Install

The repository folder is itself the `reaper` Python package, so keep the folder name `reaper` and run the commands from the folder that contains it, not from inside it:

```bash
git clone https://github.com/ctclostio/reaper.git
pip install -r reaper/requirements.txt
python -m reaper --help
```

## Before You Scan

**Only scan applications you own or have explicit written permission to test.** Reaper asks you to confirm before it starts, but it cannot check that you have permission.

- **It can change data on the target.** Reaper submits forms, and `check_methods` sends real `PUT`, `DELETE` and `PATCH` requests. Use a test or staging copy that you can restore.
- **Responses go to the AI model.** What the target returns, including any personal data or secrets in it, is sent to the AI provider, and evidence is written to the report.
- **Check the findings.** The AI decides what counts as confirmed, so reproduce each finding before you act on it.

To try Reaper safely, scan the bundled vulnerable app, which listens on `127.0.0.1` only:

```bash
python reaper/test_target.py                # in one terminal
python -m reaper http://127.0.0.1:8888      # in another
```

## Usage

```bash
python -m reaper <target-url> [options]
```

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `--scope` | target domain | Allowed URL prefixes (space-separated) |
| `--max-requests` | 500 | Maximum HTTP requests |
| `--timeout` | 10 | Request timeout in seconds |
| `--output` | `./reports` | Output directory for reports |
| `--model` | `claude-sonnet-4-6` | AI model to use |

### Examples

```bash
# Basic scan
python -m reaper http://localhost:3000

# Scan with higher request budget
python -m reaper https://staging.example.com --max-requests 1000

# Restrict scope to specific paths (the target URL must be inside the scope)
python -m reaper https://staging.example.com/app/ --scope https://staging.example.com/app/ https://staging.example.com/api/
```

## MCP Tools

The MCP server exposes 11 pentesting tools:

| Tool | Description |
|------|-------------|
| `http_request` | Make HTTP requests with custom methods/headers/body |
| `crawl_page` | Extract links, forms, scripts, meta tags, comments |
| `check_headers` | Analyze security headers (CSP, HSTS, X-Frame-Options) |
| `check_cookies` | Check cookie security flags (Secure, HttpOnly, SameSite) |
| `check_cors` | Test CORS configuration with various origins |
| `check_methods` | Test for dangerous HTTP methods by sending OPTIONS, PUT, DELETE, TRACE and PATCH requests |
| `check_tls` | Inspect TLS/SSL configuration and certificates |
| `test_payload` | Inject a payload into a specific parameter |
| `fuzz_parameter` | Batch-test multiple payloads against a parameter |
| `load_payloads` | Load curated payload lists (sqli, xss, ssti, traversal, ssrf) |
| `record_finding` | Record a confirmed vulnerability with evidence |

## Scope and Limits

- **Scope.** A request is only sent when its scheme, host and port match a `--scope` entry exactly and its path is the entry's path or below it. By default the scope is the whole site of the target URL, for that scheme and port only: other ports, subdomains and the `https://` version of an `http://` target need their own entry. URLs that contain a user name or password are refused, and so is a request whose headers name a site or page outside the scope. The host is compared by name and looked up again for each request, so the scope does not notice when its DNS record starts to point at another server during a scan.
- **Redirects** are checked the same way. One that leaves the scope is reported but not followed, so give the address the site ends up on, for example `https://` instead of `http://`.
- **Budget.** Every request counts towards `--max-requests`, including each redirect that is followed and each TLS check.
- **Timeout and size.** `--timeout` covers one whole request, however slowly the target answers, and at most 1 MiB of a response is read.

## Sample Output

```
Reaper Security Scan
Target: http://localhost:3000
Scope: ['http://localhost:3000']

============================================================
  PHASE: RECON
============================================================
  ...

============================================================
  SCAN COMPLETE
  Duration: 1538s
  Requests made: 129
  Findings: 3
============================================================

Findings Summary:
  [CRITICAL] SQL Injection in Product Search
  [CRITICAL] SQL Injection Authentication Bypass - Admin Account Compromise
  [MEDIUM] Verbose Error Messages with Stack Traces
```

## Report Format

Reports are saved as markdown with:

- Executive summary with severity counts
- Each finding includes: OWASP category, evidence, curl reproduction steps, remediation advice
- Attack surface summary (only if the scan recorded one)
- Methodology section

If a phase fails, times out, gets no answer from the target, tests nothing, is skipped because the request budget is used up, or is interrupted with Ctrl-C, the report says at the top which part of the scan is missing. The exit code is 0 only when every phase ran, 1 when part of the scan is missing (or the target never answered, in which case no report is written), and 2 for wrong options. A budget that runs out during the exploitation phase does not count as missing, although some payloads may not have been sent: if the report's total of requests equals `--max-requests`, scan again with a higher limit.

## Disclaimer

**Only scan applications you own or have explicit authorization to test.** Unauthorized penetration testing is illegal. This tool is intended for security professionals, CTF participants, and authorized security assessments.

## License

MIT — see [LICENSE](LICENSE).
