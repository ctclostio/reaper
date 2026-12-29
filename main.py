"""Reaper CLI entry point."""

import argparse
import time
import sys
import os
from urllib.parse import urlparse

# Force UTF-8 output on Windows
if sys.platform == "win32":
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

from .auth import verify_cli_installed
from .config import ScanConfig
from .agent import run_scan
from .reporter import generate_report, visible


BANNER = """
  REAPER
  AI-Powered Black-Box Penetration Testing
"""


def http_url(value: str) -> str:
    """argparse type: an absolute http(s) URL with a host."""
    try:
        parsed = urlparse(value)
        if "@" in parsed.netloc:
            # Such a URL can't be requested, and it would end up in the output, the prompts and the report
            raise argparse.ArgumentTypeError("the URL must not contain a user name or password")
        valid = parsed.scheme in ("http", "https") and parsed.hostname
        parsed.port  # raises ValueError if it isn't a number
    except ValueError:
        valid = False
    if not valid:
        raise argparse.ArgumentTypeError(f"{value!r} is not an http:// or https:// URL")
    return value


def scope_prefixes(value: str) -> list[str]:
    """argparse type: one URL prefix, or several separated by commas."""
    return [http_url(prefix.strip()) for prefix in value.split(",")]


def positive_int(value: str) -> int:
    """argparse type: a whole number of at least 1."""
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError(f"{value} is not at least 1")
    return number


def main():
    parser = argparse.ArgumentParser(
        description="Reaper - AI-powered black-box pentesting tool",
    )
    parser.add_argument("target", type=http_url, help="Target URL to test (e.g. https://example.com)")
    parser.add_argument("--scope", nargs="+", type=scope_prefixes, action="extend", help="Allowed URL prefixes (default: target domain)")
    parser.add_argument("--max-requests", type=positive_int, default=500, help="Maximum HTTP requests (default: 500)")
    parser.add_argument("--timeout", type=positive_int, default=10, help="Request timeout in seconds (default: 10)")
    parser.add_argument("--output", default="./reports", help="Output directory for reports (default: ./reports)")
    parser.add_argument("--model", default="claude-sonnet-4-6", help="AI model to use")

    args = parser.parse_args()

    print(BANNER)

    # Build config
    config = ScanConfig(
        target_url=args.target,
        allowed_scope=[prefix for group in args.scope or [] for prefix in group],
        max_requests=args.max_requests,
        request_timeout=args.timeout,
        output_dir=args.output,
        model=args.model,
    )

    # Verify AI CLI is installed
    print("[*] Verifying AI CLI...")
    try:
        verify_cli_installed()
    except FileNotFoundError as e:
        print(f"[!] {e}")
        sys.exit(1)
    print("[+] AI CLI found")

    # Disclaimer
    print()
    print("[!] IMPORTANT: Only scan applications you own or have authorization to test.")
    print(f"[!] Target: {config.target_url}")
    print(f"[!] Scope: {config.allowed_scope}")
    print()

    try:
        confirm = input("Proceed with scan? [y/N] ").strip().lower()
    except EOFError:
        print("\n[!] No confirmation: stdin is closed. Scan cancelled.")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\nScan cancelled.")
        sys.exit(130)
    if confirm != "y":
        print("Scan cancelled.")
        sys.exit(0)

    # Fail before the scan, not after it, if the report can't be saved
    try:
        os.makedirs(config.output_dir, exist_ok=True)
    except OSError as e:
        print(f"[!] Cannot create output directory: {e}")
        sys.exit(1)
    if not os.access(config.output_dir, os.W_OK | os.X_OK):
        print(f"[!] Output directory is not writable: {config.output_dir}")
        sys.exit(1)

    # Run scan
    start_time = time.time()
    state = run_scan(config)
    duration = time.time() - start_time

    # Without a single answer a report would wrongly read as a clean result
    if not state.target_answered and not state.findings:
        reason = "the target answered none of the requests" if state.request_count else "no requests were made"
        print(f"\n[!] Scan failed: {reason}, so the target was not tested. No report written.")
        print("    Check the errors above, that you are logged in to the AI CLI, that the target is up, and --scope.")
        sys.exit(1)

    # Generate report
    print("\n[*] Generating report...")
    report_path = generate_report(state, duration, config.output_dir)
    print(f"[+] Report saved to: {report_path}")

    # Summary
    if state.problems:
        print("\n[!] Scan incomplete: the report covers only part of the target. See the reasons above.")
    else:
        print("\n[+] Scan complete!")
    print(f"    Findings: {len(state.findings)}")
    print(f"    Requests: {state.request_count}")
    print(f"    Duration: {duration:.0f}s")

    if state.findings:
        print("\n    Findings Summary:")
        for f in state.findings:
            print(f"    [{f.severity.value}] {visible(' '.join(f.title.split()))}")

    if state.problems:
        sys.exit(1)


if __name__ == "__main__":
    main()
