"""Markdown report generator."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from collections import Counter
from urllib.parse import urlparse

from .models import ScanState, Severity


# Finding text quotes whatever the target sent back, so none of it may act as
# Markdown or HTML in the report.

def _visible(text: str) -> str:
    """Show control characters and lone surrogates as escapes instead of emitting them."""
    return re.sub(r"[^\n\r\t -~\xa0-\ud7ff\ue000-\U0010ffff]",
                  lambda m: m.group().encode("unicode_escape").decode("ascii"), text)


def _escape(text: str) -> str:
    """Escape Markdown and HTML syntax, leaving underscores inside words alone."""
    return re.sub(r"[\\`*\[\]<&~|]|(?<![^\W_])_|_(?![^\W_])", r"\\\g<0>", _visible(text))


def _inline(text: str) -> str:
    """Escape text that has to stay on one line."""
    return " ".join(_escape(text).split())


def _code(text: str) -> str:
    """Wrap text in a code span that backticks in it cannot close."""
    text = " ".join(_visible(text).split())
    ticks = "`" * (max(map(len, re.findall("`+", text)), default=0) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{ticks}{pad}{text}{pad}{ticks}"


def _fence(text: str) -> list[str]:
    """Wrap text in a code block that backticks in it cannot close."""
    text = _visible(text)
    ticks = "`" * max(3, max(map(len, re.findall("`+", text)), default=0) + 1)
    return [ticks, text, ticks]


def _prose(text: str) -> str:
    """Escape multi-line text, keeping its line breaks, lists and code."""
    text = "\n".join(text.splitlines())
    out = []
    for i, block in enumerate(re.split(r"(?ms)^ *```[\w+-]*\n(.*?)\n? *```$", text)):
        if i % 2:
            out.extend(["", *_fence(block)])
            continue
        for line in block.strip("\n").split("\n"):
            parts = re.split(r"((?<!`)`[^`]+`(?!`))", line)
            line = "".join(_code(p[1:-1]) if j % 2 else _escape(p) for j, p in enumerate(parts))
            # A leading #, = or - run would start a heading or rule
            out.append(re.sub(r"^(\s*)(?=#|=|-+\s*$)", r"\1\\", line))
    return "\n".join(out)


def generate_report(state: ScanState, duration_seconds: float, output_dir: str) -> str:
    """Generate a markdown security assessment report."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    severity_counts = Counter(f.severity.value for f in state.findings)

    # Sort findings by severity
    severity_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    sorted_findings = sorted(state.findings, key=lambda f: severity_order.index(f.severity))

    lines = [
        "# Reaper Security Assessment Report",
        "",
        f"**Target:** {state.target}",
        f"**Date:** {now}",
        f"**Total Requests:** {state.request_count}",
        f"**Duration:** {duration_seconds / 60:.1f} minutes",
        "",
        "---",
        "",
        "## Executive Summary",
        "",
    ]

    if state.problems:
        lines.append("**This scan is incomplete.** Untested areas are not covered by the results below:")
        lines.append("")
        lines.extend(f"- {problem}" for problem in state.problems)
        lines.append("")

    if not state.findings:
        lines.append("No exploitable vulnerabilities were confirmed during this assessment.")
        lines.append("This does not guarantee the application is secure — only that automated")
        lines.append("black-box testing did not find provable issues within the request budget.")
    else:
        summary_parts = []
        for sev in severity_order:
            count = severity_counts.get(sev.value, 0)
            if count:
                summary_parts.append(f"**{count} {sev.value}**")
        lines.append(f"Found {', '.join(summary_parts)} vulnerabilities.")
        lines.append("")

        # Severity breakdown table
        lines.append("| Severity | Count |")
        lines.append("|----------|-------|")
        for sev in severity_order:
            count = severity_counts.get(sev.value, 0)
            if count:
                lines.append(f"| {sev.value} | {count} |")

    lines.extend(["", "---", "", "## Findings", ""])

    for i, finding in enumerate(sorted_findings, 1):
        lines.extend([
            f"### {i}. [{finding.severity.value}] {_inline(finding.title)}",
            "",
            f"**OWASP Category:** {_inline(finding.owasp_category)}",
            f"**URL:** {_code(finding.url)}",
            "",
            "**Evidence:**",
            "",
            *_fence(finding.evidence),
            "",
            "**Reproduction:**",
            "",
            *_fence(finding.reproduction_steps),
            "",
            f"**Remediation:** {_prose(finding.remediation)}",
            "",
            "---",
            "",
        ])

    # Discovered attack surface
    lines.extend(["## Attack Surface Summary", ""])
    if state.endpoints or state.forms or state.technologies:
        lines.extend([
            f"- **Endpoints discovered:** {len(state.endpoints)}",
            f"- **Forms discovered:** {len(state.forms)}",
            f"- **Technologies identified:** {', '.join(state.technologies) if state.technologies else 'None detected'}",
        ])
    else:
        lines.append("Not recorded for this scan.")
    lines.append("")

    if state.endpoints:
        lines.extend(["### Endpoints", "", "| Method | URL | Status |", "|--------|-----|--------|"])
        for ep in state.endpoints[:50]:
            lines.append(f"| {ep.method} | `{ep.url}` | {ep.status_code} |")
        if len(state.endpoints) > 50:
            lines.append(f"| ... | *{len(state.endpoints) - 50} more* | |")
        lines.append("")

    lines.extend([
        "---",
        "",
        "## Methodology",
        "",
        "This assessment was performed using Reaper, an AI-driven black-box penetration testing tool.",
        "The tool operates autonomously through four phases:",
        "",
        "1. **Reconnaissance** — Crawling and mapping the application's attack surface",
        "2. **Analysis** — Identifying potential vulnerabilities across OWASP Top 10 categories",
        "3. **Exploitation** — Executing real attacks to prove vulnerabilities are exploitable",
        "4. **Reporting** — Compiling findings with evidence and reproduction steps",
        "",
        "Only vulnerabilities confirmed through successful exploitation are included in this report.",
        "",
        "---",
        "",
        "*Generated by Reaper v1.0*",
    ])

    report_text = "\n".join(lines)

    # Write to file
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    target = state.target if "//" in state.target else f"//{state.target}"
    hostname = re.sub(r"[^\w.-]", "_", urlparse(target).hostname or "target")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"reaper_report_{hostname}_{timestamp}.md"

    report_file = output_path / filename
    report_file.write_text(report_text, encoding="utf-8")

    return str(report_file)
