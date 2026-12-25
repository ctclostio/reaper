"""The report must hold up against whatever text a target sent back."""

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

# The repository root is the "reaper" package itself, whatever its folder is called.
if "reaper" not in sys.modules:
    spec = importlib.util.spec_from_file_location(
        "reaper", ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    sys.modules["reaper"] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sys.modules["reaper"])

from reaper.models import Endpoint, Finding, ScanState, Severity  # noqa: E402
from reaper.reporter import generate_report  # noqa: E402


def finding(**changes):
    return Finding(**{"title": "Verbose errors", "severity": Severity.LOW, "owasp_category": "A05", "url": "http://t.test/",
                      "evidence": "e", "reproduction_steps": "r", "remediation": "m", **changes})


def report(tmp_path, *findings, target="http://t.test", **state):
    path = Path(generate_report(ScanState(target, findings=list(findings), request_count=1, **state), 60, str(tmp_path)))
    return path.name, path.read_text(encoding="utf-8")


def outside_code_blocks(text):
    """The report's lines that are not inside a fenced code block, read the way CommonMark does."""
    lines, fence = [], None
    for line in text.split("\n"):
        ticks = line.strip() if set(line.strip()) == {"`"} and len(line.strip()) >= 3 else ""
        if fence is None and ticks:
            fence = ticks
        elif fence is not None and len(ticks) >= len(fence):
            fence = None
        elif fence is None:
            lines.append(line)
    assert fence is None, "a code block is left open"
    return lines


@pytest.mark.parametrize("field", ["evidence", "reproduction_steps"])
def test_backticks_do_not_close_the_code_block(tmp_path, field):
    hostile = "```\n### 9. [CRITICAL] Forged\n````\n![x](http://other.test/x.png)"
    _, text = report(tmp_path, finding(**{field: hostile}), finding(title="Second"))
    assert hostile in text
    headings = [line for line in outside_code_blocks(text) if line.startswith("### ")]
    assert headings == ["### 1. [LOW] Verbose errors", "### 2. [LOW] Second"]


@pytest.mark.parametrize("field", ["title", "owasp_category", "remediation"])
def test_markup_is_shown_not_rendered(tmp_path, field):
    _, text = report(tmp_path, finding(**{field: "Encode <b> and ![x](http://other.test/x.png)"}))
    assert r"Encode \<b> and !\[x\](http://other.test/x.png)" in text


def test_text_stays_in_its_field(tmp_path):
    _, text = report(tmp_path, finding(title="One\n# Two", url="http://t.test/`\n# Three", remediation="Do:\n# Four\n---"))
    assert not [line for line in outside_code_blocks(text) if line in ("# Two", "# Three", "# Four")]
    assert "\\# Four\n\\---" in text


def test_remediation_keeps_its_code(tmp_path):
    _, text = report(tmp_path, finding(remediation="Use `<%= h(x) %>`:\n```python\nprint('*')\n```\nThen test_it."))
    assert "Use `<%= h(x) %>`:" in text
    assert "```\nprint('*')\n```" in text
    assert "Then test_it." in text


def test_characters_that_cannot_be_written_are_escaped(tmp_path):
    _, text = report(tmp_path, finding(evidence="a\udc80b\x1b[2J é"))
    assert r"a\udc80b\x1b[2J é" in text


@pytest.mark.parametrize("target, host", [
    ("https://app.test:8443/x", "app.test"),
    ("https://app.test?a=1", "app.test"),
    ("http://[::1]:8080/", "__1"),
])
def test_file_is_named_after_the_host(tmp_path, target, host):
    assert report(tmp_path, target=target)[0].startswith(f"reaper_report_{host}_")


def test_attack_surface_that_was_not_recorded_is_not_reported_as_empty(tmp_path):
    _, text = report(tmp_path)
    assert "Not recorded for this scan." in text and "None detected" not in text
    _, text = report(tmp_path, endpoints=[Endpoint("http://t.test/a")])
    assert "**Endpoints discovered:** 1" in text
