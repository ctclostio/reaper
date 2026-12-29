"""Core agent — drives the AI CLI with Reaper MCP server for each phase."""

from __future__ import annotations

import json
import signal
import subprocess
import sys
import time
import tempfile
import os
from pathlib import Path

from .config import ScanConfig
from .models import ScanState, Finding, Severity
from .reporter import visible
from .prompts import (
    RECON_PROMPT,
    ANALYSIS_PROMPT,
    EXPLOITATION_PROMPT,
    REPORTING_PROMPT,
)


PHASE_TOOLS = {
    "recon": ["http_request", "crawl_page", "check_headers", "check_cookies", "check_tls", "check_cors", "check_methods"],
    "analysis": ["http_request", "crawl_page", "check_headers", "check_cookies", "check_tls", "check_cors", "check_methods", "load_payloads"],
    "exploitation": ["http_request", "crawl_page", "check_headers", "check_cookies", "check_tls", "check_cors", "check_methods", "test_payload", "fuzz_parameter", "load_payloads", "record_finding"],
    "reporting": ["record_finding"],
}


PHASE_TIMEOUT = 600  # seconds


def build_phase_input(phase: str, state: ScanState) -> str:
    summary = json.dumps(state.to_summary(), indent=2)
    if phase == "recon":
        return f"Begin reconnaissance on the target.\n\nTarget: {state.target}\nRequests used so far: {state.request_count}"
    elif phase == "analysis":
        return f"Analyze the recon data and plan the exploitation strategy.\n\nRecon Data:\n{summary}"
    elif phase == "exploitation":
        return f"Execute attacks against identified vulnerabilities.\n\nCurrent State:\n{summary}"
    elif phase == "reporting":
        return f"Review and finalize all findings.\n\nCurrent State:\n{summary}"
    return summary


def parse_cli_output(stdout: str) -> dict:
    """Return the CLI's result object, or raise ValueError if there is none."""
    output = json.loads(stdout)
    if isinstance(output, list):  # the user's settings turn on verbose output
        output = next((m for m in reversed(output) if isinstance(m, dict) and m.get("type") == "result"), None)
    if not isinstance(output, dict):
        raise ValueError("no result in the CLI output")
    return output


def parse_severity(value: str) -> Severity:
    """Read a severity the agent wrote; an unknown one must not cost us the finding."""
    try:
        return Severity(value.strip().upper())
    except ValueError:
        print(f"  [Unknown severity {value!r}, using INFO]")
        return Severity.INFO


# Runs beside the AI CLI and stops it when Reaper itself is gone, however that
# happened: the CLI has a session of its own, so neither a closed terminal nor a
# killed Reaper would end it. Reads the CLI's process group, then waits for
# "done" or for the pipe to close.
_GUARD = """
import os, signal, sys, time
group = sys.stdin.readline().strip()
if group and not sys.stdin.read():
    try:
        os.killpg(int(group), signal.SIGTERM)
        for _ in range(50):
            time.sleep(0.1)
            os.killpg(int(group), 0)
        os.killpg(int(group), signal.SIGKILL)
    except OSError:
        pass  # nothing left to stop
"""


def start_guard() -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-I", "-c", _GUARD],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
        start_new_session=True,
    )


def stop_cli(proc: subprocess.Popen) -> None:
    """Stop the AI CLI and the MCP server it started, which would go on sending requests."""
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
        proc.kill()
    else:
        # The CLI leads its own process group; let it stop its server first
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
        finally:  # also when a second Ctrl-C ends the wait
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:  # nothing left to stop
                pass
    proc.wait()


def run_cli(cmd: list[str], cwd: str, timeout: float) -> subprocess.CompletedProcess:
    """Run the AI CLI. Whether it times out or Reaper is stopped, leave none of its processes behind."""
    guard = start_guard() if os.name != "nt" else None
    try:
        with subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            cwd=cwd,
            start_new_session=os.name != "nt",
        ) as proc:
            try:
                if guard:
                    guard.stdin.write(f"{proc.pid}\n")
                    guard.stdin.flush()
                stdout, stderr = proc.communicate(timeout=timeout)
            except BaseException:
                stop_cli(proc)
                raise
    finally:
        if guard:
            guard.communicate("\ndone")
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)


def run_phase(phase: str, system_prompt: str, config: ScanConfig, state: ScanState, work_dir: str) -> ScanState:
    """Run a phase by invoking the AI CLI with the Reaper MCP server."""
    print(f"\n{'='*60}")
    print(f"  PHASE: {phase.upper()}")
    print(f"{'='*60}")

    # Write MCP config
    mcp_config = {
        "mcpServers": {
            "reaper": {
                "command": sys.executable,
                "args": [str(Path(__file__).parent / "mcp_server.py")],
                "env": {
                    "REAPER_TARGET": config.target_url,
                    "REAPER_SCOPE": ",".join(config.allowed_scope),
                    "REAPER_MAX_REQUESTS": str(config.max_requests),
                    "REAPER_TIMEOUT": str(config.request_timeout),
                    "REAPER_STATE_FILE": str(Path(work_dir) / "state.json"),
                },
            }
        }
    }
    mcp_config_path = Path(work_dir) / "mcp_config.json"
    mcp_config_path.write_text(json.dumps(mcp_config))

    # Save current state for the MCP server to read
    state_path = Path(work_dir) / "state.json"
    state_data = {"request_count": state.request_count, "target_answered": False}  # the server sets the latter
    state_path.write_text(json.dumps(state_data))

    # Build allowed tools list
    phase_tools = PHASE_TOOLS.get(phase, [])
    allowed = [f"mcp__reaper__{t}" for t in phase_tools]

    # Build the prompt
    prompt = build_phase_input(phase, state)
    full_prompt = f"{prompt}"

    # Run AI CLI
    cmd = [
        "claude",
        "-p", full_prompt,
        "--system-prompt", system_prompt,
        "--model", config.model,
        "--mcp-config", str(mcp_config_path),
        # The agent reads text the target controls: give it this phase's tools and
        # nothing else, whatever other MCP servers the user has configured.
        "--strict-mcp-config",
        "--allowed-tools", ",".join(allowed),
        "--permission-mode", "dontAsk",
        "--output-format", "json",
        "--no-session-persistence",
        "--tools", "",
    ]

    requests_before = state.request_count
    problem = ""
    try:
        # Run in the working directory to keep the current folder's CLAUDE.md out of the agent's context
        result = run_cli(cmd, cwd=work_dir, timeout=PHASE_TIMEOUT)

        if result.returncode != 0:
            problem = f"the AI CLI failed with exit code {result.returncode}"
            print(f"  [CLI error] exit code {result.returncode}")
            if result.stderr:
                print(f"  stderr: {visible(result.stderr[:500])}")

        try:
            output = parse_cli_output(result.stdout)
            if output.get("is_error"):
                problem = problem or "the AI CLI reported an error"
            # Print AI response
            response_text = output.get("result") or ""
            for line in response_text[:500].splitlines()[:10]:  # may quote the target
                print(f"  {visible(line)}")
            # Print stats
            cost = output.get("total_cost_usd") or 0
            turns = output.get("num_turns") or 0
            print(f"  [turns: {turns}, cost: ${cost:.4f}]")
        except ValueError:  # not JSON, or JSON without a result
            problem = problem or "the AI CLI gave no result"
            print(f"  {visible(result.stdout[:500])}")

    except subprocess.TimeoutExpired:
        problem = f"timed out after {PHASE_TIMEOUT}s"
        print(f"  [Phase timed out after {PHASE_TIMEOUT}s]")
    except KeyboardInterrupt:
        # Keep what was recorded so far; run_scan starts no further phase
        problem = "interrupted"
        state.interrupted = True
        print("\n  [Interrupted]")
    except Exception as e:
        problem = f"could not run the AI CLI ({type(e).__name__})"
        print(f"  [Error: {e}]")

    # Read back what the MCP server saved. It may have been stopped halfway through a write.
    try:
        saved = json.loads(state_path.read_text())
        state.request_count = saved["request_count"]
        answered = bool(saved.get("target_answered"))
    except (OSError, ValueError, KeyError):
        state.request_count = config.max_requests
        answered = True  # unknown; the lost count is a problem of its own
        state.problems.append(f"{phase} phase: request count lost, so the request budget is treated as used up")

    findings_path = Path(work_dir) / "findings.json"
    findings_data = []
    if findings_path.exists():
        try:
            findings_data = json.loads(findings_path.read_text())
        except ValueError:
            # Move it aside, so that later phases can still record findings
            broken_path = findings_path.replace(findings_path.with_name(f"findings.{phase}.broken.json"))
            state.problems.append(f"{phase} phase: some findings could not be read; see {broken_path}")

    # Only add findings that no earlier phase had. The same title on another URL is another finding.
    existing = {(f.title, f.url) for f in state.findings}
    for f in findings_data:
        if (f["title"], f["url"]) not in existing:
            state.findings.append(Finding(
                title=f["title"],
                severity=parse_severity(f["severity"]),
                owasp_category=f["owasp_category"],
                url=f["url"],
                evidence=f["evidence"],
                reproduction_steps=f["reproduction_steps"],
                remediation=f["remediation"],
            ))

    state.target_answered = state.target_answered or answered
    if not problem and not answered and state.request_count > requests_before:
        problem = "the target answered none of the requests; check that it is up and that it does not redirect out of the scope"
    if not problem and phase in ("recon", "exploitation") and state.request_count == requests_before:
        # Typically the MCP server did not start, so the agent had no tools.
        problem = "the agent sent no requests to the target; check that the MCP server starts"
    if problem:
        state.problems.append(f"{phase} phase: {problem}")

    print(f"  Phase {phase} {'incomplete' if problem else 'complete'}. Requests: {state.request_count}, Findings: {len(state.findings)}")
    return state


def run_scan(config: ScanConfig) -> ScanState:
    """Run the full 4-phase pentest."""
    state = ScanState(target=config.target_url)

    # Create working directory
    work_dir = tempfile.mkdtemp(prefix="reaper_")

    start = time.time()
    print(f"\nReaper Security Scan")
    print(f"Target: {config.target_url}")
    print(f"Scope: {config.allowed_scope}")
    print(f"Max requests: {config.max_requests}")
    print(f"Model: {config.model}")
    print(f"Working dir: {work_dir}")

    phases = [
        ("recon", RECON_PROMPT),
        ("analysis", ANALYSIS_PROMPT),
        ("exploitation", EXPLOITATION_PROMPT),
        ("reporting", REPORTING_PROMPT),
    ]

    for phase_name, prompt in phases:
        # The reporting phase sends no requests, so it needs no budget
        if state.request_count >= config.max_requests and phase_name != "reporting":
            print(f"\n  Skipping {phase_name} - request limit reached")
            state.problems.append(f"{phase_name} phase: skipped, request limit reached")
            continue
        state = run_phase(phase_name, prompt, config, state, work_dir)
        if state.interrupted:
            if phase_name != phases[-1][0]:
                state.problems.append("later phases: not run")
            break

    elapsed = time.time() - start
    print(f"\n{'='*60}")
    print(f"  SCAN {'INCOMPLETE' if state.problems else 'COMPLETE'}")
    print(f"  Duration: {elapsed:.0f}s")
    print(f"  Requests made: {state.request_count}")
    print(f"  Findings: {len(state.findings)}")
    for problem in state.problems:
        print(f"  [!] {problem}")
    print(f"{'='*60}")

    return state
