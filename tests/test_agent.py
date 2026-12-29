"""Tests for the phase driver. A stand-in replaces the AI CLI; nothing is sent anywhere."""

import importlib.util
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

# The repository root is the "reaper" package itself, whatever its folder is called.
if "reaper" not in sys.modules:
    spec = importlib.util.spec_from_file_location(
        "reaper", ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
    sys.modules["reaper"] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sys.modules["reaper"])

from reaper import agent  # noqa: E402
from reaper.config import ScanConfig  # noqa: E402
from reaper.models import ScanState  # noqa: E402
from reaper.reporter import generate_report  # noqa: E402

TARGET = "http://127.0.0.1:1"


@pytest.fixture
def fake_cli(tmp_path, monkeypatch):
    """Put a `claude` on PATH that logs its arguments, then runs the given Python code.

    The code sees `phase_dir` (the scan's working directory) and `out(dict)`.
    """
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "argv.jsonl"

    def install(code):
        cli = bin_dir / "claude"
        cli.write_text(
            f"#!{sys.executable}\n"
            "import json, pathlib, sys, time\n"
            f"open({str(log)!r}, 'a').write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "phase_dir = pathlib.Path(sys.argv[sys.argv.index('--mcp-config') + 1]).parent\n"
            "def out(d): print(json.dumps(d))\n" + code + "\n")
        cli.chmod(0o755)
        monkeypatch.setenv("PATH", str(bin_dir))
        return lambda: [json.loads(line) for line in log.read_text().splitlines()]

    return install


def run_phase(tmp_path, phase="recon", state=None):
    work_dir = tmp_path / "work"
    work_dir.mkdir(exist_ok=True)
    config = ScanConfig(TARGET, max_requests=50)
    return agent.run_phase(phase, "system", config, state or ScanState(TARGET), str(work_dir))


OK = "out({'result': 'done', 'num_turns': 1, 'total_cost_usd': 0})"


def test_agent_only_gets_the_tools_of_its_phase(tmp_path, fake_cli):
    calls = fake_cli(OK)
    run_phase(tmp_path)
    (argv,) = calls()
    assert "--strict-mcp-config" in argv
    assert argv[argv.index("--permission-mode") + 1] == "dontAsk"
    assert argv[argv.index("--tools") + 1] == ""
    allowed = argv[argv.index("--allowed-tools") + 1].split(",")
    assert allowed == [f"mcp__reaper__{t}" for t in agent.PHASE_TOOLS["recon"]]


def test_cli_runs_in_the_working_directory(tmp_path, fake_cli):
    fake_cli("(phase_dir / 'cwd').write_text(str(pathlib.Path.cwd()))\n" + OK)
    run_phase(tmp_path)
    assert (tmp_path / "work" / "cwd").read_text() == str((tmp_path / "work").resolve())


def test_mcp_server_uses_the_running_interpreter(tmp_path, fake_cli):
    fake_cli(OK)
    run_phase(tmp_path)
    server = json.loads((tmp_path / "work" / "mcp_config.json").read_text())["mcpServers"]["reaper"]
    assert server["command"] == sys.executable


COUNT_ONE = "(phase_dir / 'state.json').write_text('{\"request_count\": 1, \"target_answered\": true}')\n"
NO_ANSWER = COUNT_ONE.replace("true", "false")


@pytest.mark.parametrize("code, reason", [
    ("out({'result': 'Invalid API key', 'is_error': True}); sys.exit(1)", "exit code 1"),
    (COUNT_ONE + "out({'result': '', 'is_error': True})", "reported an error"),
    (COUNT_ONE + "print('not json')", "gave no result"),
    (COUNT_ONE, "gave no result"),
    (OK, "sent no requests"),
    (NO_ANSWER + OK, "answered none"),
])
def test_failed_phase_is_not_reported_as_a_clean_scan(tmp_path, fake_cli, code, reason):
    fake_cli(code)
    state = run_phase(tmp_path)
    (problem,) = state.problems
    assert problem.startswith("recon phase: ") and reason in problem
    report = Path(generate_report(state, 1, str(tmp_path / "reports"))).read_text(encoding="utf-8")
    assert "This scan is incomplete" in report and problem in report


def test_control_characters_do_not_reach_the_terminal(tmp_path, fake_cli, capsys):
    fake_cli(COUNT_ONE + "out({'result': 'a\\x1b[2Jb \\udc80'})")
    assert run_phase(tmp_path).problems == []
    assert r"a\x1b[2Jb \udc80" in capsys.readouterr().out


def test_missing_cli_is_a_problem(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    assert "could not run the AI CLI" in run_phase(tmp_path).problems[0]


@pytest.mark.parametrize("output", [
    "out({'result': 'mapped', 'num_turns': 2, 'total_cost_usd': None})",
    "out([{'type': 'system'}, {'type': 'result', 'result': 'mapped', 'num_turns': 2}])",
])
def test_successful_phase_has_no_problem(tmp_path, fake_cli, capsys, output):
    fake_cli(COUNT_ONE + output)
    state = run_phase(tmp_path)
    assert (state.problems, state.request_count) == ([], 1)
    assert "mapped" in capsys.readouterr().out
    report = Path(generate_report(state, 1, str(tmp_path / "reports"))).read_text(encoding="utf-8")
    assert "incomplete" not in report


def test_target_that_stops_answering_is_a_problem(tmp_path, fake_cli):
    fake_cli(COUNT_ONE + OK)
    state = run_phase(tmp_path)
    fake_cli("(phase_dir / 'state.json').write_text("
             "(phase_dir / 'state.json').read_text().replace('1', '2'))\n" + OK)
    state = run_phase(tmp_path, "exploitation", state)
    (problem,) = state.problems
    assert problem.startswith("exploitation phase: the target answered none")
    assert state.target_answered


@pytest.mark.parametrize("phase, tests_the_target", [
    ("recon", True), ("analysis", False), ("exploitation", True), ("reporting", False)])
def test_phase_that_should_test_the_target_but_sent_nothing(tmp_path, fake_cli, phase, tests_the_target):
    fake_cli(OK)
    problems = run_phase(tmp_path, phase, ScanState(TARGET, request_count=5)).problems
    assert ["sent no requests" in p for p in problems] == [True] * tests_the_target


def test_phases_skipped_for_the_budget_are_reported(tmp_path, fake_cli, monkeypatch):
    monkeypatch.setattr(agent.tempfile, "tempdir", str(tmp_path))
    fake_cli("(phase_dir / 'state.json').write_text('{\"request_count\": 50, \"target_answered\": true}')\n" + OK)
    state = agent.run_scan(ScanConfig(TARGET, max_requests=50))
    assert [p.split()[0] for p in state.problems] == ["analysis", "exploitation"]


def test_a_budget_used_up_by_the_last_testing_phase_is_no_problem(tmp_path, fake_cli, monkeypatch):
    monkeypatch.setattr(agent.tempfile, "tempdir", str(tmp_path))
    calls = fake_cli("state = json.loads((phase_dir / 'state.json').read_text())\n"
                     "state['target_answered'] = True\n"
                     "state['request_count'] = min(state['request_count'] + 20, 50)\n"
                     "(phase_dir / 'state.json').write_text(json.dumps(state))\n" + OK)
    state = agent.run_scan(ScanConfig(TARGET, max_requests=50))
    assert (state.request_count, state.problems, len(calls())) == (50, [], 4)


def finding(**changes):
    return {"title": "Verbose errors", "severity": "LOW", "owasp_category": "A05", "url": TARGET + "/a",
            "evidence": "e", "reproduction_steps": "r", "remediation": "m", **changes}


def record(*findings):
    return COUNT_ONE + f"(phase_dir / 'findings.json').write_text({json.dumps(json.dumps(findings))})\n" + OK


def test_half_written_files_do_not_end_the_scan(tmp_path, fake_cli):
    fake_cli(record(finding()))
    state = run_phase(tmp_path)
    fake_cli("(phase_dir / 'state.json').write_text('')\n"
             "(phase_dir / 'findings.json').write_text('[{\"title\": \"Verb')\n" + OK)
    state = run_phase(tmp_path, "exploitation", state)
    assert [f.title for f in state.findings] == ["Verbose errors"]
    assert state.request_count == 50  # unknown, so nothing more may be sent
    assert len(state.problems) == 2
    assert not (tmp_path / "work" / "findings.json").exists()
    assert "Verb" in (tmp_path / "work" / "findings.exploitation.broken.json").read_text()


def test_odd_severity_keeps_the_finding(tmp_path, fake_cli):
    fake_cli(record(finding(severity="high"), finding(title="Other", severity="moderate")))
    assert [f.severity.value for f in run_phase(tmp_path).findings] == ["HIGH", "INFO"]


def test_findings_are_told_apart_by_title_and_url(tmp_path, fake_cli):
    first, other_url = finding(), finding(url=TARGET + "/b")
    fake_cli(record(first))
    state = run_phase(tmp_path)
    fake_cli(record(first, other_url))
    for _ in range(2):  # the file keeps the findings of earlier phases
        state = run_phase(tmp_path, "exploitation", state)
    assert [f.url for f in state.findings] == [TARGET + "/a", TARGET + "/b"]


@pytest.mark.skipif(os.name == "nt", reason="needs POSIX process groups")
@pytest.mark.parametrize("interrupt", [False, True])
def test_stopped_phase_leaves_no_server_behind(tmp_path, fake_cli, monkeypatch, interrupt):
    # The stand-in server ignores SIGTERM and, like one in the middle of a batch, never reads stdin
    fake_cli("import subprocess\n"
             "server = subprocess.Popen([sys.executable, '-c', 'import signal, time;"
             " signal.signal(signal.SIGTERM, signal.SIG_IGN); print(1, flush=True); time.sleep(60)'],"
             " stdout=subprocess.PIPE)\n"
             "server.stdout.readline()\n"
             "(phase_dir / 'pid').write_text(str(server.pid))\n"
             "time.sleep(60)")
    monkeypatch.setattr(agent, "PHASE_TIMEOUT", 1.5)
    if interrupt:
        signal.signal(signal.SIGALRM, signal.default_int_handler)
        signal.setitimer(signal.ITIMER_REAL, 1)
        assert run_phase(tmp_path).problems == ["recon phase: interrupted"]
    else:
        assert "timed out" in run_phase(tmp_path).problems[0]
    pid = (tmp_path / "work" / "pid").read_text()
    deadline = time.time() + 5
    while running(pid) and time.time() < deadline:
        time.sleep(0.05)
    assert not running(pid)


@pytest.mark.skipif(os.name == "nt", reason="needs setitimer")
def test_second_ctrl_c_does_not_leave_the_cli_running(tmp_path, fake_cli):
    fake_cli("import os, signal\n"
             "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
             "(phase_dir / 'pid').write_text(str(os.getpid()))\n"
             "time.sleep(60)")
    presses = []

    def ctrl_c(*_):
        presses.append(1)
        if len(presses) == 2:
            signal.setitimer(signal.ITIMER_REAL, 0)
        raise KeyboardInterrupt

    signal.signal(signal.SIGALRM, ctrl_c)
    signal.setitimer(signal.ITIMER_REAL, 1.5, 0.5)
    start = time.time()
    assert run_phase(tmp_path).problems == ["recon phase: interrupted"]
    assert len(presses) == 2 and time.time() - start < 4
    assert not running((tmp_path / "work" / "pid").read_text())


@pytest.mark.skipif(os.name == "nt", reason="needs setitimer")
def test_ctrl_c_ends_the_scan_but_keeps_its_findings(tmp_path, fake_cli, monkeypatch):
    monkeypatch.setattr(agent.tempfile, "tempdir", str(tmp_path))
    calls = fake_cli(record(finding()) + "\nsys.stdout.flush(); time.sleep(60)")
    signal.signal(signal.SIGALRM, signal.default_int_handler)
    signal.setitimer(signal.ITIMER_REAL, 1.5)
    state = agent.run_scan(ScanConfig(TARGET, max_requests=50))
    assert [f.title for f in state.findings] == ["Verbose errors"]
    assert (len(calls()), state.problems) == (1, ["recon phase: interrupted", "later phases: not run"])


def running(pid):
    ps = subprocess.run(["/bin/ps", "-o", "stat=", "-p", pid], capture_output=True, text=True)
    return ps.stdout.strip() != "" and not ps.stdout.startswith("Z")
