"""Tests for the phase driver. A stand-in replaces the AI CLI; nothing is sent anywhere."""

import importlib.util
import json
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

from reaper import agent  # noqa: E402
from reaper.config import ScanConfig  # noqa: E402
from reaper.models import ScanState  # noqa: E402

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
