"""CLI tests. A stand-in `claude` that fails is put on PATH, so nothing is ever scanned."""

import os
import select
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
TARGET = "http://127.0.0.1:9"


@pytest.fixture
def reaper(tmp_path):
    """Run `python -m reaper`, whatever the checkout directory is called."""
    packages = tmp_path / "packages"
    packages.mkdir()
    (packages / "reaper").symlink_to(REPO, target_is_directory=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "claude"
    fake.write_text("#!/bin/sh\necho 'not logged in' >&2\nexit 1\n")
    fake.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
           "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(tmp_path)}

    def run(*args, stdin="n\n"):
        return subprocess.run([sys.executable, "-m", "reaper", *args], cwd=packages, env=env,
                              input=stdin, capture_output=True, text=True, timeout=60)

    run.packages, run.env = packages, env
    return run


@pytest.mark.parametrize("target", ["example.com", "localhost:3000", "ftp://example.com", "http://", "http://host:port"])
def test_target_must_be_an_http_url(reaper, target):
    result = reaper(target)
    assert result.returncode == 2
    assert "http:// or https:// URL" in result.stderr


def test_target_with_credentials_is_refused_without_repeating_them(reaper):
    result = reaper("https://alice:hunter2@example.com/")
    assert result.returncode == 2
    assert "user name or password" in result.stderr
    assert "hunter2" not in result.stderr + result.stdout


def test_valid_target_reaches_the_prompt(reaper):
    result = reaper(TARGET)
    assert result.returncode == 0
    assert f"Scope: ['{TARGET}']" in result.stdout
    assert "Scan cancelled." in result.stdout


@pytest.mark.parametrize("scope", [[], [""], ["http"], ["http://"], [f"{TARGET}/items,1"]])
def test_unusable_scope_is_rejected(reaper, scope):
    result = reaper(TARGET, "--scope", *scope)
    assert result.returncode == 2
    assert "--scope" in result.stderr


@pytest.mark.parametrize("options", [
    ["--scope", f"{TARGET}/a", f"{TARGET}/b"],
    ["--scope", f"{TARGET}/a", "--scope", f"{TARGET}/b"],
    ["--scope", f"{TARGET}/a,{TARGET}/b"],
])
def test_every_scope_prefix_is_kept(reaper, options):
    result = reaper(TARGET, *options)
    assert f"Scope: ['{TARGET}/a', '{TARGET}/b']" in result.stdout


@pytest.mark.parametrize("option", ["--max-requests", "--timeout"])
@pytest.mark.parametrize("value", ["0", "-5", "ten"])
def test_limits_must_be_positive_numbers(reaper, option, value):
    result = reaper(TARGET, option, value)
    assert result.returncode == 2
    assert option in result.stderr


def test_closed_stdin_cancels_without_a_traceback(reaper):
    result = reaper(TARGET, stdin="")
    assert result.returncode == 1
    assert "Scan cancelled." in result.stdout
    assert "Traceback" not in result.stderr


def test_unusable_output_directory_stops_before_the_scan(reaper, tmp_path):
    not_a_dir = tmp_path / "file"
    not_a_dir.touch()
    result = reaper(TARGET, "--output", str(not_a_dir), stdin="y\n")
    assert result.returncode == 1
    assert "Cannot create output directory" in result.stdout
    assert "PHASE" not in result.stdout


def test_scan_that_never_tested_the_target_fails(reaper, tmp_path):
    output = tmp_path / "reports"
    result = reaper(TARGET, "--output", str(output), stdin="y\n")
    assert result.returncode == 1
    assert "the target was not tested" in result.stdout
    assert list(output.iterdir()) == []


@pytest.mark.parametrize("answer, code, last_line", [
    ('{"result": "done"}', 0, "Scan complete!"),
    ('{"result": "", "is_error": true}', 1, "Scan incomplete"),
])
def test_exit_code_says_whether_every_phase_ran(reaper, tmp_path, answer, code, last_line):
    # Stand in for the MCP server, which counts its requests in state.json
    (tmp_path / "bin" / "claude").write_text(
        "#!/bin/sh\n"
        'while [ $# -gt 0 ]; do [ "$1" = --mcp-config ] && dir=$(dirname "$2"); shift; done\n'
        """echo >> "$dir/phases"; echo '{"request_count": '$(wc -l < "$dir/phases")', "target_answered": true}' > "$dir/state.json"\n"""
        f"echo '{answer}'\n"
    )
    output = tmp_path / "reports"
    result = reaper(TARGET, "--output", str(output), stdin="y\n")
    assert result.returncode == code, result.stderr
    assert last_line in result.stdout
    (report,) = output.glob("*.md")
    assert ("This scan is incomplete" in report.read_text(encoding="utf-8")) is (code == 1)


def test_target_that_never_answers_is_not_reported_as_clean(reaper, tmp_path):
    (tmp_path / "bin" / "claude").write_text(
        "#!/bin/sh\n"
        'while [ $# -gt 0 ]; do [ "$1" = --mcp-config ] && dir=$(dirname "$2"); shift; done\n'
        """echo '{"request_count": 3, "target_answered": false}' > "$dir/state.json"\n"""
        """echo '{"result": "done"}'\n"""
    )
    output = tmp_path / "reports"
    result = reaper(TARGET, "--output", str(output), stdin="y\n")
    assert result.returncode == 1, result.stderr
    assert "SCAN INCOMPLETE" in result.stdout
    assert "answered none of the requests, so the target was not tested" in result.stdout
    assert list(output.iterdir()) == []


def alive(pid):
    ps = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True)
    return ps.stdout.strip() != "" and not ps.stdout.startswith("Z")


def wait_until(condition, seconds=20):
    deadline = time.time() + seconds
    while not condition() and time.time() < deadline:
        time.sleep(0.05)
    return condition()


@pytest.mark.skipif(os.name == "nt", reason="needs a pseudo-terminal")
@pytest.mark.parametrize("how", ["close the terminal", signal.SIGTERM, signal.SIGKILL])
def test_nothing_goes_on_scanning_when_reaper_is_gone(reaper, tmp_path, how):
    import pty

    # A stand-in CLI whose server, like one in the middle of a batch, is slow to stop
    pids = tmp_path / "pids"
    cli = tmp_path / "bin" / "claude"
    cli.write_text(f"#!/bin/sh\n(trap '' TERM HUP; exec sleep 60) &\necho $$ $! > '{pids}.tmp'\n"
                   f"mv '{pids}.tmp' '{pids}'\nwait\n")
    terminal, tty = pty.openpty()
    # A session leader with this terminal, as if started in a terminal window
    code = ("import fcntl, runpy, sys, termios; fcntl.ioctl(0, termios.TIOCSCTTY, 0); "
            "sys.argv[:] = ['reaper', sys.argv[1], '--output', sys.argv[2]]; "
            "runpy.run_module('reaper', run_name='__main__')")
    proc = subprocess.Popen([sys.executable, "-c", code, TARGET, str(tmp_path / "reports")], cwd=reaper.packages,
                            env=reaper.env, stdin=tty, stdout=tty, stderr=tty, start_new_session=True)
    os.close(tty)
    started = []
    try:
        os.write(terminal, b"y\n")

        def cli_started():
            while select.select([terminal], [], [], 0)[0]:
                os.read(terminal, 4096)
            return pids.exists()

        assert wait_until(cli_started)
        started = [int(pid) for pid in pids.read_text().split()]
        assert all(map(alive, started))
        if how == "close the terminal":
            os.close(terminal)
            terminal = None
        else:
            proc.send_signal(how)
        proc.wait(timeout=20)
        assert wait_until(lambda: not any(map(alive, started)))
    finally:
        if terminal is not None:
            os.close(terminal)
        proc.kill()
        proc.wait()
        for pid in filter(alive, started):
            os.kill(pid, signal.SIGKILL)
