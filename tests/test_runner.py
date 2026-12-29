import os
import re
import subprocess
import time
from pathlib import Path

import pytest

from configsentinel import runner
from configsentinel.actions import Action


def use_registry(monkeypatch, *actions):
    monkeypatch.setattr(runner, "REGISTRY", {a.id: a for a in actions})


def forbid_popen(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("a process must not be started")

    monkeypatch.setattr(runner.subprocess, "Popen", boom)


class FakePopen:
    last = None
    rc = 0
    out = ""
    err = ""

    def __init__(self, argv, **kwargs):
        FakePopen.last = (argv, kwargs)
        self.pid = 99999
        self.returncode = FakePopen.rc

    def communicate(self, timeout=None):
        return FakePopen.out, FakePopen.err


@pytest.fixture
def fake_popen(monkeypatch):
    FakePopen.last, FakePopen.rc, FakePopen.out, FakePopen.err = None, 0, "", ""
    monkeypatch.setattr(runner.subprocess, "Popen", FakePopen)
    return FakePopen


def alive(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return False  # the process vanished, possibly in the middle of the read
    return stat.rsplit(")", 1)[1].split()[0] not in ("Z", "X")  # zombies are dead


# ---- refusals: nothing may start -----------------------------------------

@pytest.mark.parametrize(
    "attempt",
    ["cat /etc/shadow", "sudo nginx -t", "nginx -t", "verify.nginx_syntax; id", "", "  ", None, 5, ["x"]],
)
def test_unknown_or_malformed_action_ids_are_refused(monkeypatch, attempt):
    forbid_popen(monkeypatch)
    result = runner.run_action(attempt)
    assert not result.ok
    assert "unknown action" in result.error


@pytest.mark.parametrize("unit", ["-x", "nginx; id", "a b", "", "../x", "$(id)"])
def test_bad_parameters_are_refused(monkeypatch, unit):
    forbid_popen(monkeypatch)
    result = runner.run_action("service.state", unit=unit)
    assert not result.ok and result.error


def test_missing_and_extra_parameters_are_refused(monkeypatch):
    forbid_popen(monkeypatch)
    assert not runner.run_action("service.state").ok
    assert not runner.run_action("service.state", unit="nginx", extra="x").ok
    assert not runner.run_action("verify.nginx_syntax", unit="nginx").ok


def test_missing_binary_is_reported(monkeypatch):
    use_registry(monkeypatch, Action(id="x", binary="definitely-not-a-real-binary"))
    forbid_popen(monkeypatch)
    result = runner.run_action("x")
    assert not result.ok and "not found" in result.error


def test_binary_names_with_a_slash_are_never_resolved():
    assert runner.resolve_binary("/bin/sh") is None
    assert runner.resolve_binary("../bin/sh") is None
    assert runner.resolve_binary("") is None


# ---- how the process is started ------------------------------------------

def test_popen_options_are_locked_down(monkeypatch, fake_popen):
    use_registry(monkeypatch, Action(id="x", binary="echo", args=("hi",)))
    runner.run_action("x")
    argv, kw = fake_popen.last
    assert os.path.isabs(argv[0])
    assert kw.get("shell") in (None, False)
    assert kw["start_new_session"] is True
    assert kw["stdin"] == subprocess.DEVNULL
    assert kw["cwd"] == "/"
    assert set(kw["env"]) == {"PATH", "LANG", "LC_ALL"}


def test_sudo_is_added_with_dash_n_when_not_root(monkeypatch, fake_popen):
    use_registry(monkeypatch, Action(id="x", binary="echo", args=("hi",), use_sudo=True))
    monkeypatch.setattr(runner.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(runner, "resolve_binary", lambda name: f"/usr/bin/{name}")
    runner.run_action("x")
    argv, _ = fake_popen.last
    assert argv == ("/usr/bin/sudo", "-n", "/usr/bin/echo", "hi")


def test_no_sudo_when_already_root(monkeypatch, fake_popen):
    use_registry(monkeypatch, Action(id="x", binary="echo", args=("hi",), use_sudo=True))
    monkeypatch.setattr(runner.os, "geteuid", lambda: 0)
    monkeypatch.setattr(runner, "resolve_binary", lambda name: f"/usr/bin/{name}")
    runner.run_action("x")
    assert fake_popen.last[0] == ("/usr/bin/echo", "hi")


def test_unprivileged_actions_never_use_sudo(monkeypatch, fake_popen):
    use_registry(monkeypatch, Action(id="x", binary="echo", args=("hi",)))
    monkeypatch.setattr(runner.os, "geteuid", lambda: 1000)
    runner.run_action("x")
    assert "sudo" not in os.path.basename(fake_popen.last[0][0])


def test_sudo_password_failure_gets_a_clear_hint(monkeypatch, fake_popen):
    use_registry(monkeypatch, Action(id="x", binary="echo", use_sudo=True))
    monkeypatch.setattr(runner.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(runner, "resolve_binary", lambda name: f"/usr/bin/{name}")
    fake_popen.rc, fake_popen.err = 1, "sudo: a password is required"
    result = runner.run_action("x")
    assert not result.ok
    assert "sudo -v" in result.error


def test_missing_sudo_is_reported_and_nothing_runs(monkeypatch):
    use_registry(monkeypatch, Action(id="x", binary="echo", use_sudo=True))
    monkeypatch.setattr(runner.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(runner, "resolve_binary", lambda name: None if name == "sudo" else f"/usr/bin/{name}")
    forbid_popen(monkeypatch)
    result = runner.run_action("x")
    assert not result.ok and "sudo was not found" in result.error


# ---- real processes -------------------------------------------------------

def test_real_command_runs_and_captures_output(monkeypatch):
    use_registry(monkeypatch, Action(id="x", binary="echo", args=("hello",)))
    result = runner.run_action("x")
    assert result.ok and result.stdout.strip() == "hello"
    assert os.path.isabs(result.argv[0])


def test_nonzero_exit_is_not_ok(monkeypatch):
    use_registry(monkeypatch, Action(id="x", binary="false"))
    result = runner.run_action("x")
    assert not result.ok and result.returncode == 1 and result.error is None


def test_environment_is_minimal(monkeypatch):
    use_registry(monkeypatch, Action(id="x", binary="env"))
    monkeypatch.setenv("SECRET_TOKEN", "hunter2")
    result = runner.run_action("x")
    keys = {line.split("=", 1)[0] for line in result.stdout.splitlines() if "=" in line}
    assert "SECRET_TOKEN" not in keys
    assert keys <= {"PATH", "LANG", "LC_ALL"}


def test_output_is_truncated(monkeypatch):
    use_registry(monkeypatch, Action(id="x", binary="seq", args=("1", "100000"), max_output=100))
    result = runner.run_action("x")
    assert len(result.stdout) < 250 and "truncated" in result.stdout


def test_timeout_kills_the_command(monkeypatch):
    use_registry(monkeypatch, Action(id="x", binary="sleep", args=("30",), timeout=0.3))
    start = time.monotonic()
    result = runner.run_action("x")
    assert result.timed_out and not result.ok
    assert time.monotonic() - start < 5


def test_timeout_kills_child_processes_too(monkeypatch):
    script = "sleep 30 & echo $!; wait"
    use_registry(monkeypatch, Action(id="x", binary="sh", args=("-c", script), timeout=0.5))
    result = runner.run_action("x")
    assert result.timed_out
    child = int(result.stdout.split()[0])
    for _ in range(20):
        if not alive(child):
            break
        time.sleep(0.1)
    assert not alive(child), "the child process survived the timeout"


# ---- sudoers helper and source policy ------------------------------------

def test_sudoers_commands_are_exact_absolute_lines(monkeypatch):
    monkeypatch.setattr(runner, "resolve_binary", lambda name: f"/usr/sbin/{name}")
    lines = runner.sudoers_commands()
    assert "/usr/sbin/nginx -t" in lines
    assert "/usr/sbin/ss -H -tulpn" in lines
    assert all(line.startswith("/") for line in lines)
    assert not any("{" in line for line in lines)  # parameterised actions are excluded


def test_no_shell_true_or_os_system_anywhere_in_the_package():
    package = Path(runner.__file__).parent
    for path in package.rglob("*.py"):
        text = path.read_text()
        assert not re.search(r"shell\s*=\s*True", text), path
        assert "os.system" not in text, path
        assert "os.popen" not in text, path


def test_alive_treats_a_process_vanishing_mid_read_as_dead(monkeypatch):
    # Regression test: reading /proc/<pid>/stat can raise ProcessLookupError, not only
    # FileNotFoundError, if the process exits at exactly the wrong moment.
    def vanish(self, *args, **kwargs):
        raise ProcessLookupError(3, "No such process")

    monkeypatch.setattr(Path, "read_text", vanish)
    assert alive(12345) is False
