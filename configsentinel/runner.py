"""The single place in ConfigSentinel that starts a process.

Every command goes through run_action(): registry lookup, parameter validation,
absolute binary paths from root-owned directories, `sudo -n` (never prompts),
a minimal environment, a process-group kill on timeout, and an output cap.
"""
from __future__ import annotations

import os
import signal
import subprocess
from dataclasses import dataclass, replace

from .actions import REGISTRY, Action

# Resolved binaries come only from these directories, never from the caller's PATH.
SEARCH_DIRS = (
    "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin",
)
_SAFE_ENV = {"PATH": ":".join(SEARCH_DIRS), "LANG": "C", "LC_ALL": "C"}
_SUDO_HINT = (
    "sudo needs a password. Run `sudo -v` first, or install NOPASSWD rules for the "
    "exact commands (see `configsentinel sudoers`)."
)


@dataclass(frozen=True)
class Result:
    action_id: str
    argv: tuple[str, ...] = ()
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    error: str | None = None  # set when the action was refused or could not run

    @property
    def ok(self) -> bool:
        return self.error is None and not self.timed_out and self.returncode == 0


def resolve_binary(name: str) -> str | None:
    """Find an executable by bare name in SEARCH_DIRS. Names with a slash are refused."""
    if not name or "/" in name:
        return None
    for directory in SEARCH_DIRS:
        path = os.path.join(directory, name)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def _build_argv(action: Action, values: dict[str, str]) -> tuple[str, ...]:
    rendered = action.render(values)
    binary = resolve_binary(action.binary)
    if binary is None:
        raise ValueError(f"{action.binary!r} was not found in {', '.join(SEARCH_DIRS)}")
    argv = [binary, *rendered]
    if action.use_sudo and os.geteuid() != 0:
        sudo = resolve_binary("sudo")
        if sudo is None:
            raise ValueError("sudo was not found")
        argv = [sudo, "-n", *argv]  # -n: fail immediately instead of prompting
    return tuple(argv)


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return f"{text[:limit]}\n[... truncated {len(text) - limit} characters]"


def _kill_group(proc: subprocess.Popen[str]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            proc.kill()
        except OSError:
            pass


def run_action(action_id: str, **params: str) -> Result:
    """Run one registered action. Never raises; failures are reported in the Result.

    Note: output is truncated after the process finishes, which bounds what is
    stored and printed. It is not a memory limit, so registry actions must be
    commands whose output is naturally small.
    """
    action = REGISTRY.get(action_id) if isinstance(action_id, str) else None
    if action is None:
        return Result(str(action_id), error=f"unknown action {action_id!r}: not in the registry")

    try:
        argv = _build_argv(action, params)
    except ValueError as exc:
        return Result(action.id, error=str(exc))

    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            start_new_session=True,  # own process group, so a timeout can kill the whole tree
            cwd="/",
            env=dict(_SAFE_ENV),
        )
    except OSError as exc:
        return Result(action.id, argv=argv, error=f"could not start {argv[0]}: {exc}")

    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=action.timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_group(proc)
        try:
            stdout, stderr = proc.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            stdout, stderr = "", ""

    result = Result(
        action.id,
        argv=argv,
        returncode=proc.returncode,
        stdout=_truncate(stdout or "", action.max_output),
        stderr=_truncate(stderr or "", action.max_output),
        timed_out=timed_out,
    )
    if action.use_sudo and result.returncode not in (0, None) and "password is required" in result.stderr:
        result = replace(result, error=_SUDO_HINT)
    return result


def sudoers_commands() -> list[str]:
    """Exact command lines for NOPASSWD rules: only sudo actions with no parameters."""
    lines = set()
    for action in REGISTRY.values():
        if not action.use_sudo or action.params:
            continue
        binary = resolve_binary(action.binary)
        if binary:
            lines.add(" ".join([binary, *action.args]))
    return sorted(lines)