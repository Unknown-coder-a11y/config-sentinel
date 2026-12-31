"""Read-only discovery of listening sockets and service state.

Every command goes through runner.run_action(); this module never starts a
process itself. Failures are returned as errors (never printed and swallowed),
so a broken scan can't look like a clean one.
"""
from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from .config import DEFAULT_TARGETS, SERVICE_DEFS, ServiceDef
from .runner import Result, run_action
from .sanitize import safe_text

WILDCARD_ADDRS = frozenset({"0.0.0.0", "::", "*"})  # noqa: S104 - addresses to detect, not a bind
_USERS = re.compile(r'users:\(\("([^"]+)",pid=(\d+)')

# Best to worst. "unknown" is anything not listed here.
_STATES = ("active", "activating", "reloading", "deactivating", "failed", "inactive")
_STATE_RANK = {state: i for i, state in enumerate(_STATES)}


@dataclass(frozen=True)
class Socket:
    proto: str
    address: str
    port: int
    process: str | None = None
    pid: int | None = None

    @property
    def exposed(self) -> bool:
        """Bound to a wildcard address, so reachable beyond loopback."""
        return self.address in WILDCARD_ADDRS


@dataclass(frozen=True)
class ServiceState:
    name: str
    status: str  # active / inactive / failed / ... / unknown
    config_path: str | None = None
    unit: str | None = None


@dataclass(frozen=True)
class HostSnapshot:
    sockets: tuple[Socket, ...]
    services: Mapping[str, ServiceState]
    systemd_available: bool
    # True when the socket scan could see every owner (it ran as root or through sudo).
    privileged: bool = False


@dataclass
class DiscoveryResult:
    snapshot: HostSnapshot
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


# ---- parsing (pure functions, tested against captured output) -------------

def _parse_line(line: str) -> Socket | None:
    parts = line.split()
    if len(parts) < 5 or parts[0] not in ("tcp", "udp"):
        return None  # header, blank, or a netid we don't track
    host, _, port_text = parts[4].rpartition(":")
    try:
        port = int(port_text)
    except ValueError:
        return None
    address = host.split("%")[0].strip("[]")  # drop "%lo" scope and IPv6 brackets
    if not address:
        return None
    match = _USERS.search(line)
    return Socket(
        proto=parts[0],
        address=address,
        port=port,
        process=match.group(1) if match else None,
        pid=int(match.group(2)) if match else None,
    )


def parse_sockets(text: str) -> list[Socket]:
    """Parse `ss -H -tulpn` output. One bad line never discards the others."""
    unique: dict[Socket, None] = {}
    for line in text.splitlines():
        socket = _parse_line(line)
        if socket is not None:
            unique[socket] = None
    return sorted(
        unique, key=lambda s: (s.port, s.proto, s.address, s.process or "", s.pid or 0)
    )


def classify_systemctl(returncode: int | None, stdout: str, stderr: str) -> str:
    """Turn `systemctl is-active` output into a state, never guessing 'inactive'.

    Without systemd (e.g. WSL2) stdout is empty and the message is on stderr,
    which must read as 'unknown', not 'inactive'.
    """
    state = stdout.strip().lower()
    return state if state in _STATE_RANK else "unknown"


# ---- running commands ------------------------------------------------------

def _describe_failure(result: Result) -> str:
    if result.error:
        return result.error
    if result.timed_out:
        return f"{result.action_id} timed out"
    first_line = result.stderr.strip().splitlines()[0] if result.stderr.strip() else ""
    return safe_text(first_line or f"exit code {result.returncode}", 200)


def systemd_available() -> bool:
    return os.path.isdir("/run/systemd/system")


def scan_sockets(*, use_sudo: bool = True) -> tuple[list[Socket], str | None]:
    action_id = "discover.sockets" if use_sudo else "discover.sockets.nopriv"
    result = run_action(action_id)
    if not result.ok:
        return [], _describe_failure(result)
    return parse_sockets(result.stdout), None


def probe_service(
    service: ServiceDef, *, use_systemd: bool
) -> tuple[ServiceState, list[str]]:
    """Check every unit name for a service and report the best state found.

    `systemctl is-active` prints 'inactive' for a unit that doesn't exist, so
    for `ssh`/`sshd` we must look at both rather than trust the first answer.
    """
    if not use_systemd:
        return ServiceState(service.name, "unknown", service.config_path), []

    errors: list[str] = []
    best_state, best_unit = "unknown", None
    for unit in service.units:
        result = run_action("service.state", unit=unit)
        if result.error or result.timed_out:
            errors.append(f"service.state {unit}: {_describe_failure(result)}")
            continue
        state = classify_systemctl(result.returncode, result.stdout, result.stderr)
        if _STATE_RANK.get(state, len(_STATES)) < _STATE_RANK.get(best_state, len(_STATES)):
            best_state, best_unit = state, unit
    return ServiceState(service.name, best_state, service.config_path, best_unit), errors


def discover(
    targets: Iterable[str] | None = None, *, use_sudo: bool = True
) -> DiscoveryResult:
    errors: list[str] = []
    warnings: list[str] = []
    names = list(targets) if targets else list(DEFAULT_TARGETS)

    privileged = os.geteuid() == 0  # root sees every socket owner without sudo
    sockets, socket_error = scan_sockets(use_sudo=use_sudo)
    if socket_error is None and use_sudo:
        privileged = True
    if socket_error and use_sudo:
        warnings.append(f"{socket_error}; retried without sudo, socket owners will be missing")
        sockets, socket_error = scan_sockets(use_sudo=False)
    if socket_error:
        errors.append(f"socket scan failed: {socket_error}")

    has_systemd = systemd_available()
    if not has_systemd:
        warnings.append(
            "/run/systemd/system is missing, so service state cannot be read "
            "(normal on WSL2 without systemd). Status is reported as 'unknown', never 'inactive'."
        )

    services: dict[str, ServiceState] = {}
    for name in names:
        definition = SERVICE_DEFS.get(name)
        if definition is None:
            errors.append(f"unknown target service {name!r}; known: {sorted(SERVICE_DEFS)}")
            continue
        state, service_errors = probe_service(definition, use_systemd=has_systemd)
        services[name] = state
        errors.extend(service_errors)

    snapshot = HostSnapshot(tuple(sockets), services, has_systemd, privileged)
    return DiscoveryResult(snapshot=snapshot, errors=errors, warnings=warnings)