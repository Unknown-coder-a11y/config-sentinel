import re
from pathlib import Path

import pytest
from helpers import fixture_text

from configsentinel import discovery
from configsentinel.config import SERVICE_DEFS
from configsentinel.discovery import (
    Socket,
    classify_systemctl,
    discover,
    parse_sockets,
    probe_service,
    scan_sockets,
)
from configsentinel.runner import Result

# ---- parse_sockets ---------------------------------------------------------

def test_fixture_parses_to_the_expected_unique_sockets():
    sockets = parse_sockets(fixture_text("ss_listen.txt"))
    assert len(sockets) == 8  # the duplicated dnsmasq line collapses to one


def test_tcp_and_udp_on_the_same_port_are_both_kept():
    sockets = parse_sockets(fixture_text("ss_listen.txt"))
    assert {s.proto for s in sockets if s.port == 53} == {"udp"}
    both = parse_sockets(
        'tcp LISTEN 0 1 0.0.0.0:53 0.0.0.0:* users:(("a",pid=1,fd=1))\n'
        'udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:(("a",pid=1,fd=2))\n'
    )
    assert {s.proto for s in both} == {"tcp", "udp"}


def test_ipv6_wildcard_and_scope_ids_are_normalised():
    sockets = parse_sockets(fixture_text("ss_listen.txt"))
    assert any(s.address == "::" and s.port == 80 for s in sockets)
    assert any(s.address == "*" and s.port == 8080 for s in sockets)
    assert any(s.address == "127.0.0.53" for s in sockets)  # "%lo" removed
    assert not any("%" in s.address or "[" in s.address for s in sockets)


def test_socket_without_an_owner_has_no_process():
    postgres = next(s for s in parse_sockets(fixture_text("ss_listen.txt")) if s.port == 5432)
    assert postgres.process is None and postgres.pid is None


def test_owner_and_pid_are_extracted():
    nginx = [s for s in parse_sockets(fixture_text("ss_listen.txt")) if s.process == "nginx"]
    assert {s.pid for s in nginx} == {1234, 1236}


def test_ports_are_integers_and_output_is_sorted():
    sockets = parse_sockets(fixture_text("ss_listen.txt"))
    assert all(isinstance(s.port, int) for s in sockets)
    assert [s.port for s in sockets] == sorted(s.port for s in sockets)


def test_header_line_is_skipped():
    sockets = parse_sockets(fixture_text("ss_with_header.txt"))
    assert [s.port for s in sockets] == [80]


def test_a_malformed_line_does_not_discard_the_rest():
    text = (
        'tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=1,fd=6))\n'
        "GARBAGE\n"
        "tcp LISTEN 0 511 0.0.0.0:* 0.0.0.0:*\n"
        'tcp LISTEN 0 511 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=2,fd=3))\n'
    )
    assert {s.port for s in parse_sockets(text)} == {80, 22}


@pytest.mark.parametrize("text", ["", "\n\n", "   \n"])
def test_empty_output_parses_to_nothing(text):
    assert parse_sockets(text) == []


def test_parsing_is_deterministic():
    text = fixture_text("ss_listen.txt")
    reordered = "\n".join(reversed(text.splitlines()))
    assert parse_sockets(text) == parse_sockets(reordered)


@pytest.mark.parametrize(
    ("address", "exposed"),
    [("0.0.0.0", True), ("::", True), ("*", True), ("127.0.0.1", False), ("::1", False),
     ("192.168.1.5", False)],
)
def test_exposed_means_wildcard_bind(address, exposed):
    assert Socket("tcp", address, 80).exposed is exposed


# ---- classify_systemctl ----------------------------------------------------

@pytest.mark.parametrize(
    ("returncode", "stdout", "stderr", "expected"),
    [
        (0, "active\n", "", "active"),
        (3, "inactive\n", "", "inactive"),
        (3, "failed\n", "", "failed"),
        (0, "activating\n", "", "activating"),
        (1, "", fixture_text("systemctl_no_systemd.txt"), "unknown"),
        (4, "", "Unit nginx.service could not be found.\n", "unknown"),
        (0, "", "", "unknown"),
        (0, "banana\n", "", "unknown"),
        (None, "", "", "unknown"),
    ],
)
def test_classify_systemctl(returncode, stdout, stderr, expected):
    assert classify_systemctl(returncode, stdout, stderr) == expected


def test_missing_systemd_is_never_reported_inactive():
    status = classify_systemctl(1, "", fixture_text("systemctl_no_systemd.txt"))
    assert status == "unknown" != "inactive"


# ---- scan_sockets / probe_service / discover (runner mocked) --------------

def fake_runner(monkeypatch, handler):
    calls = []

    def run(action_id, **params):
        calls.append((action_id, params))
        return handler(action_id, params)

    monkeypatch.setattr(discovery, "run_action", run)
    return calls


def ok(action_id, stdout="", returncode=0):
    return Result(action_id, returncode=returncode, stdout=stdout)


def test_scan_sockets_picks_the_action_by_privilege(monkeypatch):
    calls = fake_runner(monkeypatch, lambda a, p: ok(a, fixture_text("ss_listen.txt")))
    scan_sockets(use_sudo=True)
    scan_sockets(use_sudo=False)
    assert [c[0] for c in calls] == ["discover.sockets", "discover.sockets.nopriv"]


def test_scan_sockets_success_parses(monkeypatch):
    fake_runner(monkeypatch, lambda a, p: ok(a, fixture_text("ss_listen.txt")))
    sockets, error = scan_sockets()
    assert error is None and len(sockets) == 8


@pytest.mark.parametrize(
    "result",
    [
        Result("x", error="sudo needs a password"),
        Result("x", timed_out=True),
        Result("x", returncode=1, stderr="Cannot open netlink socket\n"),
    ],
)
def test_scan_sockets_failure_returns_an_error_not_an_empty_clean_scan(monkeypatch, result):
    fake_runner(monkeypatch, lambda a, p: result)
    sockets, error = scan_sockets()
    assert sockets == [] and error


def test_probe_service_without_systemd_is_unknown_and_runs_nothing(monkeypatch):
    calls = fake_runner(monkeypatch, lambda a, p: ok(a))
    state, errors = probe_service(SERVICE_DEFS["nginx"], use_systemd=False)
    assert state.status == "unknown" and errors == [] and calls == []


def test_ssh_checks_both_unit_names_and_prefers_the_active_one(monkeypatch):
    # RHEL-style: `ssh` does not exist (prints inactive), `sshd` is active.
    answers = {"ssh": ok("s", "inactive\n", 3), "sshd": ok("s", "active\n", 0)}
    fake_runner(monkeypatch, lambda a, p: answers[p["unit"]])
    state, errors = probe_service(SERVICE_DEFS["ssh"], use_systemd=True)
    assert (state.status, state.unit, errors) == ("active", "sshd", [])


def test_failed_beats_inactive(monkeypatch):
    answers = {"ssh": ok("s", "inactive\n", 3), "sshd": ok("s", "failed\n", 3)}
    fake_runner(monkeypatch, lambda a, p: answers[p["unit"]])
    state, _ = probe_service(SERVICE_DEFS["ssh"], use_systemd=True)
    assert state.status == "failed"


def test_runner_failure_is_an_error_and_state_stays_unknown(monkeypatch):
    fake_runner(monkeypatch, lambda a, p: Result(a, error="'systemctl' was not found"))
    state, errors = probe_service(SERVICE_DEFS["nginx"], use_systemd=True)
    assert state.status == "unknown" and len(errors) == 1


def test_discover_without_systemd_warns_and_never_probes_services(monkeypatch):
    calls = fake_runner(monkeypatch, lambda a, p: ok(a, fixture_text("ss_listen.txt")))
    monkeypatch.setattr(discovery, "systemd_available", lambda: False)
    result = discover()
    assert result.errors == []
    assert any("systemd" in w for w in result.warnings)
    assert all(c[0] != "service.state" for c in calls)
    assert {s.status for s in result.snapshot.services.values()} == {"unknown"}
    assert result.snapshot.systemd_available is False


def test_discover_falls_back_without_sudo_and_warns(monkeypatch):
    def handler(action_id, params):
        if action_id == "discover.sockets":
            return Result(action_id, error="sudo needs a password")
        return ok(action_id, fixture_text("ss_listen.txt"))

    calls = fake_runner(monkeypatch, handler)
    monkeypatch.setattr(discovery, "systemd_available", lambda: False)
    result = discover()
    assert result.errors == []
    assert any("retried without sudo" in w for w in result.warnings)
    assert [c[0] for c in calls] == ["discover.sockets", "discover.sockets.nopriv"]
    assert len(result.snapshot.sockets) == 8


def test_discover_reports_an_error_when_both_scans_fail(monkeypatch):
    fake_runner(monkeypatch, lambda a, p: Result(a, error="boom"))
    monkeypatch.setattr(discovery, "systemd_available", lambda: False)
    result = discover()
    assert any("socket scan failed" in e for e in result.errors)


def test_unknown_target_is_an_error(monkeypatch):
    fake_runner(monkeypatch, lambda a, p: ok(a, ""))
    monkeypatch.setattr(discovery, "systemd_available", lambda: False)
    result = discover(targets=["nginx", "mysql"])
    assert any("mysql" in e for e in result.errors)
    assert set(result.snapshot.services) == {"nginx"}


def test_discover_sudo_disabled_uses_the_unprivileged_action_only(monkeypatch):
    calls = fake_runner(monkeypatch, lambda a, p: ok(a, ""))
    monkeypatch.setattr(discovery, "systemd_available", lambda: False)
    discover(use_sudo=False)
    assert [c[0] for c in calls] == ["discover.sockets.nopriv"]


# ---- policy ----------------------------------------------------------------

def test_runner_is_the_only_module_that_uses_subprocess():
    package = Path(discovery.__file__).parent
    for path in package.rglob("*.py"):
        if path.name == "runner.py":
            continue
        text = path.read_text()
        assert not re.search(r"\bsubprocess\b", text), f"{path} must go through runner.run_action"

# ---- privilege tracking ----------------------------------------------------

def _quiet_discover(monkeypatch, handler, euid, **kwargs):
    fake_runner(monkeypatch, handler)
    monkeypatch.setattr(discovery, "systemd_available", lambda: False)
    monkeypatch.setattr(discovery.os, "geteuid", lambda: euid)
    return discover(**kwargs)


def test_a_successful_sudo_scan_is_privileged(monkeypatch):
    result = _quiet_discover(monkeypatch, lambda a, p: ok(a, ""), euid=1000)
    assert result.snapshot.privileged is True


def test_after_a_sudo_failure_the_fallback_scan_is_not_privileged(monkeypatch):
    def handler(action_id, params):
        return Result(action_id, error="sudo needs a password") if action_id == "discover.sockets" else ok(action_id, "")

    assert _quiet_discover(monkeypatch, handler, euid=1000).snapshot.privileged is False


def test_a_scan_with_sudo_disabled_is_not_privileged(monkeypatch):
    result = _quiet_discover(monkeypatch, lambda a, p: ok(a, ""), euid=1000, use_sudo=False)
    assert result.snapshot.privileged is False


def test_running_as_root_is_privileged_even_without_sudo(monkeypatch):
    result = _quiet_discover(monkeypatch, lambda a, p: ok(a, ""), euid=0, use_sudo=False)
    assert result.snapshot.privileged is True
