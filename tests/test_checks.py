import json

import pytest
from helpers import fixture_text, make_snapshot, make_socket

from configsentinel.checks import ALL_CHECKS, run_checks
from configsentinel.discovery import ServiceState, parse_sockets
from configsentinel.findings import Severity


def findings_for(snapshot):
    findings, errors = run_checks(snapshot)
    assert errors == []
    return findings


def ids(snapshot):
    return [f.id for f in findings_for(snapshot)]


# ---- wildcard bind ---------------------------------------------------------

@pytest.mark.parametrize(
    ("port", "severity"),
    [(2375, Severity.CRITICAL), (5432, Severity.HIGH), (6379, Severity.HIGH),
     (22, Severity.INFO), (80, Severity.INFO), (443, Severity.INFO), (8080, Severity.LOW)],
)
def test_wildcard_bind_severity_by_port(port, severity):
    found = findings_for(make_snapshot([make_socket(port=port, address="0.0.0.0")]))
    assert [f.severity for f in found if f.id == "exposure.wildcard_bind"] == [severity]


@pytest.mark.parametrize("address", ["0.0.0.0", "::", "*"])
def test_every_wildcard_form_is_detected(address):
    assert "exposure.wildcard_bind" in ids(make_snapshot([make_socket(port=8080, address=address)]))


@pytest.mark.parametrize("address", ["127.0.0.1", "::1", "10.0.0.5"])
def test_non_wildcard_binds_are_not_reported(address):
    assert ids(make_snapshot([make_socket(port=8080, address=address)])) == []


def test_finding_names_the_owner_and_links_the_service():
    f = findings_for(make_snapshot([make_socket(port=22, process="sshd", pid=9)]))[0]
    assert f.service == "ssh" and "sshd (pid 9)" in f.detail
    assert f.evidence["port"] == 22 and f.evidence["pid"] == 9


def test_expected_public_ports_have_no_remediation_noise():
    f = findings_for(make_snapshot([make_socket(port=443)]))[0]
    assert f.severity is Severity.INFO and f.remediation_hint == ""


# ---- unattributed sockets --------------------------------------------------

def unowned(port, address="0.0.0.0"):
    return make_socket(port=port, address=address, process=None, pid=None)


def unattributed(snapshot):
    return [f for f in findings_for(snapshot) if f.id == "exposure.unattributed_socket"]


def test_unowned_sockets_become_one_finding_not_one_per_socket():
    snap = make_snapshot([unowned(9001), unowned(9002), unowned(9003, "127.0.0.1")])
    (f,) = unattributed(snap)
    assert f.title == "3 listening sockets have an unknown owner"
    assert f.evidence["count"] == 3 and f.evidence["exposed"] == 2
    assert [s["port"] for s in f.evidence["sockets"]] == [9001, 9002, 9003]


def test_severity_is_low_only_when_an_unowned_socket_is_exposed():
    assert unattributed(make_snapshot([unowned(9001)]))[0].severity is Severity.LOW
    local_only = make_snapshot([unowned(9001, "127.0.0.1"), unowned(9002, "::1")])
    assert unattributed(local_only)[0].severity is Severity.INFO


def test_a_single_unowned_socket_reads_naturally():
    assert unattributed(make_snapshot([unowned(9001)]))[0].title == (
        "1 listening socket has an unknown owner")


def test_the_listed_sockets_are_capped_but_the_count_is_exact():
    snap = make_snapshot([unowned(p) for p in range(10000, 10060)])
    (f,) = unattributed(snap)
    assert f.evidence["count"] == 60
    assert len(f.evidence["sockets"]) == 50 and f.evidence["omitted"] == 10


def test_the_unowned_finding_is_stable_across_scans():
    snap = make_snapshot([unowned(9001), unowned(9002)])
    assert unattributed(snap)[0].fingerprint() == unattributed(snap)[0].fingerprint()


def test_attributed_sockets_are_not_unattributed():
    assert "exposure.unattributed_socket" not in ids(make_snapshot([make_socket(port=8080)]))


# ---- service checks --------------------------------------------------------

def test_failed_service_is_high():
    f = next(x for x in findings_for(make_snapshot(services={"ssh": ServiceState("ssh", "failed", unit="sshd")}))
             if x.id == "service.failed")
    assert f.severity is Severity.HIGH and "sshd" in f.remediation_hint


@pytest.mark.parametrize("status", ["active", "inactive", "activating"])
def test_healthy_or_stopped_services_are_not_findings(status):
    assert ids(make_snapshot(services={"nginx": ServiceState("nginx", status)})) == []


def test_missing_systemd_is_one_info_not_inactive():
    snap = make_snapshot(services={"nginx": ServiceState("nginx", "unknown")}, systemd=False)
    found = findings_for(snap)
    assert [f.id for f in found] == ["service.state_unknown"]
    assert found[0].severity is Severity.INFO


def test_unknown_state_with_systemd_is_reported_per_service():
    snap = make_snapshot(services={"nginx": ServiceState("nginx", "unknown"),
                                   "ssh": ServiceState("ssh", "active")})
    found = findings_for(snap)
    assert [(f.id, f.service) for f in found] == [("service.state_unknown", "nginx")]


# ---- whole-scan behaviour --------------------------------------------------

def test_clean_host_has_no_findings():
    assert findings_for(make_snapshot()) == []


def test_fixture_scan_produces_the_expected_findings():
    snap = make_snapshot(parse_sockets(fixture_text("ss_listen.txt")))
    found = findings_for(snap)
    by_id = {}
    for f in found:
        by_id.setdefault(f.id, []).append(f)
    assert len(by_id["exposure.wildcard_bind"]) == 6   # 80 v4+v6, 22, 5432, udp 53, 8080
    assert len(by_id["exposure.unattributed_socket"]) == 1   # postgres, owner hidden
    assert found[0].severity is Severity.HIGH            # PostgreSQL on all interfaces
    assert found[0].evidence["port"] == 5432


def test_results_are_sorted_most_severe_first_and_deterministic():
    snap = make_snapshot(parse_sockets(fixture_text("ss_listen.txt")))
    a, b = findings_for(snap), findings_for(snap)
    assert a == b
    ranks = [f.sort_key[0] for f in a]
    assert ranks == sorted(ranks)


def test_all_findings_are_json_serialisable_with_stable_fingerprints():
    snap = make_snapshot(parse_sockets(fixture_text("ss_listen.txt")))
    for f in findings_for(snap):
        assert json.loads(json.dumps(f.to_dict()))["fingerprint"] == f.fingerprint()


def test_fingerprint_changes_when_evidence_changes():
    a = findings_for(make_snapshot([make_socket(port=8080, pid=1)]))[0]
    b = findings_for(make_snapshot([make_socket(port=8080, pid=2)]))[0]
    assert a.fingerprint() != b.fingerprint()


def test_check_ids_are_unique_and_findings_use_their_checks_id():
    check_ids = [c.id for c in ALL_CHECKS]
    assert len(check_ids) == len(set(check_ids))
    snap = make_snapshot(parse_sockets(fixture_text("ss_listen.txt")),
                         services={"ssh": ServiceState("ssh", "failed")})
    assert {f.id for f in findings_for(snap)} <= set(check_ids)


def test_a_crashing_check_becomes_an_error_and_others_still_run():
    class Boom:
        id, title, version = "boom", "boom", 1

        def run(self, snapshot):
            raise RuntimeError("kaput")

    snap = make_snapshot([make_socket(port=8080)])
    found, errors = run_checks(snap, (Boom(), *ALL_CHECKS))
    assert any("boom crashed" in e and "kaput" in e for e in errors)
    assert any(f.id == "exposure.wildcard_bind" for f in found)


def test_ipv6_endpoints_are_bracketed_in_the_detail():
    f = findings_for(make_snapshot([make_socket(port=80, address="::")]))[0]
    assert "[::]:80" in f.detail and ":::80" not in f.detail

def test_with_root_the_unowned_finding_does_not_ask_for_sudo():
    (f,) = unattributed(make_snapshot([unowned(9001)], privileged=True))
    assert f.remediation_hint == ""
    assert "even with root privileges" in f.detail


def test_without_root_the_unowned_finding_suggests_passwordless_sudo():
    (f,) = unattributed(make_snapshot([unowned(9001)], privileged=False))
    assert "passwordless sudo" in f.remediation_hint
    assert "without root" in f.detail
