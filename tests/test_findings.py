import json
import re

import pytest

from configsentinel.findings import Finding, ScanResult, Severity, severity_rank


def make(severity=Severity.HIGH, **kw):
    return Finding(id=kw.pop("id", "t"), title=kw.pop("title", "x"), severity=severity, **kw)


def test_step5_verify_command_values():
    f = make()
    assert re.fullmatch(r"[0-9a-f]{12}", f.fingerprint())
    assert ScanResult(findings=[f]).exit_code() == 1
    assert ScanResult(findings=[f]).exit_code("critical") == 0
    assert ScanResult(errors=["boom"]).exit_code() == 2


def test_rank_order_and_string_input():
    order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    assert [severity_rank(s) for s in order] == [0, 1, 2, 3, 4]
    assert severity_rank("high") == severity_rank(Severity.HIGH)


def test_fingerprint_stable_and_evidence_sensitive():
    a = make(evidence={"port": 8080, "pid": 1})
    b = make(evidence={"port": 8080, "pid": 99})
    assert a.fingerprint() == make(evidence={"port": 8080, "pid": 1}).fingerprint()
    assert a.fingerprint() != b.fingerprint()


def test_sort_key_puts_most_severe_first_then_stable():
    items = [
        make(Severity.LOW, id="b"),
        make(Severity.CRITICAL, id="z"),
        make(Severity.LOW, id="a"),
    ]
    ordered = sorted(items, key=lambda f: f.sort_key)
    assert [f.id for f in ordered] == ["z", "a", "b"]


def test_worst_and_counts():
    r = ScanResult(findings=[make(Severity.LOW), make(Severity.HIGH), make(Severity.HIGH)])
    assert r.worst() is Severity.HIGH
    assert r.counts()["high"] == 2 and r.counts()["info"] == 0
    assert ScanResult().worst() is None


@pytest.mark.parametrize(
    ("fail_on", "expected"),
    [("info", 1), ("low", 1), ("medium", 0), ("high", 0), ("never", 0)],
)
def test_exit_code_gate_with_a_low_finding(fail_on, expected):
    assert ScanResult(findings=[make(Severity.LOW)]).exit_code(fail_on) == expected


def test_errors_beat_everything_even_never():
    assert ScanResult(errors=["x"]).exit_code("never") == 2


def test_to_dict_is_json_serialisable_and_sorted():
    r = ScanResult(findings=[make(Severity.LOW, id="b"), make(Severity.CRITICAL, id="a")])
    data = json.loads(json.dumps(r.to_dict()))
    assert [f["id"] for f in data["findings"]] == ["a", "b"]
    assert data["schema_version"] == 1