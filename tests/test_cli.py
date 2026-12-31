import json
import re

import pytest
from helpers import fixture_text, make_snapshot, make_socket

from configsentinel import cli
from configsentinel.discovery import DiscoveryResult, ServiceState, parse_sockets
from configsentinel.explain import DEFAULT_MODEL, DEFAULT_URL, ExplainError, Explanation


def patch_discover(monkeypatch, snapshot=None, errors=(), warnings=()):
    calls = []

    def fake(targets=None, *, use_sudo=True):
        calls.append({"targets": targets, "use_sudo": use_sudo})
        return DiscoveryResult(snapshot or make_snapshot(), list(errors), list(warnings))

    monkeypatch.setattr(cli, "discover", fake)
    return calls


def fixture_snapshot():
    return make_snapshot(parse_sockets(fixture_text("ss_listen.txt")),
                         services={"nginx": ServiceState("nginx", "active")})


def run(argv, capsys):
    code = cli.main(argv)
    return code, capsys.readouterr().out


# ---- exit codes ------------------------------------------------------------

def test_clean_scan_exits_zero(monkeypatch, capsys):
    patch_discover(monkeypatch)
    code, out = run(["scan"], capsys)
    assert code == 0 and "0 finding(s)" in out


def test_high_finding_fails_the_default_gate(monkeypatch, capsys):
    patch_discover(monkeypatch, fixture_snapshot())
    assert run(["scan"], capsys)[0] == 1


@pytest.mark.parametrize(("level", "expected"), [("high", 1), ("critical", 0), ("never", 0)])
def test_fail_on_gate(monkeypatch, capsys, level, expected):
    patch_discover(monkeypatch, fixture_snapshot())
    assert run(["scan", "--fail-on", level], capsys)[0] == expected


def test_incomplete_scan_exits_two_even_with_fail_on_never(monkeypatch, capsys):
    patch_discover(monkeypatch, errors=["socket scan failed: boom"])
    code, out = run(["scan", "--fail-on", "never"], capsys)
    assert code == 2 and "error: socket scan failed: boom" in out


def test_invalid_fail_on_is_rejected_by_argparse(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", "--fail-on", "banana"])
    assert exc.value.code == 2


def test_a_command_is_required(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main([])
    assert exc.value.code == 2


# ---- options ---------------------------------------------------------------

def test_options_reach_discovery(monkeypatch, capsys):
    calls = patch_discover(monkeypatch)
    run(["scan", "--no-sudo", "--target", "nginx", "--target", "ssh"], capsys)
    assert calls == [{"targets": ["nginx", "ssh"], "use_sudo": False}]


def test_default_uses_sudo_and_default_targets(monkeypatch, capsys):
    calls = patch_discover(monkeypatch)
    run(["scan"], capsys)
    assert calls == [{"targets": None, "use_sudo": True}]


def test_unknown_target_is_rejected(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["scan", "--target", "mysql"])
    assert exc.value.code == 2


def test_graph_flag_prints_a_topology_summary(monkeypatch, capsys):
    patch_discover(monkeypatch, fixture_snapshot())
    _, out = run(["scan", "--graph"], capsys)
    assert re.search(r"Topology: \d+ nodes, \d+ edges\.", out)


# ---- output ----------------------------------------------------------------

def test_json_output_is_valid_and_deterministic(monkeypatch, capsys):
    patch_discover(monkeypatch, fixture_snapshot())
    _, first = run(["scan", "--json"], capsys)
    _, second = run(["scan", "--json"], capsys)
    data = json.loads(first)
    assert first == second
    assert data["schema_version"] == 1 and data["counts"]["high"] == 1
    assert data["findings"][0]["severity"] == "high"
    assert data["errors"] == []


def test_text_output_lists_findings_with_hints(monkeypatch, capsys):
    patch_discover(monkeypatch, fixture_snapshot())
    _, out = run(["scan"], capsys)
    assert "[HIGH]" in out and "PostgreSQL" in out and "hint:" in out


def test_terminal_escape_sequences_never_reach_the_output(monkeypatch, capsys):
    evil = make_socket(port=8080, process="evil\x1b[2J\x1b]0;pwned\x07name", pid=1)
    patch_discover(monkeypatch, make_snapshot([evil]),
                   warnings=["bad \x1b[31mwarning\x1b[0m"], errors=["bad\rerror"])
    _, out = run(["scan"], capsys)
    assert "\x1b" not in out and "\r" not in out
    assert "evilname" in out


# ---- sudoers helper --------------------------------------------------------

def test_sudoers_prints_a_rule_and_never_writes(monkeypatch, capsys):
    monkeypatch.setattr(cli, "sudoers_commands", lambda: ["/usr/sbin/nginx -t", "/usr/bin/ss -H -tulpn"])
    monkeypatch.setattr(cli.getpass, "getuser", lambda: "dulguun")
    code, out = run(["sudoers"], capsys)
    assert code == 0
    assert "dulguun ALL=(root) NOPASSWD: /usr/sbin/nginx -t, /usr/bin/ss -H -tulpn" in out
    assert "visudo" in out


def test_sudoers_with_nothing_to_grant_fails_clearly(monkeypatch, capsys):
    monkeypatch.setattr(cli, "sudoers_commands", lambda: [])
    code = cli.main(["sudoers"])
    assert code == 1


# ---- entry point -----------------------------------------------------------

def test_broken_pipe_exits_quietly(monkeypatch):
    def boom(argv=None):
        raise BrokenPipeError

    monkeypatch.setattr(cli, "main", boom)
    monkeypatch.setattr(cli.os, "dup2", lambda *a: None)
    with pytest.raises(SystemExit) as exc:
        cli.run()
    assert exc.value.code == 0


def test_run_passes_the_exit_code_through(monkeypatch):
    monkeypatch.setattr(cli, "main", lambda argv=None: 2)
    with pytest.raises(SystemExit) as exc:
        cli.run()
    assert exc.value.code == 2

# ---- --explain -------------------------------------------------------------

def patch_explain(monkeypatch, result=None, error=None):
    calls = []

    def fake(findings, **kwargs):
        calls.append({"findings": list(findings), **kwargs})
        if error is not None:
            raise error
        return result

    monkeypatch.setattr(cli, "explain_findings", fake)
    return calls


def an_explanation(next_action="verify.nginx_syntax", summary="PostgreSQL is open to the network."):
    return Explanation(summary=summary, next_action=next_action, model="m1")


def test_explain_is_off_by_default(monkeypatch, capsys):
    patch_discover(monkeypatch, fixture_snapshot())
    calls = patch_explain(monkeypatch, an_explanation())
    _, out = run(["scan"], capsys)
    assert calls == [] and "Explanation" not in out


def test_explain_prints_an_advisory_section_and_the_suggestion_is_not_run(monkeypatch, capsys):
    patch_discover(monkeypatch, fixture_snapshot())
    patch_explain(monkeypatch, an_explanation())
    _, out = run(["scan", "--explain"], capsys)
    assert "Explanation (m1, local, advisory only):" in out
    assert "PostgreSQL is open to the network." in out
    assert "Suggested follow-up (not run): verify.nginx_syntax: nginx configuration syntax test" in out


def test_no_follow_up_line_when_the_model_suggests_none(monkeypatch, capsys):
    patch_discover(monkeypatch, fixture_snapshot())
    patch_explain(monkeypatch, an_explanation(next_action="none"))
    _, out = run(["scan", "--explain"], capsys)
    assert "Explanation" in out and "Suggested follow-up" not in out


def test_explain_options_reach_the_explainer(monkeypatch, capsys):
    patch_discover(monkeypatch, fixture_snapshot())
    calls = patch_explain(monkeypatch, an_explanation())
    run(["scan", "--explain", "--model", "tiny", "--ollama-url", "http://127.0.0.1:9", "--allow-remote-model"], capsys)
    assert calls[0]["model"] == "tiny" and calls[0]["url"] == "http://127.0.0.1:9"
    assert calls[0]["allow_remote"] is True
    assert calls[0]["findings"]  # it receives the findings, nothing else


def test_explain_defaults_are_local_and_safe(monkeypatch, capsys):
    patch_discover(monkeypatch, fixture_snapshot())
    calls = patch_explain(monkeypatch, an_explanation())
    run(["scan", "--explain"], capsys)
    assert calls[0]["model"] == DEFAULT_MODEL and calls[0]["url"] == DEFAULT_URL
    assert calls[0]["allow_remote"] is False


@pytest.mark.parametrize(("snapshot", "expected_code"), [(fixture_snapshot(), 1), (make_snapshot(), 0)])
def test_an_explainer_failure_never_changes_the_exit_code(monkeypatch, capsys, snapshot, expected_code):
    patch_discover(monkeypatch, snapshot)
    patch_explain(monkeypatch, error=ExplainError("could not reach Ollama"))
    code, out = run(["scan", "--explain"], capsys)
    assert code == expected_code
    assert "warning: explainer unavailable: could not reach Ollama" in out
    assert "Explanation" not in out


def test_json_output_carries_the_explanation(monkeypatch, capsys):
    patch_discover(monkeypatch, fixture_snapshot())
    patch_explain(monkeypatch, an_explanation())
    _, out = run(["scan", "--json", "--explain"], capsys)
    assert json.loads(out)["explanation"] == {
        "summary": "PostgreSQL is open to the network.", "next_action": "verify.nginx_syntax", "model": "m1"}


def test_json_explanation_is_null_when_the_explainer_fails(monkeypatch, capsys):
    patch_discover(monkeypatch, fixture_snapshot())
    patch_explain(monkeypatch, error=ExplainError("boom"))
    _, out = run(["scan", "--json", "--explain"], capsys)
    data = json.loads(out)
    assert data["explanation"] is None
    assert any("explainer unavailable" in w for w in data["warnings"])


def test_nothing_to_explain_shows_no_section(monkeypatch, capsys):
    patch_discover(monkeypatch)
    patch_explain(monkeypatch, result=None)
    _, out = run(["scan", "--explain"], capsys)
    assert "Explanation" not in out


def test_model_text_with_escape_sequences_never_reaches_the_terminal(monkeypatch, capsys):
    patch_discover(monkeypatch, fixture_snapshot())
    patch_explain(monkeypatch, an_explanation(summary="all fine\x1b[2J\x1b]0;pwned\x07\rOVERWRITE"))
    _, out = run(["scan", "--explain"], capsys)
    assert "\x1b" not in out and "\r" not in out
