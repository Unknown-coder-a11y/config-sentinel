"""Command line interface: `python -m configsentinel scan`."""
from __future__ import annotations

import argparse
import contextlib
import getpass
import json
import os
import platform
import sys
from collections.abc import Sequence

from .actions import REGISTRY
from .checks import run_checks
from .config import SERVICE_DEFS
from .discovery import discover
from .explain import DEFAULT_MODEL, DEFAULT_URL, ExplainError, explain_findings
from .findings import ScanResult
from .graph import build_graph
from .runner import sudoers_commands
from .sanitize import safe_text

try:
    from . import __version__
except ImportError:  # pragma: no cover - package without a version string
    __version__ = "dev"

FAIL_LEVELS = ["info", "low", "medium", "high", "critical", "never"]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="configsentinel",
        description="Local-first configuration scanner. Read-only: it never changes the system.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan this host and report findings")
    scan.add_argument(
        "--target", action="append", choices=sorted(SERVICE_DEFS), metavar="SERVICE",
        help=f"service to inspect (repeatable). Known: {', '.join(sorted(SERVICE_DEFS))}",
    )
    scan.add_argument("--no-sudo", action="store_true",
                      help="never use sudo (socket owners of other users stay hidden)")
    scan.add_argument("--json", action="store_true", help="machine-readable output")
    scan.add_argument("--graph", action="store_true", help="also print a topology summary")
    scan.add_argument(
        "--fail-on", choices=FAIL_LEVELS, default="medium",
        help="exit 1 if any finding is at or above this severity (default: medium)",
    )

    scan.add_argument(
        "--explain", action="store_true",
        help="ask a local Ollama model to explain the findings (advisory only; never runs anything)",
    )
    scan.add_argument("--model", default=DEFAULT_MODEL, help=f"Ollama model (default: {DEFAULT_MODEL})")
    scan.add_argument("--ollama-url", default=DEFAULT_URL, help=f"Ollama endpoint (default: {DEFAULT_URL})")
    scan.add_argument(
        "--allow-remote-model", action="store_true",
        help="allow a model endpoint that is not on this machine (findings will leave it)",
    )

    sub.add_parser("sudoers", help="print the exact sudoers rule the scan needs (prints only)")
    return parser


def _render(result: ScanResult, graph_summary: str | None) -> str:
    host = safe_text(result.host.get("hostname", "unknown"))
    lines = [f"ConfigSentinel {__version__}: scan of {host}", ""]
    for warning in result.warnings:
        lines.append(f"warning: {safe_text(warning)}")
    for error in result.errors:
        lines.append(f"error: {safe_text(error)}")
    if result.warnings or result.errors:
        lines.append("")
    if graph_summary:
        lines += [graph_summary, ""]
    for finding in sorted(result.findings, key=lambda f: f.sort_key):
        service = f" ({safe_text(finding.service)})" if finding.service else ""
        tag = f"[{finding.severity.value.upper()}]"
        lines.append(f"{tag:<10} {safe_text(finding.title)}{service}  #{finding.fingerprint()}")
        if finding.detail:
            lines.append(f"  {safe_text(finding.detail)}")
        if finding.remediation_hint:
            lines.append(f"  hint: {safe_text(finding.remediation_hint)}")
        lines.append("")
    counts = ", ".join(f"{n} {name}" for name, n in result.counts().items() if n)
    lines.append(f"{len(result.findings)} finding(s)" + (f": {counts}" if counts else ""))
    if result.explanation:
        model = safe_text(result.explanation.get("model", "model"), 80)
        lines += ["", f"Explanation ({model}, local, advisory only):",
                  f"  {safe_text(result.explanation.get('summary', ''), 700)}"]
        action = str(result.explanation.get("next_action", "none"))
        if action in REGISTRY:
            lines.append(f"  Suggested follow-up (not run): {action}: {REGISTRY[action].description}")
    return "\n".join(lines)


def _cmd_scan(args: argparse.Namespace) -> int:
    discovery = discover(targets=args.target, use_sudo=not args.no_sudo)
    snapshot = discovery.snapshot
    findings, check_errors = run_checks(snapshot)
    result = ScanResult(
        findings=findings,
        errors=[*discovery.errors, *check_errors],
        warnings=discovery.warnings,
        host={
            "hostname": platform.node(),
            "kernel": platform.release(),
            "systemd_available": snapshot.systemd_available,
        },
    )
    if args.explain:
        try:
            explanation = explain_findings(
                findings, model=args.model, url=args.ollama_url,
                allow_remote=args.allow_remote_model,
            )
        except ExplainError as exc:  # advisory only: never changes the scan's result
            result.warnings.append(f"explainer unavailable: {safe_text(exc, 300)}")
        else:
            if explanation is not None:
                result.explanation = explanation.to_dict()

    graph_summary = None
    if args.graph:
        graph = build_graph(snapshot.services, snapshot.sockets)
        graph_summary = (
            f"Topology: {graph.number_of_nodes()} nodes, {graph.number_of_edges()} edges."
        )
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        print(_render(result, graph_summary))
    return result.exit_code(args.fail_on)


def _cmd_sudoers() -> int:
    commands = sudoers_commands()
    if not commands:
        print("No privileged commands are available on this host.", file=sys.stderr)
        return 1
    print("# Review this, then install it with:")
    print("#   sudo visudo -f /etc/sudoers.d/configsentinel")
    print(f"{getpass.getuser()} ALL=(root) NOPASSWD: " + ", ".join(commands))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        return _cmd_scan(args)
    if args.command == "sudoers":
        return _cmd_sudoers()
    return 2  # pragma: no cover - argparse already requires a command


def run() -> None:
    """Console entry point. A closed pipe (`... | head`) exits quietly, no traceback."""
    try:
        code = main()
        sys.stdout.flush()
    except BrokenPipeError:
        with contextlib.suppress(OSError, ValueError):
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        code = 0
    raise SystemExit(code)