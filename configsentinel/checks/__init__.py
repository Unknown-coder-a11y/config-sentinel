"""Check registry and runner."""
from __future__ import annotations

from collections.abc import Sequence

from ..discovery import HostSnapshot
from ..findings import Finding
from .base import Check
from .exposure import UnattributedSocketCheck, WildcardBindCheck
from .services import ServiceFailedCheck, ServiceStateUnknownCheck

ALL_CHECKS: tuple[Check, ...] = (
    WildcardBindCheck(),
    UnattributedSocketCheck(),
    ServiceFailedCheck(),
    ServiceStateUnknownCheck(),
)


def run_checks(
    snapshot: HostSnapshot, checks: Sequence[Check] = ALL_CHECKS
) -> tuple[list[Finding], list[str]]:
    """Run every check. A crashing check becomes an error, never a silent gap."""
    findings: list[Finding] = []
    errors: list[str] = []
    for check in checks:
        try:
            findings.extend(check.run(snapshot))
        except Exception as exc:  # noqa: BLE001 - one bad check must not hide the others
            errors.append(f"check {check.id} crashed: {type(exc).__name__}: {exc}")
    return sorted(findings, key=lambda f: f.sort_key), errors