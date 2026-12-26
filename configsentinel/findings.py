"""Findings: the product surface of ConfigSentinel.

Checks produce Finding objects, the CLI prints them, the model (later) only
explains them, and the audit log (later) records them.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# This block must stay BELOW the class: it refers to Severity members.
# Ranking lives in a plain dict instead of a property on the enum, which keeps
# the enum trivial and works the same on every Python version.
_RANK: dict[Severity, int] = {severity: i for i, severity in enumerate(Severity)}


def severity_rank(severity: Severity | str) -> int:
    """Higher number = more severe. Accepts a Severity or its string value."""
    return _RANK[Severity(severity)]


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    severity: Severity
    detail: str = ""
    service: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation_hint: str = ""
    check_version: int = 1

    def fingerprint(self) -> str:
        """Stable 12-char ID for 'the same problem' across scans (drift diffing, audit log)."""
        payload = json.dumps(
            {"id": self.id, "service": self.service, "evidence": self.evidence},
            sort_keys=True,
            default=str,
        )
        return hashlib.sha256(payload.encode()).hexdigest()[:12]

    @property
    def sort_key(self) -> tuple[int, str, str]:
        """Most severe first, then by id and title so output is deterministic."""
        return (-severity_rank(self.severity), self.id, self.title)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.value,
            "service": self.service,
            "detail": self.detail,
            "evidence": self.evidence,
            "remediation_hint": self.remediation_hint,
            "check_version": self.check_version,
            "fingerprint": self.fingerprint(),
        }


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    host: dict[str, Any] = field(default_factory=dict)
    explanation: dict[str, Any] | None = None

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for finding in self.findings:
            out[finding.severity.value] += 1
        return out

    def worst(self) -> Severity | None:
        return max((f.severity for f in self.findings), key=severity_rank, default=None)

    def exit_code(self, fail_on: str = "medium") -> int:
        """0 clean, 1 findings at or above the gate, 2 the scan was incomplete.

        An incomplete scan never reports clean: a broken `ss` call must not look
        like a healthy host in CI.
        """
        if self.errors:
            return 2
        if fail_on == "never":
            return 0
        gate = severity_rank(fail_on)
        return 1 if any(severity_rank(f.severity) >= gate for f in self.findings) else 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "host": self.host,
            "findings": [f.to_dict() for f in sorted(self.findings, key=lambda f: f.sort_key)],
            "counts": self.counts(),
            "warnings": self.warnings,
            "errors": self.errors,
            "explanation": self.explanation,
        }