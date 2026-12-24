"""The unit of output: a Finding.

Findings come from deterministic checks, never from the model. Every field
exists for something later: `id` for grepping and suppressions, `fingerprint`
for baseline diffing (v0.2 drift detection), `check_version` so changing a check
invalidates old baselines instead of silently disagreeing with them.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


_ORDER = (Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
_RANK: dict[Severity, int] = {s: i for i, s in enumerate(_ORDER)}


def severity_rank(severity: Severity) -> int:
    return _RANK[severity]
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
        """Stable identity across runs, so a baseline can tell 'same issue' from 'new issue'."""
        payload = json.dumps(
            {"id": self.id, "service": self.service, "evidence": self.evidence},
            sort_keys=True,
            default=str,
        )
        return hashlib.sha256(payload.encode()).hexdigest()[:12]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["fingerprint"] = self.fingerprint()
        return data

    @property
    def sort_key(self) -> tuple[int, str, str]:
        return (-severity_rank(self.severity), self.id, self.title)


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
        threshold = Severity(fail_on)
        return 1 if any(severity_rank(f.severity) >= severity_rank(threshold) for f in self.findings) else 0
    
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