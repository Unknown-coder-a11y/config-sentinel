"""Service state checks."""
from __future__ import annotations

from collections.abc import Iterable

from ..discovery import HostSnapshot
from ..findings import Finding, Severity


class ServiceFailedCheck:
    id = "service.failed"
    title = "Service is in a failed state"
    version = 1

    def run(self, snapshot: HostSnapshot) -> Iterable[Finding]:
        for name, state in sorted(snapshot.services.items()):
            if state.status != "failed":
                continue
            yield Finding(
                id=self.id,
                title=f"Service {name} has failed",
                severity=Severity.HIGH,
                service=name,
                detail=f"systemd reports the unit {state.unit or name} as failed.",
                evidence={"status": state.status, "unit": state.unit},
                remediation_hint=f"Inspect it with `systemctl status {state.unit or name}` and `journalctl -u {state.unit or name}`.",
                check_version=self.version,
            )


class ServiceStateUnknownCheck:
    id = "service.state_unknown"
    title = "Service state could not be determined"
    version = 1

    def run(self, snapshot: HostSnapshot) -> Iterable[Finding]:
        if not snapshot.systemd_available:
            yield Finding(
                id=self.id,
                title="systemd is not available, service state was not read",
                severity=Severity.INFO,
                detail=(
                    "/run/systemd/system does not exist, which is expected on WSL2 without "
                    "systemd enabled. Service checks were skipped rather than reported as inactive."
                ),
                evidence={"systemd_available": False},
                remediation_hint="Enable systemd in /etc/wsl.conf if you want service state.",
                check_version=self.version,
            )
            return
        for name, state in sorted(snapshot.services.items()):
            if state.status != "unknown":
                continue
            yield Finding(
                id=self.id,
                title=f"State of service {name} is unknown",
                severity=Severity.INFO,
                service=name,
                detail="systemd is available but the state of this service could not be read.",
                evidence={"status": state.status, "config_path": state.config_path},
                remediation_hint=f"Check that the unit name for {name} matches this host.",
                check_version=self.version,
            )