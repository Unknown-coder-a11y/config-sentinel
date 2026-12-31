"""Network exposure checks: what is reachable beyond this machine?"""
from __future__ import annotations

from collections.abc import Iterable

from ..config import service_for_process
from ..discovery import HostSnapshot, Socket
from ..findings import Finding, Severity

# Data stores and admin APIs that should rarely be reachable from other machines.
SENSITIVE_PORTS: dict[int, tuple[str, Severity]] = {
    2375: ("Docker API (unauthenticated)", Severity.CRITICAL),
    3306: ("MySQL/MariaDB", Severity.HIGH),
    5432: ("PostgreSQL", Severity.HIGH),
    6379: ("Redis", Severity.HIGH),
    9200: ("Elasticsearch", Severity.HIGH),
    11211: ("Memcached", Severity.HIGH),
    27017: ("MongoDB", Severity.HIGH),
}
# Services that are normally meant to be public.
EXPECTED_PUBLIC_PORTS = frozenset({22, 80, 443})


def _owner_service(sock: Socket) -> str | None:
    return service_for_process(sock.process) if sock.process else None


def _endpoint(sock: Socket) -> str:
    """host:port, with IPv6 addresses in brackets so `[::]:80` stays readable."""
    host = f"[{sock.address}]" if ":" in sock.address else sock.address
    return f"{host}:{sock.port}"


def _evidence(sock: Socket) -> dict[str, object]:
    return {
        "proto": sock.proto,
        "address": sock.address,
        "port": sock.port,
        "process": sock.process,
        "pid": sock.pid,
    }


class WildcardBindCheck:
    id = "exposure.wildcard_bind"
    title = "Service listens on all network interfaces"
    version = 1

    def run(self, snapshot: HostSnapshot) -> Iterable[Finding]:
        for sock in snapshot.sockets:
            if not sock.exposed:
                continue
            sensitive = SENSITIVE_PORTS.get(sock.port)
            hint = (
                "Bind it to 127.0.0.1 or a specific internal address unless it must be "
                "public, and restrict access with a firewall."
            )
            if sensitive is not None:
                label, severity = sensitive
                title = f"{label} listens on all interfaces ({sock.proto}/{sock.port})"
            elif sock.port in EXPECTED_PUBLIC_PORTS:
                title = f"{sock.proto.upper()} port {sock.port} listens on all interfaces"
                severity, hint = Severity.INFO, ""  # expected for this kind of service
            else:
                title = f"{sock.proto.upper()} port {sock.port} listens on all interfaces"
                severity = Severity.LOW
            owner = f"{sock.process} (pid {sock.pid})" if sock.process else "an unknown process"
            yield Finding(
                id=self.id,
                title=title,
                severity=severity,
                service=_owner_service(sock),
                detail=(
                    f"{owner} accepts connections on {_endpoint(sock)}, so it is "
                    "reachable from other machines unless a firewall blocks it."
                ),
                evidence=_evidence(sock),
                remediation_hint=hint,
                check_version=self.version,
            )


MAX_LISTED_SOCKETS = 50


class UnattributedSocketCheck:
    """One finding per scan, not one per socket.

    Without root almost every socket looks unowned, so a finding per socket
    would bury the real results under identical lines.
    """

    id = "exposure.unattributed_socket"
    title = "Listening sockets with an unknown owner"
    version = 2

    def run(self, snapshot: HostSnapshot) -> Iterable[Finding]:
        unowned = [s for s in snapshot.sockets if s.process is None]
        if not unowned:
            return
        exposed = sum(1 for s in unowned if s.exposed)
        listed = [
            {"proto": s.proto, "address": s.address, "port": s.port}
            for s in unowned[:MAX_LISTED_SOCKETS]
        ]
        noun = "socket has" if len(unowned) == 1 else "sockets have"
        if snapshot.privileged:
            reason = (
                "They are unowned even with root privileges, so they most likely belong to "
                "the kernel or, on WSL2, to the host's network layer."
            )
            hint = ""
        else:
            reason = (
                "The process behind a socket usually can't be seen without root when it "
                "belongs to another user."
            )
            hint = (
                "Re-run with passwordless sudo for the scan commands "
                "(`python -m configsentinel sudoers` prints the rule)."
            )
        yield Finding(
            id=self.id,
            title=f"{len(unowned)} listening {noun} an unknown owner",
            severity=Severity.LOW if exposed else Severity.INFO,
            detail=f"{exposed} of {len(unowned)} are bound to all interfaces. {reason}",
            evidence={
                "count": len(unowned),
                "exposed": exposed,
                "sockets": listed,
                "omitted": max(0, len(unowned) - MAX_LISTED_SOCKETS),
            },
            remediation_hint=hint,
            check_version=self.version,
        )