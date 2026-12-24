"""Service definitions as data, so adding a service means adding one entry."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ServiceDef:
    name: str
    units: tuple[str, ...]          # systemd unit names to try, in order
    config_path: str
    process_names: tuple[str, ...]  # names `ss` may report for this service


SERVICE_DEFS: dict[str, ServiceDef] = {
    "nginx": ServiceDef(
        name="nginx",
        units=("nginx",),
        config_path="/etc/nginx/nginx.conf",
        process_names=("nginx",),
    ),
    "ssh": ServiceDef(
        name="ssh",
        # The unit is `ssh` on Debian/Ubuntu but `sshd` on RHEL-family distros.
        units=("ssh", "sshd"),
        config_path="/etc/ssh/sshd_config",
        process_names=("sshd",),
    ),
}

DEFAULT_TARGETS: tuple[str, ...] = ("nginx", "ssh")


def service_for_process(process_name: str) -> str | None:
    """Map a process name reported by `ss` to a tracked service name."""
    for service in SERVICE_DEFS.values():
        if process_name in service.process_names:
            return service.name
    return None