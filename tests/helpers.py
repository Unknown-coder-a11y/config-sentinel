from pathlib import Path

from configsentinel.discovery import HostSnapshot, Socket

FIXTURES = Path(__file__).parent / "fixtures"


def fixture_text(name: str) -> str:
    return (FIXTURES / name).read_text()


def make_socket(proto="tcp", address="0.0.0.0", port=80, process="nginx", pid=1234):
    return Socket(proto=proto, address=address, port=port, process=process, pid=pid)


def make_snapshot(sockets=(), services=None, systemd=True, privileged=False):
    return HostSnapshot(tuple(sockets), dict(services or {}), systemd, privileged)