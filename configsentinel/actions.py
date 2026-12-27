"""The only commands ConfigSentinel is allowed to run.

An Action is a fixed binary and fixed arguments, plus optional parameters that
must fully match a regex. There is no code path from model output or scanned
data to a raw argv: callers pass an action ID and, at most, validated values.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

# Must start with a letter, so a value can never be parsed as a command-line option.
UNIT_PATTERN = re.compile(r"[a-z][a-z0-9@._-]{0,63}")
_PLACEHOLDER = re.compile(r"\{([a-z_]+)\}")


@dataclass(frozen=True)
class Action:
    id: str
    binary: str  # bare name only; the runner resolves it to an absolute path
    args: tuple[str, ...] = ()
    use_sudo: bool = False
    timeout: float = 10.0
    max_output: int = 65536
    params: Mapping[str, re.Pattern[str]] = field(default_factory=dict)
    description: str = ""

    def render(self, values: Mapping[str, str]) -> tuple[str, ...]:
        """Validate parameters and substitute them into the arguments.

        Raises ValueError unless the exact expected parameters are given and
        each one fully matches its pattern.
        """
        if set(values) != set(self.params):
            raise ValueError(
                f"action {self.id!r} expects parameters {sorted(self.params)}, "
                f"got {sorted(values)}"
            )
        for name, pattern in self.params.items():
            value = values[name]
            if not isinstance(value, str) or not pattern.fullmatch(value):
                raise ValueError(f"parameter {name!r} failed validation for action {self.id!r}")
        return tuple(_PLACEHOLDER.sub(lambda m: values[m.group(1)], arg) for arg in self.args)


REGISTRY: Mapping[str, Action] = MappingProxyType(
    {
        "discover.sockets": Action(
            id="discover.sockets",
            binary="ss",
            args=("-H", "-tulpn"),
            use_sudo=True,
            timeout=5.0,
            description="Listening sockets with owning processes (needs root for other users' sockets)",
        ),
        "discover.sockets.nopriv": Action(
            id="discover.sockets.nopriv",
            binary="ss",
            args=("-H", "-tulpn"),
            use_sudo=False,
            timeout=5.0,
            description="Same as discover.sockets without sudo; other users' socket owners are hidden",
        ),
        "service.state": Action(
            id="service.state",
            binary="systemctl",
            args=("is-active", "{unit}"),
            timeout=5.0,
            params={"unit": UNIT_PATTERN},
            description="Activity state of a systemd unit",
        ),
        "verify.nginx_syntax": Action(
            id="verify.nginx_syntax",
            binary="nginx",
            args=("-t",),
            use_sudo=True,
            timeout=10.0,
            description="nginx configuration syntax test",
        ),
    }
)