"""The check contract: a pure function from a snapshot to findings."""
from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol

from ..discovery import HostSnapshot
from ..findings import Finding


class Check(Protocol):
    id: str
    title: str
    version: int

    def run(self, snapshot: HostSnapshot) -> Iterable[Finding]: ...