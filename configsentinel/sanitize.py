"""Make untrusted text safe to print or to place in a prompt.

Process names, config text, and model output are all attacker-influenced.
Printing them raw lets them rewrite the terminal (ANSI/OSC sequences, carriage
returns) or visually reorder text (bidirectional overrides).
"""
from __future__ import annotations

import re
from typing import Any

# CSI sequences, OSC sequences (terminated by BEL or ST), and 2-char escapes.
_ANSI = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]"        # CSI ... final byte
    r"|\][^\x07\x1b]*(?:\x07|\x1b\\)?"   # OSC ... BEL or ST
    r"|[@-Z\\-_])"                       # other two-character escapes
)
# C0 controls except tab (\x09) and newline (\x0a), DEL, and C1 controls.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# Bidirectional and zero-width controls used for visual spoofing.
_BIDI = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]")

TRUNCATION_MARK = " [truncated]"


def safe_text(value: Any, limit: int = 2000) -> str:
    text = str(value)
    text = _ANSI.sub("", text)
    text = _CONTROL.sub("", text)
    text = _BIDI.sub("", text)
    if len(text) > limit:
        text = text[:limit] + TRUNCATION_MARK
    return text