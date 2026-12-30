"""Pure-Python ANSI escape stripper and 2D spatial topography parser.

Converts raw terminal text buffers into structured 2D coordinates for buttons
and labeled input fields without screenshots or vision models.
"""

from __future__ import annotations

import re
from typing import Any

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_BUTTON_RE = re.compile(r"\[([^\[\]\n]+?)\]")
_FIELD_RE = re.compile(r"([A-Za-z][A-Za-z0-9 _-]{0,30}):")


def strip_ansi(text: str) -> str:
    """Remove ANSI CSI escape sequences from a text buffer."""
    if not isinstance(text, str):
        raise ValueError("ANSI buffer must be a string.")
    return _ANSI_ESCAPE_RE.sub("", text)


def parse_ansi_grid(buffer: str) -> dict[str, Any]:
    """Parse a terminal buffer into a 2D coordinate grid and UI elements."""
    cleaned = strip_ansi(buffer)
    if not cleaned:
        return {"rows": 0, "cols": 0, "lines": [], "elements": []}

    lines = cleaned.splitlines()
    cols = max((len(line) for line in lines), default=0)
    elements: list[dict[str, Any]] = []

    for row_idx, line in enumerate(lines):
        for match in _BUTTON_RE.finditer(line):
            label = match.group(1).strip()
            if not label:
                continue
            elements.append(
                {
                    "kind": "button",
                    "label": label,
                    "row": row_idx,
                    "col": match.start(),
                    "end_col": match.end(),
                }
            )
        for match in _FIELD_RE.finditer(line):
            label = match.group(1).strip()
            if not label:
                continue
            elements.append(
                {
                    "kind": "field",
                    "label": label,
                    "row": row_idx,
                    "col": match.start(),
                    "end_col": match.end(),
                }
            )

    return {
        "rows": len(lines),
        "cols": cols,
        "lines": lines,
        "elements": elements,
    }
