"""Tiny JSONC-tolerant parser.

Claude Desktop, Cursor, and VS Code all accept JSON-with-comments and
trailing commas in MCP config files. We strip comments + trailing commas
in-place, preserving offsets so downstream line tracking still lines up.
``json.loads`` then handles the rest.
"""

from __future__ import annotations

import json
from typing import Any


def strip_jsonc(source: str) -> str:
    """Remove ``//`` and ``/* */`` comments and trailing commas.

    Preserves whitespace + newlines so line numbers from ``locate`` remain
    accurate. Strings are passed through verbatim.
    """
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        # Strings
        if ch == '"':
            end = _string_end(source, i)
            out.append(source[i : end + 1])
            i = end + 1
            continue
        # Line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            j = source.find("\n", i)
            j = n if j == -1 else j
            # Replace with spaces to keep column positions stable.
            out.append(" " * (j - i))
            i = j
            continue
        # Block comment
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            end = source.find("*/", i + 2)
            if end == -1:
                out.append(" " * (n - i))
                i = n
            else:
                end += 2
                # Replace, keeping newlines so line numbers don't shift.
                chunk = source[i:end]
                out.append("".join(c if c == "\n" else " " for c in chunk))
                i = end
            continue
        out.append(ch)
        i += 1
    stripped = "".join(out)
    # Strip trailing commas: `, ]` or `, }` (allowing whitespace between).
    cleaned: list[str] = []
    j = 0
    m = len(stripped)
    while j < m:
        ch = stripped[j]
        if ch == ",":
            k = j + 1
            while k < m and stripped[k] in " \t\r\n":
                k += 1
            if k < m and stripped[k] in "]}":
                # Skip the comma; preserve following whitespace.
                cleaned.append(" ")
                j += 1
                continue
        if ch == '"':
            end = _string_end(stripped, j)
            cleaned.append(stripped[j : end + 1])
            j = end + 1
            continue
        cleaned.append(ch)
        j += 1
    return "".join(cleaned)


def _string_end(source: str, start: int) -> int:
    i = start + 1
    n = len(source)
    while i < n:
        ch = source[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            return i
        i += 1
    return n - 1


def parse_jsonc(source: str) -> Any:
    """Parse JSONC. Raises ``json.JSONDecodeError`` on failure."""
    return json.loads(strip_jsonc(source))


def locate_line(source: str, dotted_path: str) -> int:
    """Approximate 1-based line for a dotted JSON path.

    Walks the *original* source (so comments/trailing-commas don't shift
    line numbers) using a simple offset scanner. Falls back to line 1 if
    the path doesn't resolve. Good enough for linter messages -- mirrors
    the JS sibling's ``locate`` accuracy contract.
    """
    if not dotted_path:
        return 1
    segments = dotted_path.split(".")
    offset = _skip_ws(source, 0)
    for seg in segments:
        ch = source[offset] if offset < len(source) else ""
        if ch == "{":
            offset = _find_key(source, offset, seg)
            if offset < 0:
                return 1
        elif ch == "[":
            try:
                idx = int(seg)
            except ValueError:
                return 1
            offset = _find_index(source, offset, idx)
            if offset < 0:
                return 1
        else:
            return 1
    # offset now points at the value start; convert to 1-based line.
    line = 1
    for i in range(min(offset, len(source))):
        if source[i] == "\n":
            line += 1
    return line


# ---------------------------------------------------------------------------
# Path-walking helpers (operate on raw source, including comments).
# ---------------------------------------------------------------------------


def _skip_ws(source: str, i: int) -> int:
    n = len(source)
    while i < n:
        ch = source[i]
        if ch in " \t\r\n":
            i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            j = source.find("\n", i)
            i = n if j == -1 else j
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            end = source.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        break
    return i


def _scan_value_end(source: str, i: int) -> int:
    i = _skip_ws(source, i)
    if i >= len(source):
        return i
    ch = source[i]
    if ch == '"':
        return _string_end(source, i) + 1
    if ch in "{[":
        return _matching(source, i) + 1
    if source.startswith("true", i):
        return i + 4
    if source.startswith("false", i):
        return i + 5
    if source.startswith("null", i):
        return i + 4
    j = i
    while j < len(source) and source[j] in "-+0123456789.eE":
        j += 1
    return j


def _matching(source: str, start: int) -> int:
    open_ch = source[start]
    close_ch = "}" if open_ch == "{" else "]"
    depth = 0
    i = start
    n = len(source)
    while i < n:
        ch = source[i]
        if ch == '"':
            i = _string_end(source, i) + 1
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def _find_key(source: str, start: int, name: str) -> int:
    if source[start] != "{":
        return -1
    i = start + 1
    n = len(source)
    while i < n:
        i = _skip_ws(source, i)
        if i >= n or source[i] == "}":
            return -1
        if source[i] != '"':
            return -1
        end = _string_end(source, i)
        if end < 0:
            return -1
        try:
            key = json.loads(source[i : end + 1])
        except json.JSONDecodeError:
            return -1
        i = _skip_ws(source, end + 1)
        if i >= n or source[i] != ":":
            return -1
        i = _skip_ws(source, i + 1)
        if key == name:
            return i
        i = _scan_value_end(source, i)
        i = _skip_ws(source, i)
        if i < n and source[i] == ",":
            i += 1
        elif i < n and source[i] == "}":
            return -1
        else:
            return -1
    return -1


def _find_index(source: str, start: int, target: int) -> int:
    if source[start] != "[":
        return -1
    i = start + 1
    n = len(source)
    cur = 0
    while i < n:
        i = _skip_ws(source, i)
        if i >= n or source[i] == "]":
            return -1
        if cur == target:
            return i
        i = _scan_value_end(source, i)
        i = _skip_ws(source, i)
        if i < n and source[i] == ",":
            i += 1
            cur += 1
        elif i < n and source[i] == "]":
            return -1
        else:
            return -1
    return -1
