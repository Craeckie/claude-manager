"""Fix a saved log by hand: replace exact strings in it with [MANUAL-xxxxxx].

For what the rules missed and the leak check (or the user) spotted. No HTTP
here; the strings are unredacted material, so nothing in this module logs or
stores them.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Callable

from .log_redact import PLACEHOLDER_SPLIT, json_row

# A single character would be replaced all over the file.
MIN_STRING = 2
# Splits a text and keeps the placeholders, at the odd positions.
_KEEP_PLACEHOLDERS = re.compile(f"({PLACEHOLDER_SPLIT.pattern})")

Token = Callable[[str], str]


def _replace(text: str, strings: list[str], token: Token, counts: dict[str, int]) -> str:
    """Replace every occurrence of `strings` outside existing placeholders.
    Overlapping occurrences become one placeholder, so no part of either is left."""
    parts = _KEEP_PLACEHOLDERS.split(text)
    for i in range(0, len(parts), 2):
        spans = []
        for s in strings:
            at = parts[i].find(s)
            while at >= 0:
                spans.append((at, at + len(s)))
                counts[s] += 1
                at = parts[i].find(s, at + len(s))
        if not spans:
            continue
        spans.sort()
        merged = [spans[0]]
        for start, end in spans[1:]:
            last_start, last_end = merged[-1]
            if start < last_end:
                merged[-1] = (last_start, max(end, last_end))
            else:
                merged.append((start, end))
        out, pos = [], 0
        for start, end in merged:
            out += [parts[i][pos:start], token(parts[i][start:end])]
            pos = end
        out.append(parts[i][pos:])
        parts[i] = "".join(out)
    return "".join(parts)


def _walk(value, fn: Callable[[str], str]):
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, list):
        return [_walk(v, fn) for v in value]
    if isinstance(value, dict):
        return {k: _walk(v, fn) for k, v in value.items()}
    return value


def scrub_line(line: str, strings: list[str], token: Token, counts: dict[str, int]) -> str:
    """One line of a saved log. A JSON-lines row is decoded, replaced value by
    value and dumped the way the redactor wrote it: its text is escaped, so a
    plain replace would miss a string holding a quote or a backslash."""
    body = line.rstrip("\r\n")
    row = json_row(body)
    if row is None:
        return _replace(line, strings, token, counts)
    new = _walk(row, lambda v: _replace(v, strings, token, counts))
    if new == row:
        return line
    return json.dumps(new, ensure_ascii=False, separators=(",", ":")) + line[len(body):]


def rewrite_log(
    path: Path, strings: list[str], token: Token, check: Callable[[int, str], None]
) -> dict[str, int]:
    """Replace `strings` in the log at `path`; returns replacements per string.
    `check(line_number, line)` sees every resulting line (the leak check). The
    file is swapped in whole, and left alone when nothing matched."""
    counts = dict.fromkeys(strings, 0)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".scrub-", suffix=".tmp")
    try:
        # surrogateescape: a log put here by hand need not be valid UTF-8.
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape", newline="") as out, \
                open(path, encoding="utf-8", errors="surrogateescape", newline="\n") as src:
            for number, line in enumerate(src, 1):
                line = scrub_line(line, strings, token, counts)
                out.write(line)
                check(number, line)
        if any(counts.values()):
            os.chmod(tmp, 0o644)  # as an upload; mkstemp's 0600 locks agents out
            os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return counts
