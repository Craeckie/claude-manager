"""The scrubbing core. No HTTP, no Django imports beyond the app config.

Wraps `redact.log_redact.Redactor` (the canonical redactor; it is also a
stdlib-only CLI, `python3 redact/log_redact.py`) with the two primitives the
view needs:
line-at-a-time redaction, and a post-hoc leak check over the redacted output.
"""

from __future__ import annotations

import bisect
import functools
import ipaddress
import re
from collections import Counter
from typing import Callable, Iterable, Iterator
from urllib.parse import urlsplit

from .log_redact import (
    DISPNAME_BODY, JSON_ID_FIELDS, KEEP_EXACT, KEEP_NETS, KEEP_REALMS, PASSWORD_KEEP,
    PLACEHOLDER_SPLIT, PRIVATE_NETS, RULES, SQL_MARKER, SQL_PART, TAILSCALE_NETS,
    URL_KEEP_HOST_ONLY, CustomEntryError, Redactor, _SSID_SKIP, compile_custom, is_labelled_name,
    json_row, keep_username, label_key,
)

__all__ = ["redact_stream", "leak_check", "LeakList", "Redactor", "CustomEntryError"]

# How many leak hits a LeakList keeps for showing.
MAX_LISTED_LEAKS = 200

# Receives (kind, readable string) for each thing the leak check flags.
Found = Callable[[str, str], None]


class LeakList:
    """The strings the leak check flagged, with their line numbers, for the person
    who sent the log. They are unredacted: response only, never disk or a log line.
    Set `line` before each leak_check() call that gets `add`."""

    def __init__(self) -> None:
        self.hits: list[dict] = []
        self.omitted = 0
        self.line = 0

    def add(self, kind: str, value: str) -> None:
        if len(self.hits) < MAX_LISTED_LEAKS:
            self.hits.append({"line": self.line, "kind": kind, "value": value})
        else:
            self.omitted += 1


def redact_stream(lines: Iterable[str], redactor: Redactor) -> Iterator[str]:
    """Scrub each line in turn. Safe to use line-at-a-time: no rule in RULES
    spans a newline, so this keeps memory constant on a large journal."""
    for line in lines:
        yield redactor.scrub(line)


# The leak check asks one question: does anything in the *output* still look
# like something the redactor was supposed to catch? So the shapes come from
# the redactor's own RULES rather than from a second hand-written set. A
# hand-rolled copy is how this check goes quietly vacuous — the first version
# of it could not match a `::`-compressed IPv6 address, which is precisely the
# gap that once let a real address through.
#
# Since idea #136, private/Tailscale addresses and *.ts.net names are kept by
# default (they carry nothing outside the tailnet they came from), so a
# surviving one is no longer a leak -- only genuinely public IPs, emails, and
# (since idea #130) a surviving tailnet login, stable node ID, Wi-Fi SSID, or
# a URL whose query string wasn't stripped get flagged here.
_RULE = dict(RULES)
_EMAIL_RE = re.compile(_RULE["email"])
_IPV4_RE = re.compile(_RULE["ipv4"])
_IPV6_RE = re.compile(_RULE["ipv6"])
_LOGIN_RE = re.compile(_RULE["login"])
_STABLEID_RE = re.compile(_RULE["stableid"])
_SSID_RE = re.compile(_RULE["ssid"])
_URL_RE = re.compile(_RULE["url"])
# idea #488 (Zulip). These rules can't match their own placeholders except
# where noted, so any hit in the output is a value that got through.
_OAUTH_RE = re.compile(_RULE["oauth"])
_ZREQUESTER_RE = re.compile(_RULE["zrequester"])
_ZUSERNAME_RE = re.compile(_RULE["zusername"])  # value may be placeholders
_PUSHTOKEN_RE = re.compile(_RULE["pushtoken"])  # 'token': value may be one
_UUID_RE = re.compile(_RULE["uuid"])
_UPLOAD_RE = re.compile(_RULE["uploadpath"])    # value may be a placeholder
_CAPPATH_RE = re.compile(_RULE["cappath"])
# Credentials and the other stacks' identifiers. Placeholders contain no
# character these values can start with, except where noted.
_SECRET_RE = re.compile(_RULE["secret"])
_AUTHHEADER_RE = re.compile(_RULE["authheader"])
_PASSWORD_RE = re.compile(_RULE["password"])      # value may be a flag ("false")
_SID_RE = re.compile(_RULE["sid"])
_MXID_RE = re.compile(_RULE["mxid"])
# idea #1017. Both rules skip placeholders, so every hit is a survivor.
_MXREF_RE = re.compile(_RULE["mxref"])
_USERNAME_RE = re.compile(_RULE["username"])      # value may be a service user
_CERTCN_RE = re.compile(_RULE["certcn"])          # value may be a placeholder
_OVPNPEER_RE = re.compile(_RULE["ovpnpeer"])
_ZTID_RE = re.compile(_RULE["ztid"])
_SSHUSER_RE = re.compile(_RULE["sshuser"])
# Media links/ids and share/session paths (idea #870). Their placeholders hold
# no host and no character an id can start with, so every hit is a survivor.
_MEDIALINK_RE = re.compile(_RULE["medialink"])
_MEDIAID_RE = re.compile(_RULE["mediaid"])
_SESSIONPATH_RE = re.compile(_RULE["sessionpath"])
# The redactor's dispname rule needs a raw email after the name; in the
# output that email is "<[USER-…]@[DOMAIN-…]>" (or still raw, if missed).
_DISPNAME_RE = re.compile(
    r"(?:(?<=[\['\"(])|(?<=, )|(?<=: ))" + DISPNAME_BODY
    + r"(?=<(?:\[USER-[0-9a-f]+\]|[A-Za-z0-9._%+-]+)@)"
)
# A scrubbed SSID is itself a quoted string ("[SSID-xxxxxx]") and would
# otherwise re-trip the ssidq/ssidk alternatives on the *output*.
_PLACEHOLDER_RE = re.compile(r"^\[[A-Z0-9]+-[0-9a-f]+\]$")
_PLACEHOLDER_END_RE = re.compile(r"\[[A-Z0-9]+-[0-9a-f]+\]$")
_ALL_PLACEHOLDERS_RE = re.compile(r"^(?:\[[A-Z0-9]+-[0-9a-f]+\]|@|%40)+$")


def _ip_is_kept(text: str) -> bool:
    candidate = text
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return True  # not really an address (e.g. a truncated MAC-like group) — ignore
    if candidate in KEEP_EXACT:
        return True
    return any(
        addr in net for net in (*KEEP_NETS, *PRIVATE_NETS, *TAILSCALE_NETS)
    )


# A four-part package version (`1:25.3.2.8+dfsg-1`, `8:6.9.12.98+dfsg1`) is not
# an address. The redactor leaves these alone too (its ipv6 rule swallows the
# `1:25` first), so the check must not flag them or real hits drown in them.
_VERSION_EPOCH_RE = re.compile(r"(?<![\w:.])\d{1,2}:$")
_VERSION_SUFFIX_RE = re.compile(r"(?:\+(?:dfsg|deb|b|git|ds)|~|-\d+(?:ubuntu|deb|build))", re.I)


def _is_package_version(line: str, m: re.Match) -> bool:
    return bool(
        _VERSION_EPOCH_RE.search(line[max(0, m.start() - 4):m.start()])
        or _VERSION_SUFFIX_RE.match(line, m.end())
    )


def _named_fields(value) -> Iterator[str]:
    """The values of user-name fields, anywhere in a JSON row, still readable."""
    if isinstance(value, list):
        for v in value:
            yield from _named_fields(v)
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(v, str) and label_key(k) and is_labelled_name(v):
                yield v
            else:
                yield from _named_fields(v)


def _string_values(value) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for v in value:
            yield from _string_values(v)
    elif isinstance(value, dict):
        for v in value.values():
            yield from _string_values(v)


@functools.lru_cache(maxsize=8)
def _custom_matchers(terms: tuple[str, ...], patterns: tuple[str, ...]) -> list[re.Pattern[str]]:
    return compile_custom(list(terms), list(patterns))


def _holes(text: str) -> list[tuple[int, int]]:
    """Where the placeholders are, in order."""
    return [m.span() for m in PLACEHOLDER_SPLIT.finditer(text)]


def _report(
    found: Found, kind: str, text: str, start: int, end: int, holes: list[tuple[int, int]]
) -> None:
    """Report text[start:end] without any placeholder, or part of one, inside it:
    each readable piece that is worth replacing (2+ characters, not punctuation
    alone) goes to `found`. `holes` is `_holes(text)`."""
    pos = start
    for i in range(bisect.bisect_right(holes, start, key=lambda h: h[1]), len(holes)):
        hole_start, hole_end = holes[i]
        if hole_start >= end:
            break
        _piece(found, kind, text[pos:max(pos, hole_start)])
        pos = hole_end
    _piece(found, kind, text[pos:max(pos, end)])


def _piece(found: Found, kind: str, piece: str) -> None:
    piece = piece.strip()
    if len(piece) > 1 and any(c.isalnum() for c in piece):
        found(kind, piece)


def _report_names(found: Found, text: str, names: list[str]) -> None:
    """Every occurrence of each name in `text`, any case, in its original spelling."""
    for segment in PLACEHOLDER_SPLIT.split(text):
        folded, origin = [], []  # casefold() can lengthen: map back to `segment`
        for i, ch in enumerate(segment):
            for c in ch.casefold():
                folded.append(c)
                origin.append(i)
        haystack = "".join(folded)
        for name in names:
            needle = name.casefold()
            at = haystack.find(needle) if needle else -1
            while at >= 0:
                _piece(found, "literal_name", segment[origin[at]:origin[at + len(needle) - 1] + 1])
                at = haystack.find(needle, at + len(needle))


def _custom_hits(text: str, matchers: list[re.Pattern[str]], found: Found | None = None) -> int:
    """User entries still readable in `text`. The redactor's own placeholders are
    cut out first: a pattern like `\\d+` or a term like "term" would otherwise
    match the hex or the kind inside `[TERM-0a1b2c]` and flag every line."""
    n = 0
    for segment in PLACEHOLDER_SPLIT.split(text):
        for rx in matchers:
            for m in rx.finditer(segment):
                if m.end() > m.start():
                    n += 1
                    if found and len(m.group()) > 1:
                        found("custom_term", m.group())
    return n


def leak_check(
    line: str,
    names: list[str] | None = None,
    terms: list[str] | None = None,
    patterns: list[str] | None = None,
    found: Found | None = None,
) -> Counter:
    """Count anything in `line` that still looks like a public IPv4/IPv6
    address or an email — i.e. something the redactor should have caught but
    didn't — minus the keep-list (loopback, multicast, TEST-NET, private,
    Tailscale, ::1, ...). A JSON-lines row is checked value by value,
    decoded, the way the redactor scrubbed it. The user's own `terms` (whole
    words, any case, with the variants the redactor matches) and `patterns` (regexes) count as `custom_term` when one is
    still there.

    `found` also receives (kind, string) for what was flagged: only the part to
    replace, without its label and placeholders. It does not change the counts."""
    matchers = _custom_matchers(tuple(terms or ()), tuple(patterns or ())) if (terms or patterns) else []
    row = json_row(line.rstrip("\r\n"))
    if row is not None:
        hits: Counter = Counter()
        for value in _string_values(row):
            hits.update(_leak_check_entry(value, found))
            if matchers:
                if n := _custom_hits(value, matchers, found):
                    hits["custom_term"] += n
        for value in _named_fields(row):
            hits["username"] += 1
            if found:
                _report(found, "username", value, 0, len(value), _holes(value))
        for key in JSON_ID_FIELDS:
            value = row.get(key)
            if isinstance(value, str) and value and not _PLACEHOLDER_RE.match(value):
                hits["jsonid"] += 1
                if found:
                    _report(found, "jsonid", value, 0, len(value), _holes(value))
    else:
        hits = _leak_check_entry(line, found)
        if matchers and (n := _custom_hits(line, matchers, found)):
            hits["custom_term"] += n
    if names:
        # Any case, as the redactor matches them; placeholders cut out first so a
        # name like "name" does not flag every `[NAME-...]`.
        folded = [seg.casefold() for seg in PLACEHOLDER_SPLIT.split(line)]
        for name in names:
            if name and any(name.casefold() in seg for seg in folded):
                hits["literal_name"] += 1
        if found and hits["literal_name"]:  # rare, and the walk is per character
            for text in _string_values(row) if row is not None else (line,):
                _report_names(found, text, names)
    return hits


def _doh_path_survived(url: str) -> bool:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return False
    return (parsed.hostname or "").lower() in URL_KEEP_HOST_ONLY and parsed.path not in ("", "/")


def _leak_check_entry(line: str, found: Found | None = None) -> Counter:
    hits: Counter = Counter()
    holes: list[tuple[int, int]] | None = None

    def report(kind: str, start: int, end: int) -> None:
        nonlocal holes
        if found:
            if holes is None:
                holes = _holes(line)
            _report(found, kind, line, start, end, holes)

    def hit(kind: str, m: re.Match, group: str | int = 0) -> None:
        hits[kind] += 1
        report(kind, *m.span(group))

    for m in _EMAIL_RE.finditer(line):
        hit("email", m)

    for m in _IPV4_RE.finditer(line):
        if not _ip_is_kept(m.group()) and not _is_package_version(line, m):
            hit("ipv4", m)

    for m in _IPV6_RE.finditer(line):
        if not _ip_is_kept(m.group()):
            hit("ipv6", m)

    for m in _LOGIN_RE.finditer(line):
        hit("login", m, "loginval")

    for m in _STABLEID_RE.finditer(line):
        hit("stableid", m)

    for m in _SSID_RE.finditer(line):
        group = next((g for g in ("ssidq", "ssidu", "ssidk") if m.group(g)), 0)
        inner = (m.group(group) if group else "").strip()
        if inner in _SSID_SKIP or _PLACEHOLDER_RE.match(inner):
            continue
        hit("ssid", m, group)

    for m in _URL_RE.finditer(line):
        # A kept diagnostic URL (tailscale.com, a DoH provider) has no query
        # string once scrubbed; one still carrying "?" means the query --
        # which always holds the identifying material -- survived. A DoH
        # provider is cut to scheme://host, so any path left on one is a
        # profile or device id that survived.
        if "?" in m.group() or _doh_path_survived(m.group()):
            hit("url", m)

    for m in _OAUTH_RE.finditer(line):
        hits["oauth"] += 1
        # The value is the tail, as the redactor cuts it; the label stays.
        if found and (tail := re.search(r"[0-9A-Za-z._~+/-]{8,}={0,2}$", m.group())):
            report("oauth", m.start() + tail.start(), m.end())
    for m in _ZREQUESTER_RE.finditer(line):
        group = next(g for g in ("zrealm", "zsub", "zin") if m.group(g))
        # "] in word" after a placeholder is prose, not send_email's list of recipients.
        if group == "zin" and _PLACEHOLDER_END_RE.search(line, max(0, m.start() - 40), m.start() - 4):
            continue
        if m.group(group).lower() not in KEEP_REALMS:
            hit("zrequester", m, group)
    for m in _ZUSERNAME_RE.finditer(line):
        if not _ALL_PLACEHOLDERS_RE.match(m.group("zuval")):
            hit("zusername", m, "zuval")
    for m in _PUSHTOKEN_RE.finditer(line):
        if not _PLACEHOLDER_RE.match(m.group()):
            hit("pushtoken", m)
    for m in _UUID_RE.finditer(line):
        hit("uuid", m)
    for m in _DISPNAME_RE.finditer(line):
        group = "dnameq" if m.group("dnameq") else "dnameu"
        if not _PLACEHOLDER_RE.match(m.group(group)):
            hit("dispname", m, group)
    for m in _UPLOAD_RE.finditer(line):
        # The rule's value stops before "]", so the placeholder lacks its own.
        if not _PLACEHOLDER_RE.match(m.group("upval") + "]"):
            hit("uploadpath", m, "upval")
    for m in _CAPPATH_RE.finditer(line):
        hit("cappath", m, "capval")

    for m in _SECRET_RE.finditer(line):
        hit("secret", m)
    for m in _AUTHHEADER_RE.finditer(line):
        hit("authheader", m, "ahval")
    for m in _PASSWORD_RE.finditer(line):
        if m.group("pwval").lower() not in PASSWORD_KEEP:
            hit("password", m, "pwval")
    for m in _SID_RE.finditer(line):
        hit("sid", m, "sidval")
    for m in _MXID_RE.finditer(line):
        hits["mxid"] += 1
        report("mxid", m.start(), m.end("mxserver"))  # without the port
    for m in _MXREF_RE.finditer(line):
        hits["mxref"] += 1
        # Without the path or sigil that stays.
        start = next((m.start(g) for g in ("mcserver", "mdserver", "evid", "evold", "rmid")
                      if m.group(g)), m.start())
        report("mxref", start, m.end())
    for m in _USERNAME_RE.finditer(line):
        group = "unreq" if m.group("unreq") else "unval"
        if not keep_username(m.group(group)):
            hit("username", m, group)
    for m in _CERTCN_RE.finditer(line):
        if not _PLACEHOLDER_RE.match(m.group("cnval") + "]"):
            hit("certcn", m, "cnval")
    for m in _OVPNPEER_RE.finditer(line):
        hit("ovpnpeer", m)
    for m in _ZTID_RE.finditer(line):
        hit("ztid", m)
    for m in _SSHUSER_RE.finditer(line):
        # A scrubbed Matrix id ("for user @[USER-...]") leaves just its "@".
        if m.group().strip("@.-_"):
            hit("sshuser", m)

    for m in _MEDIALINK_RE.finditer(line):
        hit("medialink", m)
    for m in _MEDIAID_RE.finditer(line):
        hit("mediaid", m, next(g for g in ("mival", "mlval", "msval") if m.group(g)))
    for m in _SESSIONPATH_RE.finditer(line):
        hit("sessionpath", m, "spval")

    marker = SQL_MARKER.search(line)
    if marker:
        for m in SQL_PART.finditer(line, marker.end()):
            group = next((g for g in ("sqllit", "sqlkey", "sqlrow") if m.group(g)), None)
            if group and not _PLACEHOLDER_RE.match(m.group(group)):
                hit("sql", m, group)

    return +hits
