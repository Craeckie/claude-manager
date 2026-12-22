"""The /redact/ screen.

Two upload paths, both explicitly avoiding Django's multipart handler (which
spills anything over FILE_UPLOAD_MAX_MEMORY_SIZE to a temp file on disk — the
one thing a log-redaction feature must never do):

- POST /redact/upload/  — JS path. Raw body, Content-Type: application/
  octet-stream, filename in X-Filename. Django never parses this as a form,
  so request.POST stays empty and the body stream is read directly here.
- POST /redact/preview/ — raw body like upload, but the redacted text comes
  back as JSON and nothing is written under LOG_ANALYSIS_ROOT (the log-uploader
  app's "redact & copy").
- All three read the user's own words and regexes from the X-Redact-Terms and
  X-Redact-Patterns headers (base64 of a JSON list), never the query string, and
  never store them.
- POST /redact/paste/   — JS-off fallback. An ordinary urlencoded POST (a
  <textarea>), bounded by DATA_UPLOAD_MAX_MEMORY_SIZE (16 MB, already raised
  for the screenshot-upload path) rather than the multipart temp-file path.
- POST /redact/scrub/ and /redact/delete/ — fix or remove a saved log.

upload, preview, paste and scrub answer with the original strings (what was
replaced, what the leak check flagged). Those go in the response to whoever sent
them and nowhere else: not the saved log, the stats file, the state dir or a log
line. Such responses are `no-store`.
"""

from __future__ import annotations

import base64
import binascii
import itertools
import json
import os
import re
from collections import Counter
from pathlib import Path

from django.conf import settings
from django.core.exceptions import SuspiciousFileOperation
from django.http import HttpResponse, JsonResponse
from django.shortcuts import render
from django.utils.cache import patch_vary_headers
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_GET, require_POST

from . import logcat, paths, scrub, state
from .engine import CustomEntryError, LeakList, Redactor, leak_check, redact_stream
from .log_redact import MAX_CUSTOM_ENTRIES, PROFILES, compile_custom, looks_like_build_log

MAX_UPLOAD_BYTES = 64 * 1024 * 1024
_CHUNK_SIZE = 65536
_HEADER_PEEK = 8
_PREVIEW_LINES = 20
_PROFILE_PEEK_LINES = 200

ARCHIVE_MAGICS = (
    b"PK\x03\x04",  # zip
    b"\x1f\x8b",  # gzip
    b"BZh",  # bzip2
    b"\xfd7zXZ",  # xz
)


class ArchiveRejected(Exception):
    pass


class UploadTooLarge(Exception):
    pass


def _parse_hosts(raw: str) -> list[str]:
    # Accepts either newline- or comma-separated; the form textarea uses
    # newlines (one name per line, matching log_redact.py's --hosts-file).
    hosts: list[str] = []
    for chunk in raw.replace(",", "\n").splitlines():
        name = chunk.strip()
        if name:
            hosts.append(name)
    return hosts


class CustomHeaderError(Exception):
    """X-Redact-Terms / X-Redact-Patterns that cannot be read or used."""

    def __init__(self, message, kind="", index=None):
        super().__init__(message)
        self.kind = kind
        self.index = index

    def response(self):
        body = {"error": str(self)}
        if self.kind:
            body["kind"] = self.kind
        if self.index is not None:
            body["index"] = self.index
        return JsonResponse(body, status=400)


def _header_entries(request, header):
    """A list of strings from a header holding base64 of a UTF-8 JSON list. The
    entries go in headers, never the query string, so they stay out of access
    logs and URLs; they are not stored anywhere and not logged."""
    raw = request.headers.get(header, "").strip()
    if not raw:
        return []
    try:
        decoded = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True).decode("utf-8")
        entries = json.loads(decoded)
    except (binascii.Error, ValueError):  # UnicodeDecodeError and JSONDecodeError are ValueErrors
        raise CustomHeaderError(f"{header} is not base64 of a UTF-8 JSON list") from None
    if not isinstance(entries, list) or not all(isinstance(e, str) for e in entries):
        raise CustomHeaderError(f"{header} must be a JSON list of strings")
    if len(entries) > MAX_CUSTOM_ENTRIES:
        raise CustomHeaderError(f"{header} has more than {MAX_CUSTOM_ENTRIES} entries")
    return entries


def _custom_entries(request):
    """(terms, patterns) the user sent for this request, validated. Raises
    CustomHeaderError, which `.response()` turns into a 400 naming the entry."""
    terms = _header_entries(request, "X-Redact-Terms")
    patterns = _header_entries(request, "X-Redact-Patterns")
    try:
        compile_custom(terms, patterns)
    except CustomEntryError as exc:
        raise CustomHeaderError(str(exc), exc.kind, exc.index) from None
    return terms, patterns


def _not_configured(request, exc=None):
    return render(
        request, "redact/_not_configured.html", {"reason": str(exc) if exc else ""},
        status=409,
    )


def _index_context(selected="", hosts_text=None, **extra):
    """Everything index.html needs besides the not-configured flag. `selected` is
    shown in the picker and its logs are listed -- the "is this log new" view."""
    selected = (selected or "").strip()
    if paths.is_valid_case_name(selected):
        selected = paths.canonical_case_name(selected)
    valid = paths.is_valid_case_name(selected) and not paths.is_reserved(selected)
    if hosts_text is None:
        hosts_text = "\n".join(state.load_hosts(selected)) if valid else ""
    project_cases, other_cases = paths.picker_cases()
    context = {
        "not_configured": False,
        "root": str(paths.log_analysis_root()),
        "project_cases": project_cases,
        "other_cases": other_cases,
        "selected_case": selected,
        "selected_logs": paths.case_logs(selected) if valid else [],
        "hosts_text": hosts_text,
    }
    context.update(extra)
    return context


@require_GET
def index(request):
    try:
        paths.log_analysis_root()
    except paths.NotConfigured:
        return render(request, "redact/index.html", {"not_configured": True})
    return render(
        request, "redact/index.html", _index_context(request.GET.get("case", ""))
    )


def _stream_lines_from(read):
    """read: a callable(size) -> bytes, e.g. HttpRequest.read. Yields decoded
    text lines. Raises ArchiveRejected / UploadTooLarge as guards trip.
    Never touches request.body — only ever calls read(n) for bounded chunks."""
    header = b""
    while len(header) < _HEADER_PEEK:
        chunk = read(_HEADER_PEEK - len(header))
        if not chunk:
            break
        header += chunk
    if any(header.startswith(magic) for magic in ARCHIVE_MAGICS):
        raise ArchiveRejected()

    total = len(header)
    if total > MAX_UPLOAD_BYTES:
        raise UploadTooLarge()

    buf = header
    while True:
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            yield (line + b"\n").decode("utf-8", errors="replace")
        chunk = read(_CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_UPLOAD_BYTES:
            raise UploadTooLarge()
        buf += chunk
    if buf:
        yield buf.decode("utf-8", errors="replace")


def _resolve_profile(requested, case_name, head_lines):
    """`auto` picks `build` for a case listed in REDACT_BUILD_CASES or when the
    first lines look like package-manager / image-build output."""
    if requested in PROFILES:
        return requested
    if case_name.lower() in settings.REDACT_BUILD_CASES:
        return "build"
    return "build" if looks_like_build_log("".join(head_lines)) else "default"


def _write_stats(stats_path, stats, leak_hits, line_count, logfilter=None, profile="default",
                 custom=(0, 0)):
    total = sum(stats.values())
    lines = [f"{total} replacements:"]
    for kind, n in stats.most_common():
        lines.append(f"  {kind:<9} {n}")
    lines.append("")
    if logfilter is not None and logfilter.detected:
        # Before/after counts, so the next person can tell whether the filter cut
        # what it claimed to -- and so a misdetect is visible instead of silent.
        if logfilter.scoped_to:
            # logcat already ran --uid=<pkg> to produce this export (the
            # package: header only exists on that branch of the producer), so
            # the process filter would only drop this app's own tags. Skipped
            # entirely rather than run and report 0 dropped, so the stats say
            # *why* nothing was subtracted instead of leaving it to be assumed.
            lines.append(
                f"format: android-logcat — scoped by logcat to {logfilter.scoped_to}, "
                f"process filter skipped, {logfilter.kept} lines kept"
            )
        else:
            lines.append(
                f"format: android-logcat — {logfilter.dropped} lines dropped "
                f"(not from the anchored process), {logfilter.kept} kept"
            )
        if logfilter.continuations_kept:
            # A continuation line is kept by inheriting the fate of the entry
            # above it in its buffer, never on its own merits. That inheritance
            # being silent is what let a foreign continuation read as clean, so
            # it gets a number of its own.
            lines.append(
                f"  {logfilter.continuations_kept} continuation lines kept "
                "(inherited from the entry above)"
            )
        if logfilter.kept_body == 0:
            # Nothing survived the process filter. Silently, that would read
            # as "leak check: clean" on a file of header and dividers alone,
            # so it is loud instead of green.
            lines.append(
                "WARNING: no log lines survived the process filter — the export "
                "contains no recognised process; nothing to analyse"
            )
    if profile != "default":
        lines.append(f"profile: {profile}")
    if any(custom):
        # Counts only: the entries themselves are never written down.
        lines.append(f"custom entries: {custom[0]} terms, {custom[1]} patterns")
    lines.append(f"{line_count} lines scrubbed")
    lines += _leak_section(leak_hits)
    stats_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _leak_section(leak_hits, own_words_checked=True):
    """The last lines of a stats file."""
    note = "" if own_words_checked else " (own words not re-checked)"
    if not leak_hits:
        return ["leak check: clean" + note]
    lines = [f"LEAK CHECK — unredacted matches found{note}:"]
    for kind, n in leak_hits.most_common():
        lines.append(f"  {kind:<16} {n}")
    return lines


def _update_stats(stats_path, replaced, leak_hits, own_words_checked):
    """After a manual scrub: keep the upload's tally, format and profile lines,
    add to the manual count and replace the leak-check section."""
    if stats_path.is_symlink():
        return
    old = stats_path.read_text(encoding="utf-8").splitlines() if stats_path.exists() else []
    lines = []
    for line in old:
        if line.startswith(("LEAK CHECK", "leak check:")):
            break
        if m := re.fullmatch(r"manual replacements: (\d+)", line):
            replaced += int(m.group(1))
        else:
            lines.append(line)
    lines.append(f"manual replacements: {replaced}")
    lines += _leak_section(leak_hits, own_words_checked)
    stats_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class _Run:
    """One redaction pass over a stream: the redactor, the logcat filter and the
    leak check, shared by the upload paths (which write the lines to a case) and
    the preview (which returns them). `lines()` is a generator; `line_count`,
    `leak_hits` and `leaks` are complete once it is exhausted."""

    def __init__(self, redactor, logfilter, hosts, profile, source, terms=(), patterns=()):
        self.redactor = redactor
        self.logfilter = logfilter
        self.hosts = hosts
        self.terms = list(terms)
        self.patterns = list(patterns)
        self.profile = profile
        self._source = source
        self.line_count = 0
        self.leak_hits = Counter()
        self.leaks = LeakList()

    def redacted(self):
        """What was replaced, with the original text: for the response only."""
        return [
            {"kind": kind, "value": value, "placeholder": placeholder, "count": count}
            for (kind, value), (placeholder, count) in self.redactor.values.items()
        ]

    def lines(self):
        # Subtraction before scrubbing: an Android logcat export is the whole
        # device's log, and the redactor's rules were written for daemon and
        # server logs. The filter drops every other process's lines before they
        # can be written; it is the identity function for anything that is not
        # logcat.
        for scrubbed in redact_stream(self.logfilter.run(self._source), self.redactor):
            self.line_count += 1
            self.leaks.line = self.line_count
            self.leak_hits.update(leak_check(
                scrubbed, self.hosts, self.terms, self.patterns, found=self.leaks.add,
            ))
            yield scrubbed


def _grouped_redacted(redacted):
    """[{kind, entries}] for the page, the most frequent kind first."""
    kinds: dict[str, list] = {}
    for entry in redacted:
        kinds.setdefault(entry["kind"], []).append(entry)
    return [
        {"kind": kind, "entries": entries}
        for kind, entries in sorted(
            kinds.items(), key=lambda item: -sum(e["count"] for e in item[1])
        )
    ]


def _leak_view(case_name, filename, leak_hits, leaks):
    """What redact/_leaks.html needs: one checkbox per flagged string, with the
    lines it was seen on."""
    groups: dict[tuple[str, str], list[int]] = {}
    for hit in leaks.hits:
        lines = groups.setdefault((hit["kind"], hit["value"]), [])
        if hit["line"] not in lines:
            lines.append(hit["line"])
    return {
        "case": case_name,
        "filename": filename,
        "leak_hits": dict(leak_hits),
        "groups": [
            {"kind": kind, "value": value, "lines": lines}
            for (kind, value), lines in groups.items()
        ],
        "omitted": leaks.omitted,
    }


def _no_store(response):
    response["Cache-Control"] = "no-store"
    return response


def _profile_error(profile):
    if profile not in ("auto", *PROFILES):
        return {"error": f"unknown profile {profile!r}"}
    return None


def _start_run(read, case_name, hosts, salt, profile, terms=(), patterns=()):
    """Peek at the start of the stream for `auto`, then build the redactor. The
    peeked lines are chained back in front, so nothing is read twice and nothing
    touches disk. Raises ArchiveRejected / UploadTooLarge."""
    stream = _stream_lines_from(read)
    head = list(itertools.islice(stream, _PROFILE_PEEK_LINES))
    profile = _resolve_profile(profile, case_name, head)
    redactor = Redactor(
        salt=salt, hosts=hosts, profile=profile, terms=list(terms), patterns=list(patterns),
    )
    return _Run(
        redactor, logcat.LogcatFilter(redactor), hosts, profile,
        itertools.chain(head, stream), terms, patterns,
    )


_ARCHIVE_ERROR = {"error": "archive files are not accepted — upload the extracted log text"}


def _too_large_error():
    return {"error": f"upload exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB cap"}


def _filter_warning(logfilter):
    if logfilter.detected and logfilter.kept_body == 0:
        return (
            "no log lines survived the process filter — the export contains no "
            "recognised process; nothing to analyse"
        )
    return ""


def _do_redact(request, case_name, filename, hosts, read, profile="auto", terms=(), patterns=()):
    # case_name arrives already resolved (see paths.resolve_case_name). This check
    # is the last line of defence rather than the user-facing validation: nothing
    # resolve_case_name returns can fail it, so reaching this means a caller built
    # a name some other way.
    if not paths.is_valid_case_name(case_name):
        return None, {"error": f"invalid case name: {case_name!r}"}, 400
    if paths.is_reserved(case_name):
        return None, {"error": f"{case_name!r} is reserved, not a case"}, 400

    if (error := _profile_error(profile)):
        return None, error, 400
    # Union, never replace: an upload whose names box was empty must not quietly
    # drop what the case already knows and scrub less than the last one did.
    hosts = state.merge_hosts(case_name, hosts)
    salt = state.load_or_create_salt(case_name)

    try:
        run = _start_run(read, case_name, hosts, salt, profile, terms, patterns)
    except ArchiveRejected:
        return None, _ARCHIVE_ERROR, 400
    except UploadTooLarge:
        return None, _too_large_error(), 400
    redactor, logfilter, profile = run.redactor, run.logfilter, run.profile

    try:
        dest = paths.destination_path(case_name, filename, create_case=True)
    except SuspiciousFileOperation as exc:
        return None, {"error": str(exc)}, 400

    preview: list[str] = []
    try:
        with open(dest, "w", encoding="utf-8", newline="") as out:
            os.chmod(dest, 0o644)
            for scrubbed in run.lines():
                out.write(scrubbed)
                if len(preview) < _PREVIEW_LINES:
                    preview.append(scrubbed.rstrip("\n"))
    except ArchiveRejected:
        dest.unlink(missing_ok=True)
        return None, _ARCHIVE_ERROR, 400
    except UploadTooLarge:
        dest.unlink(missing_ok=True)
        return None, _too_large_error(), 400
    line_count, leak_hits = run.line_count, run.leak_hits

    stats_path = dest.with_name(dest.name + ".redaction-stats")
    _write_stats(stats_path, redactor.stats, leak_hits, line_count, logfilter, profile,
                 (len(terms), len(patterns)))

    result = {
        "case": case_name,
        "profile": profile,
        "path": str(dest),
        "agent_path": _agent_path(dest),
        "filename": dest.name,
        "line_count": line_count,
        "stats": dict(redactor.stats),
        "leak_hits": dict(leak_hits),
        "preview": preview,
        "format": "android-logcat" if logfilter.detected else "",
        "dropped": logfilter.dropped if logfilter.detected else 0,
        "warning": _filter_warning(logfilter),
        "redacted": run.redacted(),
        "redacted_omitted": redactor.unlisted_values,
        "leaks": run.leaks.hits,
        "leaks_omitted": run.leaks.omitted,
        "leak": _leak_view(case_name, dest.name, leak_hits, run.leaks),
    }
    result["redacted_groups"] = _grouped_redacted(result["redacted"])
    return dest, result, 200


def _agent_path(dest: Path) -> str:
    """The saved file as an agent sees it: its path relative to LOG_ANALYSIS_ROOT,
    under REDACT_AGENT_PATH_PREFIX when set, never the absolute root."""
    root = paths.log_analysis_root()
    try:
        relative = dest.relative_to(root)
    except ValueError:
        relative = dest.resolve().relative_to(root.resolve())
    prefix = (getattr(settings, "REDACT_AGENT_PATH_PREFIX", "") or "").strip("/")
    return f"{prefix}/{relative.as_posix()}" if prefix else relative.as_posix()


# The keys of an upload's JSON answer: preview's without `text`, plus where the
# log went. Never `path`, which is absolute.
_UPLOAD_JSON_KEYS = (
    "profile", "stats", "leak_hits", "line_count", "format", "warning",
    "case", "filename", "agent_path",
    "redacted", "redacted_omitted", "leaks", "leaks_omitted",
)


def _wants_json(request):
    return "application/json" in request.headers.get("Accept", "")


@require_POST
def upload(request):
    """The HTML result, or JSON for `Accept: application/json` (errors are JSON
    either way, except "not configured", which is a page for a browser)."""
    response = _upload(request)
    patch_vary_headers(response, ["Accept"])
    return response


def _upload(request):
    def not_configured(exc):
        if _wants_json(request):
            # The reason can name a server path: not for a client.
            return JsonResponse(
                {"error": "redaction is not configured on this server"}, status=409
            )
        return _not_configured(request, exc)

    try:
        paths.log_analysis_root()
    except paths.NotConfigured as exc:
        return not_configured(exc)

    # A project matches its folder, any other name is its own case, blank gets a
    # timestamp; a reserved folder is refused.
    try:
        case_name = paths.resolve_case_name(request.GET.get("case", ""))
    except paths.ReservedCaseName as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    filename = request.headers.get("X-Filename", "").strip()
    hosts = _parse_hosts(request.GET.get("hosts", ""))

    if not filename:
        return JsonResponse({"error": "missing X-Filename header"}, status=400)
    try:
        terms, patterns = _custom_entries(request)
    except CustomHeaderError as exc:
        return exc.response()

    try:
        dest, result, status = _do_redact(
            request, case_name, filename, hosts, request.read,
            profile=request.GET.get("profile", "auto") or "auto",
            terms=terms, patterns=patterns,
        )
    except paths.NotConfigured as exc:
        # The salt store is reached lazily, per case, so a broken REDACT_STATE_DIR
        # only surfaces here -- after the LOG_ANALYSIS_ROOT check has passed.
        return not_configured(exc)
    if status != 200:
        return JsonResponse(result, status=status)

    if _wants_json(request):
        return _no_store(JsonResponse({key: result[key] for key in _UPLOAD_JSON_KEYS}))
    return _no_store(render(request, "redact/_result.html", {"result": result}))


@require_POST
def preview(request):
    """Redact the raw request body and return it as JSON, saving nothing.

    `?case=` borrows that case's salt and names (read-only: no case folder is
    created, and the names box is not merged), so placeholders match its logs.
    `?hosts=` (newline list, as for upload) adds names for this run only.
    Without it a fixed state key `_preview` supplies a persistent salt.
    `?profile=` as for upload. Same size cap and archive refusal as upload.
    `X-Redact-Terms` / `X-Redact-Patterns` as for upload; a bad regex is a 400."""
    try:
        terms, patterns = _custom_entries(request)
    except CustomHeaderError as exc:
        return exc.response()
    try:
        raw_case = request.GET.get("case", "").strip()
        if raw_case:
            case_name = paths.resolve_case_name(raw_case)
            state_key = case_name
        else:
            case_name, state_key = "", state.PREVIEW_KEY
        profile = request.GET.get("profile", "auto") or "auto"
        if (error := _profile_error(profile)):
            return JsonResponse(error, status=400)
        # The case's stored names plus this request's `?hosts=`, for this run only:
        # nothing is merged into the case, so the page's names box applies to a
        # preview without a throwaway "Redact & copy" growing a case's names.
        hosts = state.load_hosts(state_key)
        hosts += [h for h in _parse_hosts(request.GET.get("hosts", "")) if h not in hosts]
        salt = state.load_or_create_salt(state_key)
    except paths.ReservedCaseName as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    except paths.NotConfigured as exc:
        return _not_configured(request, exc)

    try:
        run = _start_run(request.read, case_name, hosts, salt, profile, terms, patterns)
        text = "".join(run.lines())
    except ArchiveRejected:
        return JsonResponse(_ARCHIVE_ERROR, status=400)
    except UploadTooLarge:
        return JsonResponse(_too_large_error(), status=400)

    return _no_store(JsonResponse({
        "text": text,
        "profile": run.profile,
        "stats": dict(run.redactor.stats),
        "leak_hits": dict(run.leak_hits),
        "line_count": run.line_count,
        "format": "android-logcat" if run.logfilter.detected else "",
        "warning": _filter_warning(run.logfilter),
        "redacted": run.redacted(),
        "redacted_omitted": run.redactor.unlisted_values,
        "leaks": run.leaks.hits,
        "leaks_omitted": run.leaks.omitted,
    }))


@require_POST
def paste(request):
    """JS-off fallback: an ordinary urlencoded POST, bounded by
    DATA_UPLOAD_MAX_MEMORY_SIZE rather than the multipart temp-file path."""
    try:
        paths.log_analysis_root()
    except paths.NotConfigured as exc:
        return _not_configured(request, exc)

    raw_case = request.POST.get("case") or request.POST.get("new_case") or ""
    filename = (request.POST.get("filename") or "pasted").strip()
    hosts = _parse_hosts(request.POST.get("hosts", ""))
    content = request.POST.get("content", "")

    def page(case, status=200, **extra):
        return render(
            request,
            "redact/index.html",
            _index_context(case, hosts_text="\n".join(hosts), **extra),
            status=status,
        )

    try:
        case_name = paths.resolve_case_name(raw_case)
    except paths.ReservedCaseName as exc:
        return page(raw_case, status=400, error=str(exc))
    try:
        terms, patterns = _custom_entries(request)
    except CustomHeaderError as exc:
        return page(case_name, status=400, error=str(exc))

    if not content:
        return page(case_name, status=400, error="paste some log text first")

    lines = content.splitlines(keepends=True)

    def read(_size, _it=iter(lines)):
        # Not chunked (the content is already fully in memory as POST data,
        # bounded by DATA_UPLOAD_MAX_MEMORY_SIZE), but satisfies the same
        # read(n)-shaped interface _stream_lines_from expects.
        try:
            return next(_it).encode("utf-8", errors="replace")
        except StopIteration:
            return b""

    try:
        dest, result, status = _do_redact(
            request, case_name, filename, hosts, read,
            profile=request.POST.get("profile", "auto") or "auto",
            terms=terms, patterns=patterns,
        )
    except paths.NotConfigured as exc:
        return _not_configured(request, exc)
    if status != 200:
        return page(case_name, status=status, error=result.get("error"))

    return _no_store(page(case_name, result=result))


# ---- fix or delete a saved log (idea 925) ---------------------------------------------


def _from_script(request):
    """redact.js wants just the part of the page to swap; a plain form gets a page."""
    return request.headers.get("X-Requested-With") == "fetch"


def _log_action_error(request, case_name, message, status):
    if _from_script(request):
        return JsonResponse({"error": message}, status=status)
    if not (paths.is_valid_case_name(case_name) and not paths.is_reserved(case_name)):
        case_name = ""  # nothing to list
    return render(
        request, "redact/index.html", _index_context(case_name, error=message), status=status
    )


@require_POST
def delete_log(request):
    """Remove a saved log and its stats file."""
    case_name = request.POST.get("case", "")
    filename = request.POST.get("file", "")
    try:
        log = paths.existing_log(case_name, filename)
    except paths.NotConfigured as exc:
        return _not_configured(request, exc)
    except paths.NoSuchLog:
        return _log_action_error(request, case_name, "no such log", 404)
    try:
        log.unlink()
        paths.stats_path(log).unlink(missing_ok=True)
    except OSError as exc:
        return _log_action_error(request, case_name, f"could not delete: {exc.strerror}", 500)
    if _from_script(request):
        return JsonResponse({"deleted": filename, "case": case_name})
    return render(
        request, "redact/index.html",
        _index_context(case_name, notice=f"Deleted {filename} from {case_name}."),
    )


def _requested_strings(request):
    """The ticked strings plus the typed one, without duplicates. Raises
    ValueError for anything too short to replace safely."""
    # A form submits a line break inside a value as CRLF.
    strings = [s.replace("\r\n", "\n") for s in request.POST.getlist("string")]
    if extra := request.POST.get("extra", "").strip():
        strings.append(extra)
    if not strings:
        raise ValueError("nothing to redact: tick a string or type one")
    if any(len(s.strip()) < scrub.MIN_STRING for s in strings):
        raise ValueError(f"a string to redact needs at least {scrub.MIN_STRING} characters")
    return list(dict.fromkeys(strings))


@require_POST
@sensitive_post_parameters()
def scrub_log(request):
    """Replace exact strings in a saved log with [MANUAL-xxxxxx], then re-run the
    leak check on it. The user's own words are checked again only when this
    request carries them (the script sends them; a plain form cannot)."""
    case_name = request.POST.get("case", "")
    filename = request.POST.get("file", "")
    try:
        log = paths.existing_log(case_name, filename)
        terms, patterns = _custom_entries(request)
        strings = _requested_strings(request)
        redactor = Redactor(salt=state.load_or_create_salt(case_name))
        hosts = state.load_hosts(case_name)
    except paths.NotConfigured as exc:
        return _not_configured(request, exc)
    except paths.NoSuchLog:
        return _log_action_error(request, case_name, "no such log", 404)
    except CustomHeaderError as exc:
        return _log_action_error(request, case_name, str(exc), 400)
    except ValueError as exc:
        return _log_action_error(request, case_name, str(exc), 400)
    own_words_checked = any(
        header in request.headers for header in ("X-Redact-Terms", "X-Redact-Patterns")
    )

    leak_hits: Counter = Counter()
    leaks = LeakList()

    def check(number, line):
        leaks.line = number
        leak_hits.update(leak_check(line, hosts, terms, patterns, found=leaks.add))

    try:
        counts = scrub.rewrite_log(
            log, strings, lambda value: redactor.token("manual", value), check
        )
        if replaced := redactor.stats["manual"]:
            _update_stats(paths.stats_path(log), replaced, leak_hits, own_words_checked)
    except OSError as exc:
        return _log_action_error(request, case_name, f"could not finish the redaction: {exc.strerror}", 500)

    leak = _leak_view(case_name, filename, leak_hits, leaks)
    leak.update(
        replaced=[{"value": value, "count": count} for value, count in counts.items()],
        own_words_checked=own_words_checked,
    )
    if _from_script(request):
        return _no_store(render(request, "redact/_leaks.html", {"leak": leak}))
    return _no_store(render(
        request, "redact/index.html", _index_context(case_name, scrubbed=leak)
    ))


# ---- synced own words (idea 789) ------------------------------------------------------


def _entries_error(message, status):
    return JsonResponse({"error": message}, status=status)


def _etag_matches(header, etag):
    # A compressing proxy may hand the client a weak W/"…" tag; the hash is what counts.
    bare = etag.strip('"')
    return any(t.strip().removeprefix("W/").strip('"') == bare for t in header.split(","))


def entries_view(request):
    """GET/PUT/DELETE /redact/entries/: the encrypted envelope of the user's own words.

    The body is ciphertext the server cannot read (see redact/entries.py). It is never
    logged or echoed; errors name only what is wrong with its shape."""
    from . import entries

    if request.method not in ("GET", "HEAD", "PUT", "DELETE"):
        resp = _entries_error("method not allowed", 405)
        resp["Allow"] = "GET, HEAD, PUT, DELETE"
        return resp
    try:
        entries.state_root()
    except paths.NotConfigured as exc:
        return _entries_error(str(exc), 409)

    if request.method in ("GET", "HEAD"):
        data = entries.load()
        if data is None:
            return _entries_error("no synced entries stored", 404)
        resp = HttpResponse(data, content_type="application/json")
        resp["ETag"] = entries.etag_of(data)
        resp["Cache-Control"] = "no-store"
        return resp

    if_match = request.headers.get("If-Match", "").strip()
    if_none_match = request.headers.get("If-None-Match", "").strip()

    if request.method == "PUT":
        length = request.headers.get("Content-Length", "")
        if length.isdigit() and int(length) > entries.MAX_BYTES:
            return _entries_error(f"envelope larger than {entries.MAX_BYTES // 1024} KB", 413)
        body = request.read(entries.MAX_BYTES + 1)
        try:
            body = entries.validate(body)
        except entries.EnvelopeError as exc:
            status = 413 if len(body) > entries.MAX_BYTES else 400
            return _entries_error(str(exc), status)
        if not if_match and if_none_match != "*":
            return _entries_error("a write needs If-Match: <etag> or If-None-Match: *", 428)

    elif not if_match:  # DELETE
        return _entries_error("a reset needs If-Match: <etag>", 428)

    with entries.locked():
        current = entries.load()
        current_tag = entries.etag_of(current) if current is not None else None
        if if_match:
            if current is None or not (if_match == "*" or _etag_matches(if_match, current_tag)):
                return _entries_error("changed on another device", 412)
        elif current is not None:  # If-None-Match: * on an existing copy
            return _entries_error("synced entries already exist", 412)

        if request.method == "DELETE":
            entries.delete()
            return HttpResponse(status=204)
        entries.store(body)
    resp = JsonResponse({"etag": entries.etag_of(body)}, status=201 if current is None else 200)
    resp["ETag"] = entries.etag_of(body)
    return resp
