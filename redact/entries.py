"""The synced copy of the user's own words and regexes (idea 789).

The server keeps one encrypted envelope and nothing else: the clients derive the key
from a passphrase (PBKDF2-HMAC-SHA256) and encrypt with AES-256-GCM, so what lands in
REDACT_STATE_DIR is ciphertext the server cannot read. This module checks only the
envelope's shape and base64, never decrypts, and never puts the body into a log line
or an error message.

Writes replace the whole envelope and are guarded by an ETag (sha256 of the stored
bytes): `If-Match` for a change, `If-None-Match: *` for the first write. A stale tag is
a 412, which the client answers by reloading -- no merging happens here.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import fcntl
import hashlib
import json
import os
import tempfile
from pathlib import Path

from .state import state_root

# The leading underscore keeps it from ever being a case name (is_valid_case_name).
FILENAME = "_entries.json"
MAX_BYTES = 512 * 1024

FORMAT_VERSION = 1
KDF = "pbkdf2-sha256"
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 10_000_000
SALT_BYTES = 16
IV_BYTES = 12
GCM_TAG_BYTES = 16

_KEYS = {"v", "kdf", "iter", "salt", "iv", "ct"}


class EnvelopeError(ValueError):
    """A body that is not a valid envelope. The message never quotes the body."""


def _b64(value, name, length=None, min_length=None):
    if not isinstance(value, str) or not value:
        raise EnvelopeError(f"{name} must be a non-empty base64 string")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise EnvelopeError(f"{name} is not valid base64") from None
    if length is not None and len(raw) != length:
        raise EnvelopeError(f"{name} must be {length} bytes")
    if min_length is not None and len(raw) < min_length:
        raise EnvelopeError(f"{name} is too short")
    return raw


def validate(body: bytes) -> bytes:
    """The body as it will be stored, or EnvelopeError. Only the shape is checked."""
    if len(body) > MAX_BYTES:
        raise EnvelopeError(f"envelope larger than {MAX_BYTES // 1024} KB")
    try:
        env = json.loads(body.decode("utf-8"))
    except ValueError:  # UnicodeDecodeError and JSONDecodeError
        raise EnvelopeError("body is not UTF-8 JSON") from None
    if not isinstance(env, dict) or set(env) != _KEYS:
        raise EnvelopeError("envelope must be an object with exactly " + ", ".join(sorted(_KEYS)))
    if env["v"] != FORMAT_VERSION or isinstance(env["v"], bool):
        raise EnvelopeError(f"unsupported envelope version (expected {FORMAT_VERSION})")
    if env["kdf"] != KDF:
        raise EnvelopeError(f"unsupported kdf (expected {KDF})")
    it = env["iter"]
    if isinstance(it, bool) or not isinstance(it, int) or not MIN_ITERATIONS <= it <= MAX_ITERATIONS:
        raise EnvelopeError(f"iter must be an integer from {MIN_ITERATIONS} to {MAX_ITERATIONS}")
    _b64(env["salt"], "salt", length=SALT_BYTES)
    _b64(env["iv"], "iv", length=IV_BYTES)
    _b64(env["ct"], "ct", min_length=GCM_TAG_BYTES + 1)
    return body


def path() -> Path:
    return state_root() / FILENAME


def etag_of(data: bytes) -> str:
    return '"' + hashlib.sha256(data).hexdigest() + '"'


def load() -> bytes | None:
    p = path()
    try:
        return p.read_bytes()
    except FileNotFoundError:
        return None


def store(data: bytes) -> None:
    """Atomic: a temp file in the same directory, then os.replace."""
    root = state_root()
    fd, tmp = tempfile.mkstemp(prefix=".entries-", dir=root)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, root / FILENAME)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def delete() -> None:
    path().unlink(missing_ok=True)


@contextlib.contextmanager
def locked():
    """Serialises the read-compare-write of a conditional request across workers."""
    with open(state_root() / ".entries.lock", "a+b") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)
