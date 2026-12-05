"""The shared shapes of the library contract, version 1: one canonical form, one hash, one answer to a question.

A pure part: no clock, no environment, no file. Who a person is never comes from here.
"""

import hashlib
import json
import unicodedata

from . import __version__

TOKEN = "hunt"
CONTRACT = 1
ANSWER = "library-answer/1"
DESCRIBE = "library-describe/1"
# for showing only, never for gating
TIERS = ("none", "draft", "checked", "proven")
ACTION_EFFECTS = ("read-only", "changes", "destructive")
# error code -> exit code
ERRORS = {"unknown-id": 2, "unknown-section": 2, "unknown-platform": 2, "unknown-argument": 2, "bad-input": 2,
          "rejected": 1, "incomplete": 3, "not-built": 1, "too-large": 1, "rate-limited": 1, "internal": 1}


def canonical(value):
    """The bytes a hash is of."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def dumps(value):
    """A document or an answer as it is written."""
    return json.dumps(value, sort_keys=True, indent=1, ensure_ascii=False) + "\n"


def _plain(value):
    """The value with no control character but newline and tab, and nothing that cannot be encoded."""
    if isinstance(value, str):
        return "".join(" " if c not in "\n\t" and unicodedata.category(c) in ("Cc", "Cs") else c for c in value)
    if isinstance(value, dict):
        return {_plain(key): _plain(inner) for key, inner in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(inner) for inner in value]
    return value


def trust(status, scope=None, line=""):
    """status: one word, or a map from what scope names to a word."""
    return {"status": status, "scope": scope, "line": line}


def _envelope(command, ok, private, trust, notes, cut):
    return {"schema": ANSWER, "library": TOKEN, "version": __version__, "command": command, "ok": ok,
            "private": private, "trust": _plain(trust), "notes": _plain(notes), "cut": cut}


def answer(command, data, *, trust=None, notes=(), cut=False, private=False):
    return {**_envelope(command, True, private, trust, notes, cut), "data": _plain(data)}


def failure(command, code, message, *, problems=(), nearest=(), private=False):
    if code not in ERRORS:
        raise ValueError(f"no error code {code!r}")
    error = _plain({"code": code, "message": message, "problems": problems, "nearest": nearest})
    return {**_envelope(command, False, private, None, (), False), "error": error}
