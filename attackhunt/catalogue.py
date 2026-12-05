"""HUNT's items as a library-catalogue/1 snapshot, for another library to match its tasks against.

One item per technique: ID, name, the sections it has something in, the status of each platform, a hash of the item
and, where a plan is served, that plan's own hash (plan_sha256). It holds no
section's text, and it takes no rules overlay, table names or binding, so nothing private can reach it. Nothing in it
comes from the clock or the machine: the same data folder gives the same bytes.
"""

import datetime
import hashlib
import json
import re

from . import __version__, status
from .model import SECTIONS, PlanRejected

SCHEMA = "library-catalogue/1"


def _sha256(value):
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _written(technique, name):
    """Whether the technique has something of its own under this section."""
    hunt = technique.hunt
    if name in ("summary", "lol", "rules"):
        return True  # lol and rules say "none:" when they are empty
    if name == "detection":
        return bool(technique.analytics())
    if name == "mitigations":
        return bool(technique.mitigations)
    if hunt is None:
        return False
    if name == "sources":
        return bool(technique.credits)
    if hunt.external:
        return name == "steps"
    if name == "steps":
        return bool(hunt.steps or hunt.triage)
    return bool(getattr(hunt, name))


def _item(technique):
    """(the item, why parts of it are not served)."""
    texts, faults = {}, list(technique.rejected)
    for name in SECTIONS:
        if not _written(technique, name):
            continue
        try:
            text = technique.section(name)
        except PlanRejected as error:
            faults.append(str(error))
            continue
        if not (name in ("lol", "rules") and text.startswith("none:")):
            texts[name] = text
    item = {"id": technique.id, "kind": "plan", "title": technique.name, "sections": list(texts),
            "status": {p.lower(): status.of(technique, p) for p in technique.platforms},
            # every step of a hunt only reads
            "action_effect": "read-only"}
    # the hash that a hunt-outcome/1 and the review records name, so a hunt's result can be joined to its item
    if technique.hunt is not None and not technique.rejected:
        item["plan_sha256"] = technique.hunt.sha256
    # the hash is of the item and of what its sections say
    item["sha256"] = _sha256({**item, "sections": texts})
    return item, faults


def as_date(value):
    """YYYY-MM-DD, a real date; anything else is refused."""
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ValueError(f"a date is YYYY-MM-DD, not {value!r}")
    datetime.date.fromisoformat(value)
    return value


def build(library, taken=None):
    """(the snapshot, the IDs of the techniques with something rejected). library: one with no rules overlay.

    taken: the date the snapshot says it was taken; left out when none is given. content_sha256 is of everything else
    but that date.
    """
    if library.rules_dir is not None:
        raise ValueError("a catalogue is never made with a private rules overlay")
    items, rejected = [], []
    for number in sorted(library.skeletons):
        item, faults = _item(library.technique(number))
        items.append(item)
        if faults:
            rejected.append(number)
    found = {"schema": SCHEMA, "library": "hunt", "version": __version__, "items": items, "vocab": {}}
    found["content_sha256"] = _sha256(found)
    if taken is not None:
        found["taken"] = as_date(taken)
    return found, rejected


def dumps(found):
    """ASCII only, so that no locale changes the bytes."""
    return json.dumps(found, sort_keys=True, indent=1, ensure_ascii=True)
