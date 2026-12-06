"""HUNT fitted to a context pack: pure functions of what a command computed and the Pack.

A pack only reorders, folds and annotates, and every one of those is said in the `context` block. It never changes a
plan's text, a hash, a status word, or which techniques exist: `list --all-platforms` holds exactly the techniques it
holds without a pack. Items that choose an order count when accepted; items that narrow what is shown or add a note
count when proposed (labelled); a pack that is not there changes nothing.
"""

import re

from . import context, describe

READS = {"list": ("inventory", "objectives", "tests", "incidents", "threats"),
         "gaps": ("telemetry",),
         "get": ("inventory", "telemetry", "tools", "plan")}
# the lower platforms a technique may list that no inventory is expected to name
NEVER_FOLD = {"pre"}
ASKERS = ("objectives", "threats", "incidents", "tests")
NAMES = {"objectives": "attack", "tests": "subject", "incidents": "techniques", "threats": "technique"}
QUESTIONS = {"inventory": "Which platforms do you run?", "telemetry": "Which evidence do you collect, and which not?",
             "objectives": "What do you want hunted first?", "tests": "Is there a test or proof-of-concept list?",
             "incidents": "Which techniques have past incidents shown?", "threats": "Which techniques bear on your estate?",
             "tools": "Which tools do you prefer, or forbid?", "plan": "Do you have your own hunt runbooks?"}
DEFAULTS = {
    "inventory": ("platforms", "every platform shown", "no inventory names a platform"),
    "telemetry": ("ranking", "ranked by technique count", "no telemetry says what is missing"),
    "objectives": ("order", "ATT&CK order", "no accepted objective, test, incident or threat names a technique"),
    "tools": ("tools", "no tool is noted", "no tool is preferred or forbidden"),
    "plan": ("yours", "HUNT's plan alone", "no runbook of yours maps to this technique"),
}
PROPOSED = ("proposed", "accepted", "stale")


def counts(item, level):
    """Whether HUNT acts on the item at its state."""
    return item["state"] == "accepted" if level == "accepted" else item["state"] in PROPOSED


def _who(part, item, changed):
    row = {"part": part, "item": item["id"], "origin": item["origin"], "state": item["state"], "changed": changed}
    if "by" in item:
        row["by"] = item["by"]
    return row


def _would(part, item, would):
    return {"part": part, "item": item["id"], "state": item["state"], "would_change": would,
            "why_not": "not accepted"}


# ---- platforms

def present_platforms(pack):
    """({platform in lower case} the inventory names, the items), or (None, []) when it names none."""
    items = [i for i in pack.items("inventory") if i.get("platform") and counts(i, "proposed")]
    return ({i["platform"].casefold() for i in items} or None), items


def fold(library, ids, present):
    """(the IDs that list a platform the pack has, or no host platform; the IDs folded)."""
    kept, folded = [], []
    for number in ids:
        listed = {p.casefold() for p in library.platforms_of(number)}
        (kept if not listed or listed & NEVER_FOLD or listed & present else folded).append(number)
    return kept, folded


def narrowed_platform(technique, asked, present):
    """(the platform to show, the platforms folded): one of the pack's, when the technique lists it and others."""
    listed = {p.casefold(): p for p in technique.platforms}
    mine = sorted(set(listed) & present)
    if asked is not None or len(mine) != 1 or len(listed) == 1:
        return None, []
    return mine[0], sorted(p for p in listed if p != mine[0])


# ---- order

def asked(pack, known):
    """({technique: [{part, item, state, priority, rank}]}) of every item that names a technique in known."""
    found = {}
    for rank, part in enumerate(ASKERS):
        for item in pack.items(part):
            value = item.get(NAMES[part])
            for number in dict.fromkeys(value if isinstance(value, list) else [] if value is None else [value]):
                if number in known:
                    found.setdefault(number, []).append({"part": part, "item": item, "rank": rank,
                                                         "priority": item.get("priority", 10 ** 6)})
    return found


def order(ids, pack):
    """(the IDs, accepted askers first; {ID: [{part, item}]} for the rows; the rows used; the rows suggested)."""
    known = set(ids)
    named = asked(pack, known)
    moved = sorted((n for n, rows in named.items() if any(r["item"]["state"] == "accepted" for r in rows)),
                   key=lambda n: min((r["priority"], r["rank"]) for r in named[n] if r["item"]["state"] == "accepted"))
    ordered = moved + [n for n in ids if n not in set(moved)]
    asked_by = {n: [{"part": r["part"], "item": r["item"]["id"]} for r in named[n] if r["item"]["state"] == "accepted"]
                for n in moved}
    used, suggested, seen = [], [], set()
    for number in moved:
        for r in named[number]:
            if r["item"]["state"] == "accepted" and r["item"]["id"] not in seen:
                seen.add(r["item"]["id"])
                used.append(_who(r["part"], r["item"], "list: the techniques it names come first"))
    for number, rows in sorted(named.items()):
        for r in rows:
            if r["item"]["state"] != "accepted" and ("s", r["item"]["id"]) not in seen:
                seen.add(("s", r["item"]["id"]))
                suggested.append(_would(r["part"], r["item"], f"list: {number} would come first"))
    return ordered, asked_by, used, suggested


# ---- gaps

def rank_gaps(found, pack):
    """(the gap types, those the pack says are missing first; the rows used)."""
    said = {}
    for item in pack.items("telemetry"):
        if counts(item, "proposed") and item.get("evidence") in found and item.get("present") in ("no", "partly"):
            said.setdefault(item["evidence"], (item.get("present") != "no", item))
    first = sorted(said, key=lambda k: (said[k][0], list(found).index(k)))
    ordered = {k: found[k] for k in first} | {k: v for k, v in found.items() if k not in said}
    return ordered, [_who("telemetry", said[k][1], f"gaps: {k} is ranked first") for k in first]


# ---- one plan

def absent_evidence(technique, platform, pack):
    """[(evidence ID, item)] the plan uses that the pack says is not there."""
    wanted = {e["id"] for e in technique.evidence_for(platform)}
    return [(i["evidence"], i) for i in pack.items("telemetry")
            if counts(i, "proposed") and i.get("present") == "no" and i.get("evidence") in wanted]


def mentions(text, name):
    return bool(name) and re.search(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])", text, re.I) is not None


def tool_notes(text, pack):
    """[(note, row)] for a forbidden tool the plan names (proposed) and a preferred one (accepted)."""
    notes = []
    for item in pack.items("tools"):
        name = item.get("name", "")
        if item.get("stance") == "forbidden" and counts(item, "proposed") and mentions(text, name):
            notes.append((f"your pack forbids {name} ({item['id']}, {item['state']}); the plan names it",
                          _who("tools", item, "get: a note where the plan names a forbidden tool")))
        elif item.get("stance") == "preferred" and counts(item, "accepted") and mentions(text, name):
            notes.append((f"your pack prefers {name} ({item['id']}); the plan names it",
                          _who("tools", item, "get: a note where the plan names a preferred tool")))
    return notes


def yours(technique_id, pack):
    """([{item, title, state, cites}], the rows used): the pack's own runbooks for this technique."""
    found, rows = [], []
    for item in pack.items("plan"):
        maps = [item.get("maps_to"), *(s.get("maps_to") for s in item.get("steps", []))]
        if technique_id in maps and item.get("about", "hunt") == "hunt" and counts(item, "proposed"):
            found.append({"item": item["id"], "title": item.get("title", ""), "state": item["state"],
                          "cites": item.get("cites", [])})
            rows.append(_who("plan", item, "get: shown beside the plan as yours"))
    return found, rows


# ---- the block

def make_block(pack, command, used, suggested):
    """The `context` key of an answer of this command."""
    read = READS[command]
    have = {part for part in read if pack.items(part)}
    changed = {row["part"] for row in used}
    defaults, seen = [], set()
    for part in read:
        key = "objectives" if part in ASKERS else part
        if part in changed or (part in ASKERS and changed & set(ASKERS)) or key in seen or key not in DEFAULTS:
            continue
        seen.add(key)
        name, value, why = DEFAULTS[key]
        defaults.append({"key": name, "value": value, "why": why, "close_with": [p for p in read if (p in ASKERS) == (part in ASKERS)]
                         if part in ASKERS else [part]})
    parts = {p: next(r for r in describe.CONTEXT_PARTS if r["part"] == p) for p in read}
    missing = [{"part": p, "cost": parts[p]["without"]} for p in read if p not in have]
    questions = [{"key": f"which-{p}", "ask": QUESTIONS[p]} for p in read if p not in have]
    refused = [dict(row) for row in pack.dropped]
    return context.block(pack, used, suggested, defaults, missing, refused, questions, parts_read=read)


def line(block):
    """The one line that follows the status line of a text answer."""
    return (f"context: {block['fit']} ({len(block['used'])} used, {len(block['suggested'])} suggested, "
            f"{len(block['defaults'])} defaults, {len(block['refused'])} refused)")
