"""A hunt's result as hunt-outcome/1: the blank template of a plan, and the check of a filled one.

CLEAR defines the record and reads it (its hunt-outcome adapter); this module follows that reader. It takes technique,
platform, disposition, plan_sha256 and [carry] host and time. The steps are HUNT's own addition, which the reader
leaves alone. Nothing here runs a hunt.
"""

import datetime
import json
import os
import re
import stat
import tomllib

from .model import DISPOSITIONS, same

SCHEMA = "hunt-outcome/1"
MAX_BYTES = 100_000
TEXT_CAP = 600          # characters, as CLEAR's
TIME_CAP = 40
MAX_CARRIED = 100       # values in one step
MAX_PROBLEMS = 20

KEYS = ("schema", "technique", "platform", "disposition", "plan_sha256", "carry", "steps")
CARRY_KEYS = ("host", "time")
STEP_KEYS = ("step", "evidence", "carried", "note")


def template(library, number, platform):
    """The blank outcome of a technique on a platform: what the plan says is filled in, nothing about the result.

    It holds none of the steps' words: a reader takes names and addresses out of every line of an outcome.
    """
    technique = library.technique(number)
    wanted = technique.resolve_platform(platform)
    technique.refuse_if_rejected()
    if technique.hunt is None:
        raise ValueError(f"no hunt plan for {technique.id}")
    steps = technique.steps_for(wanted)
    if not steps:
        raise ValueError(f"the plan of {technique.id} has no steps for {library.platforms[wanted]}")
    lines = [
        "# A hunt's result. Fill in the empty values, one host to a file, then check it with: hunt outcome check",
        "# disposition: confirm, refute or open, as the plan's disposition section says. host is needed for all three.",
        "# time: UTC, as YYYY-MM-DDTHH:MM:SSZ, or left empty. Keep each key on its own line, no three quotes.",
        "# In a step, carried holds the values it told you to carry. Remove the steps you did not run.",
        f'schema = "{SCHEMA}"',
        f"technique = {_quoted(technique.id)}",
        f"platform = {_quoted(next(p for p in technique.platforms if same(p, wanted)))}",
        'disposition = ""',
        f'plan_sha256 = "{technique.hunt.sha256}"',
        "",
        "[carry]",
        'host = ""',
        'time = ""',
    ]
    for position, step in enumerate(steps, 1):
        lines += ["", "[[steps]]", f"step = {position}",
                  f"evidence = {_quoted(technique.step_evidence(step))}", "carried = []", 'note = ""']
    return "\n".join(lines) + "\n"


def _quoted(value):
    """A text or a list of texts as TOML writes it."""
    return json.dumps(value, ensure_ascii=False)


def _read(path):
    """The bytes of a plain file, at most one over the cap. A link or anything else raises ValueError."""
    try:
        if os.path.islink(path):
            raise ValueError("a link is not read")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ValueError("not a file")
            return handle.read(MAX_BYTES + 1)
    except OSError as error:
        raise ValueError(f"the outcome cannot be read ({error.strerror})") from None


def _text(value, cap=TEXT_CAP):
    return isinstance(value, str) and len(value) <= cap and value.isprintable()


def _unknown(table, keys, where, out):
    out += [f"unknown key {key[:60]!r}{where}" for key in table if key not in keys]


def _line(lines, pattern, after=0):
    return next((n for n, line in enumerate(lines, 1) if n > after and re.match(pattern, line)), None)


def _carry_problems(carry, lines, out):
    """[carry], and its lines that CLEAR's reader looks for and cites."""
    if not isinstance(carry, dict):
        carry = {}
    _unknown(carry, CARRY_KEYS, " in [carry]", out)
    table = _line(lines, r"\s*\[carry\]")
    host = carry.get("host")
    if not _text(host) or not host:
        out.append(f"[carry] host must be the host's name, 1 to {TEXT_CAP} printable characters")
    else:
        line = table and _line(lines, r"\s*host\s*=", table)
        if not line or host.casefold() not in lines[line - 1].casefold():
            out.append("[carry] host must be on a line of its own under [carry], written as it is")
    time = carry.get("time", "")
    if isinstance(time, datetime.datetime):
        sound = time.utcoffset() == datetime.timedelta(0)
    else:
        sound = _text(time, TIME_CAP)
    if not sound:
        out.append(f"[carry] time must be a UTC time, a text of at most {TIME_CAP} characters, or empty")
    elif time != "" and not (table and _line(lines, r"\s*time\s*=", table)):
        out.append("[carry] time must be on a line of its own under [carry]")


def _cited_problems(found, lines, out):
    """CLEAR cites the first line that reads as technique = and as disposition =: it must say the parsed value."""
    for key in ("technique", "disposition"):
        line, value = _line(lines, rf"\s*{key}\s*="), found.get(key)
        if not line or (isinstance(value, str) and value not in lines[line - 1]):
            out.append(f"{key} must be on a line of its own, written as it is, and no earlier line may read like it")


def _step_problems(steps, technique, platform, out):
    planned = technique.steps_for(platform)
    evidence = {e["id"] for e in technique.evidence_for(platform)}
    if not isinstance(steps, list) or not all(isinstance(entry, dict) for entry in steps):
        out.append("steps must be [[steps]] entries")
        return
    if len(steps) > len(planned):
        out.append(f"{len(steps)} steps entries, the plan has {len(planned)} steps for {platform}")
    seen = set()
    for position, entry in enumerate(steps[:len(planned) + 1], 1):
        where = f"steps entry {position}"
        _unknown(entry, STEP_KEYS, f" in {where}", out)
        number = entry.get("step")
        known = set(evidence)
        if type(number) is not int:
            out.append(f"{where}: step must be a whole number")
        elif not 1 <= number <= len(planned):
            out.append(f"{where}: the plan has no step {str(number)[:20]} for {platform}")
        else:
            if number in seen:
                out.append(f"{where}: step {number} is listed twice")
            seen.add(number)
            known.update(technique.step_evidence(planned[number - 1]))
        named = entry.get("evidence", [])
        if not isinstance(named, list) or not all(_text(one) and one in known for one in named):
            out.append(f"{where}: the plan has no evidence of that id for {platform}; it has: "
                       f"{', '.join(sorted(known))}")
        carried = entry.get("carried", [])
        if not isinstance(carried, list) or len(carried) > MAX_CARRIED or not all(_text(one) for one in carried):
            out.append(f"{where}: carried must be a list of at most {MAX_CARRIED} texts, each at most {TEXT_CAP} "
                       "printable characters")
        note = entry.get("note", "")
        if not _text(note):
            out.append(f"{where}: note must be a text of at most {TEXT_CAP} printable characters")


def check(library, path):
    """(what is wrong with the outcome in the file, what else to know about it). A path that is not a plain file raises
    ValueError."""
    return examine(library, path)[:2]


def _json_ready(record):
    """A sound record as JSON holds it: TOML's own time becomes the text the form asks for."""
    time = record["carry"].get("time")
    if isinstance(time, datetime.datetime):
        record = {**record, "carry": {**record["carry"], "time": time.strftime("%Y-%m-%dT%H:%M:%SZ")}}
    return record


def examine(library, path):
    """check(), and the parsed file as JSON holds it; None for one with a problem."""
    raw = _read(path)
    if len(raw) > MAX_BYTES:
        return [f"the outcome is over {MAX_BYTES} bytes"], [], None
    try:
        # the lines as CLEAR's reader sees them
        lines = raw.decode("utf-8-sig").replace("\r", "").split("\n")
        found = tomllib.loads("\n".join(lines))
    except (ValueError, RecursionError) as error:
        return [f"not readable TOML: {str(error)[:200]}"], [], None
    out, notes = [], []
    _unknown(found, KEYS, "", out)
    # a line inside such a string would be cited as if it were the record's own
    if any('"""' in line or "'''" in line for line in lines):
        out.append("a multi-line string (three quotes) is not taken: every value is on its own line")
    # the reader knows the file by these very bytes
    if found.get("schema") != SCHEMA or SCHEMA.encode() not in raw:
        out.append(f'schema must be "{SCHEMA}"')
    if found.get("disposition") not in DISPOSITIONS:
        out.append(f"disposition must be one of: {', '.join(DISPOSITIONS)}")
    _carry_problems(found.get("carry"), lines, out)
    _cited_problems(found, lines, out)

    number, platform, technique = found.get("technique"), found.get("platform"), None
    if not isinstance(number, str) or number not in library.skeletons:
        out.append("technique must be an ATT&CK ID as MITRE spells it")
    else:
        technique = library.technique(number)
        technique.refuse_if_rejected()
        if platform not in technique.platforms or not technique.steps_for(platform):
            planned = [p for p in technique.platforms if technique.steps_for(p)]
            out.append(f"platform must be one the plan of {number} has steps for: {', '.join(planned) or 'none'}")
            technique = None
    given = found.get("plan_sha256")
    if not isinstance(given, str) or not re.fullmatch(r"[0-9a-f]{64}", given):
        out.append("plan_sha256 must be the 64 hexadecimal characters that hunt hash prints")
    elif technique is not None and given != technique.hunt.sha256:
        notes.append("stale: plan_sha256 is not that of the plan here; the plan has changed since the hunt, or the "
                     "hunt used other data. Steps are checked against the plan here.")
    if technique is not None:
        _step_problems(found.get("steps", []), technique, platform, out)
    if len(out) > MAX_PROBLEMS:
        out = [*out[:MAX_PROBLEMS], f"and {len(out) - MAX_PROBLEMS} more"]
    return out, notes, None if out else _json_ready(found)
