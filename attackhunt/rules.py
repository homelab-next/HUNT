"""Rules per technique: references to detection rules, never their text.

    python -m attackhunt.rules build [--downloads DIR | --et TARBALL] [--cache DIR] [--data DIR]
    python -m attackhunt.rules import PATH --out DIR [--status candidate] [--source private]
    python -m attackhunt.rules coverage [--rules-dir DIR] [--list KIND]

Two layers, one format (<ID>.toml with [[rules]]; checks.py holds it). The public layer, data/rules/, is written by
"build" from the harvest cache (Sigma: id, title, author, licence, link) and from the Emerging Threats Open Suricata
ruleset (sid, msg, link to the file that holds it). The private overlay is a folder of the owner's own, read with
--rules-dir or HUNT_RULES_DIR; "import" writes one from Sigma and Suricata files, and never into this repository.
No detection logic is copied by either.
"""

import argparse
import json
import os
import re
import sys
import tarfile
import tempfile
import zlib
from pathlib import Path

from . import credits, checks, pins, tomlstr, yamlish
from .build import defang
from .harvest import CACHE, DOWNLOAD_CAP, UNPACKED_CAP, _sha256
from .library import DATA, Library
from .lol import REPLACED
from .model import PlanRejected, load_attack

# entries of one type a public file holds; the rest are counted
CAP = 20
ET_BASE = "https://rules.emergingthreats.net/open/suricata-7.0.3"
ET_URL = f"{ET_BASE}/emerging.rules.tar.gz"
ET_LICENCE = "BSD (Copyright (c) 2003-2026, Emerging Threats)"
# the sids the distribution's LICENSE file puts under the BSD licence; others are GPL-2.0 or ET Pro and are left out
ET_BSD_SIDS = range(2_000_000, 2_800_000)
MEMBER_CAP = 50_000_000

_NUMBER = re.compile(r"T\d{4}(?:\.\d{3})?")
_SURICATA = re.compile(r"(?:alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass)\s[^(]*\((.*)\)\s*$")
# one option of a rule: up to a ";" that is neither quoted nor escaped
_OPTION = re.compile(r'(?:"(?:\\.|[^"\\])*"|\\.|[^;"\\])+')
_PACKAGE = Path(__file__).resolve().parent


def _line(text, cap):
    """Someone else's text as one printable line of at most cap characters."""
    said = " ".join("".join(c if c.isprintable() else " " for c in str(text)).split())
    return said if len(said) <= cap else said[:cap - 6].rstrip() + " [cut]"


def suricata_rule(line):
    """(sid, msg, technique ids) of one rule line, or None when it is not a rule that is switched on."""
    found = _SURICATA.match(line.strip())
    if not found:
        return None
    sid, msg, numbers = "", "", []
    for option in _OPTION.findall(found[1]):
        key, _, value = option.strip().partition(":")
        value = value.strip()
        if key == "sid" and value.isdigit():
            sid = value
        elif key == "msg":
            msg = re.sub(r"\\(.)", r"\1", value.strip('"'))
        elif key == "metadata":
            for item in value.split(","):
                words = item.split()
                if len(words) == 2 and words[0] == "mitre_technique_id" and _NUMBER.fullmatch(words[1].upper()):
                    numbers.append(words[1].upper())
    return sid, msg, list(dict.fromkeys(REPLACED.get(n, n) for n in numbers))


def sigma_rule(text):
    """(id, title, author, technique ids) of one Sigma file; a ValueError when it is not one that can be read."""
    found, numbers, rule = {}, [], False
    for document in re.split(r"(?m)^---[ \t]*$", text.replace("\r\n", "\n")):
        blocks = yamlish.split(document)
        rule = rule or "detection" in blocks or "logsource" in blocks
        for key in ("id", "title", "author"):
            if key in blocks and key not in found:
                found[key] = yamlish.value(blocks[key])
        tags = yamlish.value(blocks["tags"]) if "tags" in blocks else []
        for tag in tags if isinstance(tags, list) else [tags]:
            number = str(tag).lower().removeprefix("attack.").upper()
            if str(tag).lower().startswith("attack.t") and _NUMBER.fullmatch(number):
                numbers.append(REPLACED.get(number, number))
    if not rule or not found.get("title"):
        raise ValueError("not a Sigma rule with a title")
    author = found.get("author") or ""
    author = ", ".join(map(str, author)) if isinstance(author, list) else author
    author = credits.names(author)
    return str(found.get("id") or ""), str(found["title"]), str(author), list(dict.fromkeys(numbers))


# -- writing ---------------------------------------------------------------------------------------------------------

def _toml(entries, more=None, header=""):
    quoted = tomlstr.quote
    lines = [f"# {header}"] if header else []
    if more:
        lines.append("more = { " + ", ".join(f"{kind} = {count}" for kind, count in sorted(more.items())) + " }")
    for entry in entries:
        lines += ["", "[[rules]]", *(f"{key} = {quoted(entry[key])}" for key in checks.RULE_KEYS if entry.get(key))]
    return ("\n".join(lines).strip() + "\n").encode("utf-8")


def _public(kind, ident, name, source, url="", author="", licence=""):
    entry = {"type": kind, "id": _line(ident, 100), "name": _line(defang(name), 300), "source": source,
             "url": url, "status": "public", "author": _line(defang(author), 300), "licence": _line(licence, 100)}
    return {key: value for key, value in entry.items() if value}


def _sigma_layer(cache, known):
    """{ID: [entry]} of the harvested Sigma references, and the commit they are of."""
    folder = Path(cache) / "refs"
    if not folder.is_dir():
        raise ValueError(f"no harvest cache at {folder}: run python3 -m attackhunt.harvest first")
    found = {}
    for path in sorted(folder.glob("T*.json")):
        if path.stem not in known:
            continue
        for ref in json.loads(path.read_text(encoding="utf-8"))["references"]:
            if ref["source"] == "sigma":
                found.setdefault(path.stem, []).append(_public(
                    "sigma", ref["id"].partition(":")[2], ref["title"], "sigma", ref.get("url", ""),
                    ref.get("author", ""), ref.get("licence", "")))
    for entries in found.values():
        entries.sort(key=lambda e: (e["name"].lower(), e["id"]))
    meta = Path(cache) / "_meta.json"
    commit = json.loads(meta.read_text(encoding="utf-8"))["sources"]["sigma"]["commit"] if meta.is_file() else None
    return found, commit


def _et_layer(tarball, known):
    """{ID: [entry]} of the ruleset's tagged rules, newest sid first, and what was seen."""
    found, unknown, seen, total, kept = {}, set(), set(), 0, 0
    with tarfile.open(tarball, "r|gz") as tar:
        for member in tar:
            total += member.size
            if total > UNPACKED_CAP or member.size > MEMBER_CAP:
                raise ValueError("et-open: the tarball declares more than is read")
            name = member.name.rpartition("/")[2]
            if not member.isfile() or not re.fullmatch(r"[A-Za-z0-9_.-]+\.rules", name):
                continue
            for line in tar.extractfile(member).read(MEMBER_CAP).decode("utf-8", "replace").splitlines():
                rule = suricata_rule(line)
                if rule is None or not rule[2] or not rule[0] or int(rule[0]) not in ET_BSD_SIDS or rule[0] in seen:
                    continue
                sid, msg, numbers = rule
                seen.add(sid)
                unknown.update(n for n in numbers if n not in known)
                numbers = [n for n in numbers if n in known]
                kept += bool(numbers)
                for number in numbers:
                    found.setdefault(number, []).append(
                        _public("suricata", sid, msg, "et-open", f"{ET_BASE}/rules/{name}"))
    for entries in found.values():
        entries.sort(key=lambda e: -int(e["id"]))
    return found, {"rules": kept, "unknown_ids": sorted(unknown)}


def build(tarball, cache, data_dir):
    """Write data_dir/rules/: one file per technique that has a public rule, and _meta.json. Returns the meta."""
    known = set(load_attack(data_dir))
    sigma, commit = _sigma_layer(cache, known)
    et, et_stats = _et_layer(tarball, known)
    folder = Path(data_dir) / "rules"
    folder.mkdir(parents=True, exist_ok=True)
    numbers = sorted(set(sigma) | set(et))
    for old in folder.glob("*.toml"):
        if old.stem not in numbers:
            old.unlink()
    listed = {"sigma": 0, "suricata": 0}
    for number in numbers:
        entries, more = [], {}
        for kind, layer in (("sigma", sigma), ("suricata", et)):
            of_kind = layer.get(number, [])
            entries += of_kind[:CAP]
            listed[kind] += len(of_kind[:CAP])
            if len(of_kind) > CAP:
                more[kind] = len(of_kind) - CAP
        header = "generated by python3 -m attackhunt.rules build; do not edit. References only (NOTICE has licences)."
        (folder / f"{number}.toml").write_bytes(_toml(entries, more, header))
    meta = {
        "cap_per_type": CAP,
        "techniques": len(numbers),
        "listed": listed,
        "sigma": {"repo": "SigmaHQ/sigma", "commit": commit, "licence": "Detection Rule License 1.1",
                  "rules": len({e["id"] for entries in sigma.values() for e in entries})},
        "et-open": {"url": ET_URL, "sha256": _sha256(tarball), "licence": ET_LICENCE, **et_stats},
    }
    (folder / "_meta.json").write_bytes((json.dumps(meta, indent=1) + "\n").encode("utf-8"))
    return meta


def _fetch(folder, pinmap, record=False):
    return pins.fetch("et-open", folder, pinmap, DOWNLOAD_CAP, record, "emerging.rules.tar.gz")


# -- the private overlay ---------------------------------------------------------------------------------------------

def _inside_repository(path, data_dir):
    """Whether a folder lies in a copy of this repository or in a data folder; links are followed."""
    resolved = Path(path).resolve()
    data = Path(data_dir).resolve()
    return resolved.is_relative_to(data) or any(
        place in (_PACKAGE, _PACKAGE.parent) or (place / "attackhunt" / "data" / "attack").is_dir()
        or (place / "attack" / "_meta.json").is_file()
        for place in (resolved, *resolved.parents))


def read_rules(path, source, status):
    """({ID: [entry]}, rules with no technique tag, files that could not be read) of a file or folder of rules."""
    path = Path(path)
    if not path.exists():
        raise ValueError(f"no file or folder {str(path)!r}")
    files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())
    found, untagged, unreadable = {}, [], []
    for file in files:
        name = file.name if path.is_file() else file.relative_to(path).as_posix()
        suffix = file.suffix.lower()
        if suffix not in (".yml", ".yaml", ".rules"):
            continue
        try:
            text = file.read_bytes().decode("utf-8-sig")
            if suffix == ".rules":
                # a rule may run over lines that end in a backslash
                rules = [("suricata", r[0], r[1], "", r[2])
                         for r in map(suricata_rule, re.sub(r"\\\r?\n", " ", text).splitlines()) if r is not None]
            else:
                ident, title, author, numbers = sigma_rule(text)
                rules = [("sigma", ident or file.stem, title, author, numbers)]
        except (ValueError, RecursionError, OSError) as error:
            unreadable.append(f"{name}: {_line(error, 100)}")
            continue
        for kind, ident, title, author, numbers in rules:
            if not ident or not numbers:
                untagged.append(f"{kind} {_line(ident or '(no sid)', 100)} {_line(title, 100)} ({name})")
                continue
            entry = {"type": kind, "id": _line(ident, 100), "name": _line(title or ident, 300), "source": source,
                     "status": status, "note": _line(f"from {name}", 300), "author": _line(author, 300)}
            for number in numbers:
                found.setdefault(number, []).append({k: v for k, v in entry.items() if v})
    return found, untagged, unreadable


def write_overlay(found, out):
    """Merge entries into out/<ID>.toml. What a person set on an entry already there (status, note, url, source) is
    kept; an entry the source no longer has stays."""
    out = Path(out)
    merged = {}
    for number, entries in found.items():
        path = out / f"{number}.toml"
        if path.is_symlink():
            raise ValueError(f"{path.name} in the output folder is a link")
        old = {"rules": []}
        if path.is_file():
            old, problems = checks.load_rules(out, number)
            if problems:
                raise ValueError(f"{path.name} in the output folder is rejected, nothing written: {problems[0]}")
        by_key = {(e["type"], e["id"]): e for e in old["rules"]}
        for entry in entries:
            kept = by_key.get((entry["type"], entry["id"]), {})
            by_key[entry["type"], entry["id"]] = {
                **entry, **{k: kept[k] for k in ("status", "note", "url", "source") if k in kept}}
        merged[number] = _toml([by_key[key] for key in sorted(by_key)], old.get("more"))
    out.mkdir(parents=True, exist_ok=True)
    for number, content in merged.items():
        (out / f"{number}.toml").write_bytes(content)


def _import(args):
    if _inside_repository(args.out, args.data):
        raise ValueError("--out is inside the repository or a data folder: the private overlay is never written there")
    if args.status not in checks.RULE_STATUSES:
        raise ValueError(f"unknown status {args.status!r}; valid: {', '.join(checks.RULE_STATUSES)}")
    found, untagged, unreadable = read_rules(args.path, _line(args.source, 100), args.status)
    known = set(load_attack(args.data))
    unknown = sorted(set(found) - known)
    found = {number: entries for number, entries in found.items() if number in known}
    write_overlay(found, args.out)
    imported = {(e["type"], e["id"]) for entries in found.values() for e in entries}
    print(f"{len(imported)} rules written for {len(found)} techniques")
    for title, lines in (("rules with no technique tag", untagged), ("files that could not be read", unreadable),
                         ("technique IDs that ATT&CK does not have (left out)", unknown)):
        if lines:
            print(f"{title}: {len(lines)}")
            print("\n".join(f"  {line}" for line in lines))
    return 0


# -- coverage --------------------------------------------------------------------------------------------------------

KINDS = ("deployed", "public only", "candidate only", "none")


def coverage(library):
    """({kind: [ID]}, the IDs whose rule files are rejected). A retired rule counts for nothing."""
    found, rejected = {kind: [] for kind in KINDS}, []
    for number in sorted(library.skeletons):
        try:
            statuses = {entry["status"] for entry, _ in library.rules(number)[0]}
        except PlanRejected:
            rejected.append(number)
            continue
        kind = "deployed" if "deployed" in statuses else "public only" if "public" in statuses \
            else "candidate only" if "candidate" in statuses else "none"
        found[kind].append(number)
    return found, rejected


def _coverage(args):
    library = Library(args.data, args.rules_dir or os.environ.get("HUNT_RULES_DIR") or None)
    found, rejected = coverage(library)
    if args.list:
        for number in found[args.list]:
            print(f"{number} {library.name_of(number)}")
    else:
        print(f"techniques: {len(library.skeletons)}")
        for kind in KINDS:
            print(f"{kind}: {len(found[kind])}")
    if rejected:
        print(f"rules: rejected files not counted, run hunt check: {', '.join(rejected)}", file=sys.stderr)
        return 1
    return 0


def _build(args):
    pinmap = pins.read(args.pins)
    with tempfile.TemporaryDirectory() as temporary:
        if args.et:
            tarball = Path(args.et)
            pins.verify("et-open", tarball, pins.pin_of("et-open", pinmap), args.record)
        else:
            folder = Path(args.downloads or temporary)
            folder.mkdir(parents=True, exist_ok=True)
            tarball = _fetch(folder, pinmap, args.record)
        if args.record:
            print(f"et-open {pins.sha256_of(tarball)}")
            return 0
        meta = build(tarball, args.cache, args.data)
    print(json.dumps(meta, indent=1))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m attackhunt.rules", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    made = commands.add_parser("build", help="write the public layer, data/rules/")
    made.add_argument("--downloads", help="keep the ruleset tarball here, and use one already there")
    made.add_argument("--et", help="an Emerging Threats Open tarball already downloaded")
    made.add_argument("--cache", default=str(CACHE), help="the harvest cache (default .cache)")
    made.add_argument("--pins", help="a pins file other than the package's (the hash of the ruleset)")
    made.add_argument("--record", action="store_true",
                      help="fetch, print the sha256 for a person to read and pin, and write nothing else")
    taken = commands.add_parser("import", help="write a private overlay from your own rule files")
    taken.add_argument("path", help="a file or folder of Sigma (.yml) and Suricata (.rules) files")
    taken.add_argument("--out", required=True, help="the overlay folder, outside the repository")
    taken.add_argument("--status", default="candidate", help="the status of a rule not in the overlay yet")
    taken.add_argument("--source", default="private", help="the source name written on each entry")
    counted = commands.add_parser("coverage", help="how many techniques have no rule, public ones only, a deployed one")
    counted.add_argument("--rules-dir", help="your private overlay (also HUNT_RULES_DIR)")
    counted.add_argument("--list", choices=KINDS, help="print the techniques of one kind")
    for command in (made, taken, counted):
        command.add_argument("--data", default=str(DATA), help="a data folder other than the package's")
    args = parser.parse_args(argv)
    try:
        return {"build": _build, "import": _import, "coverage": _coverage}[args.command](args)
    except (ValueError, KeyError) as error:
        print(f"rules: {error}", file=sys.stderr)
        return 2
    except (OSError, tarfile.TarError, zlib.error, EOFError) as error:
        print(f"rules: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
