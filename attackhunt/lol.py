"""Living off the land: what GTFOBins, LOLBAS and LOLDrivers list, per ATT&CK technique.

    python -m attackhunt.lol [--downloads DIR] [--cache DIR] [--data DIR]

Each repository is downloaded as harvest.py does it (read member by member, nothing extracted). Two things are written:

- <data>/lol/<ID>.json, committed: FACTS ONLY. Name, platform, function kind, technique id, source and link (a driver
  also its file name; "mapping": "ours" on an id this project chose). No command, no description, no hash: GTFOBins and LOLBAS are GPL-3.0 and this repository is
  Apache-2.0. A parent has its sub-techniques' entries too; a list is cut at checks.LOL_CAP with a count of the rest,
  the sources taking turns.
- <cache>/lol/<ID>.json, never committed: the same with the commands, descriptions and hashes, for a model's prompt.
"""

import argparse
import json
import re
import sys
import tarfile
import tempfile
import urllib.parse
import zlib
from pathlib import Path, PurePosixPath

from . import pins, yamlish
from .build import ID_FILE
from .checks import LOL_CAP as LIST_CAP, LOL_KEYS, LOL_SOURCES, hash_like
from .harvest import CACHE, UNPACKED_CAP, _sha256, download
from .model import load_attack

MEMBER_CAP = 5_000_000            # a driver's file carries every sample's details
TEXT = 2000                       # characters of one command or description kept in the cache
HASHES = 50
PROMPT = 3000                     # characters of this material in a model's prompt

# GTFOBins marks each way a program can be used with a function kind; its _data/functions.yml gives the ATT&CK ids of
# a kind, and those are what is used. This table, reviewed by hand, is only for a kind it gives no id; an entry mapped
# by it is marked "mapping": "ours" in the committed list.
GTFOBINS_TECHNIQUES = {
    # an interactive shell from the program: the adversary executes through a Unix shell
    "shell": ("T1059.004",),
    # one non-interactive system command: the same execution through the shell, without a session
    "command": ("T1059.004",),
    # a shell sent out over a plain TCP or UDP socket: the shell, and a channel below the application layer
    "reverse-shell": ("T1059.004", "T1095"),
    # the same shell and plain socket, with the host listening instead
    "bind-shell": ("T1059.004", "T1095"),
    # reads a local file the user should reach by other means: collection from the local system
    "file-read": ("T1005",),
    # writes or changes a local file: manipulation of data at rest
    "file-write": ("T1565.001",),
    # sends a local file out over HTTP, FTP, SSH or a raw socket of its own, not an existing control channel
    "upload": ("T1048",),
    # fetches a remote file onto the host
    "download": ("T1105",),
    # loads a library the user names into its own process: code run through a shared module, nothing hijacked
    "library-load": ("T1129",),
    # sets the setuid bit or ownership of another program so it later runs with more rights
    "privilege-escalation": ("T1548.001",),
}
# ids the sources still use that ATT&CK has revoked, to the technique of the same name that replaced it
REPLACED = {"T1562.001": "T1685"}

SOURCES = {
    "gtfobins": {**LOL_SOURCES["gtfobins"], "branch": "master", "members": r"_gtfobins/[^/]+|_data/functions\.yml"},
    "lolbas": {**LOL_SOURCES["lolbas"], "branch": "master", "members": r"yml/.+\.ya?ml"},
    "loldrivers": {**LOL_SOURCES["loldrivers"], "branch": "main", "members": r"yaml/[^/]+\.ya?ml"},
}


# -- reading the sources ---------------------------------------------------------------------------------------------

def _clip(text):
    text = str(text or "").strip()
    return text if len(text) <= TEXT else text[:TEXT].rstrip() + " [cut]"


def _joined(items, key):
    return _clip("\n".join(dict.fromkeys(str(i.get(key) or "").strip() for i in items if i.get(key))))


def _mappings(value):
    value = [value] if isinstance(value, dict) else value or []
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise yamlish.Unreadable("expected mappings")
    return value


FUNCTIONS = "_data/functions.yml"


def _upstream_ids(text):
    """{function kind: the ids GTFOBins gives it}. Only the "mitre" lists are read: the rest of the file has anchors.
    A list in another form is refused, so the table here never stands in for an id that is there but not understood."""
    found = {}
    for kind, lines in yamlish.split(text).items():
        block = "\n".join(lines)
        if not re.search(r"(?m)^  mitre:", block):
            continue
        listed = re.search(r"(?m)^  mitre:[ \t]*\n((?:  - .*(?:\n|\Z))+)", block)
        numbers = [line[4:].split("#")[0].strip() for line in listed[1].splitlines()] if listed else []
        if not numbers or not all(re.fullmatch(r"T\d{4}(\.\d{3})?", n) for n in numbers):
            raise ValueError(f"gtfobins: the mitre list of {kind[:40]!r} in {FUNCTIONS} is not understood")
        found[kind] = tuple(numbers)
    if not found:
        raise ValueError(f"gtfobins: {FUNCTIONS} gives no ATT&CK id")
    return found


def _gtfobins(files):
    """[(path, fact)] and stats: the ids of each kind used and whose they are; left out are the uses of a kind that
    neither GTFOBins nor the table gives an id."""
    files = dict(files)
    if FUNCTIONS not in files:
        raise ValueError(f"gtfobins: no {FUNCTIONS}")
    upstream = _upstream_ids(files.pop(FUNCTIONS))
    documents, skipped, mapping = {}, 0, {}
    for path, text in files.items():
        try:
            # the files end with YAML's end-of-document line
            blocks = yamlish.split(re.sub(r"(?m)^\.\.\.[ \t]*\s*\Z", "", text))
            documents[PurePosixPath(path).name] = (path, {key: yamlish.value(blocks[key])
                                                          for key in ("functions", "alias") if key in blocks})
        except (ValueError, RecursionError):
            skipped += 1
    found, left_out = [], 0
    for name, (path, document) in documents.items():
        if "alias" in document:
            path, document = documents.get(str(document["alias"]), (path, {}))
        functions = document.get("functions")
        for kind, uses in functions.items() if isinstance(functions, dict) else ():
            ours = kind not in upstream
            numbers = upstream.get(kind) or GTFOBINS_TECHNIQUES.get(kind)
            if not numbers:
                left_out += 1
                continue
            try:
                uses = _mappings(uses)
            except ValueError:
                skipped += 1
                continue
            mapping[kind] = {"ids": list(numbers), "by": "ours" if ours else "gtfobins"}
            for number in numbers:
                found.append((path, {"name": name, "function": kind, "technique": number,
                                     "command": _joined(uses, "code"), "description": _joined(uses, "comment"),
                                     **({"mapping": "ours"} if ours else {})}))
    return found, {"skipped": skipped, "left_out": left_out, "mapping": dict(sorted(mapping.items()))}


def _lolbas(files):
    found, skipped = [], 0
    for path, text in files:
        try:
            blocks = yamlish.split(text)
            name = yamlish.value(blocks["Name"])
            commands = _mappings(yamlish.value(blocks["Commands"]))
        except (ValueError, KeyError, RecursionError):
            skipped += 1
            continue
        by_fact = {}
        for command in commands:
            key = (str(command.get("Category") or ""), str(command.get("MitreID") or "").strip().upper())
            by_fact.setdefault(key, []).append(command)
        for (kind, number), uses in by_fact.items():
            found.append((path, {"name": str(name), "function": kind, "technique": number,
                                 "command": _joined(uses, "Command"),
                                 "description": _clip(_joined(uses, "Description") + "\n" + _joined(uses, "Usecase"))}))
    return found, {"skipped": skipped, "left_out": 0}


def _loldrivers(files):
    found, skipped, left_out = [], 0, 0
    for path, text in files:
        try:
            blocks = yamlish.split(text)
            values = {key: yamlish.value(blocks[key]) for key in ("Tags", "MitreID", "Category")}
            commands = _mappings(yamlish.value(blocks["Commands"])) if "Commands" in blocks else []
        except (ValueError, KeyError, RecursionError):
            skipped += 1
            continue
        # the samples are not parsed (their details hold what yamlish does not read); only their hashes are taken
        hashes = list(dict.fromkeys(re.findall(r"(?m)^[ \t-]*SHA256:[ \t]*'?([0-9a-fA-F]{64})\b", text)))[:HASHES]
        for name in values["Tags"] if isinstance(values["Tags"], list) else [values["Tags"]]:
            name = str(name).strip()
            # a sample known only by its hash: listing it would be listing hashes
            if not name or hash_like(name):
                left_out += 1
                continue
            for number in str(values["MitreID"]).split(","):
                found.append((path, {"name": name, "file": name, "function": str(values["Category"]),
                                     "technique": number.strip().upper(), "command": _joined(commands, "Command"),
                                     "description": _clip(_joined(commands, "Description") + "\n"
                                                          + _joined(commands, "Usecase")), "sha256": hashes}))
    return found, {"skipped": skipped, "left_out": left_out}


READERS = {"gtfobins": _gtfobins, "lolbas": _lolbas, "loldrivers": _loldrivers}


def read_tarball(path, source, known):
    """([entry], stats) of one repository's tarball. known: the live technique IDs."""
    spec = SOURCES[source]
    pattern = re.compile(spec["members"])
    files, total, commit, too_large = [], 0, None, 0
    with tarfile.open(path, "r|gz") as tar:
        for member in tar:
            total += member.size
            if total > UNPACKED_CAP:
                raise ValueError(f"{source}: the tarball declares more than {UNPACKED_CAP} bytes")
            said = tar.pax_headers.get("comment", "")
            commit = said if re.fullmatch(r"[0-9a-f]{40}", said) else commit
            inside = member.name.partition("/")[2]
            if not member.isfile() or not pattern.fullmatch(inside) or ".." in PurePosixPath(inside).parts:
                continue
            if member.size > MEMBER_CAP:
                too_large += 1
                continue
            files.append((inside, tar.extractfile(member).read(MEMBER_CAP).decode("utf-8-sig", "replace")))
    found, stats = READERS[source](sorted(files))
    entries, unknown, replaced = [], set(), {}
    for inside, fact in found:
        number = REPLACED.get(fact["technique"], fact["technique"])
        if number != fact["technique"]:
            replaced[fact["technique"]] = number
        if number not in known:
            unknown.add(number[:20])
            continue
        entry = {**fact, "technique": number, "source": source, "platform": spec["platform"],
                 "link": f"https://github.com/{spec['repo']}/blob/{commit or spec['branch']}/"
                         f"{urllib.parse.quote(inside)}"}
        # what the checks would refuse is not written
        entry["name"] = entry["name"][:100]
        if entry["name"].isprintable() and re.fullmatch(r"[A-Za-z][A-Za-z -]{0,39}", entry["function"]):
            entries.append(entry)
        else:
            stats["left_out"] += 1
    return entries, {"repo": spec["repo"], "licence": spec["licence"], "commit": commit, "files": len(files),
                     "too_large": too_large, "unknown_ids": sorted(unknown), "replaced_ids": replaced, **stats}


# -- writing ---------------------------------------------------------------------------------------------------------

def _by_turns(entries):
    """Each fact once, the sources taking turns, so a cut list keeps something of every one."""
    queues = {source: {} for source in SOURCES}
    for e in sorted(entries, key=lambda e: (e["name"].lower(), e["function"], e["technique"], e["link"])):
        queues[e["source"]].setdefault((e["name"].lower(), e["function"], e["technique"]), e)
    queues = [list(q.values())[::-1] for q in queues.values()]
    out = []
    while any(queues):
        out += [q.pop() for q in queues if q]
    return out


def _fact(entry):
    return {key: entry[key] for key in (*LOL_KEYS, "file", "mapping") if key in entry}


def _write(folder, files):
    """folder/<ID>.json for each of files, and no other technique's file."""
    folder.mkdir(parents=True, exist_ok=True)
    for old in folder.iterdir():
        if ID_FILE.match(old.name) and old.stem not in files:
            old.unlink()
    for number, value in files.items():
        (folder / f"{number}.json").write_bytes((json.dumps(value, ensure_ascii=False, indent=1) + "\n").encode())


def harvest(tarballs, cache, data_dir):
    """Read {source: tarball path}; write the cache and the data folder's lists. Returns the meta."""
    skeletons = load_attack(data_dir)
    every, sources = [], {}
    for source, path in tarballs.items():
        entries, stats = read_tarball(path, source, set(skeletons))
        every += entries
        sources[source] = {**stats, "sha256": _sha256(path), "entries": len(_by_turns(entries))}
    own = {}
    for entry in every:
        own.setdefault(entry["technique"], []).append(entry)
    listed = {}
    for number, skeleton in sorted(skeletons.items()):
        found = _by_turns([e for n in (number, *skeleton["subtechniques"]) for e in own.get(n, [])])
        if found:
            listed[number] = {"technique": number, "entries": [_fact(e) for e in found[:LIST_CAP]],
                              "more": max(0, len(found) - LIST_CAP)}
    _write(Path(data_dir) / "lol", listed)
    _write(Path(cache) / "lol", {n: {"technique": n, "entries": _by_turns(found)} for n, found in own.items()})
    meta = {"sources": sources, "techniques": len(listed),
            "plans": sum(1 for n in listed if (Path(data_dir) / "techniques" / f"{n}.toml").is_file())}
    (Path(cache) / "lol" / "_meta.json").write_bytes((json.dumps(meta, indent=1) + "\n").encode())
    return meta


def prompt_block(cache, numbers, budget=PROMPT):
    """The cached text of these techniques for a model's prompt, at most budget characters; '' without any."""
    entries = []
    for number in numbers:
        path = Path(cache) / "lol" / f"{number}.json"
        if path.is_file():
            entries += json.loads(path.read_text(encoding="utf-8"))["entries"]
    lines, used = [], 0
    for e in _by_turns(entries):
        said = " ".join((e.get("description") or e.get("command") or "").split())[:200]
        line = f"- {e['name']} ({e['function']}; {SOURCES[e['source']]['title']}): {said}"
        if used + len(line) + 1 <= budget:
            lines.append(line)
            used += len(line) + 1
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m attackhunt.lol", description=__doc__.splitlines()[0])
    parser.add_argument("--downloads", help="keep the tarballs here, and use those already there")
    parser.add_argument("--cache", default=str(CACHE), help="where the full text goes (default .cache)")
    parser.add_argument("--data", default=str(Path(__file__).parent / "data"), help="the data folder to write lol/ in")
    parser.add_argument("--pins", help="a pins file other than the package's (commits and sha256 of the downloads)")
    parser.add_argument("--record", action="store_true",
                        help="fetch, print each sha256 for a person to read and pin, and write nothing else")
    args = parser.parse_args(argv)
    if not load_attack(args.data):
        print("lol: no skeletons", file=sys.stderr)
        return 2
    try:
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(args.downloads or temporary)
            folder.mkdir(parents=True, exist_ok=True)
            pinmap = pins.read(args.pins)
            got = {source: download(source, folder, SOURCES, pinmap, args.record) for source in SOURCES}
            if args.record:
                for source, path in got.items():
                    print(f"{source} {pins.sha256_of(path)}")
                return 0
            meta = harvest(got, args.cache, args.data)
    except (OSError, ValueError, tarfile.TarError, zlib.error, EOFError) as error:
        print(f"lol: {error}", file=sys.stderr)
        return 1
    for source, stats in meta["sources"].items():
        print(f"{source}: {stats['commit']} {stats['files']} files, {stats['skipped']} skipped, "
              f"{stats['too_large']} too large, {stats['left_out']} left out, {stats['entries']} entries, "
              f"unknown IDs: {', '.join(stats['unknown_ids']) or 'none'}, replaced IDs: "
              f"{', '.join(f'{a} -> {b}' for a, b in stats['replaced_ids'].items()) or 'none'}")
        for kind, used in stats.get("mapping", {}).items():
            print(f"  {kind}: {', '.join(used['ids'])} ({used['by']})")
    print(f"{meta['techniques']} techniques have a list; {meta['plans']} of them have a written plan")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
