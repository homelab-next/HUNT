"""Build per-technique reference files from public repositories of detections, tests and hunts.

    python -m attackhunt.harvest [--downloads DIR] [--out DIR] [--data DIR]

Each repository is downloaded as a tarball into --downloads (a temporary folder, removed afterwards, when not given;
a tarball already there is used as it is) and read member by member: nothing is extracted. The output, in --out
(hunts/.cache), is refs/<ID>.json and _meta.json with each tarball's commit and SHA-256.

THE OUTPUT IS NOT FOR COMMITTING. It is other people's text under their licences, and it holds addresses the
repository's checks refuse.
Each reference names its author, licence and source URL.
"""

import argparse
import hashlib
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
from .checks import GUID
from .model import load_attack

CACHE = Path(__file__).parent.parent / ".cache"

MEMBER_CAP = 1_000_000            # bytes of one file read
DOWNLOAD_CAP = 600_000_000        # bytes of one tarball
UNPACKED_CAP = 5_000_000_000      # bytes one tarball may declare in all
DESCRIPTION, LOGIC, NOTES, COMMAND = 2000, 8000, 3000, 2000
# an atomic test's: every test is kept, as a test case names one by its GUID
ATOMIC_TESTS, ATOMIC_COMMAND, ARGUMENT = 500, 8000, 2000
# what read_tarball counts of the atomic tests themselves
TEST_COUNTS = ("tests", "tests_with_guid", "tests_unreadable", "tests_left_out", "clipped")

_ID = re.compile(r"T\d{4}(?:\.\d{3})?")


def _clip(text, cap):
    text = text.strip()
    return text if len(text) <= cap else text[:cap].rstrip() + " [cut]"


def _str(value, cap=DESCRIPTION):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise yamlish.Unreadable("expected text")
    return _clip(value, cap)


def _list(value):
    if value in (None, ""):
        return []
    return value if isinstance(value, list) else [value]


def _strings(value, cap=200):
    return [_str(item, cap) for item in _list(value)]


def _mappings(value):
    found = _list(value)
    if not all(isinstance(item, dict) for item in found):
        raise yamlish.Unreadable("expected a list of mappings")
    return found


class _Fields:
    """The wanted top-level keys of a document, each parsed when asked for."""

    def __init__(self, text):
        self.blocks = yamlish.split(text)

    def get(self, key):
        return yamlish.value(self.blocks[key]) if key in self.blocks else None

    def raw(self, key):
        """A key's lines as they are written."""
        return "\n".join(self.blocks.get(key, [])).rstrip()


def _stable(value):
    if not value or not re.fullmatch(r"[A-Za-z0-9._-]+", value):
        raise yamlish.Unreadable("no usable id")
    return value


def _reference(source, ident, title, **more):
    if not title:
        raise yamlish.Unreadable("no title")
    base = {"id": f"{source}:{_stable(ident)}", "source": source, "title": title, "description": "", "platforms": [],
            "logic": "", "false_positives": "", "how_to": "", "tests": [], "author": "",
            "licence": SOURCES[source]["licence"]}
    return {**base, **more}


def _sigma(path, text, stats):
    doc = _Fields(text)
    if doc.get("status") in ("deprecated", "unsupported"):
        return None
    logsource = doc.get("logsource")
    logsource = logsource if isinstance(logsource, dict) else {}
    numbers = [tag[len("attack."):].upper() for tag in _strings(doc.get("tags")) if tag.lower().startswith("attack.t")]
    false_positives = [f for f in _strings(doc.get("falsepositives"), NOTES)]
    ref = _reference(
        "sigma", _str(doc.get("id")), _str(doc.get("title"), 300),
        description=_str(doc.get("description")), platforms=[_str(logsource["product"])] if logsource.get("product") else [],
        logic=_clip(f"{doc.raw('logsource')}\n{doc.raw('detection')}", LOGIC),
        false_positives=_clip("\n".join(false_positives), NOTES), author=_str(doc.get("author"), 300))
    return ref, numbers


def _splunk(path, text, stats):
    doc = _Fields(text)
    if doc.get("status") in ("deprecated", "removed"):
        return None
    tags = doc.get("tags") if "tags" in doc.blocks else None
    tags = tags if isinstance(tags, dict) else {}
    numbers = _strings(doc.get("mitre_attack_id") or tags.get("mitre_attack_id"))
    data_source = _strings(doc.get("data_source"))
    ref = _reference(
        "splunk", _str(doc.get("id")), _str(doc.get("name"), 300),
        description=_str(doc.get("description")),
        platforms=_strings(doc.get("asset_type") or tags.get("asset_type")),
        logic=_clip(("data source: " + "; ".join(data_source) + "\n" if data_source else "")
                    + _str(doc.get("search"), LOGIC), LOGIC),
        false_positives=_str(doc.get("known_false_positives"), NOTES),
        how_to=_str(doc.get("how_to_implement"), NOTES), author=_str(doc.get("author"), 300))
    return ref, numbers


def _mapping(value):
    if value in (None, ""):
        return {}
    if not isinstance(value, dict):
        raise yamlish.Unreadable("expected a mapping")
    return value


def _atomic_test(test):
    """(what is kept of one test, how many of its texts were cut)."""
    cut = []

    def long(value, cap=ATOMIC_COMMAND):
        kept = _str(value, cap)
        cut.extend([1] if value and len(value.strip()) > cap else [])
        return kept

    executor = test.get("executor")
    executor = executor if isinstance(executor, dict) else {}
    guid = _str(test.get("auto_generated_guid"), 100)
    elevation = _str(executor.get("elevation_required"), 20).lower()
    if elevation not in ("", "true", "false"):
        raise yamlish.Unreadable("elevation_required is neither true nor false")
    kept = {
        "guid": guid.lower() if GUID.fullmatch(guid) else "",
        "name": _str(test.get("name"), 300), "description": _str(test.get("description"), 600),
        "platforms": _strings(test.get("supported_platforms")),
        "executor": _str(executor.get("name"), 50),
        "elevation_required": elevation == "true",
        "arguments": {_str(name, 100): long(_mapping(spec).get("default"), ARGUMENT)
                      for name, spec in _mapping(test.get("input_arguments")).items()},
        "command": long(executor.get("command") or executor.get("steps")),
        "cleanup_command": long(executor.get("cleanup_command")),
        # what must be there first, in words: the commands that check or fetch it are not kept
        "dependencies": [_str(d.get("description"), 600) for d in _mappings(test.get("dependencies"))],
    }
    return kept, len(cut)


def _atomic(path, text, stats):
    doc = _Fields(text)
    number = _str(doc.get("attack_technique"), 20)
    found = _mappings(doc.get("atomic_tests"))
    stats["tests_left_out"] += max(0, len(found) - ATOMIC_TESTS)
    tests = []
    for test in found[:ATOMIC_TESTS]:
        try:
            kept, cut = _atomic_test(test)
        except yamlish.Unreadable:
            stats["tests_unreadable"] += 1
            continue
        tests.append(kept)
        stats["tests"] += 1
        stats["tests_with_guid"] += bool(kept["guid"])
        stats["clipped"] += cut
    if not tests:
        return None
    name = _str(doc.get("display_name"), 300)
    ref = _reference("atomic", number, f"Atomic tests: {name}", tests=tests, author="Red Canary and contributors",
                     platforms=sorted({p for t in tests for p in t["platforms"]}))
    return ref, [number]


def _car(path, text, stats):
    doc = _Fields(text)
    numbers = []
    for entry in _mappings(doc.get("coverage")):
        # the sub-techniques when the entry names them: the analytic covers those, not every sibling
        numbers += _strings(entry.get("subtechniques")) or _strings(entry.get("technique"))
    implementations = _mappings(doc.get("implementations"))
    logic = "\n\n".join(
        f"{_str(i.get('name') or i.get('type'), 200)}: {_str(i.get('description'), 600)}\n{_str(i.get('code'), COMMAND)}"
        for i in implementations)
    ref = _reference("car", _str(doc.get("id")), _str(doc.get("title"), 300),
                     description=_str(doc.get("description")), platforms=_strings(doc.get("platforms")),
                     logic=_clip(logic, LOGIC), author=", ".join(_strings(doc.get("contributors"))))
    return ref, numbers


def _hearth(path, text, stats):
    parts = re.split(r"(?m)^---[ \t]*$", text.replace("\r\n", "\n"), maxsplit=2)
    if len(parts) != 3 or parts[0].strip():
        raise yamlish.Unreadable("no front matter")
    doc, body = _Fields(parts[1]), parts[2]
    # the references section is links; the rest is why and how
    body = re.split(r"(?m)^##\s+References", body)[0]
    numbers = _strings(doc.get("techniques"))
    numbers += [tag.upper().replace("_", ".") for tag in _strings(doc.get("tags"))
                if re.fullmatch(r"[tT]\d{4}([._]\d{3})?", tag)]
    notes = _str(doc.get("notes"), NOTES)
    numbers += re.findall(r"ATT&CK technique (T\d{4}(?:\.\d{3})?)", notes)
    submitter = doc.get("submitter")
    hypothesis = _str(doc.get("hypothesis"))
    ident = _str(doc.get("id"), 50) or PurePosixPath(path).stem
    ref = _reference("hearth", ident, _str(doc.get("title"), 300) or _clip(hypothesis, 150),
                     description=hypothesis, platforms=_strings(doc.get("data_source_categories")),
                     false_positives=_str(doc.get("false_positive_notes"), NOTES),
                     how_to=_clip(f"{notes}\n{body.strip()}", NOTES),
                     author=_str(submitter.get("name"), 200) if isinstance(submitter, dict) else "")
    return ref, numbers


# name -> repository, branch, which members (path inside the repository) and how to read one
SOURCES = {
    "sigma": {"repo": "SigmaHQ/sigma", "branch": "master", "licence": "Detection Rule License 1.1",
              "members": r"rules[^/]*/.+\.yml", "read": _sigma},
    "splunk": {"repo": "splunk/security_content", "branch": "develop", "licence": "Apache-2.0",
               "members": r"detections/.+\.yml", "read": _splunk},
    "atomic": {"repo": "redcanaryco/atomic-red-team", "branch": "master", "licence": "MIT",
               "members": r"atomics/(T[\d.]+)/\1\.yaml", "read": _atomic},
    "car": {"repo": "mitre-attack/car", "branch": "master", "licence": "Apache-2.0",
            "members": r"analytics/[^/]+\.ya?ml", "read": _car},
    "hearth": {"repo": "THORCollective/HEARTH", "branch": "main", "licence": "MIT",
               "members": r"(Flames|Embers|Alchemy)/[^/]+\.md", "read": _hearth},
}


def read_tarball(path, source, known, cap=MEMBER_CAP):
    """({technique ID: [reference]}, stats) of one repository's tarball. known: the live technique IDs."""
    spec = SOURCES[source]
    pattern = re.compile(spec["members"])
    refs, unknown, seen = {}, set(), set()
    stats = {"files": 0, "parsed": 0, "skipped": 0, "too_large": 0, "left_out": 0, "unmapped": 0, "references": 0,
             "commit": None}
    if source == "atomic":
        stats.update(dict.fromkeys(TEST_COUNTS, 0))
    total = 0
    # "r|gz": one pass, as a stream; members are read, never extracted
    with tarfile.open(path, "r|gz") as tar:
        for member in tar:
            total += member.size
            if total > UNPACKED_CAP:
                raise ValueError(f"{source}: the tarball declares more than {UNPACKED_CAP} bytes")
            commit = tar.pax_headers.get("comment", "")
            if re.fullmatch(r"[0-9a-f]{40}", commit):
                stats["commit"] = commit
            inside = member.name.partition("/")[2]
            if not member.isfile() or not pattern.fullmatch(inside) or ".." in PurePosixPath(inside).parts:
                continue
            stats["files"] += 1
            if member.size > cap:
                stats["too_large"] += 1
                continue
            data = tar.extractfile(member).read(cap)
            try:
                found = spec["read"](inside, data.decode("utf-8"), stats)
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                stats["skipped"] += 1
                continue
            stats["parsed"] += 1
            if found is None:
                stats["left_out"] += 1
                continue
            ref, numbers = found
            numbers = list(dict.fromkeys(n.strip().upper() for n in numbers))
            unknown.update(n for n in numbers if _ID.fullmatch(n) and n not in known)
            numbers = [n for n in numbers if n in known]
            if ref["id"] in seen:
                stats["left_out"] += 1
                continue
            seen.add(ref["id"])
            if not numbers:
                stats["unmapped"] += 1
                continue
            at = stats["commit"] or spec["branch"]
            ref["url"] = f"https://github.com/{spec['repo']}/blob/{at}/{urllib.parse.quote(inside)}"
            stats["references"] += 1
            for number in numbers:
                refs.setdefault(number, []).append(ref)
    for found in refs.values():
        found.sort(key=lambda r: r["id"])
    stats["unknown_ids"] = sorted(unknown)
    return refs, stats


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def coverage(refs, known):
    """How many techniques have what."""
    def count(wanted):
        return sum(1 for n in known if any(wanted(r) for r in refs.get(n, [])))

    return {
        "techniques": len(known),
        "with_text": count(lambda r: True),
        "with_logic": count(lambda r: r.get("logic")),
        "with_false_positives": count(lambda r: real_false_positives(r.get("false_positives", ""))),
        "with_atomic_test": count(lambda r: r["source"] == "atomic"),
        "nothing": sum(1 for n in known if not refs.get(n)),
        "by_source": {s: count(lambda r, s=s: r["source"] == s) for s in SOURCES},
    }


def real_false_positives(text):
    """Whether a false-positive note says anything."""
    said = text.strip().lower().rstrip(".")
    return bool(said) and not re.match(r"(unknown|none|no false positives|unlikely|not known|n/a)\b", said)


def harvest(tarballs, out, known):
    """Read {source: tarball path}, write out/refs/<ID>.json and out/_meta.json; returns the meta."""
    every, sources = {}, {}
    for source, path in tarballs.items():
        refs, stats = read_tarball(path, source, known)
        spec = SOURCES[source]
        sources[source] = {"repo": spec["repo"], "branch": spec["branch"], "licence": spec["licence"],
                           "sha256": _sha256(path), "bytes": Path(path).stat().st_size, **stats}
        for number, found in refs.items():
            every.setdefault(number, []).extend(found)
    folder = Path(out) / "refs"
    folder.mkdir(parents=True, exist_ok=True)
    for old in folder.iterdir():
        if ID_FILE.match(old.name):
            old.unlink()
    for number, found in every.items():
        _dump(folder / f"{number}.json", {"technique": number, "references": found})
    meta = {"sources": sources, "coverage": coverage(every, known)}
    _dump(Path(out) / "_meta.json", meta)
    return meta


def _dump(path, value):
    path.write_bytes((json.dumps(value, ensure_ascii=False, indent=1, sort_keys=True) + "\n").encode("utf-8"))


def download(source, folder, sources=SOURCES, pinmap=None, record=False):
    """The repository's tarball in folder, of the commit pins.toml names; checked against its sha256 whether it was
    fetched or was there already."""
    return pins.fetch(source, folder, pinmap if pinmap is not None else pins.read(), DOWNLOAD_CAP, record)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m attackhunt.harvest", description=__doc__.splitlines()[0])
    parser.add_argument("--downloads", help="keep the tarballs here, and use those already there")
    parser.add_argument("--out", default=str(CACHE), help="where the references go (default hunts/.cache)")
    parser.add_argument("--data", help="a data folder other than the package's: its technique IDs are the known ones")
    parser.add_argument("--pins", help="a pins file other than the package's (commits and sha256 of the downloads)")
    parser.add_argument("--record", action="store_true",
                        help="fetch, print each sha256 for a person to read and pin, and write nothing else")
    args = parser.parse_args(argv)
    known = set(load_attack(args.data or Path(__file__).parent / "data"))
    if not known:
        print("harvest: no skeletons", file=sys.stderr)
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
            meta = harvest(got, args.out, known)
    except (OSError, ValueError, tarfile.TarError, zlib.error, EOFError) as error:
        print(f"harvest: {error}", file=sys.stderr)
        return 1
    for source, stats in meta["sources"].items():
        print(f"{source}: {stats['commit']} {stats['files']} files, {stats['skipped']} skipped, "
              f"{stats['too_large']} too large, {stats['left_out']} left out, {stats['unmapped']} without a known "
              f"technique, {stats['references']} references, {len(stats['unknown_ids'])} unknown IDs")
        if "tests" in stats:
            print(f"{source} tests: {stats['tests']} kept, {stats['tests_with_guid']} with a GUID, "
                  f"{stats['tests_unreadable']} unreadable, {stats['tests_left_out']} left out, "
                  f"{stats['clipped']} texts cut")
    print(json.dumps(meta["coverage"], indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
