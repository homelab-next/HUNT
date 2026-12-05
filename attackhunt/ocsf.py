"""Verify the OCSF binding against the published schema and record what was verified.

    python -m attackhunt.ocsf [--data DIR]

data/bindings/ocsf.toml names, per evidence module, an event class and attribute paths of one OCSF version. This
command reads that version's classes and objects from schema.ocsf.io, walks every path object by object, and writes
data/ocsf.json: the classes used, their uids and the paths found. "check" holds the binding to that record, so it needs
no network. Nothing is written when a class, uid or path is not in the schema.
"""

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

from . import checks
from .library import DATA

SCHEMA = "https://schema.ocsf.io"
CAP = 20_000_000
# the folder a Windows extension class or object is under
EXTENSIONS = ("", "win/")


def resolves(path, name, classes, objects):
    """Whether an attribute path is in a class. classes and objects: {name: its schema JSON}. Every step but the last
    must be an object; a list on the way is passed through."""
    attributes = classes[name]["attributes"]
    parts = path.split(".")
    for position, part in enumerate(parts, 1):
        found = attributes.get(part)
        if found is None:
            return False
        if position < len(parts):
            if found.get("type") != "object_t":
                return False
            attributes = objects[found["object_type"]]["attributes"]
    return True


class Schema:
    """The classes or objects of one version, fetched when first asked for."""

    def __init__(self, version, kind):
        self.base, self.found = f"{SCHEMA}/{version}/api/{kind}", {}

    def __getitem__(self, name):
        if name not in self.found:
            for extension in ("",) if "/" in name else EXTENSIONS:
                request = urllib.request.Request(f"{self.base}/{extension}{name}",
                                                 headers={"User-Agent": "schema-reader"})
                try:
                    with urllib.request.urlopen(request, timeout=60) as response:
                        self.found[name] = json.loads(response.read(CAP))
                    break
                except urllib.error.HTTPError as error:
                    if error.code != 404:
                        raise
            else:
                raise KeyError(name)
        return self.found[name]


def record(binding, classes, objects):
    """({class: {uid, caption, paths}}, problems) of a binding's entries."""
    found, problems = {}, []
    for component, entry in sorted(binding["evidence"].items()):
        name = entry["class"]
        try:
            published = classes[name]
        except KeyError:
            problems.append(f"{component}: the schema has no class {name!r}")
            continue
        if published["uid"] != entry["class_uid"]:
            problems.append(f"{component}: the uid of {name} is {published['uid']}")
        if published.get("@deprecated"):
            problems.append(f"{component}: the class {name} is deprecated")
        verified = found.setdefault(name, {"uid": published["uid"], "caption": published["caption"], "paths": []})
        for path in entry["fields"].values():
            try:
                there = resolves(path, name, classes, objects)
            except KeyError:
                there = False
            if there:
                verified["paths"].append(path)
            else:
                problems.append(f"{component}: {name} has no attribute {path!r}")
    for verified in found.values():
        verified["paths"] = sorted(set(verified["paths"]))
    return dict(sorted(found.items())), problems


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m attackhunt.ocsf", description=__doc__.splitlines()[0])
    parser.add_argument("--data", default=str(DATA), help="a data folder other than the package's")
    args = parser.parse_args(argv)
    binding, broken = checks.load(Path(args.data, "bindings", "ocsf.toml"))
    if broken:
        print(f"ocsf: {broken}", file=sys.stderr)
        return 1
    version = binding["ocsf_version"]
    try:
        found, problems = record(binding, Schema(version, "classes"), Schema(version, "objects"))
    except (OSError, ValueError) as error:
        print(f"ocsf: {error}", file=sys.stderr)
        return 1
    if problems:
        print("\n".join(problems))
        return 1
    written = {"version": version, "source": f"{SCHEMA}/{version}", "classes": found}
    Path(args.data, "ocsf.json").write_bytes((json.dumps(written, indent=1) + "\n").encode("utf-8"))
    print(f"OCSF {version}: {len(binding['evidence'])} modules mapped to {len(found)} classes, "
          f"{len(binding.get('no_home', {}))} with no home, "
          f"{sum(len(c['paths']) for c in found.values())} class paths verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
