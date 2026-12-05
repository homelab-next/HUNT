"""Generate one JSON skeleton per technique from MITRE's STIX file.

    python -m attackhunt.build [--source FILE] --out DIR

Without --source the pinned ATT&CK file is downloaded. The input is data only: it is parsed as JSON, never run.
"""

import argparse
import hashlib
import json
import re
import urllib.request
from pathlib import Path

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json"

# bytes of the downloaded file; the pinned one is far under it
DOWNLOAD_CAP = 200_000_000

ID_FILE = re.compile(r"^T\d{4}(\.\d{3})?\.json$")
_ADDRESS = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\d)")
_HOME = re.compile(r"(?<![\w<])/(home|Users)/(?=[A-Za-z_])")
_DOCUMENTATION = (("192", "0", "2"), ("198", "51", "100"), ("203", "0", "113"))


def _address(match):
    parts = match.groups()
    if any(int(p) > 255 for p in parts):
        return match.group()
    if parts[0] == "127" or parts[:3] in _DOCUMENTATION:
        return match.group()
    a, b, c, d = parts
    # a private 192.168 address loses its first dot too: the repository holds not even that prefix
    first = "[.]" if (a, b) == ("192", "168") else "."
    return f"{a}{first}{b}.{c}[.]{d}"


def defang(text):
    """Make MITRE's text safe for a public repository: example addresses and home paths are broken up."""
    return _HOME.sub(r"/\1[/]", _ADDRESS.sub(_address, text))


def _text(value):
    return None if value is None else defang(value)


def _live(obj):
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def _external_id(obj):
    for ref in obj.get("external_references", []):
        if str(ref.get("source_name", "")).startswith("mitre") and ref.get("external_id"):
            return ref["external_id"]
    return None


def _slug(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def _analytic(obj, by_id):
    evidence = set()
    for ref in obj.get("x_mitre_log_source_references", []):
        component = by_id.get(ref.get("x_mitre_data_component_ref"))
        if component is None or not _live(component):
            continue
        evidence.add((_slug(component["name"]), defang(component["name"]),
                      defang(ref.get("name", "")), defang(ref.get("channel", ""))))
    return {
        "id": _external_id(obj),
        "platforms": list(obj.get("x_mitre_platforms", [])),
        "description": defang(obj.get("description", "")),
        "evidence": [dict(zip(("component_id", "component", "source_name", "channel"), e)) for e in sorted(evidence)],
    }


def skeleton(bundle):
    """The skeleton of every live technique, keyed by technique ID."""
    by_id = {o["id"]: o for o in bundle["objects"]}
    patterns = {o["id"]: o for o in bundle["objects"] if o["type"] == "attack-pattern" and _live(o)}
    parent, strategy, mitigations = {}, {}, {}
    for rel in bundle["objects"]:
        if rel["type"] != "relationship" or not _live(rel):
            continue
        source, target = by_id.get(rel["source_ref"]), patterns.get(rel["target_ref"])
        if source is None or target is None or not _live(source):
            continue
        kind = rel["relationship_type"]
        if kind == "subtechnique-of" and source["id"] in patterns:
            parent[source["id"]] = target["id"]
        elif kind == "detects" and source["type"] == "x-mitre-detection-strategy":
            strategy[target["id"]] = source
        elif kind == "mitigates" and source["type"] == "course-of-action":
            number = _external_id(source)
            mitigations.setdefault(target["id"], {})[number] = {
                "id": number,
                "name": defang(source["name"]),
                # MITRE's text for this technique; the mitigation's general text when it has none
                "description": defang(rel.get("description") or source.get("description", "")),
            }

    out = {}
    for ref, pattern in patterns.items():
        number = _external_id(pattern)
        found = strategy.get(ref)
        analytics = []
        if found is not None:
            for a in found.get("x_mitre_analytic_refs", []):
                if a in by_id and _live(by_id[a]):
                    analytics.append(_analytic(by_id[a], by_id))
        out[number] = {
            "id": number,
            "name": defang(pattern["name"]),
            "description": defang(pattern.get("description", "")),
            "tactics": [p["phase_name"] for p in pattern.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"],
            "platforms": list(pattern.get("x_mitre_platforms", [])),
            "parent": _external_id(patterns[parent[ref]]) if ref in parent else None,
            "subtechniques": sorted(_external_id(patterns[s]) for s, p in parent.items() if p == ref),
            "detection": {
                "strategy_id": None if found is None else _external_id(found),
                "name": _text(None if found is None else found.get("name")),
                "analytics": sorted(analytics, key=lambda a: a["id"]),
            },
            "mitigations": [m for _, m in sorted(mitigations.get(ref, {}).items())],
        }
    return dict(sorted(out.items()))


def _dump(path, value):
    path.write_bytes((json.dumps(value, ensure_ascii=False, indent=1, sort_keys=True) + "\n").encode("utf-8"))


def write(skeletons, meta, outdir):
    """Write one file per technique and _meta.json; remove the files of techniques that are gone."""
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    for old in outdir.iterdir():
        if ID_FILE.match(old.name) and old.stem not in skeletons:
            old.unlink()
    for number, value in skeletons.items():
        if not ID_FILE.match(f"{number}.json"):
            raise ValueError(f"not a technique ID: {number!r}")
        _dump(outdir / f"{number}.json", value)
    _dump(outdir / "_meta.json", meta)


def _meta(bundle, data, skeletons):
    version = next((o.get("x_mitre_version") for o in bundle["objects"] if o["type"] == "x-mitre-collection"), None)
    copyright_line = next((o["definition"]["statement"] for o in bundle["objects"]
                           if o["type"] == "marking-definition" and "statement" in o.get("definition", {})), None)
    subs = sum(1 for s in skeletons.values() if s["parent"])
    return {
        "attack_version": version,
        "source_url": URL,
        "sha256": hashlib.sha256(data).hexdigest(),
        "copyright": copyright_line,
        "techniques": len(skeletons) - subs,
        "subtechniques": subs,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m attackhunt.build", description=__doc__.splitlines()[0])
    parser.add_argument("--source", help="a downloaded STIX file; without it the pinned file is downloaded")
    parser.add_argument("--out", required=True, help="the folder for the skeleton files")
    args = parser.parse_args(argv)
    if args.source:
        data = Path(args.source).read_bytes()
    else:
        with urllib.request.urlopen(URL, timeout=120) as response:
            data = response.read(DOWNLOAD_CAP + 1)
        if len(data) > DOWNLOAD_CAP:
            raise ValueError("the downloaded STIX file is too large")
    bundle = json.loads(data.decode("utf-8"))
    skeletons = skeleton(bundle)
    meta = _meta(bundle, data, skeletons)
    write(skeletons, meta, args.out)
    print(f"{len(skeletons)} skeletons ({meta['techniques']} techniques, {meta['subtechniques']} sub-techniques) in {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
