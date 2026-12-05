"""Who a plan's references are from: written by code from the harvest cache, never by a model.

<folder>/credits/<ID>.json lists every reference that was put in the prompt of a plan: where it is from, its name,
author, licence, URL and commit, and nothing else of its text. It is committed beside the plan, in data/credits/.
"""

import json
import re
from pathlib import Path

from . import checks
from .build import defang
from .harvest import SOURCES


def commits(cache):
    """{source: the commit harvested}, as far as the cache says."""
    try:
        meta = json.loads(Path(cache, "_meta.json").read_text(encoding="utf-8"))
        return {name: stats["commit"] or "" for name, stats in meta["sources"].items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return {}


def _field(value):
    # addresses and home paths broken up: the file is committed
    return defang(str(value or "").strip())[:checks.CREDIT_CAP]


def names(value):
    """Authors by name: an address is dropped, or, when it is all there is, only its part before the @ is kept."""
    text = str(value or "")
    text = re.sub(r"\s*[<(\[]\s*[\w.%+-]+@[\w.-]+\.[A-Za-z]{2,}\s*[>)\]]", "", text)
    return re.sub(r"([\w.%+-]+)@[\w.-]+\.[A-Za-z]{2,}", r"\1", text).strip()


def entry(reference, at):
    """One reference's credit. at: commits()."""
    source = reference["source"]
    url = reference.get("url", "")
    pinned = re.search(r"/blob/([0-9a-f]{40})/", url)
    values = {"id": reference["id"], "source": SOURCES[source]["repo"], "name": reference.get("title"),
              "author": names(reference.get("author")), "licence": reference.get("licence"), "url": url,
              "commit": at.get(source) or (pinned[1] if pinned else "")}
    return {key: _field(values[key]) for key in checks.CREDIT_KEYS}


def write(folder, number, entries):
    """Write folder/credits/<number>.json; with no entry, a file left there before is removed."""
    path = Path(folder) / "credits" / f"{number}.json"
    if not entries:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    found = {e["id"]: e for e in entries}
    value = {"technique": number, "references": [found[i] for i in sorted(found)]}
    path.write_bytes((json.dumps(value, ensure_ascii=False, indent=1) + "\n").encode("utf-8"))


def main(argv=None):
    """Credit the references a hand-written plan used: `python3 -m attackhunt.credits ID [--plan FILE] [--used a,b]`."""
    import argparse
    import sys
    import tomllib

    from .draft import load_references
    from .harvest import CACHE
    from .library import DATA

    parser = argparse.ArgumentParser(prog="python -m attackhunt.credits", description="Write data/credits/<ID>.json for a plan.")
    parser.add_argument("id")
    parser.add_argument("--plan", help="a plan file; every ref: basis in it is credited")
    parser.add_argument("--used", default="", help="more reference ids that were read and drawn on, comma separated")
    parser.add_argument("--cache", default=str(CACHE))
    parser.add_argument("--data", default=str(DATA))
    args = parser.parse_args(argv)
    wanted = {i.strip() for i in args.used.split(",") if i.strip()}
    if args.plan:
        plan = tomllib.loads(Path(args.plan).read_text("utf-8"))
        wanted |= {s["basis"][4:] for s in plan.get("steps", []) if str(s.get("basis", "")).startswith("ref:")}
    # a parent's plan may draw on its sub-techniques' references
    numbers = [args.id, *sorted(p.stem for p in (Path(args.cache) / "refs").glob(args.id + ".*.json"))]
    found = {r["id"]: r for n in numbers for r in load_references(args.cache, n)}
    unknown = sorted(wanted - set(found))
    if unknown:
        print(f"not in the cache for {args.id}: {', '.join(unknown)}", file=sys.stderr)
        return 2
    at = commits(args.cache)
    write(args.data, args.id, [entry(found[i], at) for i in sorted(wanted)])
    print(f"{args.id}: credited {len(wanted)} reference(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
