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


def entry(reference, at):
    """One reference's credit. at: commits()."""
    source = reference["source"]
    url = reference.get("url", "")
    pinned = re.search(r"/blob/([0-9a-f]{40})/", url)
    values = {"id": reference["id"], "source": SOURCES[source]["repo"], "name": reference.get("title"),
              "author": reference.get("author"), "licence": reference.get("licence"), "url": url,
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
