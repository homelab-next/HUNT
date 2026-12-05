"""How far a plan can be trusted: computed from records, never typed.

One status per technique and platform: external, skeleton, drafted, reviewed or tested. A record names the SHA-256 of
the plan file it is about, so editing a plan leaves its earlier reviews and test runs behind.
"""

from .model import same

STATUSES = ("skeleton", "drafted", "reviewed", "tested", "external")


def _latest(entries):
    # by date; of two on one day the later in the file
    return sorted(entries, key=lambda e: str(e["date"]))[-1] if entries else None


def of(technique, platform):
    if technique.external:
        return "external"
    hunt = technique.hunt
    listed = any(same(platform, p) for p in technique.platforms)
    if hunt is None or not listed or not (technique.steps_for(platform) or technique.triage_for(platform)):
        return "skeleton"
    author = hunt.author.strip().lower()
    # an author's review of their own plan does not count
    review = _latest([r for r in technique.records.get("review", [])
                      if r["plan_sha256"] == hunt.sha256 and r["reviewer"].strip().lower() != author])
    if review is None or review["verdict"] != "pass":
        return "drafted"
    run = _latest([t for t in technique.records.get("test", [])
                   if t["plan_sha256"] == hunt.sha256 and same(t["platform"], platform)])
    if run is not None and run["found_positive"] is True and run["flagged_lookalike"] is False:
        return "tested"
    return "reviewed"
