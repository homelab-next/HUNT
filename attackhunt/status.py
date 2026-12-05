"""How far a plan can be trusted: computed from records, never typed.

One status per technique and platform: external, not-covered, skeleton, drafted, reviewed or tested; or rejected, the
word for every platform of a plan that fails its checks (words_of). A record names
the hash of what it is about (library.py), so editing a plan, a module it names or MITRE's detection leaves its earlier
reviews and test runs behind; a test run also names the binding it went through, by name and hash, and the test case it
ran, by hash.

A platform the technique lists but none of its detection strategy's analytics names is not-covered, whatever is written
or recorded; a parent technique goes by its own strategy's analytics, not its sub-techniques'.
"""

from .checks import as_date
from .model import PlanRejected, UnknownBinding, same

STATUSES = ("not-covered", "skeleton", "drafted", "reviewed", "tested", "external", "rejected")


def _latest(entries):
    # by date; of two on one day the later in the file
    return sorted(entries, key=lambda e: as_date(e["date"]))[-1] if entries else None


def _counts(technique, run):
    """Whether a test run's binding is there, sound, unchanged and has the evidence the platform's hunt requires."""
    library = technique.library
    try:
        entries = library.binding(run["binding"])
    except (UnknownBinding, PlanRejected):
        return False
    return run["binding_sha256"] == library.binding_hash(run["binding"]) \
        and not technique.missing(entries, run["platform"])


def _ran_the_case(technique, run):
    """Whether the run was of the platform's test case as it is now: a sound one that is not manual_only, with its
    tests in its order."""
    case = technique.library.case(technique.id, run["platform"])
    if case is None:
        return False
    data, sha256, problems = case
    if problems or data["manual_only"] or run["case_sha256"] != sha256:
        return False
    return [g.lower() for g in run["guids"]] == [g.lower() for g in data["positive"]["tests"]]


def of(technique, platform):
    if technique.external:
        return "external"
    hunt = technique.hunt
    listed = any(same(platform, p) for p in technique.platforms)
    if listed and not technique.analytics(platform):
        return "not-covered"
    if hunt is None or not listed or not (technique.steps_for(platform) or technique.triage_for(platform)):
        return "skeleton"
    author = hunt.author.strip().lower()
    # an author's review of their own plan does not count
    review = _latest([r for r in technique.records.get("review", [])
                      if r["plan_sha256"] == hunt.sha256 and r["reviewer"].strip().lower() != author])
    if review is None or review["verdict"] != "pass":
        return "drafted"
    run = _latest([t for t in technique.records.get("test", [])
                   if t["plan_sha256"] == hunt.sha256 and same(t["platform"], platform)
                   and _counts(technique, t) and _ran_the_case(technique, t)])
    if run is not None and run["found_positive"] is True and run["flagged_lookalike"] is False:
        return "tested"
    return "reviewed"


def words_of(technique, platform=None):
    """{platform in lower case: status} of the technique's platforms, or of the one asked for; "rejected" for a plan
    that fails its checks. What every answer, filter and catalogue says."""
    names = technique.platforms if platform is None else [platform]
    return {name.lower(): "rejected" if technique.rejected else of(technique, name) for name in names}
