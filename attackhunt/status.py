"""How far a plan can be trusted: computed from records, never typed.

One status per technique and platform: external, not-covered, skeleton, drafted, reviewed or tested; or rejected, the
word for every platform of a plan that fails its checks (words_of). A record names
the hash of what it is about (library.py), so editing a plan, a module it names or MITRE's detection leaves its earlier
reviews and test runs behind; a test run also names the binding it went through, by name and hash, and the test case it
ran, by hash.

A platform the technique lists but none of its detection strategy's analytics names is not-covered, whatever is written
or recorded; a parent technique goes by its own strategy's analytics, not its sub-techniques'.
"""

import unicodedata

from .checks import as_date
from .model import PlanRejected, UnknownBinding, same

STATUSES = ("not-covered", "skeleton", "drafted", "reviewed", "tested", "external", "rejected")


def _latest(entries, passed):
    """The entry that decides. By date, of two on one day the later in the file; but a record file is added to at its
    end, so a fail written after the last pass decides whatever the dates say (nothing here reads the clock)."""
    if not entries:
        return None
    if not passed(entries[-1]):
        return entries[-1]
    return sorted(entries, key=lambda e: as_date(e["date"]))[-1]


def _name(who):
    """A name as far as it tells two apart: its letters and digits, whatever the case or form."""
    return "".join(c for c in unicodedata.normalize("NFKC", who).casefold() if c.isalnum())


def _review_passed(review):
    return review["verdict"] == "pass"


def _run_passed(run):
    return run["found_positive"] is True and run["flagged_lookalike"] is False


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
    author = _name(hunt.author)
    # an author's review of their own plan does not count, nor one by a name with no letter or digit
    review = _latest([r for r in technique.records.get("review", [])
                      if r["plan_sha256"] == hunt.sha256 and _name(r["reviewer"]) not in ("", author)], _review_passed)
    if review is None or not _review_passed(review):
        return "drafted"
    run = _latest([t for t in technique.records.get("test", [])
                   if t["plan_sha256"] == hunt.sha256 and same(t["platform"], platform)
                   and _counts(technique, t) and _ran_the_case(technique, t)], _run_passed)
    if run is not None and _run_passed(run):
        return "tested"
    return "reviewed"


def words_of(technique, platform=None):
    """{platform in lower case: status} of the technique's platforms, or of the one asked for (nothing when it does not
    list that one); "rejected" for a plan that fails its checks. What every answer, filter and catalogue says."""
    names = [p for p in technique.platforms if platform is None or same(p, platform)]
    return {name.lower(): "rejected" if technique.rejected else of(technique, name) for name in names}
