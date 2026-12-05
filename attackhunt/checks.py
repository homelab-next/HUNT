"""Mechanical checks of the written files, test cases among them. A plan with a problem is not served.

check(data_dir) -> list of "<file>: <problem>"; an empty list is clean.
"""

import datetime
import json
import re
import tomllib
from pathlib import Path

from . import gaps
from .model import DISPOSITIONS, is_external, load_attack, same

# caps in characters; "step" is look, suspicious and carry together
CAPS = {"hypothesis": 300, "step": 600, "benign": 600, "blind": 600, "disposition": 600,
        "external": 600, "why": 600, "triage": 600, "module": 600, "evasion": 600, "needs": 200}
STEPS_PER_PLATFORM = 8
EVASIONS = 12

# written text names evidence, never a security product, a SIEM or a vendor's field. Operating-system artefacts and
# attacker tools are allowed. An entry ending in "." or "_" is a field prefix.
DENIED = (
    "splunk", "sourcetype", "elasticsearch", "elastic security", "elastic stack", "kibana", "logstash", "winlogbeat",
    "opensearch", "wazuh", "qradar", "arcsight", "logrhythm", "sumo logic", "graylog", "exabeam", "securonix",
    "datadog", "chronicle", "microsoft sentinel", "azure sentinel", "fortisiem", "insightidr",
    "crowdstrike", "sentinelone", "carbon black", "cortex xdr", "cybereason", "tanium", "trellix", "mcafee",
    "symantec", "sophos", "trend micro", "kaspersky", "rapid7", "palo alto", "fortinet",
    "microsoft defender", "windows defender", "defender for endpoint", "defender for identity",
    "defender for office", "defender for cloud", "sysmon", "osquery", "zeek", "suricata", "snort", "ocsf",
    "deviceprocessevents", "devicenetworkevents", "devicelogonevents", "devicefileevents",
    "data.win.", "win.eventdata.", "win.system.", "winlog.", "_source.", "data_json",
)
_DENIED = [(term, re.compile(r"(?<![a-z0-9])" + re.escape(term) + (r"(?![a-z0-9])" if term[-1].isalnum() else "")))
           for term in DENIED]

# a basis "ref:<source>:<id>" names a harvested reference (harvest.py)
REF_BASIS = re.compile(r"ref:(sigma|splunk|atomic|car|hearth):[A-Za-z0-9._-]+")
# where the harvested references are, when this copy has been harvested
REFS = Path(__file__).parent.parent / ".cache" / "refs"
# an Atomic Red Team test's auto_generated_guid
GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")

# one entry of data/credits/<ID>.json (credits.py writes them); author and commit may be empty, no other may
CREDIT_KEYS = ("id", "source", "name", "author", "licence", "url", "commit")
CREDIT_CAP = 400

PLAN_KEYS = ("author", "hypothesis", "evidence", "steps", "benign", "disposition", "next", "blind", "triage", "external",
             "evasion")
EVIDENCE_KEYS = ("id", "need", "platform", "why")
STEP_KEYS = ("platform", "look", "suspicious", "carry", "basis")
TRIAGE_KEYS = ("if", "then")
# how a step is avoided; then what would still show it (still_seen, module) or that nothing here would (gap, needs)
EVASION_KEYS = ("defeats", "how", "still_seen", "module", "gap", "needs")
MODULE_KEYS = ("title", "what", "attributes", "retention", "blind_spots", "benign_noise")


def components(skeletons):
    """The data components MITRE's analytics refer to: the names a module may have."""
    return {e["component_id"] for s in skeletons.values() for a in s["detection"]["analytics"] for e in a["evidence"]}


def own_platforms(number, skeletons):
    """The platforms a parent may have steps for: it lists them, one of its analytics names them and none of its
    sub-techniques lists them. Triage has nowhere to send those."""
    skeleton = skeletons[number]
    analysed = {p.lower() for a in skeleton["detection"]["analytics"] for p in a["platforms"]}
    below = {p.lower() for s in skeleton["subtechniques"] for p in skeletons.get(s, {}).get("platforms", [])}
    return [p for p in skeleton["platforms"] if p.lower() in analysed - below]


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _denied(data):
    found = {term for text in _strings(data) for term, pattern in _DENIED if pattern.search(text.lower())}
    return [f"denied term {term!r}" for term in sorted(found)]


def _without_refs(data):
    """The plan without its well-formed ref bases: a source's name in one is not the plan naming a product."""
    steps = data.get("steps")
    if not isinstance(steps, list):
        return data
    return {**data, "steps": [
        {key: value for key, value in step.items()
         if not (key == "basis" and isinstance(value, str) and REF_BASIS.fullmatch(value))}
        if isinstance(step, dict) else step for step in steps]}


def _harvested(refs, number, wanted):
    """wanted(the technique's references): [] when it has none, None when nothing has been harvested into refs."""
    if not Path(refs).is_dir():
        return None
    path = Path(refs, f"{number}.json")
    if not path.is_file():
        return []
    try:
        return wanted(json.loads(path.read_text(encoding="utf-8"))["references"])
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return []


def reference_ids(refs, number):
    """The ids a basis of this technique may name, or None when nothing has been harvested into refs."""
    found = _harvested(refs, number, lambda references: [r["id"] for r in references])
    return None if found is None else set(found)


def atomic_tests(refs, number):
    """The technique's harvested atomic tests that have a GUID, as {GUID: test}, or None when nothing has been
    harvested into refs."""
    def by_guid(references):
        return [(t["guid"], t) for r in references if r["source"] == "atomic" for t in r["tests"]
                if GUID.fullmatch(t.get("guid", ""))]

    found = _harvested(refs, number, by_guid)
    return None if found is None else dict(found)


def _unknown(table, keys, where, out):
    out += [f"unknown key {key!r}{where}" for key in table if key not in keys]


def _text(table, key, out, label=None, cap=None, required=True):
    """The text under a key, checked; '' when it is not there or not text.

    It is served as part of a line, so it is one printable line: no text of a file can write a line of an answer."""
    label = label or key
    value = table.get(key)
    if value is None or value == "":
        if required:
            out.append(f"missing {label}")
        return ""
    if not isinstance(value, str):
        out.append(f"{label} must be text")
        return ""
    if cap is not None and len(value) > cap:
        out.append(f"{label} is {len(value)} characters, the cap is {cap}")
    if not value.isprintable():
        out.append(f"{label} must be one printable line")
    return value


def _tables(data, key, out):
    value = data.get(key, [])
    if isinstance(value, list) and all(isinstance(item, dict) for item in value):
        return value
    out.append(f"{key} must be a list of tables")
    return []


def load_credits(data_dir, number):
    """(the entries of data/credits/<number>.json, its problems); no file is no entry and no problem."""
    path = Path(data_dir, "credits", f"{number}.json")
    if not path.is_file():
        return [], []
    try:
        data = json.loads(path.read_bytes().decode("utf-8"))
    except (ValueError, RecursionError) as error:
        return [], [f"not readable JSON: {str(error)[:200]}"]
    if not isinstance(data, dict) or data.get("technique") != number or set(data) != {"technique", "references"} \
            or not isinstance(data["references"], list) or not all(isinstance(e, dict) for e in data["references"]):
        return [], [f"must be {{\"technique\": \"{number}\", \"references\": [entries]}}"]
    out = []
    for position, entry in enumerate(data["references"], 1):
        where = f"reference {position}"
        _unknown(entry, CREDIT_KEYS, f" in {where}", out)
        for key in CREDIT_KEYS:
            value = entry.get(key)
            if not isinstance(value, str) or len(value) > CREDIT_CAP or (not value and key not in ("author", "commit")):
                out.append(f"{where} {key} must be text of at most {CREDIT_CAP} characters")
            elif not value.isprintable():
                out.append(f"{where} {key} must be one printable line")
    return ([] if out else data["references"]), out


def plan_problems(number, data, skeletons, modules, references=None, credited=()):
    """What is wrong with one plan. modules is the set of module ids there are; references the ids a "ref:" basis may
    name, or None when nothing has been harvested and a well-formed one is taken as it is; credited the ids the
    plan's credits file names, which every "ref:" basis must be among."""
    skeleton = skeletons[number]
    out = []
    _unknown(data, PLAN_KEYS, "", out)
    _text(data, "author", out, cap=100)
    out += _denied(_without_refs(data))
    if is_external(skeleton["tactics"]):
        _text(data, "external", out, cap=CAPS["external"])
        if set(data) & set(PLAN_KEYS) - {"author", "external"}:
            out.append("an external technique has only author and external")
        return out
    if "external" in data:
        out.append("external is only for a reconnaissance or resource-development technique")

    for key in ("hypothesis", "benign", "blind"):
        _text(data, key, out, cap=CAPS[key])
    disposition = data.get("disposition", {})
    if not isinstance(disposition, dict):
        out.append("disposition must be a table")
        disposition = {}
    _unknown(disposition, DISPOSITIONS, " in disposition", out)
    for key in DISPOSITIONS:
        _text(disposition, key, out, f"disposition.{key}", CAPS["disposition"])

    following = data.get("next", [])
    if not isinstance(following, list) or not all(isinstance(item, str) for item in following):
        out.append("next must be a list of technique IDs")
        following = []
    out += [f"next names unknown technique {item!r}" for item in following if item not in skeletons]
    if len(set(following)) != len(following) or number in following:
        out.append("next must name other techniques, each once")

    platforms = {p.lower() for p in skeleton["platforms"]}

    def platform_of(entry, where):
        value = _text(entry, "platform", out, f"{where} platform")
        if value and value.lower() not in platforms:
            out.append(f"{number} does not list platform {value!r} ({where})")
        return value

    entries, seen = _tables(data, "evidence", out), set()
    for position, entry in enumerate(entries, 1):
        where = f"evidence {position}"
        _unknown(entry, EVIDENCE_KEYS, f" in {where}", out)
        component = _text(entry, "id", out, f"{where} id")
        platform = platform_of(entry, where)
        _text(entry, "why", out, f"{where} why", CAPS["why"], required=False)
        if entry.get("need") not in ("required", "helpful"):
            out.append(f"{where}: need must be \"required\" or \"helpful\"")
        if component and component not in modules:
            out.append(f"unknown evidence module {component!r}")
        if (component, platform.lower()) in seen:
            out.append(f"{where} repeats {component!r} for {platform}")
        seen.add((component, platform.lower()))
        if entry.get("need") == "required" and component and platform and not entry.get("why"):
            named = {e["component_id"] for a in skeleton["detection"]["analytics"]
                     if any(same(platform, p) for p in a["platforms"]) for e in a["evidence"]}
            if component not in named:
                out.append(f"no analytic for {platform} names required evidence {component!r}; say why")

    steps, triage = _tables(data, "steps", out), _tables(data, "triage", out)
    if skeleton["subtechniques"]:
        own = {p.lower() for p in own_platforms(number, skeletons)}
        others = dict.fromkeys(str(s.get("platform", "")) for s in steps)
        out += [f"a parent technique has triage, not steps, for {p!r}: steps are only for a platform it lists, has an "
                "analytic for and none of its sub-techniques lists" for p in others if p.lower() not in own]
        if not triage:
            out.append("missing triage")
        if steps and not entries:
            out.append("missing evidence")
    else:
        if "triage" in data:
            out.append("triage is only for a technique with sub-techniques")
        if not steps:
            out.append("missing steps")
        if not entries:
            out.append("missing evidence")

    analytics = {a["id"] for a in skeleton["detection"]["analytics"]}
    count = {}
    for position, step in enumerate(steps, 1):
        where = f"step {position}"
        _unknown(step, STEP_KEYS, f" in {where}", out)
        platform = platform_of(step, where)
        count.setdefault(platform.lower(), [platform, 0])[1] += 1
        length = sum(len(_text(step, key, out, f"{where} {key}")) for key in ("look", "suspicious", "carry"))
        if length > CAPS["step"]:
            out.append(f"{where} is {length} characters, the cap is {CAPS['step']}")
        basis = _text(step, "basis", out, f"{where} basis")
        kind, _, value = basis.partition(":")
        if kind == "analytic" and value:
            if value not in analytics:
                out.append(f"{where}: analytic {value} is not of {number}")
        elif kind == "evidence" and value:
            if value not in modules:
                out.append(f"unknown evidence module {value!r}")
        elif REF_BASIS.fullmatch(basis):
            if references is not None and value not in references:
                out.append(f"{where}: {value} is not a harvested reference of {number}")
            if value not in credited:
                out.append(f"{where}: {basis} has no credit entry in credits/{number}.json")
        elif basis and basis != "writer":
            out.append(f"{where}: basis must be analytic:<id>, evidence:<module>, ref:<source>:<id> or writer")
    out += [f"{n} steps for {platform}, the cap is {STEPS_PER_PLATFORM}"
            for platform, n in count.values() if n > STEPS_PER_PLATFORM]

    pointed = []
    for position, entry in enumerate(triage, 1):
        where = f"triage {position}"
        _unknown(entry, TRIAGE_KEYS, f" in {where}", out)
        _text(entry, "if", out, f"{where} if", CAPS["triage"])
        then = _text(entry, "then", out, f"{where} then")
        if then and skeleton["subtechniques"]:
            if then not in skeleton["subtechniques"]:
                out.append(f"{then!r} is not a sub-technique of {number}")
            if then in pointed:
                out.append(f"{where} repeats {then}")
        pointed.append(then)
    return out + _evasion_problems(data, steps, bool(skeleton["subtechniques"]), modules)


def _evasion_problems(data, steps, parent, modules):
    out = []
    if "evasion" not in data:
        return out
    entries = _tables(data, "evasion", out)
    if parent:
        return [*out, "evasion is only for a plan with steps"]
    if len(entries) > EVASIONS:
        out.append(f"{len(entries)} evasion entries, the cap is {EVASIONS}")
    for position, entry in enumerate(entries, 1):
        where = f"evasion {position}"
        _unknown(entry, EVASION_KEYS, f" in {where}", out)
        defeats = entry.get("defeats")
        if type(defeats) is int:
            if not 1 <= defeats <= len(steps):
                out.append(f"{where}: the plan has no step {defeats}")
        elif defeats != "all":
            out.append(f"{where}: defeats must be a step number of this plan or \"all\"")
        _text(entry, "how", out, f"{where} how", CAPS["evasion"])
        seen, gap = "still_seen" in entry or "module" in entry, "gap" in entry or "needs" in entry
        if seen == gap:
            out.append(f"{where} takes exactly one of still_seen (with module) and gap = true (with needs)")
        elif seen:
            _text(entry, "still_seen", out, f"{where} still_seen", CAPS["evasion"])
            module = _text(entry, "module", out, f"{where} module")
            if module and module not in modules:
                out.append(f"unknown evidence module {module!r}")
        else:
            if entry.get("gap") is not True:
                out.append(f"{where}: gap must be true")
            _text(entry, "needs", out, f"{where} needs", CAPS["needs"])
    return out


def module_problems(data):
    out = []
    _unknown(data, MODULE_KEYS, "", out)
    for key in MODULE_KEYS:
        if key != "attributes":
            _text(data, key, out, cap=CAPS["module"])
    attributes = data.get("attributes")
    if not isinstance(attributes, list) or not attributes or \
            not all(isinstance(a, str) and a and len(a) <= 100 and a.isprintable() for a in attributes):
        out.append("attributes must be a list of plain names, each at most 100 characters")
    return out + _denied(data)


REVIEW_KEYS = ("plan_sha256", "reviewer", "date", "verdict", "notes")
TEST_KEYS = ("plan_sha256", "platform", "binding", "binding_sha256", "data_build", "runner", "date", "found_positive",
             "flagged_lookalike", "case_sha256", "exports_sha256", "guids")
EXPORTS = ("positive", "lookalike")
_SHA256 = re.compile(r"[0-9a-f]{64}")


def as_date(value):
    """The calendar date a value says (a TOML date, or text YYYY-MM-DD), or None."""
    if isinstance(value, datetime.date):
        return None if isinstance(value, datetime.datetime) else value
    if isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        try:
            return datetime.date.fromisoformat(value)
        except ValueError:
            return None
    return None


def record_problems(data):
    out = []
    _unknown(data, ("review", "test"), "", out)
    for kind, keys in (("review", REVIEW_KEYS), ("test", TEST_KEYS)):
        for position, entry in enumerate(_tables(data, kind, out), 1):
            where = f"{kind} {position}"
            _unknown(entry, keys, f" in {where}", out)
            for key in keys:
                label = f"{where} {key}"
                if key == "date":
                    if entry.get(key) in (None, ""):
                        out.append(f"missing {label}")
                    elif as_date(entry[key]) is None:
                        out.append(f"{label}: date must be a real calendar date, YYYY-MM-DD")
                elif key == "exports_sha256":
                    exports = entry.get(key)
                    if not isinstance(exports, dict) or set(exports) != set(EXPORTS) \
                            or not all(isinstance(v, str) and _SHA256.fullmatch(v) for v in exports.values()):
                        out.append(f"{label} must be {{ positive = \"<sha256>\", lookalike = \"<sha256>\" }}")
                elif key == "guids":
                    if not _guids(entry.get(key)):
                        out.append(f"{label} must be a list of the executed tests' GUIDs")
                elif key in ("found_positive", "flagged_lookalike"):
                    if not isinstance(entry.get(key), bool):
                        out.append(f"{label} must be true or false")
                else:
                    _text(entry, key, out, label, required=key != "notes")
            if kind == "review" and entry.get("verdict") not in ("pass", "fail"):
                out.append(f"{where}: verdict must be \"pass\" or \"fail\"")
    return out


# data/testcases/<ID>.<platform slug>.toml: what a test run does and what its records must show (docs/testing.md).
# Nothing here runs anything.
CASE_KEYS = ("technique", "platform", "manual_only", "reason", "positive", "lookalike", "expect")
POSITIVE_KEYS = ("atomics_commit", "tests", "needs", "arguments")
LOOKALIKE_KEYS = ("script", "why")
EXPECT_KEYS = ("step", "evidence", "where", "min_records")
PREDICATES = ("matches", "equals", "contains")
CASE_TESTS, CASE_NEEDS, CASE_EXPECTS, CASE_WHERE, CASE_ARGUMENTS = 10, 10, 16, 8, 20
# characters of a predicate's value, of an argument's value; records an expect may ask for; bytes of a script
PREDICATE, ARGUMENT, RECORDS, SCRIPT = 200, 500, 1000, 20_000
_SCRIPT_NAME = re.compile(r"lookalikes/[A-Za-z0-9][A-Za-z0-9._-]*")
# the platforms Atomic Red Team names as ours do
_ATOMIC_PLATFORMS = ("windows", "linux", "macos")


def slug(platform):
    """A platform as a test case's file name writes it."""
    return platform.lower().replace(" ", "-")


def _guids(value):
    """Whether a value is a list of one to CASE_TESTS GUIDs."""
    return isinstance(value, list) and 0 < len(value) <= CASE_TESTS \
        and all(isinstance(g, str) and GUID.fullmatch(g) for g in value)


def lookalike_script(data_dir, data):
    """The case's look-alike script, or None when it names no file it may."""
    name = data.get("lookalike", {})
    name = name.get("script") if isinstance(name, dict) else None
    if not isinstance(name, str) or not _SCRIPT_NAME.fullmatch(name):
        return None
    path = Path(data_dir, "testcases", name)
    return path if path.is_file() and not path.is_symlink() and not path.parent.is_symlink() else None


def _table(data, key, keys, out):
    value = data.get(key)
    if not isinstance(value, dict):
        out.append(f"missing [{key}]")
        return {}
    _unknown(value, keys, f" in {key}", out)
    return value


def _positive_problems(number, platform, data, refs, out):
    positive = _table(data, "positive", POSITIVE_KEYS, out)
    if not positive:
        return
    commit = _text(positive, "atomics_commit", out, "positive.atomics_commit")
    if commit and not re.fullmatch(r"[0-9a-f]{40}", commit):
        out.append("positive.atomics_commit must be the 40 hex digits of a commit")
    needs = positive.get("needs", [])
    if not isinstance(needs, list) or not all(isinstance(n, str) and n for n in needs):
        out.append("positive.needs must be a list of texts")
    elif len(needs) > CASE_NEEDS or any(len(n) > CAPS["needs"] for n in needs):
        out.append(f"positive.needs: the cap is {CASE_NEEDS} entries of {CAPS['needs']} characters")

    tests = positive.get("tests")
    if not isinstance(tests, list) or not tests:
        out.append("positive.tests must be a list of test GUIDs")
        return
    if len(tests) > CASE_TESTS:
        out.append(f"{len(tests)} tests, the cap is {CASE_TESTS}")
    harvested = None if refs is None else atomic_tests(refs, number)
    if harvested is not None:
        harvested = {guid.lower(): test for guid, test in harvested.items()}
    listed = []
    for guid in tests:
        if not isinstance(guid, str) or not GUID.fullmatch(guid):
            out.append(f"positive.tests: {str(guid)[:40]!r} is not a GUID")
            continue
        if guid.lower() in listed:
            out.append(f"positive.tests names {guid} twice")
        listed.append(guid.lower())
        if harvested is None:
            continue
        test = harvested.get(guid.lower())
        if test is None:
            out.append(f"{guid} is not a harvested atomic test of {number}")
        elif platform.lower() in _ATOMIC_PLATFORMS \
                and platform.lower() not in [str(p).lower() for p in test.get("platforms", [])]:
            out.append(f"the atomic test {guid} is not for {platform}")

    arguments = positive.get("arguments", {})
    if not isinstance(arguments, dict) or not all(isinstance(v, dict) for v in arguments.values()):
        out.append("positive.arguments must be a table per test GUID")
        return
    for guid, values in arguments.items():
        if guid.lower() not in listed:
            out.append(f"positive.arguments: {guid[:40]!r} is not one of the tests")
            continue
        if len(values) > CASE_ARGUMENTS:
            out.append(f"positive.arguments {guid}: the cap is {CASE_ARGUMENTS}")
        known = (harvested or {}).get(guid.lower())
        for name, value in values.items():
            if not isinstance(value, str) or len(value) > ARGUMENT:
                out.append(f"positive.arguments {guid} {name[:100]!r} must be text of at most {ARGUMENT} characters")
            if known is not None and name not in known.get("arguments", {}):
                out.append(f"the atomic test {guid} has no argument {name[:100]!r}")


def _where_problems(entry, attributes, where, out):
    conditions = entry.get("where")
    if not isinstance(conditions, list) or not conditions or not all(isinstance(c, dict) for c in conditions):
        out.append(f"{where}: where must be a list of predicates")
        return
    if len(conditions) > CASE_WHERE:
        out.append(f"{where}: {len(conditions)} predicates, the cap is {CASE_WHERE}")
    for condition in conditions:
        _unknown(condition, ("attribute", *PREDICATES), f" in {where} where", out)
        attribute = _text(condition, "attribute", out, f"{where} attribute")
        if attribute and attributes is not None and attribute not in attributes:
            out.append(f"{where}: module {entry['evidence']} has no attribute {attribute[:100]!r}")
        used = [key for key in PREDICATES if key in condition]
        if len(used) != 1:
            out.append(f"{where}: a predicate takes exactly one of {', '.join(PREDICATES)}")
            continue
        value = _text(condition, used[0], out, f"{where} {used[0]}", PREDICATE)
        # one over the cap is not compiled
        if used[0] == "matches" and 0 < len(value) <= PREDICATE:
            try:
                re.compile(value)
            except (re.error, ValueError, OverflowError, RecursionError) as error:
                out.append(f"{where}: matches is not a regular expression: {str(error)[:100]}")


def _expect_problems(number, platform, data, data_dir, modules, out):
    entries = _tables(data, "expect", out)
    if not entries:
        out.append("missing [[expect]]")
        return
    if len(entries) > CASE_EXPECTS:
        out.append(f"{len(entries)} expect entries, the cap is {CASE_EXPECTS}")
    path = Path(data_dir, "techniques", f"{number}.toml")
    plan = load(path)[0] if path.is_file() else None
    if plan is None:
        out.append(f"there is no readable plan of {number} whose steps could be expected")
    steps = (plan or {}).get("steps")
    # numbered as "get <ID> --section steps --platform <platform>" numbers them
    count = sum(1 for s in steps if isinstance(s, dict) and same(str(s.get("platform", "")), platform)) \
        if isinstance(steps, list) else 0
    seen = set()
    for position, entry in enumerate(entries, 1):
        where = f"expect {position}"
        _unknown(entry, EXPECT_KEYS, f" in {where}", out)
        step = entry.get("step")
        if type(step) is not int:
            out.append(f"{where}: step must be a step's number")
        elif plan is not None and not 1 <= step <= count:
            out.append(f"{where}: the plan has no step {step} for {platform}")
        component = _text(entry, "evidence", out, f"{where} evidence")
        attributes = None
        if component:
            if component in modules:
                attributes = modules[component].get("attributes", [])
            else:
                out.append(f"unknown evidence module {component!r}")
        if (str(step), component) in seen:
            out.append(f"{where} repeats step {step} with {component!r}")
        seen.add((str(step), component))
        _where_problems(entry, attributes, where, out)
        least = entry.get("min_records")
        if type(least) is not int or not 1 <= least <= RECORDS:
            out.append(f"{where}: min_records must be a number from 1 to {RECORDS}")


def case_problems(stem, data, data_dir, skeletons, modules, refs=None):
    """What is wrong with the test case file <stem>.toml. modules: {id: module}; refs: the folder of harvested
    references, or None to take a well-formed GUID as it is."""
    number, _, named = stem.rpartition(".")
    if number not in skeletons:
        return ["not a live technique ID with a platform: the name is <ID>.<platform>.toml"]
    platforms = {slug(p): p for p in skeletons[number]["platforms"]}
    if named not in platforms:
        return [f"{number} has no platform written {named!r} in a file name; valid: {', '.join(platforms)}"]
    out = []
    _unknown(data, CASE_KEYS, "", out)
    out += _denied(data)
    if _text(data, "technique", out) not in ("", number):
        out.append(f"technique must be {number}, as the file is named")
    platform = _text(data, "platform", out)
    if platform and not same(platform, platforms[named]):
        if not any(same(platform, p) for p in platforms.values()):
            out.append(f"{number} does not list platform {platform!r}")
        out.append(f"platform must be {platforms[named]}, as the file is named")
    platform = platforms[named]

    manual = data.get("manual_only")
    if not isinstance(manual, bool):
        return [*out, "manual_only must be true or false"]
    if manual:
        _text(data, "reason", out, cap=CAPS["why"])
        out += [f"a manual_only case has no {key}" for key in ("positive", "lookalike", "expect") if key in data]
        return out
    if "reason" in data:
        out.append("reason is only for a manual_only case")
    _positive_problems(number, platform, data, refs, out)
    lookalike = _table(data, "lookalike", LOOKALIKE_KEYS, out)
    if lookalike:
        _text(lookalike, "why", out, "lookalike.why", CAPS["why"])
        script = lookalike_script(data_dir, data)
        if script is None:
            out.append("lookalike.script must name a file lookalikes/<name> in the testcases folder")
        elif not 0 < script.stat().st_size <= SCRIPT:
            out.append(f"lookalike.script must hold from 1 to {SCRIPT} bytes")
    _expect_problems(number, platform, data, data_dir, modules, out)
    return out


def _case_files(data_dir, skeletons, modules, refs):
    out = []
    directory = Path(data_dir, "testcases")
    for path in sorted(directory.iterdir()) if directory.is_dir() else []:
        if path.name == "lookalikes" and path.is_dir():
            continue
        label = f"testcases/{path.name}"
        if path.suffix != ".toml" or not path.is_file():
            out.append(f"{label}: not a test case file")
            continue
        data, broken = load(path)
        found = [broken] if broken else case_problems(path.stem, data, data_dir, skeletons, modules, refs)
        out += [f"{label}: {p}" for p in found]
    return out


BINDING_KEYS = ("source", "table", "fields", "platforms", "class", "class_uid", "note")
NO_HOME_CAP = 300


def ocsf_record(data_dir):
    """What ocsf.py verified (data/ocsf.json): {"version", "classes": {name: {uid, paths}}}, or None."""
    try:
        data = json.loads(Path(data_dir, "ocsf.json").read_bytes().decode("utf-8"))
        classes = {n: {"uid": c["uid"], "paths": set(c["paths"])} for n, c in data["classes"].items()}
        return {"version": data["version"], "classes": classes}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None


def _class_problems(component, entry, verified):
    """A binding entry that names an OCSF class: it, its uid and every path must be among those verified."""
    name, fields = entry.get("class"), entry.get("fields")
    published = (verified or {}).get("classes", {}).get(name) if isinstance(name, str) else None
    if published is None:
        return [f"{component}: {str(name)[:60]!r} is not a verified OCSF class (python3 -m attackhunt.ocsf)"]
    out = []
    if entry.get("class_uid") != published["uid"]:
        out.append(f"{component}: class_uid of {name} is {published['uid']}")
    for path in fields.values() if isinstance(fields, dict) else ():
        if isinstance(path, str) and path not in published["paths"]:
            out.append(f"{component}: {path[:80]!r} is not a verified attribute of {name} "
                       "(python3 -m attackhunt.ocsf)")
    return out


def _ocsf_problems(data, entries, known, modules, verified):
    """A binding that names an OCSF version accounts for every module: mapped, or said to have no home."""
    out = []
    homeless = data.get("no_home", {})
    if not isinstance(homeless, dict) or not all(
            isinstance(v, str) and v and len(v) <= NO_HOME_CAP and v.isprintable() for v in homeless.values()):
        return [f"no_home must be a table of module = one line of why, at most {NO_HOME_CAP} characters"]
    out += [f"{c!r} in no_home is not a data component of any analytic" for c in homeless if c not in known]
    out += [f"{c} is both mapped and in no_home" for c in sorted(set(homeless) & set(entries))]
    if "ocsf_version" not in data:
        return out
    if data["ocsf_version"] != (verified or {}).get("version"):
        out.append("ocsf_version is not the version verified (python3 -m attackhunt.ocsf)")
    out += [f"{c} is neither mapped nor listed in no_home" for c in sorted(set(modules) - set(entries) - set(homeless))]
    return out


def binding_problems(data, known, modules, platforms, verified=None):
    """known: the data components there are; modules: the modules written so far; platforms: in lower case;
    verified: ocsf_record() of the data folder.

    An entry for a component that has no module yet is allowed: its attribute names are checked once there is one.
    """
    out = []
    _unknown(data, ("evidence", "no_home", "ocsf_version"), "", out)
    entries = data.get("evidence", {})
    if not isinstance(entries, dict):
        return [*out, "evidence must be a table"]
    for component, entry in entries.items():
        if component not in known:
            out.append(f"{component!r} is not a data component of any analytic")
        if not isinstance(entry, dict):
            out.append(f"{component} must be a table")
            continue
        _unknown(entry, BINDING_KEYS, f" in {component}", out)
        if "class" in entry or "class_uid" in entry:
            out += _class_problems(component, entry, verified)
        _text(entry, "note", out, f"{component} note", NO_HOME_CAP, required=False)
        for key in ("source", "table"):
            _text(entry, key, out, f"{component} {key}")
        fields = entry.get("fields")
        if not isinstance(fields, dict) \
                or not all(isinstance(v, str) and v and v.isprintable() for v in fields.values()):
            out.append(f"{component} fields must be a table of plain attribute = field")
        elif component in modules:
            attributes = modules[component].get("attributes", [])
            out += [f"module {component} has no attribute {name!r}" for name in fields if name not in attributes]
        named = entry.get("platforms", [])
        if not isinstance(named, list) or not all(isinstance(p, str) for p in named):
            out.append(f"{component} platforms must be a list of platforms")
        else:
            out += [f"unknown platform {p!r} in {component}" for p in named if p.lower() not in platforms]
    return out + _ocsf_problems(data, entries, known, modules, verified)


def load(path):
    """(the file's content, None) or (None, the problem)."""
    try:
        return tomllib.loads(Path(path).read_bytes().decode("utf-8")), None
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, RecursionError) as error:
        return None, f"not readable TOML: {str(error)[:200]}"


def _folder(data_dir, folder, names, wrong, problems_of):
    out = []
    directory = Path(data_dir, folder)
    for path in sorted(directory.iterdir()) if directory.is_dir() else []:
        label = f"{folder}/{path.name}"
        if path.suffix != ".toml" or path.stem not in names:
            out.append(f"{label}: {wrong}")
            continue
        data, broken = load(path)
        out += [f"{label}: {p}" for p in ([broken] if broken else problems_of(path.stem, data))]
    return out


def _credit_files(data_dir, skeletons):
    out = []
    directory = Path(data_dir, "credits")
    for path in sorted(directory.iterdir()) if directory.is_dir() else []:
        label = f"credits/{path.name}"
        if path.suffix != ".json" or path.stem not in skeletons:
            out.append(f"{label}: not a live technique ID")
            continue
        out += [f"{label}: {p}" for p in load_credits(data_dir, path.stem)[1]]
    return out


# data/lol/<ID>.json (lol.py writes them): facts about public living-off-the-land entries and nothing of their text.
# Two of the sources are GPL-3.0, so no other key is taken: no command, description or hash.
LOL_CAP = 40
LOL_KEYS = ("name", "platform", "function", "technique", "source", "link")
LOL_SOURCES = {
    "gtfobins": {"title": "GTFOBins", "repo": "GTFOBins/GTFOBins.github.io", "licence": "GPL-3.0",
                 "platform": "Linux"},
    "lolbas": {"title": "LOLBAS", "repo": "LOLBAS-Project/LOLBAS", "licence": "GPL-3.0", "platform": "Windows"},
    "loldrivers": {"title": "LOLDrivers", "repo": "magicsword-io/LOLDrivers", "licence": "Apache-2.0",
                   "platform": "Windows"},
}
_FUNCTION = re.compile(r"[A-Za-z][A-Za-z -]{0,39}")
_HASH_NAME = re.compile(r"[0-9a-fA-F]{32}")


def hash_like(name):
    """Whether a name is a hash, or begins with one."""
    return bool(_HASH_NAME.match(name))


def _lol_entry(entry, number, skeletons, where):
    out = []
    source = entry.get("source")
    spec = LOL_SOURCES.get(source) if isinstance(source, str) else None
    if spec is None:
        return [f"{where} source must be one of {', '.join(LOL_SOURCES)}"]
    keys = (*LOL_KEYS, "file") if source == "loldrivers" else LOL_KEYS
    # "mapping" says the id is this project's choice: only GTFOBins gives ids by kind, with a table here for the rest
    _unknown(entry, (*keys, "mapping") if source == "gtfobins" else keys, f" in {where}", out)
    if source == "gtfobins" and entry.get("mapping", "ours") != "ours":
        out.append(f"{where} mapping must be \"ours\" or left out")
    values = {key: entry.get(key) for key in keys}
    out += [f"{where} {key} must be text" for key, value in values.items() if not isinstance(value, str) or not value]
    if out:
        return out
    for key in ("name", "file"):
        value = values.get(key, "")
        if len(value) > 100 or not value.isprintable() or hash_like(value):
            out.append(f"{where} {key} must be a file or program name of at most 100 characters, not a hash")
    if values["platform"] != spec["platform"]:
        out.append(f"{where} platform of {source} is {spec['platform']}")
    if not _FUNCTION.fullmatch(values["function"]):
        out.append(f"{where} function must be the name of a kind, at most 40 letters")
    technique = values["technique"]
    if technique != number and technique not in skeletons[number]["subtechniques"]:
        out.append(f"{where} technique {technique[:12]} is neither {number} nor a sub-technique of it")
    link = values["link"]
    if len(link) > 300 or not link.startswith(f"https://github.com/{spec['repo']}/blob/") or re.search(r"\s", link):
        out.append(f"{where} link must point into {spec['repo']}")
    return out


def load_lol(data_dir, number, skeletons):
    """({"entries": [...], "more": n}, problems) of data/lol/<number>.json; no file is no entry and no problem."""
    nothing = {"entries": [], "more": 0}
    path = Path(data_dir, "lol", f"{number}.json")
    if not path.is_file():
        return nothing, []
    try:
        data = json.loads(path.read_bytes().decode("utf-8"))
    except (ValueError, RecursionError) as error:
        return nothing, [f"not readable JSON: {str(error)[:200]}"]
    if not isinstance(data, dict) or set(data) != {"technique", "entries", "more"} or data["technique"] != number \
            or not isinstance(data["entries"], list) or not all(isinstance(e, dict) for e in data["entries"]) \
            or type(data["more"]) is not int or data["more"] < 0:
        return nothing, [f"must be {{\"technique\": \"{number}\", \"entries\": [entries], \"more\": a count}}"]
    out = [f"{len(data['entries'])} entries, the cap is {LOL_CAP}"] if len(data["entries"]) > LOL_CAP else []
    for position, entry in enumerate(data["entries"], 1):
        out += _lol_entry(entry, number, skeletons, f"entry {position}")
    return (nothing if out else {"entries": data["entries"], "more": data["more"]}), out


def _lol_files(data_dir, skeletons):
    out = []
    directory = Path(data_dir, "lol")
    for path in sorted(directory.iterdir()) if directory.is_dir() else []:
        label = f"lol/{path.name}"
        if path.suffix != ".json" or path.stem not in skeletons:
            out.append(f"{label}: not a live technique ID")
            continue
        out += [f"{label}: {p}" for p in load_lol(data_dir, path.stem, skeletons)[1][:20]]
    return out


# data/rules/<ID>.toml (rules.py writes them) and a private overlay of the same form: [[rules]] entries that point at
# a rule. Never the rule: no other key, and every value one short line.
RULE_TYPES = ("sigma", "suricata", "yara", "custom", "other")
RULE_STATUSES = ("public", "candidate", "deployed", "retired")
RULE_KEYS = ("type", "id", "name", "source", "url", "status", "author", "licence", "note")
RULE_CAPS = {"id": 100, "name": 300, "source": 100, "url": 300, "author": 300, "licence": 100, "note": 300}
RULE_REQUIRED = ("id", "name", "source")


def _rule(entry, where):
    out = []
    _unknown(entry, RULE_KEYS, f" in {where}", out)
    for key, kinds in (("type", RULE_TYPES), ("status", RULE_STATUSES)):
        if entry.get(key) not in kinds:
            out.append(f"{where} {key} must be one of {', '.join(kinds)}")
    for key, cap in RULE_CAPS.items():
        value = entry.get(key)
        if value is None and key not in RULE_REQUIRED:
            continue
        if not isinstance(value, str) or not value or len(value) > cap or not value.isprintable():
            out.append(f"{where} {key} must be one line of text, at most {cap} characters")
        elif key == "url" and not re.fullmatch(r"https?://\S+", value):
            out.append(f"{where} url must be an http or https address")
    return out


def load_rules(folder, number):
    """({"rules": [...], "more": {type: count}}, problems) of folder/<number>.toml; no file is no entry and no
    problem."""
    nothing = {"rules": [], "more": {}}
    path = Path(folder, f"{number}.toml")
    if not path.is_file():
        return nothing, []
    data, broken = load(path)
    if broken:
        return nothing, [broken]
    out = []
    _unknown(data, ("rules", "more"), "", out)
    entries = _tables(data, "rules", out)
    more = data.get("more", {})
    if not isinstance(more, dict) or not all(k in RULE_TYPES and type(v) is int and v > 0 for k, v in more.items()):
        out.append("more must be a table of type = how many are not listed")
        more = {}
    seen = set()
    for position, entry in enumerate(entries, 1):
        where = f"rule {position}"
        found = _rule(entry, where)
        out += found
        if not found:
            if (entry["type"], entry["id"]) in seen:
                out.append(f"{where} repeats {entry['type']} {entry['id']}")
            seen.add((entry["type"], entry["id"]))
    return (nothing if out else {"rules": entries, "more": more}), out


def _rule_files(folder, label, skeletons, strict):
    """strict: the package's own layer holds nothing else; a person's folder may."""
    out = []
    directory = Path(folder)
    for path in sorted(directory.iterdir()) if directory.is_dir() else []:
        if path.name == "_meta.json" or (not strict and path.suffix != ".toml"):
            continue
        if path.suffix != ".toml" or path.stem not in skeletons:
            out.append(f"{label}/{path.name}: not a live technique ID")
            continue
        out += [f"{label}/{path.name}: {p}" for p in load_rules(directory, path.stem)[1][:20]]
    return out


def _gap_files(data_dir, skeletons):
    """The taxonomy of gap types and the assignment, for a data folder that has data/gaps/: every gap of a plan must
    have a type of the taxonomy."""
    if not (data_dir / "gaps").is_dir():
        return []
    types, faults = gaps.load_taxonomy(data_dir)
    out = [f"gaps/taxonomy.toml: {fault}" for fault in faults]
    binding = data_dir / "bindings" / "ocsf.toml"
    entries = (load(binding)[0] or {}).get("evidence") if binding.is_file() else None
    if isinstance(entries, dict):
        classes = {e.get("class") for e in entries.values() if isinstance(e, dict)}
        out += [f"gaps/taxonomy.toml: type {name!r}: the OCSF binding has no class {c!r}"
                for name, entry in types.items() for c in entry["ocsf"] if c not in classes]
    assigned, faults = gaps.load_assigned(data_dir)
    out += [f"gaps/assigned.json: {fault}" for fault in faults]
    out += [f"gaps/assigned.json: {name[:60]}: unknown type {kind[:40]!r}"
            for name, kind in assigned.items() if kind not in types]
    seen, unread = set(), set()
    for path in sorted(data_dir.glob("techniques/*.toml")):
        data = load(path)[0]
        if data is None or path.stem not in skeletons:
            unread.add(path.stem)
            continue
        entries = data.get("evasion", [])
        for position, entry in enumerate(entries if isinstance(entries, list) else [], 1):
            if not (isinstance(entry, dict) and entry.get("gap") is True
                    and isinstance(entry.get("needs"), str) and isinstance(entry.get("how"), str)):
                continue
            name = gaps.key(path.stem, entry)
            seen.add(name)
            if name not in assigned:
                out.append(f"techniques/{path.name}: evasion {position}: the gap has no type: "
                           "run python3 -m attackhunt.gaps")
    out += [f"gaps/assigned.json: {name[:60]}: no plan has this gap: run python3 -m attackhunt.gaps"
            for name in assigned if name not in seen and name.partition(":")[0] not in unread]
    return out


def check(data_dir, refs=None, rules_dir=None):
    """refs: the folder of harvested references; without one that is there, a "ref:" basis is checked for form only.
    rules_dir: a private rules overlay to check too."""
    refs = REFS if refs is None else refs
    data_dir = Path(data_dir)
    skeletons = load_attack(data_dir)
    if not skeletons:
        return ["attack: no skeletons"]
    modules = {p.stem: load(p)[0] or {} for p in data_dir.glob("evidence/*.toml")}
    platforms = {p.lower() for s in skeletons.values()
                 for p in [*s["platforms"], *(p for a in s["detection"]["analytics"] for p in a["platforms"])]}
    return [
        *_folder(data_dir, "evidence", components(skeletons), "not a data component of any analytic",
                 lambda _, data: module_problems(data)),
        *_folder(data_dir, "techniques", skeletons, "not a live technique ID",
                 lambda number, data: plan_problems(
                     number, data, skeletons, modules, reference_ids(refs, number),
                     {e["id"] for e in load_credits(data_dir, number)[0]})),
        *_credit_files(data_dir, skeletons),
        *_lol_files(data_dir, skeletons),
        *_gap_files(data_dir, skeletons),
        *_rule_files(data_dir / "rules", "rules", skeletons, True),
        *([] if rules_dir is None else _rule_files(rules_dir, "private rules", skeletons, False)),
        *_folder(data_dir, "records", skeletons, "not a live technique ID", lambda _, data: record_problems(data)),
        *_case_files(data_dir, skeletons, modules, refs),
        *_folder(data_dir, "bindings", {p.stem for p in data_dir.glob("bindings/*.toml")}, "not a TOML file",
                 lambda _, data: binding_problems(data, components(skeletons), modules, platforms,
                                                  ocsf_record(data_dir))),
    ]
