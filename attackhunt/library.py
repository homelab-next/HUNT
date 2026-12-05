"""Pull a technique's plan, one section at a time.

The files are the real copy. The index is built from them in memory when it is first asked for.
"""

import difflib
import hashlib
import json
import re
import sqlite3
import weakref
from pathlib import Path

from . import checks, status as statuses
from .model import Binding, Hunt, PlanRejected, Technique, UnknownBinding, UnknownTechnique, load_attack

DATA = Path(__file__).parent / "data"


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def file_sha256(path):
    return _sha256(Path(path).read_bytes())


def _renamed(entries, path):
    """The entries with the table names of an override file: [tables] with name = "real name", where name is an
    entry's OCSF class (or, in a binding without classes, its table) and "*" is every other one."""
    data, broken = checks.load(path) if Path(path).is_file() else (None, "there is no such file")
    if broken:
        raise ValueError(f"the table names file: {broken}")
    names = data.get("tables")
    if set(data) != {"tables"} or not isinstance(names, dict):
        raise ValueError("the table names file must hold [tables] and nothing else")
    if not all(isinstance(v, str) and v and v.isprintable() for v in names.values()):
        raise ValueError("the table names file: each name must be text")
    keys = {component: entry.get("class", entry["table"]) for component, entry in entries.items()}
    unknown = sorted(set(names) - set(keys.values()) - {"*"})
    if unknown:
        raise ValueError(f"the table names file names what this binding has not: {', '.join(unknown)[:200]}")
    return {component: {**entry, "table": names.get(keys[component], names.get("*", entry["table"]))}
            for component, entry in entries.items()}


class Library:
    def __init__(self, data_dir=None, rules_dir=None):
        """rules_dir: a private rules overlay, read beside the data folder's public one."""
        self.rules_dir = None if rules_dir is None else Path(rules_dir)
        if self.rules_dir is not None and not self.rules_dir.is_dir():
            raise ValueError(f"the rules folder {str(self.rules_dir)!r} is not there")
        self.data_dir = Path(data_dir) if data_dir is not None else DATA
        self.skeletons = load_attack(self.data_dir)
        # lower case -> MITRE's spelling
        self.platforms = {p.lower(): p for s in self.skeletons.values()
                          for p in [*s["platforms"], *(p for a in s["detection"]["analytics"] for p in a["platforms"])]}
        # a module that fails its checks is left out, so a plan that needs it is not served
        self.modules, self.module_hashes = {}, {}
        for path in sorted(self.data_dir.glob("evidence/*.toml")):
            data, broken = checks.load(path)
            if not broken and not checks.module_problems(data):
                self.modules[path.stem] = data
                self.module_hashes[path.stem] = file_sha256(path)
        self._index = None

    def name_of(self, number):
        return self.skeletons.get(number, {}).get("name", "")

    def platforms_of(self, number):
        return self.skeletons.get(number, {}).get("platforms", [])

    def _nearest(self, asked):
        guess = asked.strip().upper()
        match = re.fullmatch(r"(T\d{4})\.(\d{1,3})", guess)
        if match:
            guess = f"{match[1]}.{match[2].zfill(3)}"
        if guess in self.skeletons:
            return guess
        close = difflib.get_close_matches(guess, list(self.skeletons), n=1, cutoff=0.5)
        return close[0] if close else None

    def rules(self, number):
        """([(entry, whether it is private)], {type: public rules not listed}) of a technique.

        A private entry of a rule that is also public takes its place.
        """
        public, problems = checks.load_rules(self.data_dir / "rules", number)
        private, faults = ({"rules": [], "more": {}}, []) if self.rules_dir is None \
            else checks.load_rules(self.rules_dir, number)
        problems = [*problems, *(f"private: {fault}" for fault in faults)]
        if problems:
            raise PlanRejected(f"the rules of {number} are rejected, run hunt check: {'; '.join(problems[:3])}")
        own = {(e["type"], e["id"]) for e in private["rules"]}
        entries = [(e, True) for e in private["rules"]] \
            + [(e, False) for e in public["rules"] if (e["type"], e["id"]) not in own]
        more = dict(public["more"])
        for kind, count in private["more"].items():
            more[kind] = more.get(kind, 0) + count
        return entries, more

    def _records(self, number):
        """A record file with any fault in it counts for nothing."""
        path = self.data_dir / "records" / f"{number}.toml"
        if not path.is_file():
            return {}
        data, broken = checks.load(path)
        return {} if broken or checks.record_problems(data) else data

    def _plan_hash(self, skeleton, path, data):
        """What a review or a test run is of: the plan file, every evidence module it names and MITRE's detection.

        A change to any of them, or to the plan's credits file when it has one, leaves the earlier records behind.
        """
        named = {e["id"] for e in data.get("evidence", [])}
        named |= {s["basis"].partition(":")[2] for s in data.get("steps", []) if s["basis"].startswith("evidence:")}
        named |= {e["module"] for e in data.get("evasion", []) if "module" in e}
        parts = {"plan": file_sha256(path), "modules": {m: self.module_hashes[m] for m in sorted(named)},
                 "detection": skeleton["detection"]}
        credits = self.data_dir / "credits" / f"{skeleton['id']}.json"
        if credits.is_file():
            parts["credits"] = file_sha256(credits)
        return _sha256(json.dumps(parts, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))

    def binding_hash(self, name):
        """The SHA-256 of a binding's file; the name is one binding() accepts."""
        return file_sha256(self.data_dir / "bindings" / f"{name}.toml")

    def case(self, number, platform):
        """(the test case of a technique and platform, its hash, its problems), or None when none is written.

        A case with a problem has no hash. The harvest is not looked at, as serving never depends on the local cache.
        """
        stem = f"{number}.{checks.slug(platform)}"
        path = self.data_dir / "testcases" / f"{stem}.toml"
        if not path.is_file():
            return None
        data, broken = checks.load(path)
        problems = [broken] if broken else \
            checks.case_problems(stem, data, self.data_dir, self.skeletons, self.modules)
        if problems:
            return data, None, problems
        script = checks.lookalike_script(self.data_dir, data)
        # the look-alike is part of the case: a changed script leaves earlier test runs behind
        parts = {"case": file_sha256(path), "lookalike": None if script is None else file_sha256(script)}
        return data, _sha256(json.dumps(parts, sort_keys=True, separators=(",", ":")).encode("utf-8")), []

    def binding(self, name, tables=None):
        """A binding's entries, keyed by evidence module. tables: a private TOML file of real table names (see
        _renamed); the binding's file is not changed."""
        paths = {p.stem: p for p in sorted(self.data_dir.glob("bindings/*.toml"))}
        if name not in paths:
            raise UnknownBinding(f"unknown binding {name!r}; valid: {', '.join(paths) or 'none'}")
        data, broken = checks.load(paths[name])
        problems = [broken] if broken else \
            checks.binding_problems(data, checks.components(self.skeletons), self.modules, set(self.platforms),
                                    checks.ocsf_record(self.data_dir))
        if problems:
            raise PlanRejected(f"the binding {name} is rejected, run hunt check: {'; '.join(problems[:3])}")
        entries = data.get("evidence", {})
        if tables is not None:
            entries = _renamed(entries, tables)
        return Binding(entries, data.get("no_home", {}))

    def technique(self, number):
        """The technique of exactly this ID: another spelling is refused, never matched."""
        skeleton = self.skeletons.get(number)
        if skeleton is None:
            near = self._nearest(number)
            raise UnknownTechnique(f"unknown technique {number!r}" + (f"; nearest valid ID: {near}" if near else ""))
        technique = Technique(**skeleton, library=self, records=self._records(number))
        path = self.data_dir / "techniques" / f"{number}.toml"
        if path.is_file():
            data, broken = checks.load(path)
            technique.credits, faults = checks.load_credits(self.data_dir, number)
            technique.rejected = [broken] if broken else \
                [*checks.plan_problems(number, data, self.skeletons, set(self.modules),
                                       credited={e["id"] for e in technique.credits}),
                 *(f"credits: {fault}" for fault in faults)]
            if not technique.rejected:
                technique.hunt = Hunt.from_dict(data, self._plan_hash(skeleton, path, data))
        return technique

    def gaps(self):
        """({needed data: [(ID, which step, how)]}, the rejected plans' IDs): every gap the evasion sections record.

        The most wanted data first; case and spacing do not split a group.
        """
        found, rejected = {}, []
        for path in sorted(self.data_dir.glob("techniques/*.toml")):
            if path.stem not in self.skeletons:
                continue
            technique = self.technique(path.stem)
            if technique.hunt is None:
                rejected.append(path.stem)
                continue
            for entry in technique.hunt.evasion:
                if entry.get("gap"):
                    needs = " ".join(entry["needs"].split())
                    found.setdefault(needs.lower(), (needs, []))[1].append(
                        (path.stem, technique.defeated(entry), entry["how"]))
        ordered = sorted(found.items(), key=lambda item: (-len(item[1][1]), item[0]))
        return dict(group for _, group in ordered), rejected

    def _build_index(self):
        db = sqlite3.connect(":memory:")
        db.executescript("""
            create table technique (id text primary key, name text);
            create table tactic (id text, tactic text);
            create table platform (id text, platform text);
            create table evidence (id text, component_id text, platform text);
        """)
        for number, s in self.skeletons.items():
            db.execute("insert into technique values (?, ?)", (number, s["name"]))
            db.executemany("insert into tactic values (?, ?)", [(number, t) for t in s["tactics"]])
            db.executemany("insert into platform values (?, ?)", [(number, p.lower()) for p in s["platforms"]])
            db.executemany("insert into evidence values (?, ?, ?)",
                           [(number, e["component_id"], p.lower())
                            for a in s["detection"]["analytics"] for e in a["evidence"] for p in a["platforms"]])
            if (self.data_dir / "techniques" / f"{number}.toml").is_file():
                technique = self.technique(number)
                db.executemany("insert into evidence values (?, ?, ?)",
                               [(number, e["id"], e["platform"].lower()) for e in technique.evidence_for()])
        return db

    @property
    def index(self):
        if self._index is None:
            self._index = self._build_index()
            weakref.finalize(self, self._index.close)
        return self._index

    def _values(self, query):
        return {row[0] for row in self.index.execute(query)}

    def _check_filter(self, kind, value, valid):
        if value not in valid:
            raise ValueError(f"unknown {kind} {value!r}; valid: {', '.join(sorted(valid))}")

    def list(self, tactic=None, evidence=None, platform=None, status=None):
        """The IDs that match every filter given, sorted.

        A status is of a technique and a platform: without a platform, any of the technique's platforms may have it.
        """
        query, values = ["select id from technique t where 1"], []
        if tactic is not None:
            self._check_filter("tactic", tactic, self._values("select tactic from tactic"))
            query.append("and exists (select 1 from tactic x where x.id = t.id and x.tactic = ?)")
            values.append(tactic)
        if status is not None:
            self._check_filter("status", status, set(statuses.STATUSES))
        if platform is not None:
            platform = platform.lower()
            self._check_filter("platform", platform, set(self.platforms))
        if evidence is not None:
            self._check_filter("evidence", evidence,
                               self._values("select component_id from evidence") | set(self.modules))
            query.append("and exists (select 1 from evidence x where x.id = t.id and x.component_id = ?"
                         + (" and x.platform = ?)" if platform else ")"))
            values += [evidence, platform] if platform else [evidence]
        if platform is not None:
            query.append("and exists (select 1 from platform x where x.id = t.id and x.platform = ?)")
            values.append(platform)
        query.append("order by id")
        found = [row[0] for row in self.index.execute(" ".join(query), values)]
        if status is None:
            return found
        matching = []
        for number in found:
            technique = self.technique(number)
            if any(statuses.of(technique, p) == status for p in ([platform] if platform else technique.platforms)):
                matching.append(number)
        return matching
