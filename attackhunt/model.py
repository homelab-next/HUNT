"""Technique and Hunt, how a section reads, and the errors a wrong question raises."""

import json
from dataclasses import dataclass, field
from pathlib import Path

HUNT_SECTIONS = ("hypothesis", "evidence", "steps", "benign", "disposition", "next", "blind")
SECTIONS = ("summary", "detection", "mitigations", *HUNT_SECTIONS, "evasion", "lol", "rules", "sources")
DISPOSITIONS = ("confirm", "refute", "open")
EXTERNAL_TACTICS = frozenset({"reconnaissance", "resource-development"})


class UnknownTechnique(LookupError):
    pass


class UnknownSection(ValueError):
    pass


class UnknownPlatform(ValueError):
    pass


class PlanRejected(ValueError):
    """A written file that fails its checks: it is not served."""


class UnknownBinding(ValueError):
    pass


def load_attack(data_dir):
    """The generated skeletons, keyed by technique ID."""
    found = {}
    for path in sorted(Path(data_dir, "attack").glob("*.json")):
        if not path.name.startswith("_"):
            found[path.stem] = json.loads(path.read_text(encoding="utf-8"))
    return found


def is_external(tactics):
    """Whether a technique happens outside the defender's own telemetry."""
    return bool(tactics) and set(tactics) <= EXTERNAL_TACTICS


def same(a, b):
    return a.lower() == b.lower()


class Binding(dict):
    """A binding's entries by evidence module; no_home says why a module has none."""

    def __init__(self, entries=(), no_home=()):
        super().__init__(entries)
        self.no_home = dict(no_home)


def bound(binding, component, platform):
    """The binding's entry for this evidence on this platform, or None."""
    entry = binding.get(component)
    if entry is None or ("platforms" in entry and not any(same(platform, p) for p in entry["platforms"])):
        return None
    return entry


@dataclass
class Hunt:
    """A written plan, as its file says it."""

    author: str = ""
    hypothesis: str = ""
    evidence: list = field(default_factory=list)
    steps: list = field(default_factory=list)
    benign: str = ""
    disposition: dict = field(default_factory=dict)
    next: list = field(default_factory=list)
    blind: str = ""
    triage: list = field(default_factory=list)
    external: str = ""
    evasion: list = field(default_factory=list)
    sha256: str = ""

    @classmethod
    def from_dict(cls, data, sha256):
        known = {name: data[name] for name in cls.__dataclass_fields__ if name in data and name != "sha256"}
        return cls(**known, sha256=sha256)


@dataclass
class Technique:
    id: str
    name: str
    description: str
    tactics: list
    platforms: list
    parent: str | None
    subtechniques: list
    detection: dict
    mitigations: list
    hunt: Hunt | None = None
    # the entries of its credits file
    credits: list = field(default_factory=list)
    # why a written plan is not served; empty when there is none or it is sound
    rejected: list = field(default_factory=list)
    # its reviews and test runs: {"review": [...], "test": [...]}
    records: dict = field(default_factory=dict)
    # the library the technique came from: evidence modules and the other techniques
    library: object = field(default=None, repr=False)

    @property
    def external(self):
        return is_external(self.tactics)

    def analytics(self, platform=None):
        return [a for a in self.detection["analytics"]
                if platform is None or any(same(platform, p) for p in a["platforms"])]

    def resolve_platform(self, platform):
        """The asked platform in lower case; None for none. A name no technique has is refused."""
        if platform is None:
            return None
        known = self.library.platforms
        if platform.lower() not in known:
            raise UnknownPlatform(f"unknown platform {str(platform)[:40]!r}; valid: {', '.join(sorted(known.values()))}")
        return platform.lower()

    def lists(self, platform):
        names = [*self.platforms, *(p for a in self.detection["analytics"] for p in a["platforms"])]
        return any(same(platform, p) for p in names)

    def evidence_for(self, platform=None):
        if self.hunt is None:
            return []
        return [e for e in self.hunt.evidence if platform is None or same(e["platform"], platform)]

    def steps_for(self, platform=None):
        if self.hunt is None:
            return []
        return [s for s in self.hunt.steps if platform is None or same(s["platform"], platform)]

    def triage_for(self, platform=None):
        if self.hunt is None:
            return []
        if platform is None:
            return self.hunt.triage
        if not any(same(platform, p) for p in self.platforms):
            return []
        return [t for t in self.hunt.triage if any(same(platform, p) for p in self.library.platforms_of(t["then"]))]

    def step_evidence(self, step):
        """The evidence modules a step reads: its basis when that is a module; else the plan's evidence for the
        platform, narrowed to what the basis analytic names."""
        kind, _, value = step["basis"].partition(":")
        if kind == "evidence":
            return [value]
        planned = list(dict.fromkeys(e["id"] for e in self.evidence_for(step["platform"])))
        if kind == "analytic":
            named = {e["component_id"] for a in self.analytics() if a["id"] == value for e in a["evidence"]}
            return [component for component in planned if component in named] or planned
        return planned

    def missing(self, binding, platform=None):
        """The required evidence the binding does not have, sorted."""
        return sorted({e["id"] for e in self.evidence_for(platform)
                       if e["need"] == "required" and bound(binding, e["id"], e["platform"]) is None})

    def bound_line(self, binding, component, platform):
        entry = bound(binding, component, platform)
        if entry is None:
            why = getattr(binding, "no_home", {}).get(component)
            return f"   evidence {component}: " + (f"no OCSF home: {why}" if why else "not bound here")
        fields = entry["fields"]
        named = f"class {entry['class']} ({entry['class_uid']}), " if "class" in entry else ""
        parts = [f"source {entry['source']}, {named}table {entry['table']}",
                 ", ".join(f"{name} = {value}" for name, value in fields.items())]
        without = [a for a in self.library.modules.get(component, {}).get("attributes", []) if a not in fields]
        if without:
            parts.append(f"no field for: {', '.join(without)}")
        if "note" in entry:
            parts.append(f"note: {entry['note']}")
        return f"   evidence {component}: {'; '.join(p for p in parts if p)}"

    def section(self, name, platform=None, binding=None):
        """One section. With a binding (library.binding(name)) each step says where its evidence is."""
        if name not in SECTIONS:
            raise UnknownSection(f"unknown section {str(name)[:40]!r}; valid: {', '.join(SECTIONS)}")
        platform = self.resolve_platform(platform)
        if name == "summary":
            return self._summary()
        if name == "mitigations":
            return "\n".join(f"{m['id']} {m['name']}: {m['description']}" for m in self.mitigations) \
                or "MITRE lists no mitigation"
        if platform and not self.lists(platform):
            return f"not covered: {self.id} does not list {platform}"
        if name == "detection":
            return self._detection(platform)
        if name == "lol":
            return self._lol(platform)
        if name == "rules":
            return self._rules()
        self.refuse_if_rejected()
        if name == "sources":
            return self._sources()
        text = self._hunt_section(name, platform, binding)
        if platform and not self.external and not self.analytics(platform) \
                and (self.steps_for(platform) or self.evidence_for(platform) or self.triage_for(platform)):
            text = f"not covered: MITRE has no analytic for {platform}; written without one\n{text}"
        return text

    def refuse_if_rejected(self):
        if self.rejected:
            more = f" (and {len(self.rejected) - 3} more)" if len(self.rejected) > 3 else ""
            raise PlanRejected(f"the plan of {self.id} is rejected, run hunt check: "
                               f"{'; '.join(p[:200] for p in self.rejected[:3])}{more}")

    def _label(self, platform):
        """A platform as a line names it: marked when MITRE has no analytic for it."""
        return platform if self.analytics(platform) else f"{platform}, not covered"

    def _summary(self):
        lines = [f"{self.id} {self.name}", f"tactics: {', '.join(self.tactics)}",
                 f"platforms: {', '.join(self.platforms)}"]
        if self.parent:
            lines.append(f"parent: {self.parent}")
        if self.subtechniques:
            lines.append(f"sub-techniques: {', '.join(self.subtechniques)}")
        return "\n".join([*lines, self.description.split("\n\n")[0]])

    def _detection(self, platform):
        analytics = self.analytics(platform)
        if not analytics:
            return f"not covered: MITRE has no analytic{f' for {platform}' if platform else ''}"
        lines = [f"{self.detection['strategy_id']} {self.detection['name']}"]
        for a in analytics:
            lines.append(f"{a['id']} [{', '.join(a['platforms'])}] {a['description']}")
            lines += [f"  evidence {e['component_id']}: {e['source_name']} {e['channel']}" for e in a["evidence"]]
        return "\n".join(lines)

    def _lol(self, platform):
        """The living-off-the-land list: facts and links, with who they are from; it needs no written plan."""
        # checks.py reads this module, so it is read here
        from .checks import LOL_SOURCES, load_lol

        found, problems = load_lol(self.library.data_dir, self.id, self.library.skeletons)
        if problems:
            raise PlanRejected(f"the lol list of {self.id} is rejected, run hunt check: {'; '.join(problems[:3])}")
        entries = [e for e in found["entries"] if platform is None or same(e["platform"], platform)]
        if not entries:
            return f"none: no living-off-the-land entry is listed for {self.id}" \
                + (f" on {platform}" if platform else "")
        lines = [f"- {e['name']} [{e['platform']}] {e['function']}, {e['technique']} "
                 f"({LOL_SOURCES[e['source']]['title']})"
                 + (" (technique id mapped by this project)" if e.get("mapping") else "")
                 + f"\n  {e['link']}" for e in entries]
        if found["more"]:
            lines.append(f"and {found['more']} more not listed here (all platforms); the projects below have them all")
        named = ", ".join(f"{spec['title']} (github.com/{spec['repo']}, {spec['licence']})"
                          for source, spec in LOL_SOURCES.items() if any(e["source"] == source for e in entries))
        return "\n".join([*lines, f"From {named}. Names, kinds and ids only: the text is theirs, at the links."])

    def _rules(self):
        """The rules that point at the technique, the owner's first; references only. It needs no written plan, and a
        rule names no platform here."""
        entries, more = self.library.rules(self.id)
        lines = []
        for entry, private in entries:
            said = [entry["status"], entry["source"], *([entry["licence"]] if "licence" in entry else [])]
            by = f" by {entry['author']}" if "author" in entry else ""
            lines.append(f"- {'PRIVATE ' if private else ''}[{entry['type']}] {entry['name']} ({', '.join(said)}){by}")
            lines.append(f"  id {entry['id']}" + (f"  {entry['url']}" if "url" in entry else ""))
            if "note" in entry:
                lines.append(f"  note: {entry['note']}")
        lines += [f"and {count} more {kind} rules not listed here" for kind, count in sorted(more.items())]
        if not lines:
            lines.append(f"none: no rule is listed for {self.id}")
        under = []
        for sub in self.subtechniques:
            found, extra = self.library.rules(sub)
            if found or extra:
                under.append(f"{sub} ({len(found) + sum(extra.values())})")
        if under:
            lines.append(f"sub-techniques with rules: {', '.join(under)}")
        return "\n".join(lines)

    def _sources(self):
        """Who the references behind the plan are from; the same for every platform."""
        return "\n".join(
            f"- {e['name']} ({e['source']}, {e['licence']}) by {e['author'] or 'an author not named'}\n"
            f"  ref:{e['id']} {e['url']}" + (f" at commit {e['commit']}" if e["commit"] else "")
            for e in self.credits) or f"none: no source is credited for {self.id}"

    def _hunt_section(self, name, platform, binding):
        written = self.steps_for(platform) or self.evidence_for(platform) or self.triage_for(platform) \
            or (self.hunt is not None and self.hunt.external)
        if platform and not written:
            if not self.analytics(platform):
                return f"not covered: MITRE has no analytic for {platform}"
            if self.hunt is not None:
                return f"not covered: no written hunt for {platform}"
        if self.hunt is None:
            return f"not written: no hunt plan for {self.id}"
        if self.hunt.external:
            return self.hunt.external if name == "steps" else "external: see the steps section"
        text = self._steps(platform, binding) if name == "steps" else getattr(self, f"_{name}")(platform)
        return text or f"not written: the plan of {self.id} has no {name}"

    def defeated(self, entry, platform=None):
        """Which step an evasion entry defeats, numbered as the steps section of this platform numbers it; None when
        the step is of another platform."""
        if entry["defeats"] == "all":
            return "all steps"
        step = self.hunt.steps[entry["defeats"] - 1]
        if platform is None:
            return f"step {entry['defeats']} [{step['platform']}]"
        if not same(step["platform"], platform):
            return None
        number = 1 + sum(same(s["platform"], platform) for s in self.hunt.steps[:entry["defeats"] - 1])
        return f"step {number} [{step['platform']}]"

    def _evasion(self, platform):
        lines = []
        for entry in self.hunt.evasion:
            which = self.defeated(entry, platform)
            if which is None:
                continue
            lines.append(f"- {which}: {entry['how']}")
            lines.append(f"   gap, needs: {entry['needs']}" if entry.get("gap")
                         else f"   still seen ({entry['module']}): {entry['still_seen']}")
        return "\n".join(lines)

    def _hypothesis(self, platform):
        return self.hunt.hypothesis

    def _benign(self, platform):
        return self.hunt.benign

    def _blind(self, platform):
        return self.hunt.blind

    def _disposition(self, platform):
        return "\n".join(f"{k}: {self.hunt.disposition[k]}" for k in DISPOSITIONS if k in self.hunt.disposition)

    def _next(self, platform):
        return "\n".join(f"{number} {self.library.name_of(number)}" for number in self.hunt.next)

    def _evidence(self, platform):
        lines = []
        for entry in self.evidence_for(platform):
            module = self.library.modules.get(entry["id"], {})
            lines.append(f"- {entry['id']} ({entry['need']}, {self._label(entry['platform'])}): {module.get('title', '')}")
            if module.get("attributes"):
                lines.append(f"  attributes: {', '.join(module['attributes'])}")
            if entry.get("why"):
                lines.append(f"  why: {entry['why']}")
        # a parent's own evidence is only that of the platforms no sub-technique lists
        below = self._evidence_below(platform)
        if below:
            lines += ["in the plans of its sub-techniques:", *(f"- {name}: {', '.join(ids)}" for name, ids in below)]
        return "\n".join(lines)

    def _evidence_below(self, platform):
        """[(platform, the sub-techniques whose sound plan names evidence for it)], for the platforms asked for."""
        plans = [plan for plan in (self.library.technique(n) for n in self.subtechniques) if plan.hunt is not None]
        named = {}
        for plan in plans:
            for entry in plan.evidence_for(platform):
                numbers = named.setdefault(self.library.platforms.get(entry["platform"].lower(), entry["platform"]), [])
                if plan.id not in numbers:
                    numbers.append(plan.id)
        return sorted(named.items())

    def _steps(self, platform, binding):
        # a parent has triage, and steps for the platforms no sub-technique lists
        lines = [f"- if {t['if']}: hunt {t['then']} {self.library.name_of(t['then'])}"
                 for t in self.triage_for(platform)]
        for number, step in enumerate(self.steps_for(platform), 1):
            lines += self.step_lines(number, step)
            if binding is not None:
                lines += [self.bound_line(binding, c, step["platform"]) for c in self.step_evidence(step)]
        return "\n".join(lines)

    def step_lines(self, number, step):
        return [f"{number}. [{self._label(step['platform'])}] look: {step['look']}",
                f"   suspicious: {step['suspicious']}",
                f"   carry: {step['carry']}",
                f"   basis: {step['basis']}"]
