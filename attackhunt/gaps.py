"""Which type of data each evasion gap is missing: a keyword classifier over the gap's "needs" text.

    python -m attackhunt.gaps [--data DIR]

Every gap of every plan is given one type of data/gaps/taxonomy.toml, and the assignment is written to
data/gaps/assigned.json, keyed by technique and a hash of the gap's words. It is deterministic, uses no model and
edits no plan. "check" names a gap with no type, so run it again after a gap is written or changed.

How it decides: a gap often names several things that would do ("X, or Y"); the first one named is taken. The text is
cut into those alternatives, and in the first one that any rule matches, the first rule of RULES that matches wins:
the rules are ordered from the most particular source to the most general. Nothing matching is "other".
"""

import argparse
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path

# checks.py and library.py read this module, so it reads them only inside a function

OTHER = "other"
# a gap assigned.json does not name
UNCLASSIFIED = "unclassified"
SLUG = re.compile(r"[a-z][a-z0-9-]{1,39}")
TYPE_KEYS = ("title", "what", "ocsf")
# where one thing that would do ends and the next begins
ALTERNATIVE = re.compile(r";|,? or |, (?:plus|and also) |, and ")

# (type, pattern), the most particular first. Types are described in data/gaps/taxonomy.toml.
RULES = tuple((kind, re.compile(pattern)) for kind, pattern in (
    # outside anything you collect yourself
    ("people-third-party", r"\busers?'? (own )?(reports?|confirmation|account)\b|\bowner'?s (own )?(account|list)\b|\bstaff (reports?|and)|reports? from (users|staff)|recipients' reports|telephony|call-back|bank statement|upstream|reflector operators|third.party|external party|intelligence|vendor or third|disclosure|provider support|support case|the attacker'?s|out of band|victim|users?'s? (own )?(report|account of)|sender organisation|already on file|reputation|report from a recipient"),
    # particular layers
    ("backup-virtualisation", r"hypervisor|vcenter|\bbackups?\b|storage (array|platform|systems?|layer)|storage and (key|backup)|virtual disk|snapshot, clone|utilisation metrics"),
    ("firmware-hardware", r"firmware|\bflash\b|\brom\b|\bboot\b(?! time)|attestation|tpm\b|management controller|hardware (examination|key)|raw device command|low-level device|trusted method|disk and memory access|(rely on|independent(ly)? of) the running"),
    ("physical-radio-device", r"\bassociation\b|physical (inspection|access|records)|and radio|physical-layer|bluetooth|radio|wireless|hardware examination|\busb\b|switch (port|link)|link-state|media server client|sound server|device itself"),
    ("process-memory", r"memory (capture|image|inspection|analysis|forensic|scanning|map|write|protection|alloc|and binary|integrity|evidence|dump)|memory (or|and) |(captur|inspect|imag|analys)\w* (of )?(the )?(\w+ )?memory|\bin.memory (execution )?(telemetry|evidence)|lsass|crash dump|loaded bpf|memory access|memory of|process memory|in memory\b|inspection of the (live )?(process|shell)"),
    ("email-mailbox", r"mailbox|\bmail\b(?!.*sign-in)|message (trace|content)|journaled|delivery records|per-message|\bmessage-level\b|form script|home page|client rules"),
    ("cloud-control-data", r"\bcloud|control.plane|control events|data events|data.access (and read |audit|logging|or api)|\bregions?\b|\binstances?\b|billing|\bpods?\b|\bcontainer|workloads?\b|cluster|\bnode\b|bucket|per-object|quota|serverless|runner\b|image layer|secret request|credential-issuing"),
    ("saas-devops-audit", r"tenant audit|audit of the tenant|saas|add-in (deployment|and consent)|version control|retained (prompts|retrieved)|source (control|repository)|repository (history|audit)|pipeline|document|collaboration|\bcrm\b|\bagent replies|item-level|sharing logs|service'?s? audit|audit of the (service|application)|application'?s own audit|provider'?s audit|build (history|records)"),
    ("network-content", r"decrypt|tls inspection|packet capture|full request|(?<!per-)request (content|bodies|paths|detail)|response content|(traffic|network) content|^content inspection|(inspected|inspection of( that)?) (web|content|https|traffic)|traffic (content|inspection)|payload content|plaintext|certificate chains|transferred file|content-aware|content of (the )?(traffic|requests)|request-level|bodies"),
    ("network-flow-dns", r"\bflows?\b|dns (quer|answer|name)|\bdns\b|neighbour tables?|\barp\b|network (flow|sensor|monitoring|access control)|(?<!process and )(?<!endpoint )network records|packet counters|egress|proxy|network traffic|destination analysis|connection records from off|ingress|domain age|registration data|fetches from"),
    ("identity-directory", r"directory|domain controller|federation|identity provider|issuance|replication|effective.(membership|permission)|group membership|ldap|certificate authority|sysvol|configuration partition|partners, issuers|trust attributes|attribute values"),
    ("authentication-session", r"sign.?in|authentication|\blogin|\blogon|session (or token|address|identifiers|tokens?|records|attribution)|token|device identity|device posture|tickets?\b|\bticket cache|password checkout|link sessions|session identity|account-level|each factor|account, payment|enrolment|credential (check|use)|later use|who drove|who was|administration host session|vnc server"),
    # on the host
    ("script-command-capture", r"script (content|block|logging|text|capture|execution|macro)|(runtime|run-time) script|macro (content|scanning)|(shell|command|terminal|console|keystroke|input|session) (\w+ )?(audit|history|logging|log|recording|capture|record|accounting|input)|screen (and session )?record|in-interpreter|command (and file )?telemetry|synthetic input|shell and service logs|script-level|interpreter or notebook|macro (source|execution)|in-application (script|macro)|script telemetry"),
    ("api-call-tracing", r"\bapi\b|api-level|system.?call|syscall|call (tracing|telemetry|records|stack)|interface (or (kernel|screen-level) )?(call )?telemetry|subscribe to|interface telemetry|apple ?event|wmi activity|display server|pasteboard|kernel.level|kernel (telemetry|or interface|call|tamper)|instruction-level|exploit.(specific|protection)|handle list|in-process|runtime (telemetry|assembly|load)|\.net runtime|call tracing|injection|activation records|tracing of|rpc |ipc |management query|input hooks|power assertions|mutex|raw (volume|socket|disk)|privacy daemon|keychain access|socket access|lock syscall|assembly load|tamper"),
    ("sample-analysis", r"sample|(code|binary|static|dynamic) analysis|analysis of (the|its)|analys\w+ (of )?(the )?(binary|code|script|dll|program)|sandbox|detonat|isolated analysis|the (artefact|assembly file|password|program itself|original media)|decoded|artefact contents|file content (capture|or retention)|retained (package )?contents|extension package|code comparison|retained (copy|chm)|exact binary|byte-exact|package contents|carrier file|delivering content|extracting code|build systems|for replay"),
    ("file-registry-audit", r"read audit|file (read|access|event|audit|record|and)|(file|registry|object)\w* (\w+ )?(audit|access|read|write)|registry|object access|audit of (extended|reads)|extended attribute|access (records|audit|logs?) (for|of|on|to)|reads? of|file content (capture|or retention)|decoy|access records|auditing (of|on) (the )?(files?|paths?|share)|spool|attribute reads|name bytes|code points|exec and file|raw disk|forensic|wmi repository|on those paths|of those paths|every share|auditing of reads"),
    ("integrity-baseline", r"known.good|vendor (reference|release|integrity)|compar|baseline|file hashes|hashes (from|and|for)|manifests|integrity|signature (status|and)|inventory|periodic|snapshots?|an? (offline|append-only)|independent (record|measure)|health (check|measure)|an export|a collection of|live list|enumeration across|rebuild|made independently|kept over time|against the approved|copies or hashes"),
    ("service-app-logs", r"server.side|service.side|service (logs|records)|broker|application (logs|request|health|and object)|web (application|server)|database|\bdb\b|request logs?|(access|server) logs|logs? of (the|that) (service|application)|application'?s (own )?(record|log)|parameter|per.request|from that service|systems that accept|destination.side|logs from|console|device logs|records of each service|scanner'?s|product'?s user audit|per-search|read.event logging|action-level"),
    ("host-process-records", r"process|module|extension|plug-in|endpoint|host (records|telemetry|and)|records? from (the|those|that) (user'?s |owner'?s )?(device|machine|host)|first-execution|executables?|connection records|command records|workload|job (definitions|history)|code inside|on (those|the) hosts?"),
))


def normal(text):
    return " ".join(text.split())


def key(number, entry):
    """The name of a gap in the assignment: the technique and a hash of what the gap says."""
    said = f"{normal(entry['needs']).lower()}\n{normal(entry['how']).lower()}"
    return f"{number}:{hashlib.sha256(said.encode('utf-8')).hexdigest()[:16]}"


def classify(needs):
    for part in ALTERNATIVE.split(normal(needs).lower()):
        for kind, pattern in RULES:
            if pattern.search(part):
                return kind
    return OTHER


def load_taxonomy(data_dir):
    """({type: {title, what, ocsf}}, problems) of data/gaps/taxonomy.toml; ({}, []) when there is none."""
    path = Path(data_dir) / "gaps" / "taxonomy.toml"
    if not path.is_file():
        return {}, []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return {}, [f"not TOML: {str(error)[:200]}"]
    types = data.get("types")
    if set(data) != {"types"} or not isinstance(types, dict):
        return {}, ["it must hold [types.<name>] tables and nothing else"]
    found, problems = {}, []
    for name, entry in types.items():
        sound = SLUG.fullmatch(name) and isinstance(entry, dict) and set(entry) == set(TYPE_KEYS) \
            and all(isinstance(entry[k], str) and entry[k] and entry[k].isprintable() for k in ("title", "what")) \
            and isinstance(entry["ocsf"], list) and all(isinstance(c, str) and SLUG.fullmatch(c.replace("_", "-"))
                                                        for c in entry["ocsf"])
        if sound:
            found[name] = entry
        else:
            problems.append(f"type {name[:40]!r} needs a title, what and ocsf (a list of class names)")
    if OTHER not in types:
        problems.append(f"there is no type {OTHER!r}")
    return found, problems


def load_assigned(data_dir):
    """({gap key: type}, problems) of data/gaps/assigned.json; ({}, []) when there is none."""
    path = Path(data_dir) / "gaps" / "assigned.json"
    if not path.is_file():
        return {}, []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as error:
        return {}, [f"not JSON: {str(error)[:200]}"]
    if not isinstance(data, dict) or not all(isinstance(v, str) for v in data.values()):
        return {}, ["it must be an object of gap key to type"]
    return data, []


def of_plans(library):
    """([(gap key, technique, entry)] of every gap in the library's plans, the rejected plans' IDs)."""
    found, rejected = [], []
    for path in sorted(library.data_dir.glob("techniques/*.toml")):
        if path.stem not in library.skeletons:
            continue
        technique = library.technique(path.stem)
        if technique.hunt is None:
            rejected.append(path.stem)
            continue
        found += [(key(path.stem, entry), technique, entry) for entry in technique.hunt.evasion if entry.get("gap")]
    return found, rejected


def assign(library):
    return {name: classify(entry["needs"]) for name, _, entry in of_plans(library)[0]}


def render(assigned):
    """The assignment as its file holds it: one gap a line, sorted."""
    return json.dumps(assigned, indent=0, sort_keys=True) + "\n"


def main(argv=None):
    from .library import DATA, Library

    parser = argparse.ArgumentParser(prog="python -m attackhunt.gaps", description=__doc__.splitlines()[0])
    parser.add_argument("--data", default=str(DATA), help="a data folder other than the package's")
    args = parser.parse_args(argv)
    types, problems = load_taxonomy(args.data)
    problems += [f"there is no type {kind!r}" for kind in sorted({k for k, _ in RULES} - set(types))] if types else []
    # a folder with its own, smaller taxonomy: what it has no type for is "other"
    if not types or any("needs a title" in p or "not TOML" in p or repr(OTHER) in p for p in problems):
        print(f"gaps: data/gaps/taxonomy.toml: {'; '.join(problems[:3]) or 'there is no such file'}", file=sys.stderr)
        return 1
    library = Library(args.data)
    found, rejected = of_plans(library)
    assigned = {name: kind if (kind := classify(entry["needs"])) in types else OTHER
                for name, _, entry in found}
    Path(args.data, "gaps", "assigned.json").write_bytes(render(assigned).encode("utf-8"))
    other = sum(kind == OTHER for kind in assigned.values())
    print(f"{len(assigned)} gaps given a type, {other} of them {OTHER!r}")
    if rejected:
        print(f"gaps: rejected plans not read, run hunt check: {', '.join(rejected)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
