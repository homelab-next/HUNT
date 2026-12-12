"""The hunt command: get one plan or one part of it, list techniques, list the evasion gaps, check the written files,
print the hashes for a record, list the public tests a test case can name, write the catalogue another library reads,
say what the library emits, write and check the record of a hunt's result. With --json a reading command prints one
library-answer/1, for a program, and nothing else.

With --json, a command line that cannot be read (an unknown flag, a missing argument) is answered with the error
unknown-argument.

Exit 0, or 1 for a failed check or a rejected plan, or 2 for input it does not know, or 3 for a catalogue or a --json
answer that is printed with something left out.
"""

import argparse
import copy
import os
import re
import sys
import traceback

from . import catalogue, checks, context, context_cli, contract, describe, fit, gaps as gap_types, outcome, status
from .library import DATA, Library
from .model import (HUNT_SECTIONS, SECTIONS, PlanRejected, UnknownBinding, UnknownPlatform, UnknownSection,
                    UnknownTechnique, same)


def status_line(technique, platform=None):
    if platform and not any(same(platform, p) for p in technique.platforms):
        return f"status: none ({technique.id} does not list {platform.lower()})"
    if technique.rejected:
        return "status: rejected (the plan of this technique fails its checks)"
    if technique.external:
        return "status: external"
    if platform:
        return f"status: {status.of(technique, platform)} ({platform.lower()})"
    return "status: " + ", ".join(f"{p}={status.of(technique, p)}" for p in technique.platforms)


def whole_plan(technique, platform=None, binding=None):
    """The summary and the hunt. MITRE's detection and mitigations are shown only when asked for."""
    blocks = [technique.section("summary", platform)]
    texts = [(name, technique.section(name, platform, binding)) for name in HUNT_SECTIONS]
    if technique.hunt is not None and technique.hunt.external:
        blocks.append(f"## external\n{technique.hunt.external}")
    elif len({text for _, text in texts}) == 1:
        # no plan, or nothing for the platform: say it once
        blocks.append(texts[0][1])
    else:
        blocks += [f"## {name}\n{text}" for name, text in texts]
        # optional: only a plan that has it shows it
        if technique.hunt is not None and technique.hunt.evasion:
            blocks.append(f"## evasion\n{technique.section('evasion', platform)}")
    if technique.hunt is not None and technique.credits:
        blocks.append(f"## sources\n{technique.section('sources')}")
    return "\n\n".join(blocks)


def read(library, args):
    """(the technique, the platform in lower case or None, the missing evidence, the text) of a get."""
    technique = library.technique(args.id)
    platform = technique.resolve_platform(args.platform)
    tables = args.tables or os.environ.get("HUNT_TABLES") or None
    binding = None if args.binding is None else library.binding(args.binding, tables)
    body = technique.section(args.section, platform, binding) if args.section \
        else whole_plan(technique, platform, binding)
    missing = [] if binding is None else technique.missing(binding, platform)
    return technique, platform, missing, body


def get(library, args):
    technique, platform, missing, body = read(library, args)
    if missing:
        # before everything else: this environment cannot run the hunt as written
        print(f"missing evidence here: {', '.join(missing)}")
    print(status_line(technique, platform))
    print(body)
    return 0


def record_hashes(library, number, binding=None):
    """(the hashes a record names, as hunt-hash data; why a test case has none)."""
    technique = library.technique(number)
    technique.refuse_if_rejected()
    if technique.hunt is None:
        raise ValueError(f"no hunt plan for {technique.id}")
    found = {"plan_sha256": technique.hunt.sha256}
    if binding is not None:
        library.binding(binding)
        found["binding_sha256"] = library.binding_hash(binding)
    cases, broken = {}, []
    for platform in technique.platforms:
        case = library.case(technique.id, platform)
        if case is None:
            continue
        _, sha256, problems = case
        if problems:
            broken.append(f"the test case {technique.id}.{checks.slug(platform)} is rejected, run hunt check: "
                          f"{'; '.join(problems[:3])[:600]}")
        else:
            cases[platform] = sha256
    if cases:
        found["case_sha256"] = cases
    return found, broken


def hashes(library, args):
    """What whoever writes a record puts in it."""
    found, broken = record_hashes(library, args.id, args.binding)
    lines = [f'{key} = "{found[key]}"' for key in ("plan_sha256", "binding_sha256") if key in found]
    lines += [f'case_sha256 = "{sha256}"  # {platform}' for platform, sha256 in found.get("case_sha256", {}).items()]
    print("\n".join(lines))
    for line in broken:
        print(f"hunt: {line}", file=sys.stderr)
    return 1 if broken else 0


def testcases(library, args):
    """The harvested atomic tests of a technique: GUID and name, never the command."""
    number = library.technique(args.list).id
    found = checks.atomic_tests(checks.REFS, number)
    if found is None:
        raise ValueError("no harvested references here: run python3 -m attackhunt.harvest")
    for guid, test in found.items():
        # someone else's text, printed to a terminal
        name = "".join(c if c.isprintable() else " " for c in str(test.get("name", "")))
        print(f"{guid} {' '.join(name.split())}")
    if not found:
        print(f"hunt: no atomic test with a GUID is harvested for {number}", file=sys.stderr)
    return 0


def gap_head(types, kind, entries):
    """One line for a type: its name, how much of the plans it covers, what it is."""
    count, techniques = len(entries), len({entry[0] for entry in entries})
    said = types.get(kind, {})
    classes = ", ".join(said.get("ocsf", [])) or "none"
    return (f"{kind}: {count} gap{'s' * (count != 1)}, {techniques} technique{'s' * (techniques != 1)}"
            + (f"; {said['title']} (OCSF: {classes})" if said else ""))


def check_gap_type(types, found, kind):
    valid = sorted({*types, *found, gap_types.UNCLASSIFIED})
    if kind not in valid:
        raise ValueError(f"unknown gap type {str(kind)[:40]!r}; valid: {', '.join(valid)}")


def gaps(library, kind=None, pack=None):
    """The types of missing data across the plans' gaps, the most wanted first; or one type's gaps."""
    types, _ = gap_types.load_taxonomy(library.data_dir)
    found, rejected = library.gaps()
    if pack is not None:
        found, used = fit.rank_gaps(found, pack) if kind is None else (found, [])
        print(fit.line(fit.make_block(pack, "gaps", used, [])))
        for note in pack_notes(pack):
            print(note, file=sys.stderr)
    if kind is not None:
        check_gap_type(types, found, kind)
        entries = found.get(kind, [])
        if entries:
            print(gap_head(types, kind, entries))
        for number, which, needs, how in entries:
            print(f"  {number} {which}: {how}\n    needs: {needs}")
        if not entries:
            print("no gap is recorded of this type")
    else:
        for name, entries in found.items():
            print(gap_head(types, name, entries))
        if not found:
            print("no gap is recorded")
    if rejected:
        print(f"hunt: rejected plans not counted, run hunt check: {', '.join(rejected)}", file=sys.stderr)
        return 1
    return 0


def write_catalogue(library, args):
    found, rejected = catalogue.build(library, args.date)
    print(catalogue.dumps(found))
    if rejected:
        print(f"hunt: parts rejected and not listed, run hunt check: {', '.join(rejected)}", file=sys.stderr)
        return 3   # served, with something left out
    return 0


def outcomes(library, args):
    if args.action == "new":
        print(outcome.template(library, args.id, args.platform), end="")
        return 0
    problems, notes = outcome.check(library, args.file)
    print("\n".join([*problems, *notes, *([] if problems else ["sound"])]))
    return 1 if problems else 0



# --context: the one private folder of the family. Shared parts are at its top; HUNT reads only that and hunt/.

def private_defaults(args, environ):
    """(rules folder, tables file): the flag, else HUNT_RULES_DIR / HUNT_TABLES, else hunt/ in the private folder."""
    family = getattr(args, "context", None) or environ.get("FAMILY_PRIVATE_DIR") or None
    rules = getattr(args, "rules_dir", None) or environ.get("HUNT_RULES_DIR") or None
    tables = getattr(args, "tables", None) or environ.get("HUNT_TABLES") or None
    if family is not None:
        folder = os.path.join(family, "hunt")
        if rules is None and os.path.isdir(os.path.join(folder, "rules")):
            rules = os.path.join(folder, "rules")
        if tables is None and os.path.isfile(os.path.join(folder, "tables.toml")):
            tables = os.path.join(folder, "tables.toml")
    return rules, tables


def load_pack(library, args):
    """The pack of --context or FAMILY_PRIVATE_DIR, or None when neither is given."""
    folder = context_cli.family_dir(getattr(args, "context", None))
    if folder is None or args.command not in ("get", "list", "gaps"):
        return None
    return context.load(folder, context_cli.vocab_of(library))


def pack_notes(pack):
    return [f"context: {problem}" for problem in [*pack.problems, *pack.notes]]


def fitted_get(library, args, pack):
    """The get, fitted: (technique, platform, missing, body, the block, notes, yours, evidence_absent)."""
    technique = library.technique(args.id)
    present, inventory = fit.present_platforms(pack)
    used, notes, shown = [], pack_notes(pack), copy.copy(args)
    if present and not args.all_platforms:
        platform, folded = fit.narrowed_platform(technique, args.platform, present)
        if platform is not None:
            shown.platform = platform
            used += [fit._who("inventory", i, f"get: sections for {', '.join(folded)} folded")
                     for i in inventory if i["platform"].casefold() == platform]
            notes.append(f"context: sections for {', '.join(folded)} are folded, as your inventory names {platform}; "
                         "--all-platforms shows them")
        elif args.platform is None and not {p.casefold() for p in technique.platforms} & present:
            notes.append("context: none of this technique's platforms is in your inventory: shown as without a pack")
    technique, platform, missing, body = read(library, shown)
    absent = [{"evidence": name, "item": item["id"], "state": item["state"]}
              for name, item in fit.absent_evidence(technique, platform, pack)]
    used += [fit._who("telemetry", item, "get: a note beside the plan") for _, item in fit.absent_evidence(technique, platform, pack)]
    found = fit.tool_notes(body, pack)
    used += [row for _, row in found]
    runbooks, rows = fit.yours(technique.id, pack)
    used += rows
    notes += [note for note, _ in found]
    notes += [f"context: your pack says this evidence is absent: {a['evidence']} ({a['item']}, {a['state']})" for a in absent]
    return technique, platform, missing, body, fit.make_block(pack, "get", used, []), notes, runbooks, absent


def get_fitted_text(library, args, pack):
    technique, platform, missing, body, block, notes, runbooks, _ = fitted_get(library, args, pack)
    if missing:
        print(f"missing evidence here: {', '.join(missing)}")
    print(status_line(technique, platform))
    print(fit.line(block))
    print(body)
    for one in runbooks:
        print(f"your pack's runbook: {one['item']} {one['title']} ({one['state']})")
    for note in notes:
        print(note, file=sys.stderr if note.startswith("context: sections") else sys.stdout)
    return 0


def listed(library, args, pack):
    """(IDs in the order shown, {ID: asked_by}, the block, notes, how many folded)."""
    found = library.list(args.tactic, args.evidence, args.platform, args.status)
    present, inventory = fit.present_platforms(pack)
    used, notes = [], pack_notes(pack)
    folded = []
    if present and not args.all_platforms:
        found, folded = fit.fold(library, found, present)
        if folded:
            used += [fit._who("inventory", i, f"list: {len(folded)} techniques folded") for i in inventory]
            notes.append(f"context: {len(folded)} techniques are folded, as they list no platform of your inventory; "
                         "--all-platforms shows them")
    ordered, asked_by, moved, suggested = fit.order(found, pack)
    return ordered, asked_by, fit.make_block(pack, "list", [*used, *moved], suggested), notes


def list_fitted_text(library, args, pack):
    ordered, asked_by, block, notes = listed(library, args, pack)
    print(fit.line(block))
    for number in ordered:
        who = "".join(f"  [asked by {a['part']} {a['item']}]" for a in asked_by.get(number, []))
        print(f"{number} {library.name_of(number)}{who}")
    for note in notes:
        print(note, file=sys.stderr)
    return 0


# --json: the same questions, each answered as one library-answer/1. The MCP server answers with these too.

def get_answer(technique, section, platform, text, missing, line, private=False, cut=False):
    data = {"id": technique.id, "title": technique.name, "section": section, "platform": platform, "text": text,
            "missing": missing}
    return contract.answer("get", data, trust=contract.trust(status.words_of(technique, platform), "platform", line),
                           private=private, cut=cut)


def list_answer(library, found, words, platform=None, limit=None, private=False):
    """found: the IDs that match. words(ID): its status.words_of, or None when its files cannot be read."""
    items = []
    for number in found[:limit]:
        said = words(number) or {}
        items.append({"id": number, "title": library.name_of(number),
                      "status": {p: word for p, word in said.items() if platform is None or p == platform.lower()}})
    more = len(found) - len(items)
    return contract.answer("list", {"total": len(found), "items": items, "more": more}, cut=more > 0, private=private)


def gaps_answer(types, found, rejected, kind=None, limit=None, private=False):
    if kind is None:
        items = [{"type": name, "title": types.get(name, {}).get("title", ""), "gaps": len(entries),
                  "techniques": len({entry[0] for entry in entries})} for name, entries in found.items()]
    else:
        items = [{"id": number, "step": which, "how": how, "needs": needs}
                 for number, which, needs, how in found.get(kind, [])]
    shown = items[:limit]
    data = {"items": shown, "more": len(items) - len(shown)}
    if kind is not None:
        data["type"] = kind
    notes = [f"rejected plans not counted, run hunt check: {', '.join(rejected)}"] if rejected else []
    return contract.answer("gaps", data, notes=notes, cut=data["more"] > 0, private=private)


def _get_json(library, args, private):
    if getattr(args, "pack", None) is not None:
        technique, platform, missing, body, block, notes, runbooks, absent = fitted_get(library, args, args.pack)
        document = get_answer(technique, args.section, platform, body, missing, status_line(technique, platform), private)
        document["data"].update(yours=runbooks, evidence_absent=absent)
        return {**document, "notes": notes, "context": block}, 0
    technique, platform, missing, body = read(library, args)
    return get_answer(technique, args.section, platform, body, missing, status_line(technique, platform), private), 0


def _list_json(library, args, private):
    def words(number):
        return status.words_of(library.technique(number))

    if getattr(args, "pack", None) is not None:
        ordered, asked_by, block, notes = listed(library, args, args.pack)
        document = list_answer(library, ordered, words, args.platform, private=private)
        for item in document["data"]["items"]:
            if item["id"] in asked_by:
                item["asked_by"] = asked_by[item["id"]]
        return {**document, "notes": notes, "context": block}, 0
    found = library.list(args.tactic, args.evidence, args.platform, args.status)

    return list_answer(library, found, words, args.platform, private=private), 0


def _gaps_json(library, args, private):
    types, _ = gap_types.load_taxonomy(library.data_dir)
    found, rejected = library.gaps()
    if args.type is not None:
        check_gap_type(types, found, args.type)
    pack = getattr(args, "pack", None)
    if pack is not None:
        found, used = fit.rank_gaps(found, pack) if args.type is None else (found, [])
        document = gaps_answer(types, found, rejected, args.type, private=private)
        return {**document, "notes": [*document["notes"], *pack_notes(pack)],
                "context": fit.make_block(pack, "gaps", used, [])}, 3 if rejected else 0
    return gaps_answer(types, found, rejected, args.type, private=private), 3 if rejected else 0


def _hash_json(library, args, private):
    found, broken = record_hashes(library, args.id, args.binding)
    if "case_sha256" in found:
        found["case_sha256"] = {p.lower(): sha256 for p, sha256 in found["case_sha256"].items()}
    return contract.answer("hash", found, notes=broken, private=private), 3 if broken else 0


def _outcome_json(library, args, private):
    problems, notes, record = outcome.examine(library, args.file)
    if problems:
        said = contract.failure("outcome check", "rejected", "the outcome fails its checks", problems=problems,
                                private=private)
        return {**said, "notes": notes}, 1
    return contract.answer("outcome check", {"problems": [], "record": record}, notes=notes, private=private), 0


COMMANDS = ("get", "list", "check", "gaps", "testcases", "catalogue", "describe", "hash", "outcome", "context")
CONTEXT_ACTIONS = tuple(context_cli.ACTIONS)


ANSWERS = {"get": _get_json, "list": _list_json, "gaps": _gaps_json, "hash": _hash_json, "outcome": _outcome_json}


def emit(document):
    """Written as UTF-8 whatever the locale says."""
    text, binary = contract.dumps(document), getattr(sys.stdout, "buffer", None)
    if binary is None:
        sys.stdout.write(text)
    else:
        sys.stdout.flush()
        binary.write(text.encode("utf-8"))
        binary.flush()


def answer_json(args, rules_dir):
    """Print the answer to a reading command, or why there is none; the exit code."""
    command = "outcome check" if args.command == "outcome" else args.command
    # an answer is public only when everything in it can only be the package's own; an outcome never is
    private = args.command == "outcome" or args.data is not None or rules_dir is not None \
        or getattr(args, "tables", None) is not None or bool(os.environ.get("HUNT_RULES_DIR")) \
        or bool(os.environ.get("HUNT_TABLES")) or context_cli.family_dir(getattr(args, "context", None)) is not None
    library = None

    def refuse(code, message, **more):
        emit(contract.failure(command, code, message, private=private, **more))
        return contract.ERRORS[code]

    try:
        if args.command == "get" and rules_dir is not None and not os.path.isdir(rules_dir):
            return refuse("bad-input", "the rules folder given is not there")   # its path is not repeated
        library = Library(args.data, rules_dir if args.command == "get" else None)
        args.pack = load_pack(library, args)
        document, code = ANSWERS[args.command](library, args, private)
        emit(document)
        return code
    except PlanRejected as error:
        technique = library.technique(args.id) if getattr(args, "id", None) in library.skeletons else None
        # as the text of the refusal, each problem cut; a file can hold any number of them
        problems = [] if technique is None else [p[:200] for p in technique.rejected[:20]]
        return refuse("rejected", str(error), problems=problems)
    except UnknownTechnique as error:
        near = library._nearest(args.id)
        return refuse("unknown-id", str(error), nearest=[near] if near else [])
    except UnknownSection as error:
        return refuse("unknown-section", str(error))
    except UnknownPlatform as error:
        return refuse("unknown-platform", str(error))
    except ValueError as error:
        return refuse("bad-input", str(error))
    except Exception:   # a program still gets an answer; the detail is not for it
        traceback.print_exc()
        return refuse("internal", "the files could not be read; standard error has the detail")


class BadArguments(Exception):
    """A command line that cannot be read, where the answer is to be JSON."""


class AnsweringParser(argparse.ArgumentParser):
    def error(self, message):
        raise BadArguments(message)


def without_values(message):
    """argparse's sentence without what the caller typed as a value, which may be a private path."""
    head = "unrecognized arguments: "
    if message.startswith(head):
        flags = [word.split("=", 1)[0] for word in message[len(head):].split() if word.startswith("-")]
        return head + (" ".join(flags) or "a value that nothing takes")
    message = re.sub(r"(?s)invalid choice: .* \(choose", "invalid choice (choose", message)
    message = re.sub(r"(?s)ignored explicit argument .*", "ignored explicit argument", message)
    return re.sub(r"(?s)(ambiguous option: [^=\s]+)=.* (could match)", r"\1 \2", message)


def refuse_arguments(argv, message):
    """Print the unknown-argument answer; the exit code."""
    words = [word for word, before in zip(argv, ["", *argv]) if before != "--data" and not word.startswith("-")]
    command = words[0] if words and words[0] in COMMANDS else "unknown"
    if command == "outcome" and words[1:2] in (["new"], ["check"]):
        command = f"outcome {words[1]}"
    if command == "context" and words[1:2] and words[1] in CONTEXT_ACTIONS:
        command = f"context {words[1]}"
    flags = [word.split("=", 1)[0] for word in argv if word.startswith("--") and len(word) > 2]
    # a flag may be shortened, so any beginning of a private one counts
    private = command.startswith("outcome") or command.startswith("context") \
        or any(name.startswith(flag) for flag in flags for name in ("--data", "--rules-dir", "--tables", "--context")) \
        or bool(os.environ.get("HUNT_RULES_DIR")) or bool(os.environ.get("HUNT_TABLES"))
    emit(contract.failure(command, "unknown-argument", without_values(message)[:600], private=private))
    return contract.ERRORS["unknown-argument"]


def parser(kind=argparse.ArgumentParser):
    top = kind(prog="hunt", description="Hunt plans for MITRE ATT&CK techniques.")
    top.add_argument("--data", help="a data folder other than the package's")
    commands = top.add_subparsers(dest="command", required=True)
    one = commands.add_parser("get", help="one technique's plan")
    one.add_argument("id")
    one.add_argument("--section", help=", ".join(SECTIONS))
    one.add_argument("--platform")
    one.add_argument("--binding", help="show where each step's evidence is in an environment")
    one.add_argument("--tables", help="a private file of your real table names for the binding (also HUNT_TABLES)")
    many = commands.add_parser("list", help="the techniques that match")
    many.add_argument("--all-platforms", action="store_true", help="with --context, do not fold absent platforms")
    one.add_argument("--all-platforms", action="store_true", help="with --context, do not fold absent platforms")
    for name in ("tactic", "evidence", "platform", "status"):
        many.add_argument(f"--{name}")
    checked = commands.add_parser("check", help="check the written files")
    for command in (one, checked):
        command.add_argument("--rules-dir", help="your private rules overlay (also HUNT_RULES_DIR)")
    missing = commands.add_parser("gaps", help="the evasion gaps, by the type of data that is missing")
    for command in (one, many, missing):
        command.add_argument("--context", help="your private folder of context (also FAMILY_PRIVATE_DIR)")
    missing.add_argument("--type", help="list one type's gaps")
    cases = commands.add_parser("testcases", help="the public tests a test case can name")
    cases.add_argument("--list", required=True, metavar="ID", help="a technique's harvested test GUIDs and names")
    shot = commands.add_parser("catalogue", help="every item, for another library to match against")
    shot.add_argument("--json", action="store_true", required=True, help="as library-catalogue/1")
    shot.add_argument("--date", help="the day the snapshot is taken, YYYY-MM-DD; without it none is written")
    said = commands.add_parser("describe", help="what this library emits, for a program that has never seen it")
    said.add_argument("--json", action="store_true", required=True, help="as library-describe/1")
    of = commands.add_parser("hash", help="the hashes a review or test record names")
    of.add_argument("id")
    of.add_argument("--binding", help="also the hash of the binding a test run went through")
    result = commands.add_parser("outcome", help="a hunt's result as hunt-outcome/1, the record CLEAR reads")
    actions = result.add_subparsers(dest="action", required=True)
    blank = actions.add_parser("new", help="print a blank outcome of a technique and platform")
    blank.add_argument("id")
    blank.add_argument("--platform", required=True)
    filled = actions.add_parser("check", help="check a filled outcome")
    filled.add_argument("file")
    for command in (one, many, missing, of, filled):
        command.add_argument("--json", action="store_true", help="as library-answer/1, for a program")
    gathered = commands.add_parser("context", help="bring what you have: a private folder of plans, lists, tools")
    steps = gathered.add_subparsers(dest="action", required=True)
    for name, text in (("new", "print the commented template of a context file, or of a proposal for one part"),
                       ("intake", "take text and Markdown documents into DIR/sources"),
                       ("candidates", "what code finds in the documents of a pack"),
                       ("brief", "a library-brief/1 for whatever interprets the documents"),
                       ("check", "check context.toml, or a proposal FILE, item by item"),
                       ("show", "the pack as HUNT reads it"),
                       ("accept", "a person's act: accept items by their hash")):
        step = steps.add_parser(name, help=text)
        if name != "new":
            step.add_argument("dir", help="the context folder")
        if name == "new":
            step.add_argument("--mode", help="a part, for a proposal template")
        if name == "intake":
            step.add_argument("files", nargs="+")
        if name == "brief":
            step.add_argument("--mode", required=True)
            step.add_argument("--page", type=int, default=1)
        if name == "check":
            step.add_argument("file", nargs="?")
        if name == "accept":
            step.add_argument("items", nargs="+")
            step.add_argument("--by", required=True)
            step.add_argument("--date", required=True)
        step.add_argument("--json", action="store_true", help="as library-answer/1, for a program")
    return top


def _shown(text, cap=1000):
    """An error's words fit for a terminal or a log: no control character but the line break, at most cap long."""
    text = "".join(c if c == "\n" or c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in str(text))
    return text if len(text) <= cap else text[:cap] + "..."


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    wants_json = any(word.split("=", 1)[0] == "--json" for word in argv)
    try:
        args = parser(AnsweringParser if wants_json else argparse.ArgumentParser).parse_args(argv)
    except BadArguments as error:
        return refuse_arguments(argv, str(error))
    if args.command == "context":
        return context_cli.run(args, emit)
    rules_dir, tables = private_defaults(args, os.environ)
    if hasattr(args, "tables"):
        args.tables = tables
    if args.command in ANSWERS and getattr(args, "json", False):
        return answer_json(args, rules_dir)
    try:
        if args.command == "check":
            if rules_dir is not None and not os.path.isdir(rules_dir):
                raise ValueError(f"the rules folder {rules_dir!r} is not there")
            problems = checks.check(args.data or DATA, rules_dir=rules_dir)
            print("\n".join(problems) or "clean")
            return 1 if problems else 0
        if args.command == "describe":
            # before a library: it reads no data folder
            emit(describe.build())
            return 0
        # only get reads rules: a bad HUNT_RULES_DIR stops nothing else
        library = Library(args.data, rules_dir if args.command == "get" else None)
        pack = load_pack(library, args)
        if pack is not None and args.command == "get":
            return get_fitted_text(library, args, pack)
        if pack is not None and args.command == "list":
            return list_fitted_text(library, args, pack)
        if args.command == "get":
            return get(library, args)
        if args.command == "hash":
            return hashes(library, args)
        if args.command == "gaps":
            return gaps(library, args.type, pack)
        if args.command == "outcome":
            return outcomes(library, args)
        if args.command == "catalogue":
            return write_catalogue(library, args)
        if args.command == "testcases":
            return testcases(library, args)
        for number in library.list(args.tactic, args.evidence, args.platform, args.status):
            print(f"{number} {library.name_of(number)}")
        return 0
    except PlanRejected as error:
        print(f"hunt: {_shown(error)}", file=sys.stderr)
        return 1
    except (UnknownTechnique, UnknownSection, UnknownPlatform, UnknownBinding, ValueError) as error:
        print(f"hunt: {_shown(error)}", file=sys.stderr)
        return 2
