"""The hunt command: get one plan or one part of it, list techniques, list the evasion gaps, check the written files,
print the hashes for a record, list the public tests a test case can name.

Exit 0, or 1 for a failed check or a rejected plan, or 2 for input it does not know.
"""

import argparse
import os
import sys

from . import checks, status
from .library import DATA, Library
from .model import (HUNT_SECTIONS, SECTIONS, PlanRejected, UnknownBinding, UnknownPlatform, UnknownSection,
                    UnknownTechnique)


def status_line(technique, platform=None):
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


def get(library, args):
    technique = library.technique(args.id)
    platform = technique.resolve_platform(args.platform)
    tables = args.tables or os.environ.get("HUNT_TABLES") or None
    binding = None if args.binding is None else library.binding(args.binding, tables)
    body = technique.section(args.section, platform, binding) if args.section \
        else whole_plan(technique, platform, binding)
    missing = [] if binding is None else technique.missing(binding, platform)
    if missing:
        # before everything else: this environment cannot run the hunt as written
        print(f"missing evidence here: {', '.join(missing)}")
    print(status_line(technique, platform))
    print(body)
    return 0


def hashes(library, args):
    """What whoever writes a record puts in it."""
    technique = library.technique(args.id)
    technique.refuse_if_rejected()
    if technique.hunt is None:
        raise ValueError(f"no hunt plan for {technique.id}")
    lines = [f'plan_sha256 = "{technique.hunt.sha256}"']
    if args.binding is not None:
        library.binding(args.binding)
        lines.append(f'binding_sha256 = "{library.binding_hash(args.binding)}"')
    broken = []
    for platform in technique.platforms:
        case = library.case(technique.id, platform)
        if case is None:
            continue
        _, sha256, problems = case
        if problems:
            broken.append(f"hunt: the test case {technique.id}.{checks.slug(platform)} is rejected, run hunt check: "
                          f"{'; '.join(problems[:3])[:600]}")
        else:
            lines.append(f'case_sha256 = "{sha256}"  # {platform}')
    print("\n".join(lines))
    for line in broken:
        print(line, file=sys.stderr)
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


def gaps(library):
    """Every gap across the plans, grouped by the data that would be needed."""
    found, rejected = library.gaps()
    for needs, entries in found.items():
        print(f"{needs} ({len(entries)})")
        for number, which, how in entries:
            print(f"  {number} {which}: {how}")
    if not found:
        print("no gap is recorded")
    if rejected:
        print(f"hunt: rejected plans not counted, run hunt check: {', '.join(rejected)}", file=sys.stderr)
        return 1
    return 0


def parser():
    top = argparse.ArgumentParser(prog="hunt", description="Hunt plans for MITRE ATT&CK techniques.")
    top.add_argument("--data", help="a data folder other than the package's")
    commands = top.add_subparsers(dest="command", required=True)
    one = commands.add_parser("get", help="one technique's plan")
    one.add_argument("id")
    one.add_argument("--section", help=", ".join(SECTIONS))
    one.add_argument("--platform")
    one.add_argument("--binding", help="show where each step's evidence is in an environment")
    one.add_argument("--tables", help="a private file of your real table names for the binding (also HUNT_TABLES)")
    many = commands.add_parser("list", help="the techniques that match")
    for name in ("tactic", "evidence", "platform", "status"):
        many.add_argument(f"--{name}")
    checked = commands.add_parser("check", help="check the written files")
    for command in (one, checked):
        command.add_argument("--rules-dir", help="your private rules overlay (also HUNT_RULES_DIR)")
    commands.add_parser("gaps", help="every recorded evasion gap, grouped by the data needed")
    cases = commands.add_parser("testcases", help="the public tests a test case can name")
    cases.add_argument("--list", required=True, metavar="ID", help="a technique's harvested test GUIDs and names")
    of = commands.add_parser("hash", help="the hashes a review or test record names")
    of.add_argument("id")
    of.add_argument("--binding", help="also the hash of the binding a test run went through")
    return top


def main(argv=None):
    args = parser().parse_args(argv)
    rules_dir = getattr(args, "rules_dir", None) or os.environ.get("HUNT_RULES_DIR") or None
    try:
        if args.command == "check":
            if rules_dir is not None and not os.path.isdir(rules_dir):
                raise ValueError(f"the rules folder {rules_dir!r} is not there")
            problems = checks.check(args.data or DATA, rules_dir=rules_dir)
            print("\n".join(problems) or "clean")
            return 1 if problems else 0
        # only get reads rules: a bad HUNT_RULES_DIR stops nothing else
        library = Library(args.data, rules_dir if args.command == "get" else None)
        if args.command == "get":
            return get(library, args)
        if args.command == "hash":
            return hashes(library, args)
        if args.command == "gaps":
            return gaps(library)
        if args.command == "testcases":
            return testcases(library, args)
        for number in library.list(args.tactic, args.evidence, args.platform, args.status):
            print(f"{number} {library.name_of(number)}")
        return 0
    except PlanRejected as error:
        print(f"hunt: {error}", file=sys.stderr)
        return 1
    except (UnknownTechnique, UnknownSection, UnknownPlatform, UnknownBinding, ValueError) as error:
        print(f"hunt: {error}", file=sys.stderr)
        return 2
