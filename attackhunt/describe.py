"""What HUNT emits, as library-describe/1: its schemas, commands, tools and words.

It reads no data folder, so it is public and the same wherever it is asked.
"""

from . import __version__, context, contract
from .model import DISPOSITIONS, HUNT_SECTIONS, SECTIONS

# weakest first: (word, tier, what it means); the words are status.py's
STATUS = (
    ("not-covered", "none", "the technique lists the platform, and no analytic of MITRE's names it"),
    ("skeleton", "none", "MITRE's structure only: no hunt is written for the platform"),
    ("external", "none", "happens outside your own telemetry: reconnaissance or resource development"),
    ("rejected", "none", "a written plan fails its checks, and its hunt is not served"),
    ("drafted", "draft", "written; no review of this version by someone other than its author has passed"),
    ("reviewed", "checked", "someone other than its author passed this version; no recorded run has proven it"),
    ("tested", "proven", "a recorded run of the platform's test case found it and did not flag the look-alike"),
)
TITLES = {"summary": "Summary", "detection": "MITRE detection", "mitigations": "MITRE mitigations",
          "hypothesis": "Hypothesis", "evidence": "Evidence", "steps": "Steps", "benign": "Benign explanations",
          "disposition": "Disposition", "next": "Next hunts", "blind": "Blind spots", "evasion": "Evasion",
          "lol": "Living off the land", "rules": "Detection rules", "sources": "Sources"}

SCHEMAS = {
    "library-catalogue/1": {"private": False, "maps": ["items[].status"],
                            "hash": {"field": "content_sha256", "without": ["content_sha256", "taken"]}},
    contract.DESCRIBE: {"private": False, "hash": None},
    # "private" here is of the schema; each answer says its own
    contract.ANSWER: {"private": False, "hash": None,
                      "maps": ["trust.status", "data.items[].status", "data.case_sha256"]},
    "hunt-outcome/1": {"private": True, "form": "toml", "hash": None},
    context.CONTEXT: {"private": True, "form": "toml", "hash": None},
    context.BRIEF: {"private": True, "hash": {"field": "brief_sha256", "without": ["brief_sha256"]}},
    context.PROPOSAL: {"private": True, "form": "toml", "hash": None},
}

# What each part of a context pack changes in HUNT's output, and what is said when it is absent. Nothing is required.
# applies: the lowest state an item must be in for HUNT to act on it.
CONTEXT_PARTS = (
    {"part": "inventory", "reads": ["platform", "name", "kind"],
     "with": "list and get fold the platforms the inventory does not name; --all-platforms shows them again",
     "without": "every platform is shown", "default": "every platform shown", "applies": "proposed",
     "strengthens_only": False},
    {"part": "telemetry", "reads": ["evidence", "present"],
     "with": "gaps ranks first the types of data the pack says are missing; get notes evidence the pack says is absent",
     "without": "gaps are ranked by how many techniques they touch", "default": "ranked by technique count",
     "applies": "proposed", "strengthens_only": True},
    {"part": "objectives", "reads": ["statement", "priority", "attack"],
     "with": "list puts the techniques the objectives name first, each row saying who asked",
     "without": "ATT&CK order", "default": "ATT&CK order", "applies": "accepted", "strengthens_only": False},
    {"part": "tests", "reads": ["subject", "title"],
     "with": "list puts the techniques the test list names first, each row saying who asked",
     "without": "ATT&CK order", "default": "ATT&CK order", "applies": "accepted", "strengthens_only": False},
    {"part": "incidents", "reads": ["techniques", "title"],
     "with": "list puts the techniques of past incidents first, each row saying who asked",
     "without": "ATT&CK order", "default": "ATT&CK order", "applies": "accepted", "strengthens_only": False},
    {"part": "threats", "reads": ["technique", "why"],
     "with": "list puts the techniques the threat items name first, each row saying who asked",
     "without": "ATT&CK order", "default": "ATT&CK order", "applies": "accepted", "strengthens_only": False},
    {"part": "tools", "reads": ["name", "stance", "for"],
     "with": "get notes where a plan names a tool the pack forbids, and where it names a preferred one",
     "without": "no tool is noted", "default": "harvest order",
     "applies": "proposed for forbidden; accepted for preferred", "strengthens_only": False},
    {"part": "plan", "reads": ["title", "about", "maps_to", "steps"],
     "with": "get shows the organisation's own runbook for the technique beside the plan, as yours; the plan and "
             "its hashes do not change",
     "without": "HUNT's plan alone", "default": "none", "applies": "proposed", "strengthens_only": True},
)
CONTEXT_MODES = tuple(row["part"] for row in CONTEXT_PARTS)

COMMANDS = (
    {"name": "describe", "emits": contract.DESCRIBE, "arguments": [], "example": ["describe", "--json"]},
    {"name": "catalogue", "emits": "library-catalogue/1", "arguments": ["date"], "example": ["catalogue", "--json"]},
    {"name": "get", "emits": contract.ANSWER, "arguments": ["id", "section", "platform", "binding"],
     "example": ["get", "T1003.001", "--section", "summary", "--json"], "unknown": ["get", "T9999", "--json"]},
    {"name": "list", "emits": contract.ANSWER, "arguments": ["tactic", "platform", "evidence", "status"],
     "example": ["list", "--tactic", "persistence", "--json"]},
    {"name": "gaps", "emits": contract.ANSWER, "arguments": ["type"], "example": ["gaps", "--json"]},
    {"name": "hash", "emits": contract.ANSWER, "arguments": ["id", "binding"],
     "example": ["hash", "T1003.001", "--json"], "unknown": ["hash", "T9999", "--json"]},
    {"name": "context new", "emits": contract.ANSWER, "arguments": ["mode"], "example": ["context", "new", "--json"]},
    {"name": "context candidates", "emits": contract.ANSWER, "arguments": ["dir"],
     "example": ["context", "candidates", "tests/fixtures/context/good", "--json"]},
    {"name": "context brief", "emits": context.BRIEF, "arguments": ["dir", "mode", "page"],
     "example": ["context", "brief", "tests/fixtures/context/good", "--mode", "inventory", "--json"]},
    {"name": "context check", "emits": contract.ANSWER, "arguments": ["dir", "file"],
     "example": ["context", "check", "tests/fixtures/context/good", "tests/fixtures/context/good-proposal.toml",
                 "--json"]},
    {"name": "context show", "emits": contract.ANSWER, "arguments": ["dir"],
     "example": ["context", "show", "tests/fixtures/context/good", "--json"]},
    # the example is an invented record in the repository, from whose folder the examples are run
    {"name": "outcome check", "emits": contract.ANSWER, "arguments": ["file"],
     "example": ["outcome", "check", "tests/fixtures/outcome-example.toml", "--json"]},
)

# the MCP server's tools, each with the command it answers as
TOOLS = ("describe", "find", "gaps", "get", "list", "outcome", "context_brief", "context_check", "context_show")


def build():
    return {
        "schema": contract.DESCRIBE, "contract": contract.CONTRACT, "library": contract.TOKEN,
        "version": __version__, "title": "Hunt plans for MITRE ATT&CK techniques",
        "schemas": {name: dict(rule) for name, rule in SCHEMAS.items()},
        "commands": [dict(command) for command in COMMANDS],
        "tools": [{"name": f"{contract.TOKEN}_{command}", "command": command.replace("_", " ")} for command in TOOLS],
        "vocab": {
            "status": [{"word": word, "tier": tier, "means": means} for word, tier, means in STATUS],
            "status_scope": "platform",
            "sections": [{"name": name, "title": TITLES[name], "per_platform": name in HUNT_SECTIONS}
                         for name in SECTIONS],
            "kinds": ["plan"],
            # every step of a hunt only reads
            "action_effect": ["read-only"],
            "gates": [],
            "dispositions": list(DISPOSITIONS),
        },
        "context": {"schema": context.CONTEXT, "parts": [dict(row) for row in CONTEXT_PARTS],
                    "fit": list(context.FITS),
                    "interpreter": {"brief": ["context", "brief"], "check": ["context", "check"],
                                    "modes": list(CONTEXT_MODES)}},
        "private_inputs": ["--data", "--rules-dir", "--tables", "--context", "HUNT_RULES_DIR", "HUNT_TABLES",
                           "FAMILY_PRIVATE_DIR"],
        "exit": {"0": "done", "1": "refused or a failed check", "2": "input it does not know",
                 "3": "served, incomplete"},
        "limits": {"text": 60_000, "list": 200},
    }
