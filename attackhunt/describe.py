"""What HUNT emits, as library-describe/1: its schemas, commands, tools and words.

It reads no data folder, so it is public and the same wherever it is asked.
"""

from . import __version__, contract
from .model import DISPOSITIONS, HUNT_SECTIONS, SECTIONS

# weakest first: (word, tier, what it means); the words are status.py's, and "rejected"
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
}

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
    # the example is an invented record in the repository, from whose folder the examples are run
    {"name": "outcome check", "emits": contract.ANSWER, "arguments": ["file"],
     "example": ["outcome", "check", "tests/fixtures/outcome-example.toml", "--json"]},
)

# the MCP server's tools, each with the command it answers as
TOOLS = ("describe", "find", "gaps", "get", "list", "outcome")


def build():
    return {
        "schema": contract.DESCRIBE, "contract": contract.CONTRACT, "library": contract.TOKEN,
        "version": __version__, "title": "Hunt plans for MITRE ATT&CK techniques",
        "schemas": {name: dict(rule) for name, rule in SCHEMAS.items()},
        "commands": [dict(command) for command in COMMANDS],
        "tools": [{"name": f"{contract.TOKEN}_{command}", "command": command} for command in TOOLS],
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
        "private_inputs": ["--data", "--rules-dir", "--tables", "HUNT_RULES_DIR", "HUNT_TABLES"],
        "exit": {"0": "done", "1": "refused or a failed check", "2": "input it does not know",
                 "3": "served, incomplete"},
        "limits": {"text": 60_000, "list": 200},
    }
