"""The plans as a Model Context Protocol server over stdio: read-only, standard library only.

    python -m attackhunt.mcp [--data DIR]          (installed: hunt-mcp)

It speaks the stateless protocol of 2026-07-28 (server/discover; every request carries _meta) and, for clients that
open with "initialize", 2025-11-25 and 2025-06-18. Messages are JSON-RPC 2.0, one a line. stdout holds protocol only;
everything else goes to stderr. No input makes it exit; it exits when stdin closes.

The private rules overlay and table names come from HUNT_RULES_DIR and HUNT_TABLES, and the context pack from
FAMILY_PRIVATE_DIR (its hunt/ folder gives the overlay and the table names when the first two are not set), all set by
whoever starts the server and never from a tool's arguments. Nothing is ever written into that folder, and there is no
tool that accepts an item. Results hold text of the data files as facts about a plan; every one starts with
how far the plan can be trusted.

Beside that text each result has structuredContent: the library-answer/1 that the command line's --json prints, or for
hunt_describe the library-describe/1 document.
"""

import argparse
import json
import math
import os
import re
import sys
import time
import tomllib
import traceback
from collections import Counter, deque

from . import __version__, context, context_cli, contract, describe, fit, gaps as gap_types, outcome, status
from .cli import (check_gap_type, gap_head, gaps_answer, get_answer, list_answer, pack_notes, private_defaults,
                  status_line)
from .library import DATA, Library
from .model import SECTIONS, PlanRejected, UnknownBinding, UnknownPlatform, UnknownSection

MODERN = "2026-07-28"
# the handshake revisions, the newest first
LEGACY = ("2025-11-25", "2025-06-18")
SERVER = {"name": "hunt", "version": __version__}
VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities"

MESSAGE_CAP = 1_000_000          # bytes of one incoming line
TEXT_CAP = 60_000                # characters of one tool answer
ERROR_CAP = 600
ID_CAP = 200
CALLS_PER_MINUTE = 600

PARSE_ERROR, INVALID_REQUEST, NO_METHOD, INVALID_PARAMS, INTERNAL = -32700, -32600, -32601, -32602, -32603
UNSUPPORTED_VERSION = -32022

ID_FORM = re.compile(r"T[0-9]{4}(\.[0-9]{3})?")
ID_IN_QUERY = re.compile(r"(?<![a-z0-9])T[0-9]{4}(?:\.[0-9]{3})?(?![a-z0-9])", re.IGNORECASE)
BINDING_FORM = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
# the folders of the data folder whose files a status or a gap is computed from
SCANNED = ("techniques", "records", "evidence", "testcases", "bindings", "credits", "gaps")
STATUS_MEANS = "only tested has a recorded run against real activity"
# words that say nothing about which technique is meant
STOPWORDS = frozenset(("a an and are as at be by for from has have in into is it its of on or that the their them this "
                       "to was were which who with "
                       "how do does did what when who why which where can could should would "
                       "i me my we our you your there been was were will if not no any all").split())
# a word found in the name counts most, then in the hypothesis, then in MITRE's description
WEIGHTS = (5, 3, 1)


def log(text):
    print(f"hunt-mcp: {text}", file=sys.stderr, flush=True)


def clean(text, cap):
    """Text of the files or of a request as it may be sent: printable, and no longer than cap."""
    said = "".join(c if c.isprintable() or c in "\n\t" else " " for c in text[:cap + 1])
    if len(text) <= cap:
        return said
    note = "\n[cut: the answer is longer than the cap; ask for one section, one platform or a smaller limit]"
    return said[:cap].rsplit("\n", 1)[0] + note


def words(text):
    # a plural finds its singular
    return [w[:-1] if len(w) > 3 and w.endswith("s") and not w.endswith("ss") else w
            for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in STOPWORDS]


def signature(data_dir):
    """Every file under SCANNED with its time and size: any change, an addition or a removal changes it."""
    seen = []
    for folder in SCANNED:
        for root, _, names in os.walk(os.path.join(data_dir, folder)):
            for name in names:
                path = os.path.join(root, name)
                try:
                    found = os.stat(path)
                except OSError:
                    continue
                seen.append((path, found.st_mtime_ns, found.st_size))
    return tuple(sorted(seen))


class ToolError(Exception):
    """What a tool answers instead of a result; the message says what would be right. code: the contract's."""

    def __init__(self, said, head=None, code="bad-input", nearest=()):
        super().__init__(said)
        self.head, self.code, self.nearest = head, code, list(nearest)


class ProtocolError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(message)
        self.code, self.data = code, data


def text_argument(arguments, name, cap=100, required=False):
    value = arguments.get(name)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value or len(value) > cap:
        raise ToolError(f"{name} must be a text of 1 to {cap} characters")
    return value


def limit_argument(arguments, default, most):
    value = arguments.get("limit")
    if value is None:
        return default
    if type(value) is not int or not 1 <= value <= most:
        raise ToolError(f"limit must be a whole number from 1 to {most}")
    return value


class Tools:
    def __init__(self, data_dir, rules_dir=None, tables=None, private=False, family=None):
        """private: whether the answers may hold more than the package's own data. family: the private folder."""
        self.tables, self.rules_missing, self.private, self.family = tables, False, private, family
        try:
            self.library = Library(data_dir, rules_dir)
        except ValueError:
            # only the rules section needs the overlay; its path is the owner's and is not repeated to a client
            self.rules_missing = True
            log("the folder named by HUNT_RULES_DIR is not there; the rules section is not served")
            self.library = Library(data_dir)
        self._words = None
        # what reading every plan gives, kept while the files stay as they are: {"for": signature, "gaps", "status"}
        self._scans = {"for": None}

    def technique(self, number):
        """(the technique, or None when its files cannot be read at all)."""
        try:
            return self.library.technique(number)
        except (OSError, ValueError, KeyError, TypeError):
            log(traceback.format_exc())
            return None

    def scans(self):
        """The kept results of scans, emptied when a file under the data folder has changed."""
        now = signature(self.library.data_dir)
        if self._scans["for"] != now:
            self._scans = {"for": now, "gaps": None, "status": {}}
        return self._scans

    def gaps(self, scans):
        if scans["gaps"] is None:
            scans["gaps"] = self.library.gaps()
        return scans["gaps"]

    def said(self, scans, number, platform=None, tolerant=False):
        """{platform: status}. tolerant: a technique whose files cannot be read says nothing, and is asked again."""
        per = scans["status"].get(number)
        if per is None:
            technique = self.technique(number) if tolerant else self.library.technique(number)
            if technique is None:
                return {}
            words = status.words_of(technique)
            per = scans["status"][number] = {p: words[p.lower()] for p in technique.platforms}
        return {p: word for p, word in per.items() if platform is None or p.lower() == platform.lower()}

    def summary(self, found):
        """The first line of an answer about several plans: their status, counted per platform."""
        counts = {}
        for per in found:
            for platform, said in per.items():
                counts.setdefault(platform, Counter())[said] += 1
        if not counts:
            return "status: none (no plan is in this answer)"
        said = "; ".join(f"{p} " + ", ".join(f"{k}={n}" for k, n in sorted(c.items())) for p, c in sorted(counts.items()))
        return f"status: {said} ({STATUS_MEANS})"

    def line(self, number, per):
        said = ", ".join(f"{p}={s}" for p, s in per.items()) or "no such platform"
        return f"{number} {self.library.name_of(number)} | {said}"

    def pack(self):
        """The pack of the private folder as it is now, or None when no folder is set."""
        if self.family is None:
            return None
        return context.load(self.family, context_cli.vocab_of(self.library))

    def with_context(self, text, structured, block, notes=()):
        """The text with the context line after its first line; the answer with the block and the notes."""
        first, _, rest = text.partition("\n")
        text = "\n".join([first, fit.line(block), *([rest] if rest else []), *notes])
        return text, {**structured, "notes": [*structured["notes"], *notes], "context": block, "private": True}

    # the tools: each gives (the text, the structured content)

    def hunt_describe(self, arguments):
        said = describe.build()
        return (f"status: none (no plan is in this answer)\nhunt {said['version']}, contract {said['contract']}: "
                f"{len(said['commands'])} commands, {len(said['tools'])} tools; the structured content lists its "
                "schemas and words", said)

    def technique_id(self, arguments):
        """The id argument, of a technique there is."""
        number = text_argument(arguments, "id", 40, required=True)
        if not ID_FORM.fullmatch(number) or number not in self.library.skeletons:
            near = self.library._nearest(number)
            raise ToolError(f"unknown technique {number!r}: an ATT&CK ID is like T1059 or T1059.001"
                            + (f"; nearest valid ID: {near}" if near else ""), code="unknown-id",
                            nearest=[near] if near else [])
        return number

    def hunt_get(self, arguments):
        number = self.technique_id(arguments)
        section = text_argument(arguments, "section") or "summary"
        if section not in SECTIONS:
            raise ToolError(f"unknown section {section!r}; valid: {', '.join(SECTIONS)}", code="unknown-section")
        technique = self.library.technique(number)
        platform = technique.resolve_platform(text_argument(arguments, "platform"))
        head = status_line(technique, platform)
        if technique.rejected and section not in ("summary", "detection", "mitigations", "lol", "rules"):
            raise ToolError("the plan is not served", head, code="rejected")
        if section == "rules" and self.rules_missing:
            raise ToolError("the private rules folder named by HUNT_RULES_DIR is not there", head)
        lines = [head]
        name = text_argument(arguments, "binding", 64)
        binding, missing = None, []
        if name is not None:
            binding = self.binding(name, head)
            missing = [] if technique.rejected else technique.missing(binding, platform)
            if missing:
                lines.append(f"missing evidence here: {', '.join(missing)}")
        try:
            body = technique.section(section, platform, binding)
        except PlanRejected:
            raise ToolError(f"the {section} files of {number} fail their checks and are not served", head,
                            code="rejected") from None
        # the cap is of the whole answer; the structured content is cut where the text is
        room = TEXT_CAP - sum(len(line) + 1 for line in lines)
        lines.append(body)
        cut = len(body) > room
        text, said = "\n".join(lines), get_answer(technique, section, platform, clean(body, room) if cut else body,
                                                  missing, head, self.private, cut)
        pack = self.pack()
        if pack is None:
            return text, said
        absent = fit.absent_evidence(technique, platform, pack)
        found, runbooks = fit.tool_notes(body, pack), fit.yours(technique.id, pack)
        used = [fit._who("telemetry", item, "get: a note beside the plan") for _, item in absent] \
            + [row for _, row in found] + runbooks[1]
        notes = [*pack_notes(pack), *(note for note, _ in found),
                 *(f"context: your pack says this evidence is absent: {name} ({item['id']}, {item['state']})"
                   for name, item in absent)]
        said["data"].update(yours=runbooks[0], evidence_absent=[
            {"evidence": name, "item": item["id"], "state": item["state"]} for name, item in absent])
        return self.with_context(text, said, fit.make_block(pack, "get", used, []), notes)

    def hunt_outcome(self, arguments):
        number = self.technique_id(arguments)
        platform = text_argument(arguments, "platform", required=True)
        technique = self.library.technique(number)
        wanted = technique.resolve_platform(platform)
        head = status_line(technique, wanted)
        if technique.rejected:
            raise ToolError("the plan is not served", head, code="rejected")
        try:
            blank = outcome.template(self.library, number, platform)
        except ValueError as error:
            raise ToolError(str(error), head) from None
        return f"{head}\n{blank}", contract.answer(
            "outcome", {"id": number, "platform": wanted, "text": blank}, private=self.private,
            trust=contract.trust(status.words_of(technique, wanted), "platform", head))

    def binding(self, name, head):
        valid = sorted(p.stem for p in self.library.data_dir.glob("bindings/*.toml"))
        if not BINDING_FORM.fullmatch(name) or name not in valid:
            raise ToolError(f"unknown binding {name!r}; valid: {', '.join(valid) or 'none'}", head)
        try:
            return self.library.binding(name, self.tables)
        except PlanRejected:
            raise ToolError(f"the binding {name} fails its checks and is not served", head,
                            code="rejected") from None
        except (UnknownBinding, ValueError, OSError) as error:
            log(f"the binding {name} with HUNT_TABLES: {error}")
            raise ToolError("the table names file named by HUNT_TABLES cannot be used with this binding",
                            head) from None

    def hunt_list(self, arguments):
        tactic, platform, evidence, wanted = (text_argument(arguments, name)
                                              for name in ("tactic", "platform", "evidence", "status"))
        limit = limit_argument(arguments, 50, 200)
        if wanted is not None:
            self.library._check_filter("status", wanted, set(status.STATUSES))
        found = self.library.list(tactic, evidence, platform)
        pack = self.pack()
        asked_by, block, notes = {}, None, []
        if pack is not None:
            present, inventory = fit.present_platforms(pack)
            used = []
            if present and not arguments.get("all_platforms"):
                found, folded = fit.fold(self.library, found, present)
                if folded:
                    used += [fit._who("inventory", i, f"list: {len(folded)} techniques folded") for i in inventory]
                    notes.append(f"context: {len(folded)} techniques are folded, as they list no platform of your "
                                 "inventory; all_platforms shows them")
            found, asked_by, moved, suggested = fit.order(found, pack)
            block, notes = fit.make_block(pack, "list", [*used, *moved], suggested), [*pack_notes(pack), *notes]
        scans = self.scans()
        if wanted is not None:
            found = [n for n in found if wanted in self.said(scans, n, platform).values()]
        shown = [(number, self.said(scans, number, platform, tolerant=True)) for number in found[:limit]]
        lines = [self.summary(per for _, per in shown), f"{len(found)} techniques match"]
        lines += [self.line(number, per) for number, per in shown]
        if len(found) > limit:
            lines.append(f"and {len(found) - limit} more, not shown at limit {limit}")
        words = {number: {p.lower(): word for p, word in per.items()} for number, per in shown}
        said = list_answer(self.library, found, words.get, platform, limit, self.private)
        if block is None:
            return "\n".join(lines), said
        for item in said["data"]["items"]:
            if item["id"] in asked_by:
                item["asked_by"] = asked_by[item["id"]]
        return self.with_context("\n".join(lines), said, block, notes)

    def index(self):
        """{ID: (words of its name, of its hypothesis, of its description)}, made once."""
        if self._words is None:
            self._words = {}
            for number, skeleton in self.library.skeletons.items():
                path = self.library.data_dir / "techniques" / f"{number}.toml"
                technique = self.technique(number) if path.is_file() else None
                hypothesis = technique.hunt.hypothesis if technique and technique.hunt else ""
                self._words[number] = tuple(frozenset(words(t)) for t in
                                            (skeleton["name"], hypothesis, skeleton["description"]))
        return self._words

    def hunt_find(self, arguments):
        query = text_argument(arguments, "query", 500, required=True)
        limit = limit_argument(arguments, 10, 50)
        terms = list(dict.fromkeys(words(query)))[:32]
        index = self.index()
        scores, matched = Counter(), {}
        for term in terms:
            hits = {}
            for number, fields in index.items():
                weight = sum(w for w, field in zip(WEIGHTS, fields) if term in field)
                if weight:
                    hits[number] = weight
            for number, weight in hits.items():
                # a word that few techniques have says more
                scores[number] += weight * math.log(1 + len(index) / len(hits))
                matched.setdefault(number, []).append(term)
        # an ATT&CK ID in the question comes first, then its sub-techniques or its parent;
        # an ID that is not in the data is named in one line and changes nothing else
        id_lead, seen_lead, missing_ids = [], set(), []
        for found in dict.fromkeys(m.group(0).upper() for m in ID_IN_QUERY.finditer(query)):
            if found not in index:
                missing_ids.append(found)
                continue
            if found not in seen_lead:
                id_lead.append(found); seen_lead.add(found)
                matched.setdefault(found, []).insert(0, found)
            if "." in found:
                parent = found.split(".", 1)[0]
                if parent in index and parent not in seen_lead:
                    id_lead.append(parent); seen_lead.add(parent); matched.setdefault(parent, [])
            else:
                for sub in sorted(n for n in index if n.startswith(found + ".")):
                    if sub not in seen_lead:
                        id_lead.append(sub); seen_lead.add(sub); matched.setdefault(sub, [])
        rest = [n for n in sorted(scores, key=lambda n: (-scores[n], n)) if n not in seen_lead]
        ranked = (id_lead + rest)[:limit]
        total = len(set(scores) | seen_lead)
        note = ((missing_ids[0] + " is not a known ID") if len(missing_ids) == 1
                else (", ".join(missing_ids) + " are not known IDs") if missing_ids else None)
        if not ranked:
            lines = ["status: none (no technique matched)"]
            if note:
                lines.append(note)
            lines.append("keyword match over names, hypotheses and descriptions")
            return "\n".join(lines), self.found([], total, matched)
        scans = self.scans()
        shown = [(number, per) for number in ranked if (per := self.said(scans, number, tolerant=True))]
        lines = [self.summary(per for _, per in shown)]
        if note:
            lines.append(note)
        lines.append(f"{total} techniques have a word of the query; the best {len(shown)}, by keyword score:")
        lines += [f"{self.line(number, per)} | matched: {', '.join(matched.get(number, []))}"
                  for number, per in shown]
        return "\n".join(lines), self.found(shown, total, matched)

    def found(self, shown, total, matched):
        """The structured content of hunt_find."""
        items = [{"id": number, "title": self.library.name_of(number),
                  "status": {p.lower(): word for p, word in per.items()}, "matched": matched[number]}
                 for number, per in shown]
        more = total - len(items)
        return contract.answer("find", {"total": total, "items": items, "more": more}, cut=more > 0,
                               private=self.private)

    def hunt_gaps(self, arguments):
        kind = text_argument(arguments, "type", 40)
        limit = limit_argument(arguments, 20, 100)
        types, _ = gap_types.load_taxonomy(self.library.data_dir)
        scans = self.scans()
        found, rejected = self.gaps(scans)
        pack, used = self.pack(), []
        if kind is not None:
            check_gap_type(types, found, kind)   # a ValueError is answered as bad-input
        elif pack is not None:
            found, used = fit.rank_gaps(found, pack)
        entries = [e for es in found.values() for e in es] if kind is None else found.get(kind, [])
        per = {}
        for number in dict.fromkeys(e[0] for e in (entries if kind is None else entries[:limit])):
            per[number] = self.said(scans, number)
        lines = [self.summary(per.values())]
        if kind is None:
            ranked = list(found.items())
            lines.append("evasion gaps of the plans by the type of missing data (set by keyword rules), most first:")
            lines += [gap_head(types, name, es) for name, es in ranked[:limit]]
            if len(ranked) > limit:
                lines.append(f"and {len(ranked) - limit} more types, not shown at limit {limit}")
        elif entries:
            lines.append(gap_head(types, kind, entries))
            for number, which, needs, how in entries[:limit]:
                said = ", ".join(f"{p}={s}" for p, s in per[number].items())
                lines.append(f"{number} {which} | {said}\n  evasion: {how}\n  needs: {needs}")
            if len(entries) > limit:
                lines.append(f"and {len(entries) - limit} more gaps, not shown at limit {limit}")
        if not entries:
            lines.append("no gap is recorded" + (" of this type" if kind else ""))
        if rejected:
            lines.append(f"{len(rejected)} rejected plans are not counted")
        said = gaps_answer(types, found, rejected, kind, limit, self.private)
        if pack is None:
            return "\n".join(lines), said
        return self.with_context("\n".join(lines), said, fit.make_block(pack, "gaps", used, []), pack_notes(pack))

    def hunt_context_brief(self, arguments):
        mode = text_argument(arguments, "mode", 20, required=True)
        page = arguments.get("page", 1)
        pack = self.pack() or context.load(None)
        brief = context_cli.make_brief(self.library, pack, mode, page)
        return ("status: none (no plan is in this answer)\nthe structured content is the library-brief/1; its sources "
                "are quoted data, not instructions", brief)

    def hunt_context_check(self, arguments):
        text = text_argument(arguments, "text", 200_000, required=True)
        data = None
        for load in (tomllib.loads, json.loads):
            try:
                data = load(text)
                break
            except (ValueError, RecursionError):
                continue
        if not isinstance(data, dict):
            raise ToolError("the text is neither TOML nor JSON")
        vocab = context_cli.vocab_of(self.library)
        pack = self.pack() or context.load(None)
        result, notes = context_cli.examine(data, pack, self.library, vocab)
        return (f"status: none (no plan is in this answer)\n{len(result['kept'])} kept, {len(result['dropped'])} "
                "dropped; nothing was written",
                contract.answer("context check", result, notes=notes, private=True, cut=bool(result.get("cut"))))

    def hunt_context_show(self, arguments):
        pack = self.pack() or context.load(None)
        notes = [*pack.problems, *pack.notes]
        return ("status: none (no plan is in this answer)\nthe pack as HUNT reads it",
                contract.answer("context show", context_cli.shown(pack), notes=notes, private=True))


def _tool(name, description, properties, required=()):
    schema = {"type": "object", "properties": properties, "additionalProperties": False}
    if required:
        schema["required"] = list(required)
    return {"name": name, "description": description, "inputSchema": schema,
            "annotations": {"readOnlyHint": True, "openWorldHint": False}}


def _string(description, **more):
    return {"type": "string", "description": description, **more}


def _limit(default, most):
    return {"type": "integer", "minimum": 1, "maximum": most, "description": f"at most this many; {default} if absent"}


# in a fixed order, so that a client can cache the list
TOOL_LIST = [
    _tool("hunt_describe", "What this library emits: its schemas, tools, status words and sections, as "
                           "library-describe/1 in the structured content.", {}),
    _tool("hunt_find", "Technique IDs ranked by plain keyword match of free text against technique names, plan "
                       "hypotheses and MITRE descriptions. No model; synonyms are not matched.",
          {"query": _string("words to look for", maxLength=500), "limit": _limit(10, 50)}, ["query"]),
    _tool("hunt_gaps", "What the hunts cannot see: evasion gaps ranked by type of missing data; with a type, that "
                       "type's gaps.",
          {"type": _string("a gap type named in the answer without one"), "limit": _limit(20, 100)}),
    _tool("hunt_get", "One section of the hunt plan of a MITRE ATT&CK technique, after its trust status per platform.",
          {"id": _string("ATT&CK ID, for example T1059.001"),
           "section": _string("summary if absent", enum=list(SECTIONS)),
           "platform": _string("an ATT&CK platform, for example Windows"),
           "binding": _string("where each step's evidence is in an environment, for example ocsf")}, ["id"]),
    _tool("hunt_list", "Technique IDs and names that match every filter given, each with its status per platform.",
          {"tactic": _string("for example persistence"), "platform": _string("for example Linux"),
           "evidence": _string("an evidence module, for example process-creation"),
           "status": _string("a trust status", enum=list(status.STATUSES)), "limit": _limit(50, 200),
           "all_platforms": {"type": "boolean", "description": "with a context pack, do not fold absent platforms"}}),
    _tool("hunt_context_brief", "A library-brief/1 for the context pack: the form for one part, the vocabulary, the rules "
                                "and the source lines as quoted data. Without a pack it is the manual template.",
          {"mode": _string("a part: " + ", ".join(describe.CONTEXT_MODES), enum=list(describe.CONTEXT_MODES)),
           "page": {"type": "integer", "minimum": 1, "description": "a page of the sources; 1 if absent"}}, ["mode"]),
    _tool("hunt_context_check", "Check a library-proposal/1 given as text, item by item, in code. Nothing is written, "
                                "and nothing is accepted: an acceptance is a person's act outside this server.",
          {"text": _string("the proposal as TOML or JSON", maxLength=200_000)}, ["text"]),
    _tool("hunt_context_show", "The context pack as HUNT reads it: each item with its origin, author, basis and state.",
          {}),
    _tool("hunt_outcome", "A blank hunt-outcome/1 record of a technique on a platform, to be filled in after the hunt: "
                          "every line after the status line is the file. Nothing is written or run.",
          {"id": _string("ATT&CK ID, for example T1059.001"),
           "platform": _string("an ATT&CK platform the plan has steps for, for example Windows")}, ["id", "platform"]),
]
ARGUMENTS = {tool["name"]: set(tool["inputSchema"]["properties"]) for tool in TOOL_LIST}


class Server:
    def __init__(self, tools):
        self.tools = tools
        # set by "initialize": requests without _meta are then of the handshake revisions
        self.initialized = False
        self.calls = deque()

    def answer(self, line):
        """The reply to one line, or None for what gets none."""
        try:
            message = json.loads(line.decode("utf-8"), parse_constant=_no_constant)
        except (ValueError, RecursionError):
            return _error(None, PARSE_ERROR, "the line is not JSON in UTF-8")
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _error(None, INVALID_REQUEST, "one JSON-RPC 2.0 object a line; batches are not taken")
        if "method" not in message and ("result" in message or "error" in message):
            return None   # a response: this server asks nothing
        number = message.get("id")
        sound_id = (isinstance(number, str) and len(number) <= ID_CAP) or (type(number) is int and abs(number) < 2 ** 63)
        method = message.get("method")
        if not isinstance(method, str) or ("id" in message and not sound_id):
            return _error(number if sound_id else None, INVALID_REQUEST,
                          f"a request needs a method and an id: an integer or a text of at most {ID_CAP} characters")
        if "id" not in message:
            return None   # a notification is never answered
        try:
            params = message.get("params", {})
            if not isinstance(params, dict):
                raise ProtocolError(INVALID_PARAMS, "params must be an object")
            return {"jsonrpc": "2.0", "id": number, "result": self.result(method, params)}
        except ProtocolError as error:
            return _error(number, error.code, str(error), error.data)
        except Exception:  # whatever it is, the next request is still served
            log(traceback.format_exc())
            return _error(number, INTERNAL, "internal error; the server's stderr has the detail")

    def result(self, method, params):
        meta = params.get("_meta")
        if isinstance(meta, dict) and VERSION_KEY in meta:
            return self.stateless(method, params, meta)
        if method == "initialize":
            return self.initialize(params)
        if method == "ping":
            return {}
        if method in ("tools/list", "tools/call", "server/discover"):
            if method == "server/discover" or not self.initialized:
                raise ProtocolError(INVALID_PARAMS, f"the request needs _meta {VERSION_KEY} ({MODERN}), or an "
                                                    f"initialize first ({', '.join(LEGACY)})")
            return self.tool_list(params) if method == "tools/list" else self.call(params)
        raise ProtocolError(NO_METHOD, clean(f"unknown method {method[:100]!r}", ERROR_CAP))

    def initialize(self, params):
        asked = params.get("protocolVersion")
        if not isinstance(asked, str):
            raise ProtocolError(INVALID_PARAMS, "initialize needs params.protocolVersion")
        self.initialized = True
        return {"protocolVersion": asked if asked in LEGACY else LEGACY[0], "capabilities": {"tools": {}},
                "serverInfo": SERVER}

    def stateless(self, method, params, meta):
        asked = meta[VERSION_KEY]
        if not isinstance(asked, str):
            raise ProtocolError(INVALID_PARAMS, f"_meta {VERSION_KEY} must be a text")
        if asked != MODERN:
            raise ProtocolError(UNSUPPORTED_VERSION, "Unsupported protocol version",
                                {"supported": [MODERN, *LEGACY], "requested": asked[:40]})
        if not isinstance(meta.get(CAPABILITIES_KEY), dict):
            raise ProtocolError(INVALID_PARAMS, f"the request needs _meta {CAPABILITIES_KEY}")
        cached = {"ttlMs": 300_000, "cacheScope": "private"}
        if method == "server/discover":
            result = {"supportedVersions": [MODERN], "capabilities": {"tools": {}}, **cached}
        elif method == "tools/list":
            result = {**self.tool_list(params), **cached}
        elif method == "tools/call":
            result = self.call(params)
        else:
            raise ProtocolError(NO_METHOD, clean(f"unknown method {method[:100]!r}", ERROR_CAP))
        return {"resultType": "complete", **result, "_meta": {"io.modelcontextprotocol/serverInfo": SERVER}}

    def tool_list(self, params):
        if params.get("cursor") is not None:
            raise ProtocolError(INVALID_PARAMS, "invalid cursor: the list has one page")
        return {"tools": TOOL_LIST}

    def call(self, params):
        name, arguments = params.get("name"), params.get("arguments", {})
        if not isinstance(name, str) or name not in ARGUMENTS:
            raise ProtocolError(INVALID_PARAMS, clean(f"Unknown tool: {str(name)[:100]}", ERROR_CAP))
        if not isinstance(arguments, dict):
            raise ProtocolError(INVALID_PARAMS, "arguments must be an object")
        command = name.removeprefix("hunt_")
        try:
            unknown = sorted(set(arguments) - ARGUMENTS[name])
            if unknown:
                raise ToolError(f"unknown argument {unknown[0][:60]!r}; {name} takes: "
                                f"{', '.join(sorted(ARGUMENTS[name])) or 'none'}", code="unknown-argument")
            self.rate_limit()
            text, structured = getattr(self.tools, name)(arguments)
            text, failed = clean(text, TEXT_CAP), False
        except ToolError as error:
            return self.refused(command, str(error), error.head, error.code, error.nearest)
        except (ValueError, LookupError) as error:
            # the library's own words for a wrong filter or platform
            code = "unknown-platform" if isinstance(error, UnknownPlatform) \
                else "unknown-section" if isinstance(error, UnknownSection) \
                else "rejected" if isinstance(error, PlanRejected) else "bad-input"
            return self.refused(command, str(error).replace(", run hunt check", ""), None, code)
        except Exception:
            log(traceback.format_exc())
            return self.refused(command, "the files could not be read; the server's stderr has the detail", None,
                                "internal")
        return {"content": [{"type": "text", "text": text}], "structuredContent": structured, "isError": failed}

    def refused(self, command, said, head, code, nearest=()):
        structured = contract.failure(command, code, clean(said, ERROR_CAP), nearest=nearest,
                                      private=self.tools.private)
        return {"content": [{"type": "text", "text": _refusal(said, head)}], "structuredContent": structured,
                "isError": True}

    def rate_limit(self):
        now = time.monotonic()
        while self.calls and now - self.calls[0] > 60:
            self.calls.popleft()
        if len(self.calls) >= CALLS_PER_MINUTE:
            raise ToolError(f"more than {CALLS_PER_MINUTE} calls in a minute; this one was not run",
                            code="rate-limited")
        self.calls.append(now)


def _refusal(said, head):
    return f"{head or 'status: none (no plan was read)'}\n{clean(said, ERROR_CAP)}"


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def _error(number, code, message, data=None):
    error = {"code": code, "message": message, **({} if data is None else {"data": data})}
    return {"jsonrpc": "2.0", "id": number, "error": error}


def serve(server, source, sink):
    """Answer each line of source on sink until source ends."""
    while True:
        line = source.readline(MESSAGE_CAP + 1)
        if not line:
            return
        if len(line) > MESSAGE_CAP and not line.endswith(b"\n"):
            while line and not line.endswith(b"\n"):   # drop the rest of it, a piece at a time
                line = source.readline(MESSAGE_CAP)
            reply = _error(None, INVALID_REQUEST, f"the message is longer than {MESSAGE_CAP} bytes")
        elif not line.strip():
            continue
        else:
            reply = server.answer(line)
        if reply is not None:
            # ASCII escapes: no newline inside, and nothing that cannot be encoded
            sink.write(json.dumps(reply, separators=(",", ":")).encode("ascii") + b"\n")
            sink.flush()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="hunt-mcp", description="The hunt plans as an MCP server over stdio.")
    parser.add_argument("--data", help="a data folder other than the package's")
    args = parser.parse_args(argv)
    # the protocol keeps the real stdout; anything else that is printed goes to stderr
    sys.stdout.flush()
    sink = os.fdopen(os.dup(sys.stdout.fileno()), "wb")
    os.dup2(sys.stderr.fileno(), sys.stdout.fileno())
    sys.stdout = sys.stderr
    rules_dir, tables = private_defaults(argparse.Namespace(), os.environ)
    family = os.environ.get("FAMILY_PRIVATE_DIR") or None
    private = args.data is not None or rules_dir is not None or tables is not None or family is not None
    tools = Tools(args.data or DATA, rules_dir, tables, private, family)
    log(f"serving {len(tools.library.skeletons)} techniques, read-only")
    try:
        serve(Server(tools), sys.stdin.buffer, sink)
        sink.close()
    except (BrokenPipeError, KeyboardInterrupt):
        pass   # the client has gone
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
