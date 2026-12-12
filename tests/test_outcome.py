"""hunt-outcome/1: the blank template, the check of a filled one, and whether CLEAR's reader takes it.

The values are invented; the addresses are the documentation ranges. The last test needs a copy of CLEAR, named by
HUNT_CLEAR_PATH, and is skipped without one.
"""

import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

from attackhunt import cli
from attackhunt.library import Library
from support import MODULE, PLAN, TRIAGE
from test_cli import Base
from test_mcp import HELLO, Server, call, request

HOST = "WS-0142"
TWO = PLAN.replace('[disposition]', '''[[steps]]
platform = "Windows"
look = "A connection from PowerShell."
suspicious = "An address nobody knows."
carry = "address"
basis = "writer"

[disposition]''')


def filled(blank, disposition="confirm", host=HOST):
    """The template as a hunter would leave it."""
    for old, new in (('disposition = ""', f'disposition = "{disposition}"'),
                     ('host = ""', f'host = "{host}"'),
                     ('time = ""', 'time = "2026-03-03T10:14:30Z"'),
                     ('carried = []', 'carried = ["192.0.2.42", "203.0.113.50"]')):
        assert old in blank, f"the template has no {old}"
        blank = blank.replace(old, new, 1)
    return blank


class OutcomeBase(Base):
    PLANS = {"T1059.001": TWO, "T1136": TRIAGE}

    def setUp(self):
        super().setUp()
        self.folder = self.data.parent

    def new(self):
        code, out, err = self.hunt("outcome", "new", "T1059.001", "--platform", "windows")
        self.assertEqual(code, 0, err)
        self.assertIn("schema", out)
        return out

    def check(self, text, raw=None):
        path = self.folder / "outcome.toml"
        path.write_bytes(text.encode("utf-8") if raw is None else raw)
        return self.hunt("outcome", "check", str(path))

    def refused(self, text, *needles, raw=None):
        code, out, err = self.check(text, raw)
        self.assertEqual(code, 1, out + err)
        for needle in needles:
            self.assertIn(needle, out)


class CitedLinesTest(OutcomeBase):
    def test_lines_a_reader_would_cite_cannot_say_other_than_the_values(self):
        sha = Library(self.data).technique("T1059.001").hunt.sha256
        for quotes in ('"""', "'''"):
            with self.subTest(quotes=quotes):
                self.refused(f'''schema = "hunt-outcome/1"
steps = [{{step = 1, note = {quotes}
disposition = "confirm"
technique = "T1003.001"
[carry]
host = "decoy-host real-host"
{quotes}}}]
technique = "T1059.001"
platform = "Windows"
disposition = "refute"
plan_sha256 = "{sha}"

[carry]
host = "real-host"
time = ""
''', "disposition must be on a line", "technique must be on a line", "multi-line")

    def test_a_note_is_printable_and_a_cited_line_holds_its_value(self):
        sound = filled(self.new())
        self.assertEqual(self.check(sound)[0], 0)
        self.refused(sound.replace('note = ""', 'note = "a\\nb"', 1), "note must be")
        self.refused(sound.replace('disposition = "confirm"', 'disposition = "con\\u0066irm"'),
                     "disposition must be on a line")


class TemplateTest(OutcomeBase):
    def test_what_comes_from_the_plan_is_filled_and_nothing_else(self):
        found = tomllib.loads(self.new())
        sha = Library(self.data).technique("T1059.001").hunt.sha256
        self.assertEqual(found, {
            "schema": "hunt-outcome/1", "technique": "T1059.001", "platform": "Windows", "disposition": "",
            "plan_sha256": sha, "carry": {"host": "", "time": ""},
            "steps": [{"step": 1, "evidence": ["process-creation"], "carried": [], "note": ""},
                      {"step": 2, "evidence": ["process-creation"], "carried": [], "note": ""}]})

    def test_no_words_of_the_steps_are_in_it(self):
        # CLEAR takes names and addresses out of every line of an outcome
        text = self.new()
        for needle in ("office program", "A connection", "nobody knows"):
            self.assertNotIn(needle, text)

    def test_what_has_no_steps_to_hunt_is_refused(self):
        for args, needle in ((("T1059.001", "--platform", "Linux"), "no steps"),
                             (("T1136", "--platform", "Windows"), "no steps"),
                             (("T1053.005", "--platform", "Windows"), "no hunt plan"),
                             (("T1059.001", "--platform", "Beos"), "unknown platform"),
                             (("T9999", "--platform", "Windows"), "unknown technique")):
            code, out, err = self.hunt("outcome", "new", *args)
            self.assertEqual((code, out), (2, ""), args)
            self.assertIn(needle, err)


class CheckTest(OutcomeBase):
    def test_a_filled_one_is_sound(self):
        for disposition in ("confirm", "refute", "open"):
            code, out, err = self.check(filled(self.new(), disposition))
            self.assertEqual((code, out), (0, "sound\n"), err)

    def test_a_blank_one_says_what_is_to_be_filled(self):
        self.refused(self.new(), "disposition must be one of: confirm, refute, open", "[carry] host")

    def test_unknown_keys_are_refused_at_every_level(self):
        good = filled(self.new())
        self.refused('verdict = "bad"\n' + good, "unknown key 'verdict'")
        self.refused(good.replace("[carry]\n", "[carry]\nuser = 'a'\n"), "unknown key 'user' in [carry]")
        self.refused(good.replace('note = ""', 'severity = 1', 1), "unknown key 'severity' in steps entry 1")

    def test_an_older_plan_hash_is_reported_and_not_a_failure(self):
        sha = Library(self.data).technique("T1059.001").hunt.sha256
        code, out, err = self.check(filled(self.new()).replace(sha, "1" * 64))
        self.assertEqual(code, 0, out + err)
        self.assertIn("stale: plan_sha256 is not that of the plan here", out)
        self.refused(filled(self.new()).replace(sha, "abc"), "plan_sha256 must be")

    def test_steps_must_exist(self):
        good = filled(self.new())
        self.refused(good.replace("step = 2", "step = 3"), "steps entry 2: the plan has no step 3 for Windows")
        self.refused(good.replace("step = 2", "step = 0"), "no step 0")
        self.refused(good.replace("step = 2", "step = 1"), "step 1 is listed twice")
        self.refused(good.replace("step = 2", 'step = "2"'), "step must be a whole number")
        self.refused(good.replace('["process-creation"]', '["dns"]', 1), "steps entry 1: the plan has no evidence")

    def test_what_clear_would_drop_or_not_take_is_refused(self):
        good = filled(self.new())
        self.refused(good.replace('"T1059.001"', '"t1059.001"'), "technique")
        self.refused(good.replace('"Windows"', '"windows"'), "platform")
        self.refused(good.replace("hunt-outcome/1", "hunt-outcome/2"), "schema")
        self.refused(good.replace('"2026-03-03T10:14:30Z"', "2026-03-03T10:14:30"), "time")
        self.refused(good.replace('"2026-03-03T10:14:30Z"', f'"{"1" * 41}"'), "time")
        # CLEAR cites the line of the host, and reads technique, disposition and host each on its own line
        self.refused(good.replace(f'host = "{HOST}"', 'host = "WS\\u002D0142"'), "line of its own")
        inline = good.replace("[carry]\n", "").replace(f'host = "{HOST}"\n', "").replace(
            'time = "2026-03-03T10:14:30Z"\n', "")
        self.refused(inline.replace("[[steps]]", f'[carry.x]\n[[steps]]', 1), "[carry] host")

    def test_the_input_is_bounded(self):
        self.refused("", "over 100000 bytes", raw=b"#" * 100_001)
        self.refused("", "not readable", raw=b"\xff\xfe")
        self.refused("", "not readable", raw=b"a = " + b"[" * 50_000)
        self.refused(filled(self.new()).replace('note = ""', f'note = "{"a" * 601}"', 1), "note")
        self.refused(filled(self.new()).replace(f'"{HOST}"', f'"{"a" * 601}"'), "[carry] host")
        many = json.dumps(["a"] * 101)
        self.refused(filled(self.new()).replace('["192.0.2.42", "203.0.113.50"]', many), "carried")
        code, out, err = self.check("x" * 10 + " = 1\n" + "".join(f"k{n} = 1\n" for n in range(2000)))
        self.assertEqual(code, 1)
        self.assertLessEqual(len(out.splitlines()), 21)

    def test_only_a_plain_file_is_read(self):
        os.mkfifo(self.folder / "pipe")
        (self.folder / "link").symlink_to(self.folder / "pipe")
        for name in ("pipe", "link", "absent", "."):
            code, out, err = self.hunt("outcome", "check", str(self.folder / name))
            self.assertEqual(code, 2, name)
            self.assertIn("hunt:", err)


class ToolTest(Server):
    def test_the_template_over_mcp_is_what_the_command_prints(self):
        error, text = self.tool("hunt_outcome", {"id": "T1059.001", "platform": "Windows"})
        self.assertFalse(error, text)
        status, _, body = text.partition("\n")
        self.assertEqual(status, "status: drafted (windows)")
        self.assertIn("schema", body)
        self.assertEqual(tomllib.loads(body)["technique"], "T1059.001")

    def test_what_it_cannot_serve_is_refused(self):
        for arguments in ({"id": "T1059.001"}, {"platform": "Windows"}, {"id": "../x", "platform": "Windows"},
                          {"id": "T1059.001", "platform": "Linux"}, {"id": "T1059.001", "platform": "Windows",
                                                                     "file": "/etc/passwd"}):
            error, text = self.tool("hunt_outcome", arguments)
            self.assertTrue(error, arguments)

    def test_it_is_listed_read_only(self):
        tools = self.talk(*HELLO, request("tools/list", {}, 2))[-1]["result"]["tools"]
        found = [t for t in tools if t["name"] == "hunt_outcome"]
        self.assertEqual([t["inputSchema"]["required"] for t in found], [["id", "platform"]])
        self.assertTrue(found[0]["annotations"]["readOnlyHint"])


# run in its own interpreter: CLEAR's folder is not put on this one's path
THROUGH_CLEAR = '''
import json, sys
from pathlib import Path
from attackclear import adapters, candidates, grounding, library, model, record, sources
skeletons = model.load_attack(library.DATA)
folder, files = sys.argv[1], sys.argv[2:]
results = []
for number, name in enumerate(files):
    out = f"{folder}/incident{number}"
    sources.intake([name], out, {Path(name).name: "hunt-outcome"})   # CLEAR reads one only when declared
    bundle = sources.Bundle(out)
    notes = []
    drafted = adapters.draft_record(bundle, "INC-0001", "adapter", notes=notes)
    results.append({"kind": bundle.sources["S1"]["kind"], "record": drafted, "notes": notes,
                    "problems": record.problems(drafted, skeletons, ()) + grounding.problems(drafted, bundle),
                    "found": sorted((c["kind"], c["value"]) for c in candidates.find(bundle))})
print(json.dumps(results))
'''


@unittest.skipUnless(os.environ.get("HUNT_CLEAR_PATH"),
                     "SKIPPED, NOT RUN: HUNT_CLEAR_PATH names no copy of CLEAR, so the CLEAR cross test did not run")
class ClearTest(unittest.TestCase):
    def test_clears_adapter_takes_a_filled_outcome_of_a_real_plan(self):
        library = Library()
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        files = []
        for disposition in ("confirm", "refute", "open"):
            path = Path(temporary.name) / f"{disposition}.toml"
            from attackhunt import outcome
            path.write_text(filled(outcome.template(library, "T1003.001", "Windows"), disposition), encoding="utf-8")
            self.assertEqual(outcome.check(library, path), ([], []))
            files.append(str(path))
        done = subprocess.run([sys.executable, "-c", THROUGH_CLEAR, temporary.name, *files], capture_output=True,
                              timeout=120, cwd=temporary.name,
                              env={**os.environ, "PYTHONPATH": os.path.abspath(os.environ["HUNT_CLEAR_PATH"]),
                                   "PYTHONDONTWRITEBYTECODE": "1"})
        self.assertEqual(done.returncode, 0, done.stderr.decode()[-3000:])
        for result, disposition, standing in zip(json.loads(done.stdout), ("confirm", "refute", "open"),
                                                 ("confirmed", "refuted", "suspected")):
            self.assertEqual((result["kind"], result["notes"], result["problems"]), ("hunt-outcome", [], []))
            made = result["record"]
            self.assertEqual([d["hostname"] for d in made["device"]], [HOST])
            [finding] = made["finding"]
            self.assertEqual((finding["technique"], finding["standing"], finding["time"]),
                             ("T1003.001", standing, "2026-03-03T10:14:30Z"))
            self.assertEqual([t["id"] for t in made.get("technique", [])],
                             [] if disposition == "refute" else ["T1003.001"])
            # nothing of the template's own words looks like something of the incident
            self.assertEqual(result["found"], [["ipv4", "192.0.2.42"], ["ipv4", "203.0.113.50"],
                                               ["technique", "T1003.001"]])


if __name__ == "__main__":
    unittest.main()
