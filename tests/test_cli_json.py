"""`--json` on the reading commands: one library-answer/1 and nothing else, with the exit code of the text form."""
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from attackhunt import cli, describe, gaps as gap_types, status
from attackhunt.library import DATA, Library
from support import CASE, MODULE, PLAN, case_sha, make_data, write_case
from test_cli import Base

REPO = Path(__file__).resolve().parent.parent
EXAMPLE = REPO / "tests" / "fixtures" / "outcome-example.toml"
PRIVATE_VARIABLES = ("HUNT_RULES_DIR", "HUNT_TABLES")


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(args))
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue(), err.getvalue()


class Shipped(unittest.TestCase):
    """Over the package's own data, so nothing is private."""

    def setUp(self):
        clean = {k: v for k, v in os.environ.items() if k not in PRIVATE_VARIABLES}
        patched = mock.patch.dict(os.environ, clean, clear=True)
        patched.start()
        self.addCleanup(patched.stop)

    def answer(self, *args, code=0):
        got, out, err = run(*args, "--json")
        self.assertEqual(got, code, out + err)
        self.assertNotIn("Traceback", err)
        found = json.loads(out)   # one document and nothing else
        self.assertEqual((found["schema"], found["library"], found["ok"]), ("library-answer/1", "hunt", code in (0, 3)))
        return found

    def test_get_one_section_of_one_platform(self):
        args = ("get", "T1003.001", "--section", "steps", "--platform", "windows")
        code, text, _ = run(*args)
        self.assertEqual(code, 0)
        found = self.answer(*args)
        first, rest = text.split("\n", 1)
        self.assertEqual(found["data"]["text"] + "\n", rest)
        technique = Library().technique("T1003.001")
        self.assertEqual(found["trust"], {"status": {"windows": status.of(technique, "Windows")}, "scope": "platform",
                                          "line": first})
        self.assertEqual(first, "status: reviewed (windows)")
        self.assertEqual({k: v for k, v in found["data"].items() if k != "text"},
                         {"id": "T1003.001", "title": technique.name, "section": "steps", "platform": "windows",
                          "missing": []})
        self.assertEqual((found["command"], found["private"], found["cut"], found["notes"]), ("get", False, False, []))

    def test_get_the_whole_plan(self):
        found = self.answer("get", "T1003.001")
        self.assertEqual((found["data"]["section"], found["data"]["platform"]), (None, None))
        technique = Library().technique("T1003.001")
        self.assertEqual(found["trust"]["status"],
                         {p.lower(): status.of(technique, p) for p in technique.platforms})
        self.assertEqual(found["trust"]["line"] + "\n" + found["data"]["text"] + "\n", run("get", "T1003.001")[1])

    def test_missing_evidence_is_a_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = make_data(tmp, {"T1059.001": PLAN}, {"process-creation": MODULE},
                             bindings={"none": '[evidence]\n'})
            args = ("--data", str(data), "get", "T1059.001", "--binding", "none")
            self.assertIn("missing evidence here: process-creation", run(*args)[1])
            self.assertEqual(self.answer(*args)["data"]["missing"], ["process-creation"])

    def test_an_unknown_id(self):
        found = self.answer("get", "T9999", code=2)
        self.assertNotIn("data", found)
        self.assertEqual((found["command"], found["error"]["code"], found["error"]["nearest"]),
                         ("get", "unknown-id", ["T1699"]))
        self.assertIn("unknown technique 'T9999'", found["error"]["message"])
        self.assertEqual(run("get", "T9999")[0], 2)

    def test_another_spelling_is_not_matched(self):
        found = self.answer("get", "t1003.001", code=2)
        self.assertEqual((found["error"]["code"], found["error"]["nearest"]), ("unknown-id", ["T1003.001"]))
        self.assertEqual(self.answer("hash", "t1003.001", code=2)["error"]["code"], "unknown-id")

    def test_the_other_refusals(self):
        for args, word in ((("get", "T1003.001", "--section", "nosuch"), "unknown-section"),
                           (("get", "T1003.001", "--platform", "amiga"), "unknown-platform"),
                           (("get", "T1003.001", "--binding", "nothing"), "bad-input"),
                           (("list", "--tactic", "nosuch"), "bad-input"),
                           (("gaps", "--type", "nosuch"), "bad-input")):
            with self.subTest(args=args):
                found = self.answer(*args, code=2)
                self.assertEqual((found["command"], found["error"]["code"]), (args[0], word))
                self.assertEqual(run(*args)[0], 2)

    def test_the_list(self):
        found = self.answer("list", "--tactic", "persistence")
        lines = run("list", "--tactic", "persistence")[1].splitlines()
        data = found["data"]
        self.assertIsNone(found["trust"])
        self.assertEqual((data["total"], data["more"], len(data["items"])), (len(lines), 0, len(lines)))
        self.assertEqual([f"{i['id']} {i['title']}" for i in data["items"]], lines)
        words = {entry["word"] for entry in describe.build()["vocab"]["status"]}
        for item in data["items"]:
            self.assertEqual(sorted(item), ["id", "status", "title"])
            self.assertTrue(item["status"])
            self.assertLessEqual(set(item["status"].values()), words)

    def test_a_list_of_one_platform_gives_that_platform_s_status(self):
        found = self.answer("list", "--tactic", "persistence", "--platform", "Linux")
        self.assertEqual({tuple(item["status"]) for item in found["data"]["items"]}, {("linux",)})

    def test_the_gaps(self):
        library = Library()
        gaps, _ = library.gaps()
        types, _ = gap_types.load_taxonomy(library.data_dir)
        found = self.answer("gaps")
        self.assertEqual(found["data"]["items"],
                         [{"type": name, "title": types.get(name, {}).get("title", ""), "gaps": len(entries),
                           "techniques": len({e[0] for e in entries})} for name, entries in gaps.items()])
        kind = next(iter(gaps))
        data = self.answer("gaps", "--type", kind)["data"]
        self.assertEqual(data["type"], kind)
        self.assertEqual(data["items"], [{"id": n, "step": which, "how": how, "needs": needs}
                                         for n, which, needs, how in gaps[kind]])

    def test_private_when_a_private_input_is_used(self):
        self.assertIs(self.answer("get", "T1003.001")["private"], False)
        with tempfile.TemporaryDirectory() as tmp:
            copy = Path(tmp) / "data"
            shutil.copytree(DATA, copy)
            self.assertIs(self.answer("--data", str(copy), "get", "T1003.001")["private"], True)
            overlay = Path(tmp) / "overlay"
            overlay.mkdir()
            self.assertIs(self.answer("get", "T1003.001", "--rules-dir", str(overlay))["private"], True)
            for name in PRIVATE_VARIABLES:
                with mock.patch.dict(os.environ, {name: str(overlay)}):
                    self.assertIs(self.answer("list", "--tactic", "persistence")["private"], True, name)

    def test_no_private_path_in_a_failure(self):
        found = self.answer("get", "T1003.001", "--rules-dir", "/no/such/zzprivate", code=2)
        self.assertEqual((found["error"]["code"], found["private"]), ("bad-input", True))
        self.assertNotIn("zzprivate", json.dumps(found))

    def test_a_fault_says_nothing_of_the_machine(self):
        with mock.patch.object(Library, "technique", side_effect=OSError(13, "denied", "/zzprivate/file")):
            code, out, err = run("get", "T1003.001", "--json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["error"]["code"], "internal")
        self.assertNotIn("zzprivate", out)
        self.assertIn("zzprivate", err)

    def test_an_outcome_that_is_sound(self):
        found = self.answer("outcome", "check", str(EXAMPLE))
        self.assertEqual((found["command"], found["private"], found["data"]["problems"]), ("outcome check", True, []))
        record = found["data"]["record"]
        self.assertEqual((record["schema"], record["technique"], record["carry"]["host"]),
                         ("hunt-outcome/1", "T1003.001", "ws-example-01"))
        self.assertEqual(found["notes"], [])

    def test_an_outcome_that_is_stale_or_wrong(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = EXAMPLE.read_text(encoding="utf-8")
            sha = Library().technique("T1003.001").hunt.sha256
            path = Path(tmp) / "outcome.toml"
            path.write_text(text.replace(sha, "0" * 64).replace('time = ""', "time = 2026-01-02T03:04:05Z"),
                            encoding="utf-8")
            found = self.answer("outcome", "check", str(path))
            self.assertTrue(found["notes"][0].startswith("stale: "))
            self.assertEqual(found["data"]["record"]["carry"]["time"], "2026-01-02T03:04:05Z")
            path.write_text(text.replace('disposition = "open"', 'disposition = "perhaps"'), encoding="utf-8")
            found = self.answer("outcome", "check", str(path), code=1)
            self.assertEqual(found["error"]["code"], "rejected")
            self.assertTrue(any("disposition" in p for p in found["error"]["problems"]))
            found = self.answer("outcome", "check", str(Path(tmp) / "gone.toml"), code=2)
            self.assertEqual((found["error"]["code"], found["private"]), ("bad-input", True))
            self.assertNotIn(tmp, json.dumps(found))


class Written(Base):
    BINDINGS = {"lake": '[evidence.process-creation]\nsource = "lake"\ntable = "p"\nfields = { "user" = "u" }\n'}

    def answer(self, *args, code=0):
        got, out, err = self.hunt(*args, "--json")
        self.assertEqual(got, code, out + err)
        return json.loads(out)

    def test_the_hashes(self):
        write_case(self.data)
        library = Library(self.data)
        found = self.answer("hash", "T1059.001", "--binding", "lake")
        self.assertEqual(found["data"], {"plan_sha256": library.technique("T1059.001").hunt.sha256,
                                         "binding_sha256": library.binding_hash("lake"),
                                         "case_sha256": {"windows": case_sha()}})
        self.assertEqual(self.answer("hash", "T1059.001")["data"],
                         {"plan_sha256": library.technique("T1059.001").hunt.sha256,
                          "case_sha256": {"windows": case_sha()}})
        self.assertEqual(self.answer("hash", "T1053.005", code=2)["error"]["code"], "bad-input")

    def test_a_broken_case_leaves_the_answer_incomplete(self):
        write_case(self.data, CASE.replace("manual_only = false", 'manual_only = "no"'))
        found = self.answer("hash", "T1059.001", code=3)
        self.assertNotIn("case_sha256", found["data"])
        self.assertIn("rejected", found["notes"][0])

    def test_a_rejected_plan(self):
        (self.data / "techniques" / "T1059.001.toml").write_text('author = "x"\nsurprise = 1\n', encoding="utf-8")
        found = self.answer("get", "T1059.001", "--section", "steps", code=1)
        self.assertEqual(found["error"]["code"], "rejected")
        self.assertTrue(found["error"]["problems"])
        found = self.answer("get", "T1059.001", "--section", "summary")
        self.assertEqual(set(found["trust"]["status"].values()), {"rejected"})
        listed = {i["id"]: i for i in self.answer("list")["data"]["items"]}
        self.assertEqual(set(listed["T1059.001"]["status"].values()), {"rejected"})


    def test_a_rejected_plan_s_problems_are_capped(self):
        keys = "".join(f"{'k' * 400}{n} = 1\n" for n in range(30))
        (self.data / "techniques" / "T1059.001.toml").write_text(keys, encoding="utf-8")
        problems = self.answer("get", "T1059.001", "--section", "steps", code=1)["error"]["problems"]
        self.assertEqual((len(problems), max(len(p) for p in problems)), (20, 200))


class Gaps(Base):
    PLANS = {"T1059.001": PLAN, "T1053.005": 'author = "x"\nsurprise = 1\n'}

    def test_rejected_plans_leave_the_answer_incomplete(self):
        (self.data / "gaps").mkdir()
        (self.data / "gaps" / "taxonomy.toml").write_bytes((DATA / "gaps" / "taxonomy.toml").read_bytes())
        code, out, err = self.hunt("gaps", "--json")
        found = json.loads(out)
        self.assertEqual((code, found["ok"]), (3, True), err)
        self.assertIn("T1053.005", found["notes"][0])
        self.assertEqual(self.hunt("gaps")[0], 1)   # the text form is as it was


class Arguments(Shipped):
    """A command line that cannot be read is answered too, when --json was asked for."""

    def refused(self, *args):
        code, out, err = run(*args, "--json")
        self.assertEqual(code, 2, err)
        self.assertNotEqual(out, "", f"{args}: no answer on standard output")
        found = json.loads(out)
        self.assertEqual((found["schema"], found["ok"], found["error"]["code"]),
                         ("library-answer/1", False, "unknown-argument"))
        self.assertNotIn("data", found)
        return found

    def test_an_unknown_flag_or_a_missing_argument(self):
        for args, command, said in (
                (("get", "T1003.001", "--nosuch"), "get", "--nosuch"),
                (("get",), "get", "id"),
                (("get", "T1003.001", "--section"), "get", "--section"),
                (("list", "--nosuch=1"), "list", "--nosuch"),
                (("hash",), "hash", "id"),
                (("gaps", "--type"), "gaps", "--type"),
                (("describe", "--nosuch"), "describe", "--nosuch"),
                (("catalogue", "--rules-dir", "x"), "catalogue", "--rules-dir"),
                (("outcome", "check"), "outcome check", "file"),
                (("outcome", "new", "T1003.001"), "outcome new", "--platform"),
                (("check",), "check", "--json"),
                ((), "unknown", "command")):
            with self.subTest(args=args):
                found = self.refused(*args)
                self.assertEqual(found["command"], command)
                self.assertIn(said, found["error"]["message"])

    def test_no_value_of_the_caller_s_is_repeated(self):
        for args in (("get", "T1003.001", "--nosuch", "/no/such/zzprivate"), ("get", "T1003.001", "--nosuch=zzprivate"),
                     ("list", "/no/such/zzprivate"), ("zzprivate",)):
            with self.subTest(args=args):
                self.assertNotIn("zzprivate", json.dumps(self.refused(*args)))

    def test_private_when_a_private_input_was_given(self):
        self.assertIs(self.refused("get")["private"], False)
        self.assertIs(self.refused("--data", "x", "get")["private"], True)
        self.assertIs(self.refused("get", "--tables=x")["private"], True)
        self.assertIs(self.refused("outcome", "check")["private"], True)

    def test_without_json_it_is_as_it_was(self):
        code, out, err = run("get")
        self.assertEqual((code, out), (2, ""))
        self.assertIn("usage:", err)
        self.assertIn("the following arguments are required: id", err)


class Described(unittest.TestCase):
    def test_every_reading_command_is_listed_with_an_example(self):
        commands = {command["name"]: command for command in describe.build()["commands"]}
        self.assertEqual(list(commands), ["describe", "catalogue", "get", "list", "gaps", "hash", "context new",
                                          "context candidates", "context brief", "context check", "context show",
                                          "outcome check"])
        self.assertTrue(all(command["example"][-1] == "--json" for command in commands.values()))
        self.assertEqual(commands["get"].get("unknown"), ["get", "T9999", "--json"])
        self.assertEqual(describe.build()["schemas"]["library-answer/1"]["maps"],
                         ["trust.status", "data.items[].status", "data.case_sha256"])


if __name__ == "__main__":
    unittest.main()
