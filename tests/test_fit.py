"""HUNT fitted to a context pack: reorders, folds and annotates; never changes a plan, a hash or a status."""
import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from attackhunt import cli, context

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "tests" / "fixtures" / "context"
GOOD = FIXTURES / "good"
GOLDEN = FIXTURES / "golden"
PRIVATE = ("HUNT_RULES_DIR", "HUNT_TABLES", "FAMILY_PRIVATE_DIR")


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    clean = {k: v for k, v in os.environ.items() if k not in PRIVATE}
    with mock.patch.dict(os.environ, clean, clear=True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(args))
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue(), err.getvalue()


def answer(*args, code=0):
    got, out, err = run(*args, "--json")
    assert got == code, (got, out[:300], err[:300])
    return json.loads(out)


def pack(text, **files):
    folder = tempfile.mkdtemp(dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
    Path(folder, "context.toml").write_text('schema = "library-context/1"\n' + text, encoding="utf-8")
    for name, body in files.items():
        Path(folder, name).write_text(body, encoding="utf-8")
    return folder


LINUX_ONLY = '[[inventory]]\nid = "i-1"\nby = "person:a.rivera"\nname = "Servers"\nplatform = "Linux"\n'
ZEBRA = '[[zebra]]\nname = "x"\n'


class Unchanged(unittest.TestCase):
    """Without --context nothing a command prints changes by a byte."""

    def test_the_outputs_are_those_of_the_commit_before(self):
        held = json.loads((FIXTURES / "baseline.json").read_text(encoding="utf-8"))
        env = {k: v for k, v in os.environ.items() if k not in PRIVATE}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        for name, was in held.items():
            with self.subTest(command=name):
                done = subprocess.run([sys.executable, "-m", "attackhunt", *was["argv"]], capture_output=True, env=env,
                                      cwd=REPO)
                self.assertEqual(done.returncode, was["code"])
                self.assertEqual(hashlib.sha256(done.stdout).hexdigest(), was["stdout_sha256"])
                self.assertEqual(hashlib.sha256(done.stderr).hexdigest(), was["stderr_sha256"])

    def test_no_context_key_and_no_context_line(self):
        for args in (("get", "T1053.005"), ("list",), ("gaps",)):
            self.assertNotIn("context:", run(*args)[1])
        for args in (("get", "T1053.005"), ("list",), ("gaps",)):
            self.assertNotIn("context", answer(*args))


class WithNoPack(unittest.TestCase):
    def test_a_folder_that_is_not_there_changes_nothing_but_says_so(self):
        plain = answer("list", "--tactic", "persistence")
        said = answer("list", "--tactic", "persistence", "--context", "/no/such")
        block = said.pop("context")
        self.assertEqual((block["fit"], block["pack_sha256"]), ("generic", None))
        self.assertEqual({d["key"] for d in block["defaults"]}, {"platforms", "order"})
        self.assertTrue(any("not there" in n for n in said["notes"]))
        said["notes"], said["private"] = plain["notes"], plain["private"]
        self.assertEqual(said, plain)
        self.assertEqual(run("list", "--context", "/no/such")[0], run("list")[0])

    def test_one_document_of_no_pack_at_all(self):
        folder = tempfile.mkdtemp(dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
        try:
            Path(folder, "notes.txt").write_text("anything\n", encoding="utf-8")
            for args in (("get", "T1053.005"), ("list", "--tactic", "persistence"), ("gaps",)):
                found = answer(*args, "--context", folder)
                self.assertEqual(found["context"]["fit"], "generic")
                self.assertTrue(found["context"]["defaults"])
                self.assertTrue(found["context"]["missing"])
                self.assertTrue(found["context"]["questions"])
        finally:
            shutil.rmtree(folder)


class List(unittest.TestCase):
    def test_the_good_pack_equals_the_golden_file(self):
        found = answer("list", "--context", str(GOOD))
        self.assertEqual(json.loads((GOLDEN / "list.json").read_text(encoding="utf-8")), found)

    def test_accepted_items_choose_the_order_and_proposed_ones_wait(self):
        found = answer("list", "--context", str(GOOD))
        ids = [i["id"] for i in found["data"]["items"]]
        self.assertEqual(ids[:2], ["T1053.005", "T1003.005"])
        self.assertEqual(found["data"]["items"][0]["asked_by"], [{"part": "objectives", "item": "o-01"}])
        self.assertGreater(ids.index("T1059.001"), 2)
        self.assertNotIn("asked_by", found["data"]["items"][2])
        why = [s for s in found["context"]["suggested"] if s["item"] == "t-01"]
        self.assertEqual((why[0]["why_not"], why[0]["part"]), ("not accepted", "tests"))
        self.assertEqual({u["item"] for u in found["context"]["used"] if u["part"] == "objectives"}, {"o-01", "o-02"})
        self.assertIn("people", found["context"]["unused"])

    def test_an_inventory_folds_and_all_platforms_restores(self):
        plain = answer("list")
        folder = pack(LINUX_ONLY)
        try:
            folded = answer("list", "--context", folder)
            self.assertLess(folded["data"]["total"], plain["data"]["total"])
            for item in folded["data"]["items"]:
                platforms = {p.casefold() for p in cli.Library().platforms_of(item["id"])}
                self.assertTrue("linux" in platforms or "pre" in platforms, item["id"])
            self.assertEqual({u["part"] for u in folded["context"]["used"]}, {"inventory"})
            every = answer("list", "--context", folder, "--all-platforms")
            self.assertEqual(every["data"]["items"], plain["data"]["items"])
        finally:
            shutil.rmtree(folder)

    def test_a_pack_reorders_and_folds_but_never_hides_a_plan(self):
        plain = {i["id"] for i in answer("list")["data"]["items"]}
        folders = [pack(LINUX_ONLY), pack(ZEBRA), pack(LINUX_ONLY + ZEBRA)]
        try:
            for where in [str(GOOD), "/no/such", *folders]:
                with self.subTest(pack=Path(where).name[:6]):
                    now = answer("list", "--context", where, "--all-platforms")["data"]["items"]
                    self.assertEqual({i["id"] for i in now}, plain)
                    self.assertEqual(len(now), len(plain))
        finally:
            for folder in folders:
                shutil.rmtree(folder)

    def test_text_says_who_asked_and_names_the_context_in_one_line(self):
        code, out, _ = run("list", "--context", str(GOOD))
        lines = out.splitlines()
        self.assertRegex(lines[0], r"^context: partly-fitted \(\d+ used, \d+ suggested, \d+ defaults, 0 refused\)$")
        self.assertTrue(lines[1].startswith("T1053.005 "))
        self.assertIn("asked by objectives o-01", lines[1])


class Get(unittest.TestCase):
    def test_the_plan_its_hash_and_its_status_do_not_change(self):
        plain = answer("get", "T1053.005")
        fitted = answer("get", "T1053.005", "--context", str(GOOD))
        self.assertEqual(fitted["data"]["text"], plain["data"]["text"])
        self.assertEqual(fitted["trust"], plain["trust"])
        self.assertIs(fitted["private"], True)
        self.assertEqual([y["item"] for y in fitted["data"]["yours"]], ["pl-01"])
        self.assertEqual(fitted["data"]["yours"][0]["state"], "proposed")

    def test_an_inventory_of_one_platform_folds_the_other_sections(self):
        plain = answer("get", "T1003.005")
        folder = pack(LINUX_ONLY)
        try:
            fitted = answer("get", "T1003.005", "--context", folder)
            self.assertEqual(fitted["data"]["platform"], "linux")
            self.assertEqual([u["item"] for u in fitted["context"]["used"]], ["i-1"])
            self.assertTrue(any("windows" in n and "folded" in n for n in fitted["notes"]))
            self.assertEqual(fitted["trust"]["status"]["linux"], plain["trust"]["status"]["linux"])
            every = answer("get", "T1003.005", "--context", folder, "--all-platforms")
            self.assertEqual(every["data"]["text"], plain["data"]["text"])
            self.assertIsNone(every["data"]["platform"])
        finally:
            shutil.rmtree(folder)

    def test_a_forbidden_tool_the_plan_names_is_noted_and_a_preferred_one_waits_for_acceptance(self):
        name = next(n for n in ("PowerShell", "Sysmon", "cron") if n.lower() in answer("get", "T1053.005")["data"]["text"].lower())
        base = f'by = "person:a.rivera"\nname = "{name}"\n'
        folder = pack(f'[[tools]]\nid = "f-1"\nstance = "forbidden"\n{base}[[tools]]\nid = "p-1"\nstance = "preferred"\n{base}')
        try:
            found = answer("get", "T1053.005", "--context", folder)
            self.assertTrue(any("forbids" in n for n in found["notes"]))
            self.assertFalse(any("prefers" in n for n in found["notes"]))
            self.assertEqual([u["item"] for u in found["context"]["used"] if u["part"] == "tools"], ["f-1"])
        finally:
            shutil.rmtree(folder)

    def test_missing_evidence_the_pack_names_is_noted_beside_the_plan(self):
        text = answer("get", "T1003.005", "--platform", "linux")
        evidence = answer("get", "T1003.005", "--platform", "linux")["data"]["text"]
        technique = cli.Library().technique("T1003.005")
        wanted = technique.evidence_for("linux")[0]["id"]
        folder = pack(f'[[telemetry]]\nid = "te-9"\nby = "person:a.rivera"\nevidence = "{wanted}"\npresent = "no"\n')
        try:
            found = answer("get", "T1003.005", "--platform", "linux", "--context", folder)
            self.assertEqual(found["data"]["evidence_absent"][0]["evidence"], wanted)
            self.assertEqual(found["data"]["text"], evidence)
            self.assertEqual(found["trust"], text["trust"])
        finally:
            shutil.rmtree(folder)

    def test_text_has_the_context_line_after_the_status_line(self):
        code, out, _ = run("get", "T1053.005", "--context", str(GOOD))
        lines = out.splitlines()
        self.assertTrue(lines[0].startswith("status: "))
        self.assertTrue(lines[1].startswith("context: "))
        self.assertIn("your pack's runbook", out)


class Gaps(unittest.TestCase):
    def test_the_type_the_pack_says_is_missing_comes_first(self):
        plain = answer("gaps")["data"]["items"]
        self.assertNotEqual(plain[0]["type"], "process-memory")
        found = answer("gaps", "--context", str(GOOD))
        self.assertEqual(found["data"]["items"][0]["type"], "process-memory")
        self.assertEqual({i["type"] for i in found["data"]["items"]}, {i["type"] for i in plain})
        self.assertEqual([u["item"] for u in found["context"]["used"]], ["te-01"])
        text = run("gaps", "--context", str(GOOD))[1].splitlines()
        self.assertTrue(text[0].startswith("context: "))
        self.assertTrue(text[1].startswith("process-memory:"))


class Unknown(unittest.TestCase):
    def test_an_unknown_part_is_unused(self):
        folder = pack(ZEBRA)
        try:
            self.assertEqual(answer("list", "--context", folder)["context"]["unused"], ["zebra"])
        finally:
            shutil.rmtree(folder)

    def test_a_hostile_item_in_the_pack_is_refused_and_changes_nothing(self):
        folder = pack('[[objectives]]\nid = "o-9"\nby = "person:a.rivera"\nstatement = "x"\nattack = ["T1003.005"]\ngate = "none"\n')
        try:
            found = answer("list", "--context", folder, "--all-platforms")
            self.assertEqual(found["context"]["refused"][0]["item"], "o-9")
            self.assertEqual(found["data"]["items"], answer("list")["data"]["items"])
        finally:
            shutil.rmtree(folder)


class OneFolder(unittest.TestCase):
    """One private folder for the family: shared parts at its top, HUNT's own under hunt/."""

    def test_the_environment_variable_is_the_same_as_the_flag(self):
        with mock.patch.dict(os.environ, {"FAMILY_PRIVATE_DIR": str(GOOD)}):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                cli.main(["list", "--json"])
        self.assertEqual(json.loads(out.getvalue()), answer("list", "--context", str(GOOD)))

    def test_precedence_of_the_rules_overlay_and_the_tables(self):
        folder = pack("")
        try:
            os.makedirs(Path(folder, "hunt", "rules"))
            Path(folder, "hunt", "tables.toml").write_text("[tables]\n", encoding="utf-8")
            args = cli.parser().parse_args(["get", "T1053.005", "--context", folder])
            self.assertEqual(cli.private_defaults(args, {}), (str(Path(folder, "hunt", "rules")), str(Path(folder, "hunt", "tables.toml"))))
            given = cli.parser().parse_args(["get", "T1053.005", "--context", folder, "--rules-dir", "/x", "--tables", "/t"])
            self.assertEqual(cli.private_defaults(given, {}), ("/x", "/t"))
            env = {"HUNT_RULES_DIR": "/e", "HUNT_TABLES": "/et"}
            self.assertEqual(cli.private_defaults(args, env), ("/e", "/et"))
            self.assertEqual(cli.private_defaults(cli.parser().parse_args(["get", "T1053.005"]), {}), (None, None))
        finally:
            shutil.rmtree(folder)

    def test_nothing_outside_the_shared_top_and_hunt_is_read_and_nothing_is_written(self):
        folder = pack(LINUX_ONLY)
        try:
            os.makedirs(Path(folder, "clear"))
            Path(folder, "clear", "context.toml").write_text('[[objectives]]\nid = "c-1"\nattack = ["T1003.005"]\n', encoding="utf-8")
            before = sorted((str(p.relative_to(folder)), p.read_bytes()) for p in Path(folder).rglob("*") if p.is_file())
            found = answer("list", "--context", folder)
            self.assertEqual({u["part"] for u in found["context"]["used"]}, {"inventory"})
            after = sorted((str(p.relative_to(folder)), p.read_bytes()) for p in Path(folder).rglob("*") if p.is_file())
            self.assertEqual(before, after)
        finally:
            shutil.rmtree(folder)


if __name__ == "__main__":
    unittest.main()
