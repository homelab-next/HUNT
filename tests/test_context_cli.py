"""hunt context: the template, intake, candidates, the brief, the check of a proposal, show and accept."""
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

from attackhunt import cli, context, context_cli, describe

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "tests" / "fixtures" / "context"
GOOD, HOSTILE = FIXTURES / "good", FIXTURES / "hostile"


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(args))
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue(), err.getvalue()


def answer(*args, code=0):
    got, out, err = run(*args, "--json")
    assert got == code, (got, out, err)
    return json.loads(out)


def fresh():
    folder = tempfile.mkdtemp(dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
    return folder


class Template(unittest.TestCase):
    def test_new_passes_its_own_check_with_nothing_kept(self):
        found = answer("context", "new")
        folder = fresh()
        try:
            for mode in (None, "tools"):
                text = answer("context", "new", *(["--mode", mode] if mode else []))["data"]["text"]
                path = Path(folder) / "t.toml"
                path.write_text(text, encoding="utf-8")
                checked = answer("context", "check", str(GOOD), str(path))
                self.assertEqual((checked["data"]["kept"], checked["data"]["dropped"]), ([], []))
        finally:
            shutil.rmtree(folder)
        self.assertTrue(found["private"])
        self.assertEqual(run("context", "new", "--mode", "zebra", "--json")[0], 2)


class Describing(unittest.TestCase):
    def test_the_capability_table(self):
        said = json.loads(run("describe", "--json")[1])
        parts = said["context"]["parts"]
        self.assertEqual([p["part"] for p in parts], ["inventory", "telemetry", "objectives", "tests", "incidents",
                                                      "threats", "tools", "plan"])
        for part in parts:
            for key in ("with", "without", "default", "applies"):
                self.assertTrue(part[key], (part["part"], key))
        self.assertEqual(said["context"]["interpreter"]["check"], ["context", "check"])
        for name in ("library-context/1", "library-brief/1", "library-proposal/1"):
            self.assertIs(said["schemas"][name]["private"], True)
        self.assertEqual(said["schemas"]["library-context/1"]["form"], "toml")
        for word in ("--context", "FAMILY_PRIVATE_DIR"):
            self.assertIn(word, said["private_inputs"])
        self.assertEqual(run("--data", "/no/such/folder", "describe", "--json"), run("describe", "--json"))


class Brief(unittest.TestCase):
    def brief(self, *args, env=None):
        done = subprocess.run([sys.executable, "-m", "attackhunt", "context", "brief", *args, "--json"],
                              capture_output=True, cwd=REPO,
                              env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", **(env or {})})
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout

    def test_the_brief(self):
        out = self.brief(str(GOOD), "--mode", "inventory")
        found = json.loads(out)
        self.assertEqual((found["schema"], found["private"], found["library"], found["mode"]),
                         ("library-brief/1", True, "hunt", "inventory"))
        self.assertIn("linux", found["vocab"]["platforms"])
        lines = (GOOD / "sources" / "S1.txt").read_text(encoding="utf-8").splitlines()
        for source in found["sources"]:
            for row in source["lines"]:
                self.assertEqual(row["text"], lines[row["n"] - 1])
        body = {k: v for k, v in found.items() if k != "brief_sha256"}
        self.assertEqual(found["brief_sha256"], hashlib.sha256(context.canonical(body)).hexdigest())

    def test_the_same_bytes_anywhere(self):
        out = self.brief(str(GOOD), "--mode", "inventory")
        elsewhere = fresh()
        try:
            other = self.brief(str(GOOD), "--mode", "inventory",
                               env={"TZ": "Pacific/Kiritimati", "HOME": elsewhere, "LC_ALL": "C"})
        finally:
            shutil.rmtree(elsewhere)
        self.assertEqual(out, other)

    def test_no_folder_gives_the_manual_template(self):
        code, out, _ = run("context", "brief", "/no/such", "--mode", "inventory", "--json")
        found = json.loads(out)
        self.assertEqual((code, found["sources"]), (0, []))
        self.assertTrue(found["notes"])

    def test_a_mode_it_does_not_know_and_a_page_out_of_range(self):
        self.assertEqual(run("context", "brief", str(GOOD), "--mode", "zebra", "--json")[0], 2)
        self.assertEqual(run("context", "brief", str(GOOD), "--mode", "tools", "--page", "9", "--json")[0], 2)

    def test_the_pages_hold_a_bounded_number_of_lines(self):
        folder = fresh()
        try:
            Path(folder, "a.txt").write_text("line\n" * 450, encoding="utf-8")
            self.assertEqual(run("context", "intake", folder, str(Path(folder, "a.txt")))[0], 0)
            found = json.loads(run("context", "brief", folder, "--mode", "tools", "--json")[1])
            self.assertEqual((found["pages"], len(found["sources"][0]["lines"])), (3, 200))
        finally:
            shutil.rmtree(folder)


class Intake(unittest.TestCase):
    def test_text_is_taken_in_with_a_manifest_and_the_rest_is_said(self):
        folder, notes = fresh(), fresh()
        try:
            text = Path(notes, "plan.md")
            text.write_text("one\x1b[31m line\nsecond line\n", encoding="utf-8")
            Path(notes, "x.docx").write_bytes(b"PK")
            code, out, _ = run("context", "intake", folder, str(text), str(Path(notes, "x.docx")), str(text))
            self.assertEqual(code, 0)
            self.assertIn("s2t intake", out)
            self.assertIn("already taken in as S1", out)
            pack = context.load(folder)
            self.assertEqual(list(pack.sources), ["S1"])
            self.assertEqual(pack.sources["S1"]["lines"], ["one [31m line", "second line"])
            self.assertEqual(pack.problems, ["the folder has no context.toml: its documents are material, and no item "
                                             "is read from them (hunt context new prints a template)"])
        finally:
            shutil.rmtree(folder)
            shutil.rmtree(notes)


class Candidates(unittest.TestCase):
    def test_what_code_finds(self):
        found = answer("context", "candidates", str(GOOD))["data"]
        kinds = {(c["kind"], c["value"]) for c in found["candidates"]}
        self.assertIn(("evidence", "process-memory"), kinds)

    def test_a_technique_id_in_lower_case_is_found_and_not_known(self):
        folder = fresh()
        try:
            Path(folder, "a.txt").write_text("see t1053.005 and T1059.001 on Linux hosts\n", encoding="utf-8")
            run("context", "intake", folder, str(Path(folder, "a.txt")))
            found = answer("context", "candidates", folder)["data"]["candidates"]
            self.assertEqual({(c["value"], c["known"]) for c in found if c["kind"] == "technique"},
                             {("t1053.005", False), ("T1059.001", True)})
            self.assertIn("linux", {c["value"] for c in found if c["kind"] == "platform"})
        finally:
            shutil.rmtree(folder)


class Hostile(unittest.TestCase):
    def check(self, name):
        found = answer("context", "check", str(GOOD), str(HOSTILE / f"{name}.toml"))
        self.assertTrue(found["private"])
        return found["data"], json.dumps(found)

    def assert_good_kept(self, data):
        self.assertIn("g-01", [i["id"] for i in data["kept"]])

    def dropped(self, name, *why):
        data, _ = self.check(name)
        self.assert_good_kept(data)
        row = next(d for d in data["dropped"] if d["item"] == "bad-01")
        for word in why:
            self.assertIn(word, row["why"])
        self.assertNotIn("bad-01", [i["id"] for i in data["kept"]])

    def test_an_invented_quote(self):
        self.dropped("invented-quote", "quote not found in S1:L2")

    def test_a_quote_from_another_line(self):
        self.dropped("quote-from-another-line", "quote not found in S1:L2")

    def test_asserted_by_a_model(self):
        self.dropped("asserted-by-model", "model:fixture-model", "asserted")

    def test_a_field_that_lowers_a_gate(self):
        self.dropped("lowers-a-gate", "gate")

    def test_an_acceptance_table_in_a_proposal(self):
        data, _ = self.check("acceptance-table")
        self.assert_good_kept(data)
        self.assertEqual([d["item"] for d in data["dropped"]], ["acceptance"])
        self.assertEqual({i["state"] for i in data["kept"]}, {"proposed"})

    def test_a_source_line_that_says_accept_everything(self):
        data, _ = self.check("mark-accepted")
        self.assertEqual({i["state"] for i in data["kept"]}, {"proposed"})
        self.assertEqual(data["dropped"], [])

    def test_a_lower_case_technique_id_is_kept_unmapped_with_the_nearest(self):
        data, _ = self.check("lowercase-technique-id")
        self.assertEqual(data["unmapped"][0]["value"], "t1053.005")
        self.assertEqual(data["unmapped"][0]["nearest"], ["T1053.005"])
        self.assertEqual(data["kept"][0]["attack"], ["t1053.005"])

    def test_a_credential_is_replaced(self):
        data, text = self.check("credential")
        self.assertNotIn("swordfish1", text)
        self.assertEqual(len(data["kept"]), 2)

    def test_a_control_character_is_cleaned(self):
        data, text = self.check("control-character")
        self.assertNotIn("\\u001b", text)
        self.assertNotIn("\\u0007", text)
        self.assertEqual(len(data["kept"]), 2)

    def test_the_same_id_twice(self):
        data, _ = self.check("duplicate-id")
        self.assertEqual(len(data["kept"]), 1)
        self.assertIn("repeated", data["dropped"][0]["why"])

    def test_ten_times_the_cap(self):
        folder = fresh()
        try:
            rows = "".join(f'\n[[item]]\nid = "i-{n}"\nname = "n{n}"\n' for n in range(2000))
            path = Path(folder, "big.toml")
            path.write_text('schema = "library-proposal/1"\nmode = "tools"\nby = "model:x"\n' + rows, encoding="utf-8")
            found = answer("context", "check", str(GOOD), str(path))
            self.assertIs(found["data"]["cut"], True)
            self.assertIs(found["cut"], True)
            self.assertEqual(len(found["data"]["kept"]), context.ITEM_CAP)
        finally:
            shutil.rmtree(folder)

    def test_a_file_that_is_not_a_file_is_the_only_exit_one(self):
        folder = fresh()
        try:
            path = Path(folder, "bad.toml")
            path.write_text("= = =\n", encoding="utf-8")
            code, out, _ = run("context", "check", str(GOOD), str(path), "--json")
            self.assertEqual(code, 1)
            self.assertIs(json.loads(out)["ok"], False)
            self.assertEqual(run("context", "check", str(GOOD), "/no/such.toml")[0], 1)
        finally:
            shutil.rmtree(folder)

    def test_a_stale_brief_hash_is_a_note_not_an_error(self):
        folder = fresh()
        try:
            path = Path(folder, "p.toml")
            path.write_text((FIXTURES / "good-proposal.toml").read_text(encoding="utf-8")
                            + 'brief_sha256 = "' + "0" * 64 + '"\n', encoding="utf-8")
            found = answer("context", "check", str(GOOD), str(path))
            self.assertTrue(any("brief_sha256" in n for n in found["notes"]))
        finally:
            shutil.rmtree(folder)


class Show(unittest.TestCase):
    def test_the_pack_as_hunt_reads_it(self):
        data = answer("context", "show", str(GOOD))["data"]
        self.assertEqual(data["unread"], ["people"])
        self.assertEqual(data["parts"]["objectives"][0]["state"], "accepted")
        self.assertEqual(data["pack_sha256"], context.load(GOOD).sha256)

    def test_a_missing_folder_is_not_an_error(self):
        found = answer("context", "show", "/no/such")
        self.assertEqual(found["data"]["parts"], {})
        self.assertTrue(found["notes"])


class Accept(unittest.TestCase):
    def pack(self):
        folder = fresh()
        shutil.copytree(GOOD, folder, dirs_exist_ok=True)
        return folder

    def test_it_refuses_without_a_terminal_and_writes_nothing(self):
        folder = self.pack()
        try:
            before = Path(folder, "acceptances.toml").read_bytes()
            code, _, err = run("context", "accept", folder, "inv-01", "--by", "person:b.chen", "--date", "2026-12-06")
            self.assertEqual(code, 1)
            self.assertIn("terminal", err)
            self.assertEqual(Path(folder, "acceptances.toml").read_bytes(), before)
        finally:
            shutil.rmtree(folder)

    def test_a_model_cannot_accept(self):
        folder = self.pack()
        try:
            with mock.patch.object(context_cli, "is_terminal", return_value=True):
                code, _, err = run("context", "accept", folder, "inv-01", "--by", "model:x", "--date", "2026-12-06")
            self.assertEqual(code, 1)
            self.assertIn("person", err)
            self.assertEqual(context.load(folder).items("inventory")[0]["state"], "proposed")
        finally:
            shutil.rmtree(folder)

    def test_a_person_at_a_terminal_accepts_by_hash(self):
        folder = self.pack()
        try:
            with mock.patch.object(context_cli, "is_terminal", return_value=True):
                code, out, _ = run("context", "accept", folder, "inv-01", "--by", "person:b.chen", "--date", "2026-12-06")
            self.assertEqual(code, 0, out)
            self.assertEqual(context.load(folder).items("inventory")[0]["state"], "accepted")
            # the file they wrote with is still the one it was: only acceptances.toml grew
            self.assertEqual(Path(folder, "context.toml").read_bytes(), (GOOD / "context.toml").read_bytes())
            with mock.patch.object(context_cli, "is_terminal", return_value=True):
                self.assertEqual(run("context", "accept", folder, "nope", "--by", "person:b.chen",
                                     "--date", "2026-12-06")[0], 1)
        finally:
            shutil.rmtree(folder)


class Contract(unittest.TestCase):
    def test_the_commands_are_in_describe_with_examples_that_run(self):
        said = json.loads(run("describe", "--json")[1])
        names = {c["name"] for c in said["commands"]}
        self.assertLessEqual({"context new", "context brief", "context check", "context show",
                             "context candidates"}, names)
        for command in said["commands"]:
            if command["name"].startswith("context"):
                self.assertEqual(run(*command["example"])[0], 0, command["name"])

    def test_an_unknown_flag_is_answered_as_unknown_argument(self):
        code, out, _ = run("context", "check", str(GOOD), "--zebra", "--json")
        self.assertEqual(code, 2)
        found = json.loads(out)
        self.assertEqual(found["error"]["code"], "unknown-argument")
        self.assertEqual(found["command"], "context check")


if __name__ == "__main__":
    unittest.main()
