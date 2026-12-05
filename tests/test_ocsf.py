"""The OCSF binding: every evidence module has a class and verified attribute paths, or is said to have no home."""
import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from attackhunt import checks, cli, ocsf
from attackhunt.library import DATA, Library
from support import MODULE, PLAN, make_data

EXTRACT = '''{"version": "9.9.0", "classes": {"process_activity": {"uid": 1007,
 "paths": ["actor.user.name", "process.cmd_line", "time"]}}}
'''
BINDING = '''ocsf_version = "9.9.0"

[evidence.process-creation]
source = "ocsf"
class = "process_activity"
class_uid = 1007
table = "<process_activity>"
fields = { "command line" = "process.cmd_line", "user" = "actor.user.name" }

[no_home]
"file-creation" = "Nothing in OCSF holds it."
'''
TWO = PLAN.replace("[[steps]]", """[[evidence]]
id = "file-creation"
need = "required"
platform = "Windows"
why = "The script is saved first."

[[steps]]""", 1)


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        modules = {"process-creation": MODULE, "file-creation": MODULE.replace("Process creation", "File creation")}
        self.data = make_data(tmp.name, plans={"T1059.001": TWO}, modules=modules, bindings={"ocsf": BINDING})
        (self.data / "ocsf.json").write_text(EXTRACT, encoding="utf-8")
        patch = mock.patch.dict(os.environ)
        patch.start()
        self.addCleanup(patch.stop)
        os.environ.pop("HUNT_TABLES", None)
        os.environ.pop("HUNT_RULES_DIR", None)

    def hunt(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(["--data", str(self.data), *args])
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue(), err.getvalue()


class GetTest(Base):
    def test_class_paths_and_what_is_missing(self):
        code, out, err = self.hunt("get", "T1059.001", "--binding", "ocsf")
        self.assertEqual(code, 0, err)
        self.assertEqual(out.splitlines()[0], "missing evidence here: file-creation")
        for needle in ("class process_activity (1007)", "table <process_activity>", "command line = process.cmd_line",
                       "no field for: process image, parent process"):
            self.assertIn(needle, out)

    def test_no_home_is_said_beside_the_step(self):
        (self.data / "techniques" / "T1059.001.toml").write_text(
            TWO.replace('basis = "analytic:AN1252"', 'basis = "evidence:file-creation"'), encoding="utf-8")
        _, out, _ = self.hunt("get", "T1059.001", "--binding", "ocsf", "--section", "steps")
        self.assertIn("evidence file-creation: no OCSF home: Nothing in OCSF holds it.", out)

    def test_table_names_are_overridden_by_a_private_file(self):
        mine = self.tmp / "tables.toml"
        mine.write_text('[tables]\nprocess_activity = "my_index.processes"\n', encoding="utf-8")
        code, out, err = self.hunt("get", "T1059.001", "--binding", "ocsf", "--tables", str(mine))
        self.assertEqual(code, 0, err)
        self.assertIn("table my_index.processes", out)
        os.environ["HUNT_TABLES"] = str(mine)
        self.assertEqual(self.hunt("get", "T1059.001", "--binding", "ocsf")[1], out)
        del os.environ["HUNT_TABLES"]
        mine.write_text('[tables]\n"*" = "everything"\n', encoding="utf-8")
        self.assertIn("table everything", self.hunt("get", "T1059.001", "--binding", "ocsf", "--tables", str(mine))[1])

    def test_a_bad_override_file_is_refused(self):
        mine = self.tmp / "tables.toml"
        for text, needle in (('[tables]\nproces_activity = "x"\n', "proces_activity"), ("tables = 3\n", "[tables]"),
                             ("[tables]\nprocess_activity = 3\n", "text"), ("[tables\n", "TOML")):
            with self.subTest(text=text):
                mine.write_text(text, encoding="utf-8")
                code, out, err = self.hunt("get", "T1059.001", "--binding", "ocsf", "--tables", str(mine))
                self.assertEqual((code, out), (2, ""))
                self.assertIn(needle, err)


class CheckTest(Base):
    def test_clean(self):
        self.assertEqual(self.hunt("check")[:2], (0, "clean\n"))

    def test_what_is_refused(self):
        for text, needle in (
            (BINDING.replace('"process.cmd_line"', '"process.command"'), "'process.command' is not a verified"),
            (BINDING.replace("1007", "1001"), "class_uid of process_activity is 1007"),
            (BINDING.replace('class = "process_activity"', 'class = "made_up"'), "'made_up' is not a verified"),
            (BINDING.replace('"9.9.0"', '"1.0.0"'), "ocsf_version"),
            (BINDING.replace('"file-creation" = "Nothing', '"process-creation" = "Nothing'), "both"),
            (BINDING.replace('"file-creation" = "Nothing in OCSF holds it."\n', ""),
             "file-creation is neither mapped nor listed in no_home"),
            (BINDING.replace('"Nothing in OCSF holds it."', "3"), "no_home"),
        ):
            with self.subTest(needle=needle):
                (self.data / "bindings" / "ocsf.toml").write_text(text, encoding="utf-8")
                code, out, _ = self.hunt("check")
                self.assertEqual(code, 1)
                self.assertIn(needle, out)


class VerifyTest(unittest.TestCase):
    """The extract is made from the published schema: a path is walked object by object, never guessed."""

    CLASSES = {"process_activity": {"uid": 1007, "attributes": {
        "time": {"type": "timestamp_t"}, "process": {"type": "object_t", "object_type": "process"}}}}
    OBJECTS = {"process": {"attributes": {"cmd_line": {"type": "string_t"},
                                          "parent_process": {"type": "object_t", "object_type": "process"}}}}

    def test_paths_are_walked(self):
        for path in ("time", "process.cmd_line", "process.parent_process.cmd_line"):
            self.assertTrue(ocsf.resolves(path, "process_activity", self.CLASSES, self.OBJECTS), path)
        for path in ("process.command", "cmd_line", "time.zone", "", "process."):
            self.assertFalse(ocsf.resolves(path, "process_activity", self.CLASSES, self.OBJECTS), path)


class ShippedTest(unittest.TestCase):
    def test_every_module_is_mapped_or_has_no_home(self):
        library = Library()
        path = DATA / "bindings" / "ocsf.toml"
        self.assertTrue(path.is_file(), "no OCSF binding is shipped")
        data, broken = checks.load(path)
        self.assertIsNone(broken)
        mapped, homeless = set(data["evidence"]), set(data.get("no_home", {}))
        self.assertEqual(mapped & homeless, set())
        self.assertEqual(mapped | homeless, set(library.modules))
        for component, entry in data["evidence"].items():
            self.assertEqual(entry["table"], f"<{entry['class']}>", component)
            self.assertTrue(entry["fields"], component)
        self.assertEqual(checks.check(DATA), [])


if __name__ == "__main__":
    unittest.main()
