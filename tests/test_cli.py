import contextlib
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from attackhunt import checks, cli
from attackhunt.library import DATA, Library
from support import CASE, MODULE, PLAN, TRIAGE, case_sha, make_data, write_case

HUNTS = Path(__file__).parent.parent


class Base(unittest.TestCase):
    PLANS = {"T1059.001": PLAN, "T1136": TRIAGE}
    MODULES = {"process-creation": MODULE}
    BINDINGS = None

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = make_data(tmp.name, plans=self.PLANS, modules=self.MODULES, bindings=self.BINDINGS)

    def hunt(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(["--data", str(self.data), *args])
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue(), err.getvalue()


class GetTest(Base):
    def test_get_prints_the_status_first(self):
        code, out, _ = self.hunt("get", "T1059.001")
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertTrue(lines, "no output")
        self.assertEqual(lines[0], "status: Windows=drafted, Linux=not-covered, macOS=not-covered")
        for needle in ("T1059.001 PowerShell", "## hypothesis", "## steps", "office program", "## blind"):
            self.assertIn(needle, out)
        # MITRE's own text names vendors' log names: shown only on request
        self.assertNotIn("AN1252 [", out)

    def test_get_one_section_of_one_platform(self):
        code, out, _ = self.hunt("get", "T1059.001", "--section", "steps", "--platform", "windows")
        self.assertEqual((code, out.splitlines()[:1]), (0, ["status: drafted (windows)"]))
        self.assertIn("office program", out)
        self.assertNotIn("## ", out)
        code, out, _ = self.hunt("get", "T1059.001", "--platform", "linux")
        self.assertEqual((code, out.splitlines()[:1]), (0, ["status: not-covered (linux)"]))
        self.assertEqual(out.count("not covered: MITRE has no analytic for linux"), 1)
        self.assertNotIn("office program", out)

    def test_get_without_a_plan_and_external(self):
        code, out, _ = self.hunt("get", "T1053.005")
        self.assertEqual((code, out.splitlines()[:1]), (0, ["status: Windows=skeleton"]))
        self.assertEqual(out.count("not written: no hunt plan"), 1)
        code, out, _ = self.hunt("get", "T1595")
        self.assertEqual((code, out.splitlines()[:1]), (0, ["status: external"]))

    def test_unknown_input_exits_2(self):
        for args, needle in (
            (["get", "t1059.001"], "nearest valid ID: T1059.001"),
            (["get", "T1059.001", "--section", "hunt-nothing"], "mitigations"),
            (["get", "T1059.001", "--platform", "lunix"], "unknown platform"),
            (["list", "--tactic", "nothing"], "unknown tactic"),
            (["list", "--evidence", "nothing"], "unknown evidence"),
            (["list", "--status", "proven"], "unknown status"),
            (["frobnicate"], "invalid choice"),
        ):
            with self.subTest(args=args):
                code, out, err = self.hunt(*args)
                self.assertEqual((code, out), (2, ""))
                self.assertIn(needle, err)

    def test_a_rejected_plan_exits_1_and_prints_no_part_of_it(self):
        (self.data / "techniques" / "T1059.001.toml").write_text(
            PLAN.replace("An account ran", "x" * 400), encoding="utf-8")
        code, out, err = self.hunt("get", "T1059.001")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("rejected", err)
        self.assertEqual(self.hunt("get", "T1059.001", "--section", "summary")[0], 0)


class HashTest(Base):
    BINDINGS = {"lab": '[evidence.process-creation]\nsource = "s"\ntable = "t"\nfields = {}\n'}

    def test_hash_prints_what_a_record_names(self):
        library = Library(self.data)
        plan_sha = library.technique("T1059.001").hunt.sha256
        binding_sha = hashlib.sha256((self.data / "bindings" / "lab.toml").read_bytes()).hexdigest()
        self.assertEqual(self.hunt("hash", "T1059.001")[:2], (0, f'plan_sha256 = "{plan_sha}"\n'))
        self.assertEqual(self.hunt("hash", "T1059.001", "--binding", "lab")[:2],
                         (0, f'plan_sha256 = "{plan_sha}"\nbinding_sha256 = "{binding_sha}"\n'))

    def test_hash_prints_the_case_too(self):
        plan_sha = Library(self.data).technique("T1059.001").hunt.sha256
        write_case(self.data)
        self.assertEqual(self.hunt("hash", "T1059.001")[:2],
                         (0, f'plan_sha256 = "{plan_sha}"\ncase_sha256 = "{case_sha()}"  # Windows\n'))
        write_case(self.data, case=CASE.replace("step = 1", "step = 9"))
        code, out, err = self.hunt("hash", "T1059.001")
        self.assertEqual((code, out), (1, f'plan_sha256 = "{plan_sha}"\n'))
        self.assertIn("T1059.001.windows", err)

    def test_hash_of_what_cannot_be_recorded(self):
        for args, code, needle in (
            (["hash", "T1053.005"], 2, "no hunt plan for T1053.005"),
            (["hash", "t1059.001"], 2, "nearest valid ID"),
            (["hash", "T1059.001", "--binding", "nothing"], 2, "unknown binding"),
        ):
            with self.subTest(args=args):
                got, out, err = self.hunt(*args)
                self.assertEqual((got, out), (code, ""))
                self.assertIn(needle, err)
        (self.data / "evidence" / "process-creation.toml").unlink()
        got, out, err = self.hunt("hash", "T1059.001")
        self.assertEqual((got, out), (1, ""))
        self.assertIn("rejected", err)


A_GUID, B_GUID = "11111111-aaaa-bbbb-cccc-000000000001", "22222222-aaaa-bbbb-cccc-000000000002"


class TestcasesListTest(Base):
    def setUp(self):
        super().setUp()
        self.refs = self.data.parent / "refs"
        patch = mock.patch.object(checks, "REFS", self.refs)
        patch.start()
        self.addCleanup(patch.stop)

    def harvested(self, *tests, number="T1053.005"):
        self.refs.mkdir(exist_ok=True)
        references = [{"id": f"atomic:{number}", "source": "atomic", "tests": list(tests)}]
        (self.refs / f"{number}.json").write_text(json.dumps({"technique": number, "references": references}),
                                                  encoding="utf-8")

    def test_the_guids_and_names_and_nothing_else(self):
        self.harvested({"guid": A_GUID, "name": "First", "command": "SECRET-COMMAND", "platforms": ["windows"]},
                       {"guid": "", "name": "No guid", "command": "c"},
                       {"guid": B_GUID, "name": "Odd\x1b[2J\nname", "command": "c"})
        code, out, err = self.hunt("testcases", "--list", "T1053.005")
        self.assertEqual((code, out), (0, f"{A_GUID} First\n{B_GUID} Odd [2J name\n"), err)

    def test_none_for_a_technique(self):
        self.refs.mkdir()
        code, out, err = self.hunt("testcases", "--list", "T1053.005")
        self.assertEqual((code, out), (0, ""), err)
        self.assertIn("no atomic test", err)

    def test_what_cannot_be_listed(self):
        for number, needle in (("T1053.005", "harvest"), ("t1053.005", "nearest valid ID")):
            with self.subTest(number=number):
                code, out, err = self.hunt("testcases", "--list", number)
                self.assertEqual((code, out), (2, ""))
                self.assertIn(needle, err)


class ListAndCheckTest(Base):
    def test_list(self):
        code, out, _ = self.hunt("list", "--evidence", "process-creation", "--platform", "windows")
        self.assertEqual(code, 0)
        self.assertIn("T1059.001 PowerShell", out.splitlines())
        code, out, _ = self.hunt("list", "--status", "drafted")
        self.assertEqual([line.split()[0] for line in out.splitlines()], ["T1059.001", "T1136"])

    def test_check(self):
        self.assertEqual(self.hunt("check")[:2], (0, "clean\n"))
        (self.data / "techniques" / "T9999.toml").write_text("", encoding="utf-8")
        code, out, _ = self.hunt("check")
        self.assertEqual(code, 1)
        self.assertIn("techniques/T9999.toml: not a live technique ID", out)

    def test_the_module_runs(self):
        done = subprocess.run([sys.executable, "-B", "-m", "attackhunt", "get", "T1059.001", "--section", "detection",
                               "--platform", "linux"], cwd=HUNTS, capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout, "status: not-covered (linux)\nnot covered: MITRE has no analytic for linux\n")


LAB = """
[evidence.process-creation]
source = "wazuh-archive"
table = "wazuh_events"
platforms = ["Windows"]
fields = { "process image" = "data_json.win.eventdata.image", "command line" = "data_json.win.eventdata.commandLine" }
"""

BARE = """
[evidence.file-creation]
source = "wazuh-archive"
table = "wazuh_events"
fields = {}
"""

TWO = PLAN.replace('''[[steps]]''', '''[[evidence]]
id = "file-creation"
need = "required"
platform = "Windows"
why = "The script is saved first."

[[steps]]''', 1) + '''
[[steps]]
platform = "Windows"
look = "A script written to disk."
suspicious = "A new script in a user folder."
carry = "path"
basis = "evidence:file-creation"
'''


class BindingTest(Base):
    MODULES = {"process-creation": MODULE, "file-creation": MODULE.replace("Process creation", "File creation")}
    BINDINGS = {"lab": LAB, "bare": BARE}
    PLANS = {"T1059.001": TWO}

    def test_the_bound_source_is_shown_beside_each_steps_evidence(self):
        code, out, _ = self.hunt("get", "T1059.001", "--binding", "lab", "--section", "steps")
        self.assertEqual(code, 0)
        self.assertIn("evidence process-creation: source wazuh-archive, table wazuh_events", out)
        self.assertIn("command line = data_json.win.eventdata.commandLine", out)
        self.assertIn("no field for: parent process, user", out)
        # beside its own step: the first before the second step, the second step's evidence after it
        first, second = out[out.index("1. [Windows]"):].split("2. [Windows]")
        self.assertIn("process-creation: source", first)
        self.assertNotIn("file-creation", first)
        self.assertIn("evidence file-creation: not bound here", second)
        self.assertNotIn("process-creation", second)

    def test_missing_required_evidence_is_the_first_line(self):
        for extra in ([], ["--section", "steps"], ["--section", "benign"], ["--platform", "windows"]):
            with self.subTest(extra=extra):
                code, out, _ = self.hunt("get", "T1059.001", "--binding", "lab", *extra)
                self.assertEqual(code, 0)
                self.assertEqual(out.splitlines()[0], "missing evidence here: file-creation")
                self.assertTrue(out.splitlines()[1].startswith("status: "))
        code, out, _ = self.hunt("get", "T1059.001", "--binding", "bare")
        self.assertEqual(out.splitlines()[0], "missing evidence here: process-creation")

    def test_a_binding_for_another_platform_does_not_count(self):
        (self.data / "bindings" / "other.toml").write_text(LAB.replace('["Windows"]', '["Linux"]'), encoding="utf-8")
        code, out, _ = self.hunt("get", "T1059.001", "--binding", "other")
        self.assertEqual(out.splitlines()[:1], ["missing evidence here: file-creation, process-creation"])
        self.assertIn("evidence process-creation: not bound here", out)

    def test_nothing_missing_has_no_such_line(self):
        (self.data / "bindings" / "all.toml").write_text(
            LAB + BARE.replace("fields = {}", 'fields = { "user" = "agent_name" }'), encoding="utf-8")
        code, out, _ = self.hunt("get", "T1059.001", "--binding", "all")
        self.assertEqual((code, out.splitlines()[0][:8]), (0, "status: "))
        self.assertIn("user = agent_name", out)

    def test_an_unknown_binding_exits_2(self):
        for name in ("nothing", "../bindings/lab"):
            code, out, err = self.hunt("get", "T1059.001", "--binding", name)
            self.assertEqual((code, out), (2, ""))
            self.assertIn("valid: bare, lab", err)

    def test_binding_checks(self):
        self.assertEqual(self.hunt("check")[:2], (0, "clean\n"))
        for text, needle in (
            (LAB.replace('"command line"', '"process hash"'), "module process-creation has no attribute 'process hash'"),
            (LAB.replace("process-creation", "made-up"), "'made-up' is not a data component"),
            (LAB + 'query = "x"\n', "unknown key 'query'"),
            (LAB.replace('table = "wazuh_events"\n', ""), "missing process-creation table"),
            (LAB.replace('["Windows"]', '["Plan9"]'), "unknown platform 'Plan9'"),
        ):
            with self.subTest(needle=needle):
                (self.data / "bindings" / "lab.toml").write_text(text, encoding="utf-8")
                code, out, _ = self.hunt("check")
                self.assertEqual(code, 1)
                self.assertIn(f"bindings/lab.toml: {needle}", out)
                code, out, err = self.hunt("get", "T1059.001", "--binding", "lab")
                self.assertEqual((code, out), (1, ""))


class ShippedBindingTest(unittest.TestCase):
    def test_the_synthetic_stack_binding_is_clean_and_loads(self):
        library = Library()
        binding = library.binding("synthetic-stack")
        self.assertIn("process-creation", binding)
        self.assertEqual(checks.check(DATA), [])


if __name__ == "__main__":
    unittest.main()
