import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from attackhunt import cli
from support import MODULE, PLAN, TRIAGE, make_data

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
        self.assertEqual(lines[0], "status: Windows=drafted, Linux=skeleton, macOS=skeleton")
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
        self.assertEqual((code, out.splitlines()[:1]), (0, ["status: skeleton (linux)"]))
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
        self.assertEqual(done.stdout, "status: skeleton (linux)\nnot covered: MITRE has no analytic for linux\n")


if __name__ == "__main__":
    unittest.main()
