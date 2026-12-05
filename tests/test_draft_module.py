"""Drafting the evidence modules that are missing, outside the data folder."""

import contextlib
import io
import json
import tomllib
import unittest

from attackhunt import checks, draft_module
from support import MODULE
from test_draft import Base, ref

GOOD = '''title = "Command execution"
what = "A record of a command run in a shell or interpreter."
attributes = ["command line", "user", "host", "time"]
retention = "Ninety days."
blind_spots = "Commands typed into a program that keeps no history."
benign_noise = "Scheduled administration scripts."
'''


class ModuleTest(Base):
    def run_module(self, server, which=("command-execution",), out=None, extra=()):
        argv = [*which, "--base-url", f"http://127.0.0.1:{server.server_address[1]}/v1", "--model", "local-model-x",
                "--out", str(out or self.out), "--data", str(self.data), "--cache", str(self.cache), "--timeout", "20",
                *extra]
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            try:
                code = draft_module.main(argv)
            except SystemExit as stop:
                code = stop.code
        return code, err.getvalue()

    def module(self, component="command-execution"):
        path = self.out / f"{component}.toml"
        self.assertTrue(path.is_file(), "no module written")
        return tomllib.loads(path.read_text())

    def test_a_module_is_drafted_from_the_component_its_analytics_and_the_references(self):
        server = self.serve("```toml\n" + GOOD + "```")
        code, err = self.run_module(server)
        self.assertEqual(code, 0, err)
        self.assertEqual(self.module()["title"], "Command execution")
        self.assertEqual(checks.module_problems(self.module()), [])
        prompt = server.requests[0][2]["messages"][-1]["content"]
        for needle in ("command-execution", "Command Execution", "AN1252", "T1059.001", "LOGIC", "attributes",
                       "benign_noise", "600"):
            self.assertIn(needle, prompt)
        side = json.loads((self.out / "command-execution.json").read_text())
        self.assertEqual((side["ok"], side["model"], side["component"]), (True, "local-model-x", "command-execution"))
        self.assertTrue(side["references_shown"])
        self.assertEqual(sorted(p.stem for p in (self.data / "evidence").iterdir()), ["process-creation"])

    def test_a_refused_module_is_asked_again(self):
        server = self.serve(GOOD.replace('retention = "Ninety days."\n', ""), GOOD)
        self.assertEqual(self.run_module(server)[0], 0)
        self.assertIn("missing retention", server.requests[1][2]["messages"][-1]["content"])

    def test_the_attributes_a_shipped_binding_names_must_be_there(self):
        (self.data / "bindings" / "lab.toml").write_text(
            '[evidence.command-execution]\nsource = "s"\ntable = "t"\nfields = { "exit status" = "x" }\n')
        server = self.serve(GOOD, GOOD.replace('"time"]', '"time", "exit status"]'))
        self.assertEqual(self.run_module(server)[0], 0)
        self.assertIn("exit status", server.requests[0][2]["messages"][-1]["content"])
        self.assertIn("exit status", server.requests[1][2]["messages"][-1]["content"])

    def test_a_module_that_is_there_is_never_written(self):
        server = self.serve()
        code, err = self.run_module(server, which=("process-creation",))
        self.assertEqual(code, 2)
        self.assertIn("never overwritten", err)
        for which, out in ((("made-up",), None), (("command-execution",), self.data / "evidence"),
                           ((), None), (("command-execution", "--all-missing"), None)):
            with self.subTest(which=which, out=out):
                self.assertEqual(self.run_module(server, which=which, out=out)[0], 2)
        self.assertEqual(server.requests, [])
        self.assertEqual((self.data / "evidence" / "process-creation.toml").read_text(), MODULE)

    def test_all_missing_drafts_the_others_once(self):
        server = self.serve(lambda body: GOOD)
        code, err = self.run_module(server, which=("--all-missing",), extra=("--workers", "3"))
        self.assertEqual(code, 0, err)
        written = sorted(p.stem for p in self.out.glob("*.toml"))
        self.assertIn("command-execution", written)
        self.assertNotIn("process-creation", written)
        self.assertEqual(len(server.requests), len(written))
        again = self.serve(lambda body: GOOD)
        self.run_module(again, which=("--all-missing",))
        self.assertEqual(again.requests, [])
        summary = json.loads((self.out / "summary.json").read_text())
        self.assertEqual(summary["counts"]["skipped"], len(written))

    def test_it_stops_after_repeated_server_errors(self):
        server = self.serve(lambda body: (500, {}))
        code, _ = self.run_module(server, which=("--all-missing",), extra=("--workers", "1"))
        self.assertEqual((code, len(server.requests)), (3, 3))


if __name__ == "__main__":
    unittest.main()
