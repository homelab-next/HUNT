"""The adversarial pass: a critic's defects, a revision that answers each one, and a v2 that is no review."""

import contextlib
import io
import json
import tomllib
import unittest

from attackhunt import critique, status
from attackhunt.library import Library
from test_draft import GOOD, SIGMA_ID, Base, ref

DEFECTS = json.dumps({"defects": [
    {"category": "threshold", "where": "steps 1", "problem": "No threshold against a baseline.", "fix": "Add one."},
    {"category": "benign", "where": "benign", "problem": "Deployment agents are missing.", "fix": "Name them."}]})
RESOLVED = json.dumps([{"defect": "D1", "action": "fixed", "note": "baseline added"},
                       {"defect": "D2", "action": "rejected", "note": "already covered"}])
FIXED = GOOD.replace("an office program.", "an office program, new against this host's own last month.")


def revision(plan=FIXED, resolutions=RESOLVED):
    return f"```toml\n{plan}```\n=== RESOLUTIONS ===\n```json\n{resolutions}\n```\n"


class CritiqueTest(Base):
    def setUp(self):
        super().setUp()
        self.refs("T1059.001", [ref(SIGMA_ID)])
        self.v2 = self.tmp / "v2"
        self.assertEqual(self.run_draft(self.serve(GOOD))[0], 0)

    def run_critique(self, server, out=None, extra=("--critic-model", "critic-model-y"), number="T1059.001"):
        argv = [number, "--draft", str(self.out), "--out", str(out or self.v2), "--model", "local-model-x",
                "--base-url", f"http://127.0.0.1:{server.server_address[1]}/v1", "--data", str(self.data),
                "--cache", str(self.cache), "--timeout", "20", *extra]
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            try:
                code = critique.main(argv)
            except SystemExit as stop:
                code = stop.code
        return code, err.getvalue()

    def side(self):
        path = self.v2 / "T1059.001.json"
        self.assertTrue(path.is_file(), "no sidecar")
        return json.loads(path.read_text())

    def v2_plan(self):
        path = self.v2 / "T1059.001.toml"
        self.assertTrue(path.is_file(), "no v2 plan")
        return tomllib.loads(path.read_text())

    def test_the_critic_attacks_and_the_writer_answers_each_defect(self):
        before = (self.out / "T1059.001.toml").read_text()
        server = self.serve("<think>hm</think>" + DEFECTS, revision())
        code, err = self.run_critique(server)
        self.assertEqual((code, err), (0, ""))
        critic, writer = (body for _, _, body in server.requests)
        self.assertEqual((critic["model"], writer["model"]), ("critic-model-y", "local-model-x"))
        asked = "\n".join(m["content"] for m in critic["messages"])
        for needle in ("PowerShell started by an office program", "AN1252", SIGMA_ID, "LOGIC", "factual",
                       "unsupported", "threshold", "benign", "platform", "sibling", "filler"):
            self.assertIn(needle, asked)
        asked = writer["messages"][-1]["content"]
        for needle in ("D1", "D2", "No threshold against a baseline.", "=== RESOLUTIONS ==="):
            self.assertIn(needle, asked)
        plan = self.v2_plan()
        self.assertEqual(plan["author"], "local-model-x")
        self.assertIn("last month", plan["steps"][0]["look"])
        self.assertNotIn("resolution", (self.v2 / "T1059.001.toml").read_text().lower())
        side = self.side()
        self.assertEqual((side["ok"], side["critic_model"], side["model"]), (True, "critic-model-y", "local-model-x"))
        self.assertEqual([(d["id"], d["category"], d["action"], d["note"]) for d in side["defects"]],
                         [("D1", "threshold", "fixed", "baseline added"),
                          ("D2", "benign", "rejected", "already covered")])
        self.assertTrue((self.v2 / "credits" / "T1059.001.json").is_file())
        # v1 stays, nothing is written into the data folder, and no review record is made
        self.assertEqual((self.out / "T1059.001.toml").read_text(), before)
        self.assertEqual([*self.data.glob("techniques/*"), *self.data.glob("records/*")], [])

    def test_a_critique_is_no_review(self):
        self.run_critique(self.serve(DEFECTS, revision()))
        self.v2_plan()
        (self.data / "techniques" / "T1059.001.toml").write_text((self.v2 / "T1059.001.toml").read_text())
        (self.data / "credits").mkdir()
        (self.data / "credits" / "T1059.001.json").write_text((self.v2 / "credits" / "T1059.001.json").read_text())
        self.assertEqual(status.of(Library(self.data).technique("T1059.001"), "Windows"), "drafted")

    def test_the_revision_is_asked_again_until_checks_and_resolutions_hold(self):
        one = json.dumps([{"defect": "D1", "action": "fixed", "note": "n"}])
        no_reason = RESOLVED.replace("already covered", "")
        server = self.serve(DEFECTS, revision(resolutions=one), revision(resolutions=no_reason), revision())
        self.assertEqual(self.run_critique(server)[0], 0)
        self.assertIn("D2", server.requests[2][2]["messages"][-1]["content"])
        self.assertIn("reason", server.requests[3][2]["messages"][-1]["content"])
        self.assertEqual(self.side()["revision"]["retries"], 2)

    def test_fixed_with_nothing_changed_is_refused_and_no_plan_is_written(self):
        same = revision(plan=GOOD)
        code, _ = self.run_critique(self.serve(DEFECTS, same, same, same))
        self.assertEqual(code, 1)
        self.assertFalse((self.v2 / "T1059.001.toml").exists())
        self.assertIn("unchanged", str(self.side()["revision"]["check_failures"]))

    def test_a_critic_answer_that_is_no_defect_list_is_asked_again(self):
        server = self.serve("It looks fine to me.", '{"defects": [{"category": "x"}]}', DEFECTS, revision())
        self.assertEqual(self.run_critique(server)[0], 0)
        self.assertEqual(self.side()["critic"]["retries"], 2)

    def test_no_defect_keeps_the_draft(self):
        server = self.serve('{"defects": []}')
        self.assertEqual(self.run_critique(server)[0], 0)
        self.assertEqual(len(server.requests), 1)
        self.assertEqual(self.v2_plan(), tomllib.loads((self.out / "T1059.001.toml").read_text()))
        self.assertEqual(self.side()["defects"], [])

    def test_without_a_critic_model_the_writer_criticises(self):
        server = self.serve('{"defects": []}')
        self.run_critique(server, extra=())
        self.assertEqual(server.requests[0][2]["model"], "local-model-x")

    def test_it_writes_over_neither_the_draft_nor_a_data_folder_and_needs_a_draft(self):
        server = self.serve()
        for out in (self.out, self.data / "techniques"):
            with self.subTest(out=out):
                self.assertEqual(self.run_critique(server, out=out)[0], 2)
        (self.out / "T1059.001.toml").unlink()
        code, err = self.run_critique(server)
        self.assertEqual(code, 2)
        self.assertIn("no draft", err)
        self.assertEqual(server.requests, [])


if __name__ == "__main__":
    unittest.main()
