"""critique --evasion: the critic also says how each step would be avoided, and the revision writes the section."""

import json
import tomllib
import unittest

import test_critique as critiques
from test_critique import DEFECTS, FIXED, RESOLVED, revision
from test_draft import GOOD, SIGMA_ID, TRIAGE, Base, ref

EVASIONS = [{"defeats": 1, "how": "The code runs inside a host process, so no new process starts.",
             "seen_by": "module-load"}]
ASKED = json.dumps({"defects": json.loads(DEFECTS)["defects"], "evasions": EVASIONS})
SECTION = '''
[[evasion]]
defeats = 1
how = "The code runs inside a host process, so no new process starts."
gap = true
needs = "Script block text"
'''
THREE = json.dumps([*json.loads(RESOLVED), {"defect": "D3", "action": "fixed", "note": "written as evasion"}])
QUESTION = "how would an adversary avoid each step?"


class EvasionTest(Base):
    # the helpers, without running that class's tests again
    run_critique = critiques.CritiqueTest.run_critique
    side = critiques.CritiqueTest.side
    v2_plan = critiques.CritiqueTest.v2_plan
    FLAG = ("--evasion",)

    def setUp(self):
        super().setUp()
        self.refs("T1059.001", [ref(SIGMA_ID)])
        self.v2 = self.tmp / "v2"
        self.assertEqual(self.run_draft(self.serve(GOOD))[0], 0)

    def test_the_critic_is_asked_and_the_revision_writes_the_section(self):
        server = self.serve(ASKED, revision(FIXED + SECTION, THREE))
        code, err = self.run_critique(server, extra=self.FLAG)
        self.assertEqual((code, err), (0, ""))
        critic, writer = (body["messages"] for _, _, body in server.requests)
        self.assertIn(QUESTION, critic[-1]["content"])
        asked = writer[-1]["content"]
        for needle in ("D3 [evasion] step 1", "[[evasion]]", "still_seen", "gap = true", "no command"):
            self.assertIn(needle, asked)
        self.assertEqual(self.v2_plan()["evasion"][0]["needs"], "Script block text")
        side = self.side()
        self.assertTrue(side["evasion"])
        self.assertEqual([(d["id"], d["category"], d["action"]) for d in side["defects"]][-1],
                         ("D3", "evasion", "fixed"))

    def test_a_revision_without_the_section_or_with_a_bad_one_is_asked_again(self):
        bad = SECTION.replace("defeats = 1", "defeats = 9")
        server = self.serve(ASKED, revision(FIXED, THREE), revision(FIXED + bad, THREE),
                            revision(FIXED + SECTION, THREE))
        self.assertEqual(self.run_critique(server, extra=self.FLAG)[0], 0)
        self.assertIn("no [[evasion]]", server.requests[2][2]["messages"][-1]["content"])
        self.assertIn("no step 9", server.requests[3][2]["messages"][-1]["content"])

    def test_every_evasion_rejected_needs_no_section(self):
        done = json.dumps([*json.loads(RESOLVED), {"defect": "D3", "action": "rejected", "note": "not possible"}])
        self.assertEqual(self.run_critique(self.serve(ASKED, revision(FIXED, done)), extra=self.FLAG)[0], 0)
        self.assertNotIn("evasion", self.v2_plan())

    def test_evasions_alone_are_enough_to_revise(self):
        only = json.dumps({"defects": [], "evasions": EVASIONS})
        one = json.dumps([{"defect": "D1", "action": "fixed", "note": "n"}])
        server = self.serve(only, revision((self.out / "T1059.001.toml").read_text() + SECTION, one))
        self.assertEqual(self.run_critique(server, extra=self.FLAG)[0], 0)
        self.assertIn("evasion", self.v2_plan())

    def test_an_answer_without_the_evasions_is_asked_again(self):
        none = '{"defects": [], "evasions": []}'
        server = self.serve('{"defects": []}', '{"defects": [], "evasions": [{"defeats": 1}]}', none)
        self.assertEqual(self.run_critique(server, extra=self.FLAG)[0], 0)
        self.assertEqual(self.side()["critic"]["retries"], 2)

    def test_without_the_flag_nothing_is_asked(self):
        server = self.serve(DEFECTS, revision())
        self.assertEqual(self.run_critique(server)[0], 0)
        for _, _, body in server.requests:
            self.assertNotIn(QUESTION, body["messages"][-1]["content"])
            self.assertNotIn("[[evasion]]", body["messages"][-1]["content"])
        self.assertIs(self.side().get("evasion"), False)

    def test_a_parent_and_an_external_technique_get_none(self):
        (self.out / "T1136.toml").write_text(TRIAGE)
        (self.out / "T1595.toml").write_text('author = "a"\nexternal = "Seen by others."\n')
        for number in ("T1136", "T1595"):
            with self.subTest(number=number):
                server = self.serve('{"defects": []}')
                code, err = self.run_critique(server, extra=self.FLAG, number=number)
                self.assertEqual(code, 0, err)
                self.assertNotIn(QUESTION, server.requests[0][2]["messages"][-1]["content"])
                self.assertFalse(json.loads((self.v2 / f"{number}.json").read_text())["evasion"])


if __name__ == "__main__":
    unittest.main()
