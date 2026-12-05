import tempfile
import unittest

from attackhunt.library import Library
from attackhunt.model import UnknownPlatform, UnknownSection, UnknownTechnique
from support import MODULE, PLAN, TRIAGE, make_data

HUNT_SECTIONS = ["hypothesis", "evidence", "steps", "benign", "disposition", "next", "blind"]


class ShippedDataTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lib = Library()

    def test_other_spellings_are_refused_with_the_nearest_id(self):
        for asked in ("t1059.001", " T1059.001", "T1059.001 ", "T1059.1", "t1059.1"):
            with self.subTest(asked=asked):
                with self.assertRaises(UnknownTechnique) as caught:
                    self.lib.technique(asked)
                self.assertIn("nearest valid ID: T1059.001", str(caught.exception))

    def test_a_platform_without_an_analytic_is_not_covered(self):
        t = self.lib.technique("T1059.001")
        self.assertEqual(t.section("detection", platform="linux"), "not covered: MITRE has no analytic for linux")
        self.assertIn("AN1252", t.section("detection", platform="windows"))
        self.assertIn("AN1252", t.section("detection"))

    def test_attributes(self):
        t = self.lib.technique("T1059.001")
        self.assertEqual((t.id, t.name, t.tactics), ("T1059.001", "PowerShell", ["execution"]))
        self.assertIn("Linux", t.platforms)
        self.assertTrue(t.mitigations)
        self.assertIn("PowerShell", t.section("summary"))
        self.assertIn(t.mitigations[0]["id"], t.section("mitigations"))

    def test_list_filters_are_sorted(self):
        by_evidence = self.lib.list(evidence="process-creation")
        self.assertIn("T1059.001", by_evidence)
        self.assertEqual(by_evidence, sorted(by_evidence))
        self.assertEqual(len(self.lib.list()), 706)
        self.assertIn("T1059.001", self.lib.list(tactic="execution", platform="windows"))
        self.assertNotIn("T1110.003", self.lib.list(tactic="execution"))
        # the evidence and the platform are of the same analytic
        self.assertNotIn("T1059.001", self.lib.list(evidence="process-creation", platform="linux"))

    def test_an_unknown_filter_value_is_refused(self):
        for filters in ({"tactic": "executing"}, {"evidence": "process"}, {"platform": "lunix"}):
            with self.subTest(filters=filters), self.assertRaises(ValueError):
                self.lib.list(**filters)

    def test_an_unknown_section_names_the_valid_ones(self):
        with self.assertRaises(UnknownSection) as caught:
            self.lib.technique("T1059.001").section("hunt-nothing")
        for name in ["summary", "detection", "mitigations", *HUNT_SECTIONS]:
            self.assertIn(name, str(caught.exception))

    def test_an_unknown_platform_is_refused(self):
        with self.assertRaises(UnknownPlatform):
            self.lib.technique("T1059.001").section("detection", platform="lunix")
        self.assertEqual(self.lib.technique("T1053.005").section("detection", platform="linux"),
                         "not covered: T1053.005 does not list linux")


class WrittenPlanTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.lib = Library(make_data(tmp.name, plans={"T1059.001": PLAN, "T1136": TRIAGE},
                                     modules={"process-creation": MODULE}))

    def test_sections_of_a_written_plan(self):
        t = self.lib.technique("T1059.001")
        self.assertIsNotNone(t.hunt)
        self.assertEqual(t.hunt.steps[0]["basis"], "analytic:AN1252")
        self.assertIn("fetch and run code", t.section("hypothesis"))
        self.assertIn("office program", t.section("steps", platform="Windows"))
        self.assertIn("Process creation", t.section("evidence"))
        self.assertIn("command line", t.section("evidence"))
        self.assertIn("confirm:", t.section("disposition"))
        self.assertIn("T1053.005", t.section("next"))

    def test_linux_never_gets_the_windows_content(self):
        t = self.lib.technique("T1059.001")
        for name in ["detection", *HUNT_SECTIONS]:
            with self.subTest(name=name):
                self.assertEqual(t.section(name, platform="linux"), "not covered: MITRE has no analytic for linux")

    def test_a_triage_plan_shows_the_triage_as_its_steps(self):
        t = self.lib.technique("T1136")
        self.assertIn("T1136.001", t.section("steps"))
        self.assertIn("one host only", t.section("steps", platform="linux"))

    def test_no_plan_says_so(self):
        self.assertEqual(self.lib.technique("T1053.005").section("steps"), "not written: no hunt plan for T1053.005")


if __name__ == "__main__":
    unittest.main()
