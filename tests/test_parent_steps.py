"""A parent's triage plan may carry steps only for a platform it lists, has an analytic for and no sub-technique lists."""
import json
import re
import tempfile
import unittest

from attackhunt import checks, status
from attackhunt.library import DATA, Library
from support import MODULE, make_data

# T1020 lists Linux, macOS, Windows and Network Devices; its one sub-technique lists Network Devices and IaaS
PARENT = '''author = "writer-model"
hypothesis = "Data was sent out by itself, on a schedule or a trigger."
benign = "Backups send data by themselves."
blind = "What leaves by hand is not this."
next = []

[[evidence]]
id = "process-creation"
need = "required"
platform = "Windows"

[[triage]]
if = "The traffic is mirrored by a network device."
then = "T1020.001"

[disposition]
confirm = "Nobody set up the transfer."
refute = "A known job does it."
open = "The maker cannot be named."
'''


def step(platform="Windows", basis="writer", look="A program that sends files on a timer."):
    return (f'\n[[steps]]\nplatform = "{platform}"\nlook = "{look}"\nsuspicious = "A new one."\n'
            f'carry = "host"\nbasis = "{basis}"\n')


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = make_data(tmp.name, modules={"process-creation": MODULE}, ids=["T1020", "T1020.001"])

    def write(self, text):
        (self.data / "techniques" / "T1020.toml").write_text(text, encoding="utf-8")
        return checks.check(self.data)

    def technique(self, text=PARENT + step()):
        self.assertEqual(self.write(text), [])
        return Library(self.data).technique("T1020")


class CheckTest(Base):
    def test_steps_for_its_own_platforms(self):
        self.assertEqual(self.write(PARENT), [])
        self.assertEqual(self.write(PARENT + step() + step("linux", "analytic:AN1114")), [])

    def test_a_platform_a_sub_technique_lists_is_refused(self):
        found = self.write(PARENT + step("Network Devices"))
        self.assertTrue(any("a parent technique has triage, not steps, for 'Network Devices'" in p for p in found), found)

    def test_a_platform_without_an_analytic_is_refused(self):
        path = self.data / "attack" / "T1020.json"
        skeleton = json.loads(path.read_text(encoding="utf-8"))
        skeleton["detection"]["analytics"] = [a for a in skeleton["detection"]["analytics"]
                                              if a["platforms"] != ["macOS"]]
        path.write_text(json.dumps(skeleton), encoding="utf-8")
        found = self.write(PARENT + step("macOS"))
        self.assertTrue(any("for 'macOS'" in p for p in found), found)

    def test_a_platform_it_does_not_list_is_refused(self):
        found = self.write(PARENT + step("IaaS"))
        self.assertTrue(any("does not list platform 'IaaS'" in p for p in found), found)

    def test_triage_is_still_needed_and_steps_need_evidence(self):
        without = re.sub(r"\[\[triage\]\][^\[]*", "", PARENT)
        self.assertIn("techniques/T1020.toml: missing triage", self.write(without + step()))
        bare = re.sub(r"\[\[evidence\]\][^\[]*", "", PARENT)
        self.assertEqual(self.write(bare), [])
        self.assertIn("techniques/T1020.toml: missing evidence", self.write(bare + step()))

    def test_the_step_rules_hold(self):
        found = self.write(PARENT + step(basis="analytic:AN1252"))
        self.assertTrue(any("is not of T1020" in p for p in found), found)
        found = self.write(PARENT + step() * 9)
        self.assertTrue(any("the cap is 8" in p for p in found), found)


class DisplayTest(Base):
    def test_status(self):
        technique = self.technique()
        self.assertEqual([status.of(technique, p) for p in ("Windows", "Linux", "Network Devices")],
                         ["drafted", "skeleton", "not-covered"])

    def test_the_evidence_names_the_plans_of_the_sub_techniques(self):
        said = "in the plans of its sub-techniques:"
        self.assertNotIn(said, self.technique().section("evidence"))          # no plan is written below it
        sub = PARENT.replace('platform = "Windows"', 'platform = "network devices"\nwhy = "The device tells it."')
        sub = re.sub(r"\[\[triage\]\][^\[]*", "", sub) + step("Network Devices")
        (self.data / "techniques" / "T1020.001.toml").write_text(sub, encoding="utf-8")
        text = self.technique().section("evidence")
        self.assertIn(f"{said}\n- Network Devices: T1020.001", text)
        self.assertIn("process-creation (required, Windows)", text)
        self.assertNotIn(said, self.technique().section("evidence", "windows"))
        own = self.technique(re.sub(r"\[\[evidence\]\][^\[]*", "", PARENT)).section("evidence")
        self.assertEqual(own, f"{said}\n- Network Devices: T1020.001")          # not "not written"

    def test_the_steps_of_one_platform(self):
        technique = self.technique(PARENT + step("Linux", look="A cron job that uploads.") + step())
        text = technique.section("steps", "windows")
        self.assertIn("1. [Windows] look: A program that sends files on a timer.", text)
        self.assertNotIn("cron", text)
        self.assertNotIn("hunt T1020.001", text)

    def test_all_platforms_show_the_triage_and_the_steps(self):
        text = self.technique().section("steps")
        self.assertIn("hunt T1020.001", text)
        self.assertIn("1. [Windows] look: A program that sends files", text)
        self.assertLess(text.index("hunt T1020.001"), text.index("1. [Windows]"))

    def test_a_platform_of_a_sub_technique_still_triages(self):
        text = self.technique().section("steps", "Network Devices")
        self.assertIn("hunt T1020.001", text)
        self.assertNotIn("look:", text)


class ShippedTest(unittest.TestCase):
    def test_the_shipped_parents_that_are_skeletons_may_take_steps(self):
        library = Library()
        for number, skeleton in library.skeletons.items():
            if skeleton["subtechniques"]:
                technique = library.technique(number)
                waiting = [p for p in technique.platforms if status.of(technique, p) == "skeleton"]
                if waiting:
                    own = checks.own_platforms(number, library.skeletons)
                    # a parent is a skeleton only where it may be written
                    self.assertTrue(set(waiting) <= set(own), (number, waiting, own))
        self.assertEqual(checks.check(DATA), [])


if __name__ == "__main__":
    unittest.main()
