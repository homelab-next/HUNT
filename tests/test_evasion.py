"""The optional evasion section: how a step is avoided, and what would still show it or what is missing."""

import contextlib
import io
import unittest

from attackhunt import checks, cli
from attackhunt.library import Library
from support import MODULE, PLAN, TRIAGE
from test_cli import Base

SEEN = '''
[[evasion]]
defeats = 1
how = "The code runs inside a host process, so no new PowerShell process starts."
still_seen = "The script engine library loaded by an unusual process."
module = "module-load"
'''

GAP = '''
[[evasion]]
defeats = "all"
how = "Script text is built in memory from harmless-looking pieces."
gap = true
needs = "Script block text"
'''

EVADED = PLAN + SEEN + GAP
MODULES = {"process-creation": MODULE, "module-load": MODULE.replace("Process creation", "Module load")}


class CheckTest(Base):
    PLANS = {"T1059.001": EVADED, "T1136": TRIAGE}
    MODULES = MODULES

    def problems(self, text, number="T1059.001"):
        (self.data / "techniques" / f"{number}.toml").write_text(text, encoding="utf-8")
        return checks.check(self.data)

    def test_a_sound_section_passes(self):
        self.assertEqual(self.problems(EVADED), [])

    def test_what_is_refused(self):
        for old, new, needle in (
            ("defeats = 1", "defeats = 2", "no step 2"),
            ("defeats = 1", "defeats = 0", "no step 0"),
            ("defeats = 1", "defeats = true", "defeats must be a step number"),
            ("defeats = 1", 'defeats = "1"', "defeats must be a step number"),
            ('module = "module-load"', 'module = "made-up"', "unknown evidence module 'made-up'"),
            ('module = "module-load"', "", "missing evasion 1 module"),
            ('module = "module-load"', 'module = "module-load"\ngap = true\nneeds = "x"', "exactly one of"),
            ('still_seen = "The script engine library loaded by an unusual process."\nmodule = "module-load"', "",
             "exactly one of"),
            ("gap = true", "gap = false", "gap must be true"),
            ('needs = "Script block text"', "", "missing evasion 2 needs"),
            ('needs = "Script block text"', f'needs = "{"x" * 201}"', "evasion 2 needs is 201 characters"),
            ('how = "Script', f'how = "{"x" * 600}', "the cap is 600"),
            ("script engine library", "x" * 600, "evasion 1 still_seen is"),
            ('how = "The code', 'why = "The code', "unknown key 'why' in evasion 1"),
            ("Script text is built", "Splunk is blinded and text is built", "denied term 'splunk'"),
        ):
            with self.subTest(needle=needle, new=new[:30]):
                self.assertIn(old, EVADED)
                found = self.problems(EVADED.replace(old, new, 1))
                self.assertTrue(any(needle in p for p in found), found)

    def test_a_cap_on_entries_and_only_where_there_are_steps(self):
        self.assertTrue(any("the cap is" in p for p in self.problems(PLAN + GAP * 13)))
        found = self.problems(TRIAGE + GAP, "T1136")
        self.assertIn("techniques/T1136.toml: evasion is only for a plan with steps", found)
        found = self.problems('author = "a"\nexternal = "x"\n' + GAP, "T1595")
        self.assertTrue(any("only author and external" in p for p in found), found)


class ServeTest(Base):
    PLANS = {"T1059.001": EVADED}
    MODULES = MODULES

    def test_the_section(self):
        code, out, err = self.hunt("get", "T1059.001", "--section", "evasion")
        self.assertEqual((code, err), (0, ""))
        for needle in ("step 1", "no new PowerShell process", "still seen (module-load)", "all steps",
                       "gap, needs: Script block text"):
            self.assertIn(needle, out)
        text = self.hunt("get", "T1059.001", "--section", "evasion", "--platform", "windows")[1]
        self.assertIn("step 1", text)
        self.assertIn("## evasion", self.hunt("get", "T1059.001")[1])

    def test_a_plan_without_one(self):
        (self.data / "techniques" / "T1059.001.toml").write_text(PLAN, encoding="utf-8")
        code, out, _ = self.hunt("get", "T1059.001", "--section", "evasion")
        self.assertEqual(code, 0)
        self.assertIn("not written", out)
        self.assertNotIn("## evasion", self.hunt("get", "T1059.001")[1])

    def test_the_hash_covers_the_section_and_its_modules(self):
        def hashed():
            return Library(self.data).technique("T1059.001").hunt.sha256

        first = hashed()
        module = self.data / "evidence" / "module-load.toml"
        module.write_text(module.read_text().replace("Thirty days.", "Ten days."), encoding="utf-8")
        self.assertNotEqual(hashed(), first)
        second = hashed()
        (self.data / "techniques" / "T1059.001.toml").write_text(PLAN + SEEN, encoding="utf-8")
        self.assertNotEqual(hashed(), second)


class GapsTest(Base):
    PLANS = {"T1059.001": EVADED, "T1053.005": PLAN.replace("AN1252", "AN0000").replace(
        'basis = "analytic:AN0000"', 'basis = "writer"').replace('next = ["T1053.005"]', "next = []")
        + GAP.replace("Script block text", "script  block TEXT") + GAP.replace("Script block text", "Memory content")}
    MODULES = MODULES

    def test_every_gap_grouped_by_the_data_needed(self):
        code, out, err = self.hunt("gaps")
        self.assertEqual((code, err), (0, ""))
        lines = out.splitlines()
        heads = [line for line in lines if not line.startswith(" ")]
        # the most wanted first; spelling and spacing do not split a group
        self.assertEqual([h.lower() for h in heads], ["script block text (2)", "memory content (1)"])
        first = lines[1:lines.index(heads[1])]
        self.assertEqual([line.split()[0] for line in first], ["T1053.005", "T1059.001"])
        self.assertIn("all steps", first[0])
        self.assertNotIn("no new PowerShell process", out)

    def test_a_rejected_plan_is_named_and_none_is_said(self):
        (self.data / "techniques" / "T1053.005.toml").write_text("author = 1", encoding="utf-8")
        (self.data / "techniques" / "T1059.001.toml").write_text(PLAN, encoding="utf-8")
        code, out, err = self.hunt("gaps")
        self.assertEqual((code, out), (1, "no gap is recorded\n"))
        self.assertIn("T1053.005", err)


if __name__ == "__main__":
    unittest.main()
