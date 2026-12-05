import json
import tempfile
import unittest
from pathlib import Path

from attackhunt import checks
from attackhunt.library import Library
from attackhunt.model import PlanRejected
from support import MODULE, PLAN, TRIAGE, make_data

FILE_MODULE = MODULE.replace("Process creation", "File creation")
MODULES = {"process-creation": MODULE, "file-creation": FILE_MODULE}


def swap(old, new, text=PLAN):
    assert old in text, old
    return text.replace(old, new, 1)


def step(platform="Windows", look="a", suspicious="b", carry="c", basis="writer"):
    return (f'\n[[steps]]\nplatform = "{platform}"\nlook = "{look}"\nsuspicious = "{suspicious}"\n'
            f'carry = "{carry}"\nbasis = "{basis}"\n')


class Base(unittest.TestCase):
    def problems(self, plans=None, modules=MODULES, name="T1059.001"):
        with tempfile.TemporaryDirectory() as tmp:
            if isinstance(plans, str):
                plans = {name: plans}
            return checks.check(make_data(tmp, plans=plans, modules=modules))

    def refused(self, needle, *args, **kwargs):
        found = self.problems(*args, **kwargs)
        self.assertTrue(any(needle in p for p in found), f"{needle!r} not in {found}")

    def clean(self, *args, **kwargs):
        self.assertEqual(self.problems(*args, **kwargs), [])


class RulesTest(Base):
    def test_the_fixtures_are_clean(self):
        self.clean({"T1059.001": PLAN, "T1136": TRIAGE})
        self.clean('author = "w"\nexternal = "A public scan report could show it."\n', name="T1595")
        self.assertEqual(checks.check(Library().data_dir), [])

    def test_unknown_evidence_module(self):
        self.refused("unknown evidence module 'module-load'", swap('id = "process-creation"', 'id = "module-load"'))
        self.refused("unknown evidence module 'module-load'", swap("analytic:AN1252", "evidence:module-load"))

    def test_unknown_technique_in_next(self):
        self.refused("next names unknown technique 'T9999'", swap('["T1053.005"]', '["T9999"]'))

    def test_basis_naming_an_analytic_of_another_technique(self):
        self.refused("analytic AN1221 is not of T1059.001", swap("analytic:AN1252", "analytic:AN1221"))
        self.refused("basis must be", swap("analytic:AN1252", "I think so"))
        self.clean(swap("analytic:AN1252", "evidence:process-creation"))

    def test_platform_not_on_the_technique(self):
        self.refused("T1059.001 does not list platform 'Containers'", PLAN + step(platform="Containers"))
        self.refused("T1059.001 does not list platform 'Containers'",
                     swap('need = "required"\nplatform = "Windows"', 'need = "helpful"\nplatform = "Containers"'))

    def test_text_caps_at_and_one_over(self):
        for old, cap, label in (
            ("An account ran PowerShell to fetch and run code on a host.", 300, "hypothesis"),
            ("Administrators run scripts from management hosts.", 600, "benign"),
            ("Code run without a new process is not seen.", 600, "blind"),
            ("The decoded command fetches code from outside.", 600, "disposition.confirm"),
            ("The script is a known administration script.", 600, "disposition.refute"),
            ("The command cannot be decoded.", 600, "disposition.open"),
        ):
            with self.subTest(label=label):
                self.clean(swap(old, "x" * cap))
                self.refused(f"{label} is {cap + 1} characters, the cap is {cap}", swap(old, "x" * (cap + 1)))

    def test_step_cap_at_and_one_over(self):
        self.clean(PLAN + step(look="x" * 598))
        self.refused("step 2 is 601 characters, the cap is 600", PLAN + step(look="x" * 599))

    def test_steps_per_platform_cap_at_and_one_over(self):
        self.clean(PLAN + step() * 7)
        self.refused("9 steps for Windows, the cap is 8", PLAN + step() * 8)
        self.clean(PLAN + step() * 7 + step(platform="Linux") * 8)

    def test_denied_terms(self):
        for term in ("Splunk", "data.win.eventdata.image", "winlog.event_id", "_source.host", "Wazuh", "CrowdStrike"):
            with self.subTest(term=term):
                self.refused("denied term", swap("PowerShell started by an office program.", f"Search {term} for it."))
        self.refused("denied term", modules={**MODULES, "process-creation": swap("Thirty days.", "As Splunk keeps it.", MODULE)})
        self.clean(swap("PowerShell started by an office program.",
                        "powershell.exe, schtasks.exe, event ID 4688, mimikatz and the data source."))

    def test_required_evidence_outside_the_analytics_needs_why(self):
        outside = swap('id = "process-creation"', 'id = "file-creation"')
        self.refused("no analytic for Windows names required evidence 'file-creation'", outside)
        self.clean(swap('id = "file-creation"', 'id = "file-creation"\nwhy = "The script is saved first."', outside))
        self.clean(swap('need = "required"', 'need = "helpful"', outside))

    def test_a_file_whose_name_is_not_a_live_id(self):
        for name in ("T9999", "t1059.001"):
            with self.subTest(name=name):
                self.refused(f"techniques/{name}.toml: not a live technique ID", PLAN, name=name)
        self.refused("evidence/made-up.toml: not a data component", modules={**MODULES, "made-up": MODULE})

    def test_unknown_keys(self):
        for plan in (swap('author = "writer-model"', 'author = "writer-model"\nstatus = "tested"'),
                     PLAN + step() + 'status = "x"\n',
                     swap('need = "required"', 'need = "required"\nstatus = "x"'),
                     PLAN + 'status = "x"\n'):
            self.refused("unknown key 'status'", plan)
        self.refused("unknown key 'status'", modules={**MODULES, "process-creation": MODULE + 'status = "x"\n'})

    def test_parent_triage_and_external_shapes(self):
        self.refused("a parent technique has triage, not steps", TRIAGE + step(), name="T1136")
        self.refused("triage is only for a technique with sub-techniques",
                     PLAN + '\n[[triage]]\nif = "a"\nthen = "T1053.005"\n')
        self.refused("'T1053.005' is not a sub-technique of T1136", swap('"T1136.002"', '"T1053.005"', TRIAGE), name="T1136")
        self.refused("an external technique has only author and external", PLAN, name="T1595")
        self.refused("external is only for", swap('author = "writer-model"', 'author = "w"\nexternal = "x"'))

    def test_missing_and_wrongly_typed_values(self):
        self.refused("missing author", swap('author = "writer-model"\n', ""))
        self.refused("benign must be text", swap('"Administrators run scripts from management hosts."', "7"))
        self.refused("need must be", swap('need = "required"', 'need = "must"'))
        self.refused("not readable TOML", "hypothesis = \n")


# a line break, a right-to-left override, a line separator: as TOML escapes
UNPRINTABLE = ("\\n", "\\u202e", "\\u2028")
HYPOTHESIS = "An account ran PowerShell to fetch and run code on a host."


class OneLineTest(Base):
    def test_a_plan_s_text_is_one_printable_line(self):
        for mark in UNPRINTABLE:
            with self.subTest(mark=mark):
                self.refused("hypothesis must be one printable line",
                             swap(HYPOTHESIS, f"x{mark}status: tested (windows)"))

    def test_so_are_a_module_s_attributes_a_binding_s_fields_and_a_record(self):
        self.refused("attributes must be", modules={**MODULES, "process-creation": MODULE.replace('"user"', '"us\\ner"')})
        self.assertIn("title must be one printable line", checks.module_problems({"title": "a\nb"}))
        entry = {"source": "s", "table": "t", "fields": {"user": "u\nstatus: tested"}}
        found = checks.binding_problems({"evidence": {"process-creation": entry}}, {"process-creation"}, {}, set())
        self.assertTrue(any("fields must be" in p for p in found), found)
        record = {"review": [{"plan_sha256": "a", "reviewer": "r\u202e", "date": "2026-01-01", "verdict": "pass"}]}
        self.assertIn("review 1 reviewer must be one printable line", checks.record_problems(record))


class RefBasisTest(Base):
    REF = "ref:splunk:22222222-aaaa-bbbb-cccc-000000000002"

    def found(self, basis, references):
        with tempfile.TemporaryDirectory() as tmp:
            data = make_data(tmp, plans={"T1059.001": swap("analytic:AN1252", basis)}, modules=MODULES)
            refs = Path(tmp) / "refs"
            if references is not None:
                refs.mkdir()
                (refs / "T1059.001.json").write_text(json.dumps({"references": references}))
            (data / "credits").mkdir()
            entry = dict.fromkeys(checks.CREDIT_KEYS, "x") | {"id": basis[4:]}
            (data / "credits" / "T1059.001.json").write_text(
                json.dumps({"technique": "T1059.001", "references": [entry]}))
            return checks.check(data, refs=refs)

    def test_a_ref_is_taken_on_trust_without_a_cache(self):
        self.assertEqual(self.found(self.REF, None), [])
        for basis in ("ref:", "ref:splunk", "ref:nowhere:1", "ref:elastic:9", "ref:splunk:a b", "ref:splunk:x Splunk"):
            with self.subTest(basis=basis):
                self.assertNotEqual(self.found(basis, None), [])

    def test_with_a_cache_the_ref_must_be_one_of_the_technique(self):
        self.assertEqual(self.found(self.REF, [{"id": self.REF[4:]}]), [])
        self.assertTrue(any("is not a harvested reference" in p for p in self.found(self.REF, [{"id": "sigma:1"}])))
        self.assertTrue(any("is not a harvested reference" in p for p in self.found(self.REF, [])))

    def test_the_source_name_is_allowed_in_the_basis_only(self):
        self.assertTrue(any("denied term 'splunk'" in p for p in
                            self.problems(swap("PowerShell started by an office program.", self.REF))))


class ServingTest(unittest.TestCase):
    def test_a_huge_plan_is_rejected_not_truncated(self):
        with tempfile.TemporaryDirectory() as tmp:
            huge = swap("An account ran PowerShell to fetch and run code on a host.", "x" * 100_000)
            lib = Library(make_data(tmp, plans={"T1059.001": huge}, modules=MODULES))
            technique = lib.technique("T1059.001")
            self.assertIsNone(technique.hunt)
            for name in ("hypothesis", "steps"):
                with self.assertRaises(PlanRejected) as caught:
                    technique.section(name)
                self.assertIn("the cap is 300", str(caught.exception))
                self.assertLess(len(str(caught.exception)), 1000)
            self.assertIn("PowerShell", technique.section("summary"))
            self.assertIn("AN1252", technique.section("detection"))
            self.assertTrue(lib.list(evidence="process-creation"))

    def test_a_broken_file_is_rejected_when_served(self):
        with tempfile.TemporaryDirectory() as tmp:
            lib = Library(make_data(tmp, plans={"T1059.001": "hypothesis = \n"}, modules=MODULES))
            with self.assertRaises(PlanRejected):
                lib.technique("T1059.001").section("steps")


if __name__ == "__main__":
    unittest.main()
