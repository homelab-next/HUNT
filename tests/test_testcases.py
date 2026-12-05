"""The test case files: what check takes and what it refuses. Nothing here runs anything."""
import json
import tempfile
import unittest
from pathlib import Path

from attackhunt import checks
from attackhunt.library import DATA, Library
from support import CASE, GUID, MODULE, PLAN, make_data, write_case

OTHER = "22222222-aaaa-bbbb-cccc-000000000002"
MANUAL = 'technique = "T1059.001"\nplatform = "Windows"\nmanual_only = true\nreason = "Cannot be reverted."\n'
WHERE = 'where = [{ attribute = "command line", matches = "(?i) -enc " }]'


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = make_data(tmp.name, plans={"T1059.001": PLAN}, modules={"process-creation": MODULE})
        self.refs = Path(tmp.name) / "refs"
        write_case(self.data)

    def problems(self, case=CASE, **more):
        write_case(self.data, case=case, **more)
        return checks.check(self.data, refs=self.refs)

    def refused(self, old, new, needle, case=CASE):
        self.assertIn(old, case)
        problems = self.problems(case.replace(old, new, 1))
        self.assertTrue(any(needle in p and p.startswith("testcases/T1059.001.windows.toml: ") for p in problems),
                        (needle, problems))

    def harvested(self, guid=GUID, platforms=("windows",), arguments=None):
        self.refs.mkdir(exist_ok=True)
        test = {"guid": guid, "name": "n", "platforms": list(platforms), "arguments": arguments or {}}
        references = [{"id": "atomic:T1059.001", "source": "atomic", "tests": [test]}]
        (self.refs / "T1059.001.json").write_text(json.dumps({"references": references}), encoding="utf-8")


class CaseFormatTest(Base):
    def test_a_sound_case_and_a_manual_only_one_are_clean(self):
        self.assertEqual(self.problems(), [])
        self.assertEqual(self.problems(MANUAL), [])
        for predicate in ('equals = "x"', 'contains = "x"'):
            self.assertEqual(self.problems(CASE.replace('matches = "(?i) -enc "', predicate)), [])

    def test_the_technique_and_the_platform_exist_and_are_the_files(self):
        for old, new, needle in (
            ('technique = "T1059.001"', 'technique = "T1059"', "technique must be"),
            ('platform = "Windows"', 'platform = "PRE"', "does not list platform"),
            ('platform = "Windows"\n', "", "missing platform"),
            ("manual_only = false\n", "", "manual_only"),
            ("manual_only = false", 'manual_only = false\nextra = 1', "unknown key 'extra'"),
        ):
            with self.subTest(new=new):
                self.refused(old, new, needle)
        for name, needle in (("T9999.001.windows", "not a live technique ID"), ("T1059.001.plan9", "platform"),
                             ("T1059.001.Windows", "platform"), ("T1059.001", "platform")):
            with self.subTest(name=name):
                write_case(self.data, name=name)
                problems = checks.check(self.data, refs=self.refs)
                self.assertTrue(any(f"testcases/{name}.toml" in p and needle in p for p in problems), problems)
                (self.data / "testcases" / f"{name}.toml").unlink()

    def test_the_positive_part(self):
        tests = f'tests = ["{GUID}"]'
        many = json.dumps([f"{n:08d}-aaaa-bbbb-cccc-000000000001" for n in range(11)])
        for old, new, needle in (
            ("a" * 40, "a" * 39, "atomics_commit"),
            ("a" * 40, "master", "atomics_commit"),
            (tests, "tests = []", "tests"),
            (tests, 'tests = ["1234"]', "GUID"),
            (tests, f'tests = ["{GUID[:-1]}"]', "GUID"),
            (tests, f'tests = ["{GUID}", "{GUID}"]', "twice"),
            (tests, f"tests = {many}", "cap"),
            ('needs = ["an ordinary user session"]', f'needs = ["{"x" * 201}"]', "cap"),
            ("[positive]", "[positive]\ncommand = 'x'", "unknown key 'command'"),
        ):
            with self.subTest(new=new[:60]):
                self.refused(old, new, needle)

    def test_the_lookalike(self):
        for old, new, needle in (
            ("lookalikes/T1059.001.windows.ps1", "lookalikes/none.ps1", "script"),
            ("lookalikes/T1059.001.windows.ps1", "lookalikes/../T1059.001.windows.toml", "script"),
            ("lookalikes/T1059.001.windows.ps1", "T1059.001.windows.toml", "script"),
            ('why = "an administrator running a script"', "", "why"),
            ("an administrator running a script", "x" * 601, "cap"),
        ):
            with self.subTest(new=new[:60]):
                self.refused(old, new, needle)
        self.assertTrue(any("script" in p for p in self.problems(script="")))
        self.assertTrue(any("script" in p for p in self.problems(script="#" * 30000)))

    def test_an_expect_names_a_real_step_and_its_evidence(self):
        expect = CASE[CASE.index("[[expect]]"):]
        for old, new, needle in (
            ("step = 1", "step = 2", "no step 2"),
            ("step = 1", "step = 0", "step"),
            ("step = 1", "step = true", "step"),
            ('evidence = "process-creation"', 'evidence = "file-creation"', "unknown evidence module"),
            ('attribute = "command line"', 'attribute = "process hash"', "no attribute 'process hash'"),
            (WHERE, "where = []", "where"),
            (WHERE, 'where = [{ attribute = "command line" }]', "exactly one"),
            (WHERE, 'where = [{ attribute = "command line", equals = "a", contains = "b" }]', "exactly one"),
            (WHERE, 'where = [{ attribute = "command line", startswith = "a" }]', "unknown key 'startswith'"),
            (WHERE, 'where = [{ attribute = "command line", matches = "(" }]', "not a regular expression"),
            (WHERE, f'where = [{{ attribute = "command line", matches = "{"a" * 201}" }}]', "cap"),
            (WHERE, 'where = [{ attribute = "command line", contains = "" }]', "contains"),
            (WHERE, 'where = [{ attribute = "command line", equals = 4 }]', "equals"),
            (WHERE, f'where = [{", ".join(['{ attribute = "user", equals = "a" }'] * 9)}]', "cap"),
            ("min_records = 1", "min_records = 0", "min_records"),
            ("min_records = 1", "", "min_records"),
            (expect, "", "expect"),
            (expect, expect + "\n" + expect, "repeats"),
        ):
            with self.subTest(new=new[:60]):
                self.refused(old, new, needle)

    def test_a_manual_only_case_has_a_reason_and_no_tests(self):
        for old, new, needle in (
            ('reason = "Cannot be reverted."', "", "reason"),
            ("Cannot be reverted.", "x" * 601, "cap"),
            ('reason = "Cannot be reverted."', f'reason = "r"\n[positive]\natomics_commit = "{"a" * 40}"\n'
             f'tests = ["{GUID}"]', "manual_only"),
        ):
            with self.subTest(new=new[:60]):
                self.refused(old, new, needle, case=MANUAL)
        self.refused("manual_only = false", 'manual_only = false\nreason = "r"', "reason")

    def test_no_product_is_named_and_only_toml_files_are_there(self):
        self.refused("an administrator", "a splunk", "denied term")
        (self.data / "testcases" / "notes.txt").write_text("x", encoding="utf-8")
        self.assertTrue(any(p.startswith("testcases/notes.txt: ") for p in checks.check(self.data, refs=self.refs)))

    def test_arguments_name_a_listed_test(self):
        base = f'tests = ["{GUID}"]'
        good = f'{base}\narguments = {{ "{GUID}" = {{ target = "x" }} }}'
        self.assertEqual(self.problems(CASE.replace(base, good)), [])
        self.refused(base, f'{base}\narguments = {{ "{OTHER}" = {{ target = "x" }} }}', "not one of the tests")
        self.refused(base, f'{base}\narguments = {{ "{GUID}" = {{ target = 3 }} }}', "text")
        self.harvested(arguments={"target": "d"})
        self.assertEqual(self.problems(CASE.replace(base, good)), [])
        self.refused(base, good.replace("target", "other"), "no argument 'other'")


class HarvestedTest(Base):
    def test_with_a_harvest_the_guid_is_one_of_the_techniques_for_the_platform(self):
        self.assertEqual(self.problems(), [])
        self.harvested()
        self.assertEqual(self.problems(), [])
        self.harvested(guid=OTHER)
        self.assertTrue(any("not a harvested atomic test" in p for p in self.problems()), self.problems())
        self.harvested(platforms=["linux"])
        self.assertTrue(any("not for Windows" in p for p in self.problems()), self.problems())

    def test_serving_a_status_does_not_look_at_the_harvest(self):
        self.harvested(guid=OTHER)
        case = getattr(Library(self.data), "case", None)
        self.assertIsNotNone(case)
        self.assertEqual(case("T1059.001", "windows")[2], [])


class ShippedCaseTest(unittest.TestCase):
    def test_the_example_case_is_there_clean_and_marked_as_not_run(self):
        path = DATA / "testcases" / "T1053.005.windows.toml"
        self.assertTrue(path.is_file())
        text = path.read_text(encoding="utf-8")
        self.assertIn("NOT BEEN RUN", text)
        self.assertEqual(Library().case("T1053.005", "Windows")[2], [])
        self.assertEqual([p for p in checks.check(DATA) if p.startswith("testcases/")], [])


if __name__ == "__main__":
    unittest.main()
