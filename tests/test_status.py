import datetime
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from attackhunt import checks, status
from attackhunt.library import Library
from support import CASE, GUID, MODULE, PLAN, TRIAGE, case_sha, make_data, write_case

# stands for "the hash as it is when the record is written"
NOW = "@now"
BINDING = """[evidence.process-creation]
source = "s"
table = "t"
fields = { "user" = "u" }
"""
BINDING_SHA = hashlib.sha256(BINDING.encode("utf-8")).hexdigest()
MODULES = {"process-creation": MODULE, "file-creation": MODULE.replace("Process creation", "File creation")}


def review(verdict="pass", sha=NOW, reviewer="reviewer-model", date="2026-12-04"):
    return (f'[[review]]\nplan_sha256 = "{sha}"\nreviewer = "{reviewer}"\ndate = "{date}"\n'
            f'verdict = "{verdict}"\nnotes = "n"\n')


def run(found="true", flagged="false", sha=NOW, platform="Windows", date="2026-12-05", binding="lab",
        binding_sha=BINDING_SHA, case=None, guids=(GUID,)):
    return (f'[[test]]\nplan_sha256 = "{sha}"\nplatform = "{platform}"\nbinding = "{binding}"\n'
            f'binding_sha256 = "{binding_sha}"\ndata_build = "b1"\nrunner = "someone"\ndate = "{date}"\n'
            f'found_positive = {found}\nflagged_lookalike = {flagged}\n'
            f'case_sha256 = "{case or case_sha()}"\nguids = {json.dumps(list(guids))}\n'
            f'exports_sha256 = {{ positive = "{"b" * 64}", lookalike = "{"c" * 64}" }}\n')


class Base(unittest.TestCase):
    def library(self, plans=None, records=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = make_data(tmp.name, plans=plans, modules=MODULES, bindings={"lab": BINDING})
        write_case(self.data)
        # no harvested references, whatever this copy has: the made-up GUID is checked for form only
        patch = mock.patch.object(checks, "REFS", Path(tmp.name) / "no-refs")
        patch.start()
        self.addCleanup(patch.stop)
        library = Library(self.data)
        for number, text in (records or {}).items():
            if NOW in text:
                text = text.replace(NOW, library.technique(number).hunt.sha256)
            (self.data / "records" / f"{number}.toml").write_text(text, encoding="utf-8")
        return library

    def of(self, record=None, platform="Windows", plan=PLAN):
        lib = self.library({"T1059.001": plan}, None if record is None else {"T1059.001": record})
        return status.of(lib.technique("T1059.001"), platform)

    def now(self, platform="Windows", number="T1059.001"):
        """The status as the files on disk say it now."""
        return status.of(Library(self.data).technique(number), platform)


class StatusTest(Base):
    def test_no_plan_is_a_skeleton(self):
        lib = self.library()
        self.assertEqual(status.of(lib.technique("T1059.001"), "windows"), "skeleton")

    def test_no_steps_for_the_platform_is_a_skeleton(self):
        lib = self.library({"T1136": TRIAGE})
        self.assertEqual(status.of(lib.technique("T1136"), "PRE"), "skeleton")
        self.assertEqual(status.of(self.library().technique("T1059.001"), "Windows"), "skeleton")

    def test_a_written_plan_is_drafted(self):
        self.assertEqual(self.of(), "drafted")
        self.assertEqual(self.of(platform="WINDOWS"), "drafted")

    def test_external_whatever_is_written(self):
        lib = self.library()
        self.assertEqual(status.of(lib.technique("T1595"), "PRE"), "external")

    def test_a_triage_plan_is_drafted(self):
        lib = self.library({"T1136": TRIAGE})
        self.assertEqual(status.of(lib.technique("T1136"), "linux"), "drafted")

    def test_reviewed(self):
        self.assertEqual(self.of(review()), "reviewed")

    def test_the_author_s_own_review_under_another_spelling_does_not_count(self):
        for name in ("Writer-Model.", "writer model", "WRITER_MODEL", "\uff57riter-model", "..."):
            with self.subTest(name=name):
                self.assertEqual(self.of(review(reviewer=name)), "drafted")

    def test_a_fail_written_after_a_pass_wins_whatever_the_dates_say(self):
        self.assertEqual(self.of(review(date="9999-12-31") + review("fail", date="2026-12-05")), "drafted")
        # and a pass written after it stands again
        self.assertEqual(self.of(review("fail", date="2026-12-05") + review(date="2026-12-06")), "reviewed")

    def test_a_failed_run_written_after_a_pass_wins_whatever_the_dates_say(self):
        self.assertEqual(self.of(review() + run(date="9999-12-31") + run(found="false")), "reviewed")

    def test_the_latest_review_counts(self):
        self.assertEqual(self.of(review(date="2026-12-04") + review("fail", date="2026-12-06")), "drafted")
        self.assertEqual(self.of(review("fail", date="2026-12-06") + review(date="2026-12-04")), "drafted")
        self.assertEqual(self.of(review("fail") + review()), "reviewed")

    def test_tested(self):
        self.assertEqual(self.of(review() + run()), "tested")

    def test_a_test_alone_or_a_bad_test_is_not_tested(self):
        self.assertEqual(self.of(run()), "drafted")
        self.assertEqual(self.of(review() + run(found="false")), "reviewed")
        self.assertEqual(self.of(review() + run(flagged="true")), "reviewed")
        self.assertEqual(self.of(review() + run(platform="Linux")), "reviewed")
        self.assertEqual(self.of(review("fail") + run()), "drafted")
        self.assertEqual(self.of(review() + run() + review("fail", date="2026-12-09")), "drafted")
        self.assertEqual(self.of(review() + run() + run(flagged="true", date="2026-12-09")), "reviewed")

    def test_an_edited_plan_falls_back_to_drafted(self):
        self.assertEqual(self.of(review() + run()), "tested")
        path = self.data / "techniques" / "T1059.001.toml"
        path.write_text(PLAN.replace("fetch and run", "download and run"), encoding="utf-8")
        self.assertEqual(self.now(), "drafted")
        self.assertEqual(self.of(review(sha="0" * 64) + run(sha="0" * 64)), "drafted")

    def test_a_self_review_does_not_count(self):
        for reviewer in ("writer-model", " Writer-Model "):
            self.assertEqual(self.of(review(reviewer=reviewer) + run()), "drafted")

    def test_a_malformed_record_counts_for_nothing_and_is_a_check_failure(self):
        for record, needle in (
            (review() + run(found='"yes"'), "found_positive must be true or false"),
            (review("maybe"), "verdict must be"),
            (review(date="9 Dec 2026"), "date must be a real calendar date"),
            (review() + 'extra = "x"\n', "unknown key 'extra'"),
            ('[[review]]\nverdict = "pass"\n', "missing"),
            ("[[review\n", "not readable TOML"),
        ):
            with self.subTest(needle=needle):
                self.assertEqual(self.of(record), "drafted")
                self.assertTrue(any(needle in p for p in checks.check(self.data)), checks.check(self.data))
        self.assertEqual(self.of(review() + run()), "tested")
        self.assertEqual(checks.check(self.data), [])

    def test_a_record_for_no_live_id_is_a_check_failure(self):
        self.library(records={"T9999": review(sha="0" * 64)})
        self.assertIn("records/T9999.toml: not a live technique ID", checks.check(self.data))

    def test_list_by_status(self):
        lib = self.library({"T1059.001": PLAN}, {"T1059.001": review()})
        self.assertEqual(lib.list(status="reviewed"), ["T1059.001"])
        self.assertEqual(lib.list(status="reviewed", platform="windows"), ["T1059.001"])
        self.assertEqual(lib.list(status="reviewed", platform="linux"), [])
        self.assertIn("T1059.001", lib.list(status="not-covered", platform="linux"))
        self.assertNotIn("T1059.001", lib.list(status="skeleton", platform="linux"))
        self.assertEqual(lib.list(status="external"), ["T1595"])
        with self.assertRaises(ValueError):
            lib.list(status="proven")


class DependencyTest(Base):
    def setUp(self):
        plan = PLAN + '\n[[steps]]\nplatform = "Windows"\nlook = "a"\nsuspicious = "b"\ncarry = "c"\n' \
            'basis = "evidence:file-creation"\n'
        self.assertEqual(self.of(review() + run(), plan=plan), "tested")

    def edit(self, relative, old, new):
        path = self.data / relative
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new), encoding="utf-8")

    def test_an_edited_module_of_an_evidence_entry(self):
        self.edit("evidence/process-creation.toml", "Thirty days.", "Two days.")
        self.assertEqual(self.now(), "drafted")

    def test_an_edited_module_named_only_by_a_basis(self):
        self.edit("evidence/file-creation.toml", "Thirty days.", "Two days.")
        self.assertEqual(self.now(), "drafted")

    def test_edited_skeleton_analytics(self):
        path = self.data / "attack" / "T1059.001.json"
        skeleton = json.loads(path.read_text(encoding="utf-8"))
        skeleton["detection"]["analytics"][0]["description"] += " Changed."
        path.write_text(json.dumps(skeleton), encoding="utf-8")
        self.assertEqual(self.now(), "drafted")

    def test_what_the_plan_does_not_use_changes_nothing(self):
        (self.data / "evidence" / "module-load.toml").write_text(MODULE, encoding="utf-8")
        self.assertEqual(self.now(), "tested")

    def test_an_edited_binding_leaves_the_test_behind(self):
        self.edit("bindings/lab.toml", '"u"', '"v"')
        self.assertEqual(self.now(), "reviewed")


class BindingOfATestTest(Base):
    def test_the_binding_must_exist_be_sound_and_cover_the_required_evidence(self):
        self.assertEqual(self.of(review() + run()), "tested")
        self.assertEqual(self.of(review() + run(binding="anything")), "reviewed")
        self.assertEqual(self.of(review() + run(binding_sha="0" * 64)), "reviewed")
        for text in (BINDING.replace('"user"', '"no such attribute"'),
                     BINDING.replace("process-creation", "file-creation"),
                     BINDING + 'platforms = ["Linux"]\n',
                     "[evidence\n"):
            with self.subTest(text=text):
                self.assertEqual(self.of(review()), "reviewed")
                (self.data / "bindings" / "lab.toml").write_text(text, encoding="utf-8")
                sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
                plan_sha = Library(self.data).technique("T1059.001").hunt.sha256
                (self.data / "records" / "T1059.001.toml").write_text(
                    (review() + run(binding_sha=sha)).replace(NOW, plan_sha), encoding="utf-8")
                self.assertEqual(self.now(), "reviewed")


class NotCoveredTest(Base):
    LINUX = PLAN + '\n[[steps]]\nplatform = "Linux"\nlook = "pwsh started by a service."\nsuspicious = "b"\n' \
        'carry = "c"\nbasis = "writer"\n'

    def test_a_platform_without_an_analytic_is_never_more_than_not_covered(self):
        self.assertEqual(self.of(platform="Linux"), "not-covered")
        record = review() + run(platform="Linux")
        self.assertEqual(self.of(record, platform="Linux", plan=self.LINUX), "not-covered")
        self.assertEqual(status.of(self.library().technique("T1059.001"), "linux"), "not-covered")

    def test_what_is_written_there_is_shown_with_a_label(self):
        technique = self.library({"T1059.001": self.LINUX}).technique("T1059.001")
        label = "not covered: MITRE has no analytic for linux; written without one"
        for name in ("steps", "hypothesis"):
            self.assertEqual(technique.section(name, "linux").splitlines()[0], label)
        self.assertIn("pwsh started", technique.section("steps", "linux"))
        self.assertNotIn("not covered", technique.section("steps", "windows"))
        whole = technique.section("steps")
        self.assertIn("[Linux, not covered]", whole)
        self.assertIn("1. [Windows]", whole)

    def test_a_parent_goes_by_its_own_strategys_analytics(self):
        technique = self.library({"T1136": TRIAGE}).technique("T1136")
        self.assertEqual(status.of(technique, "Network Devices"), "not-covered")
        self.assertEqual(status.of(technique, "Linux"), "drafted")
        self.assertTrue(technique.section("steps", "network devices").startswith("not covered: "))
        self.assertIn("T1136.001", technique.section("steps", "network devices"))


class CaseOfATestTest(Base):
    def setUp(self):
        self.assertEqual(self.of(review() + run()), "tested")

    def test_a_record_without_the_case_fields_does_not_count(self):
        old = run().split("case_sha256")[0]
        self.assertEqual(self.of(review() + old), "drafted")
        problems = checks.check(self.data)
        for key in ("case_sha256", "exports_sha256", "guids"):
            self.assertTrue(any(key in p for p in problems), (key, problems))

    def test_the_new_fields_have_a_form(self):
        for old, new, needle in (
            (f'["{GUID}"]', '["1234"]', "guids"),
            (f'["{GUID}"]', "[]", "guids"),
            (f'positive = "{"b" * 64}", ', "", "exports_sha256"),
            ("c" * 64, "c" * 63, "exports_sha256"),
        ):
            with self.subTest(new=new):
                self.of(review())
                text = run().replace(old, new)
                self.assertNotEqual(text, run())
                self.of(review() + text)
                self.assertTrue(any(needle in p for p in checks.check(self.data)), checks.check(self.data))

    def test_an_edited_case_or_script_leaves_the_test_behind(self):
        for path, old, new in (("T1059.001.windows.toml", "ordinary", "elevated"),
                               ("lookalikes/T1059.001.windows.ps1", "harmless", "different")):
            with self.subTest(path=path):
                self.assertEqual(self.of(review() + run()), "tested")
                file = self.data / "testcases" / path
                file.write_text(file.read_text(encoding="utf-8").replace(old, new), encoding="utf-8")
                self.assertEqual(self.now(), "reviewed")

    def test_no_case_a_manual_only_case_or_a_rejected_case(self):
        manual = 'technique = "T1059.001"\nplatform = "Windows"\nmanual_only = true\nreason = "Cannot be reverted."\n'
        broken = CASE.replace("step = 1", "step = 9")
        for case, sha in ((None, case_sha()), (manual, case_sha(manual, None)), (broken, case_sha(broken))):
            with self.subTest(case=(case or "none")[-30:]):
                self.assertEqual(self.of(review() + run(case=sha)), "reviewed" if sha != case_sha() else "tested")
                file = self.data / "testcases" / "T1059.001.windows.toml"
                if case is None:
                    file.unlink()
                else:
                    file.write_text(case, encoding="utf-8")
                self.assertEqual(self.now(), "reviewed")

    def test_the_executed_tests_are_the_cases(self):
        other = "22222222-aaaa-bbbb-cccc-000000000002"
        self.assertEqual(self.of(review() + run(guids=(other,))), "reviewed")
        self.assertEqual(self.of(review() + run(guids=(GUID, other))), "reviewed")
        self.assertEqual(self.of(review() + run(guids=(GUID.upper(),))), "tested")


class DateTest(Base):
    def test_a_date_that_no_calendar_has_is_refused(self):
        for date in ('"2026-02-30"', '"2026-13-01"', '"20261204"', "2026-12-04T10:00:00", "7"):
            with self.subTest(date=date):
                self.assertEqual(self.of(review().replace('"2026-12-04"', date)), "drafted")
                self.assertTrue(any("date must be" in p for p in checks.check(self.data)), checks.check(self.data))

    def test_toml_dates_and_text_dates_compare_as_dates(self):
        later_fail = review("fail").replace('"2026-12-04"', "2026-12-09")
        self.assertEqual(self.of(later_fail + review(date="2026-12-08")), "drafted")
        self.assertEqual(self.of(later_fail + review(date="2026-12-10")), "reviewed")
        self.assertEqual(checks.check(self.data), [])
        self.assertEqual(checks.as_date("2026-12-04"), datetime.date(2026, 12, 4))


if __name__ == "__main__":
    unittest.main()
