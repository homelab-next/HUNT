import hashlib
import tempfile
import unittest

from attackhunt import checks, status
from attackhunt.library import Library
from support import MODULE, PLAN, TRIAGE, make_data

SHA = hashlib.sha256(PLAN.encode("utf-8")).hexdigest()


def review(verdict="pass", sha=SHA, reviewer="reviewer-model", date="2026-12-04"):
    return (f'[[review]]\nplan_sha256 = "{sha}"\nreviewer = "{reviewer}"\ndate = "{date}"\n'
            f'verdict = "{verdict}"\nnotes = "n"\n')


def run(found="true", flagged="false", sha=SHA, platform="Windows", date="2026-12-05"):
    return (f'[[test]]\nplan_sha256 = "{sha}"\nplatform = "{platform}"\nbinding = "synthetic-stack"\n'
            f'data_build = "b1"\nrunner = "someone"\ndate = "{date}"\nfound_positive = {found}\n'
            f'flagged_lookalike = {flagged}\n')


class StatusTest(unittest.TestCase):
    def library(self, plans=None, records=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = make_data(tmp.name, plans=plans, records=records, modules={"process-creation": MODULE})
        return Library(self.data)

    def of(self, record=None, platform="Windows", plan=PLAN):
        lib = self.library({"T1059.001": plan}, None if record is None else {"T1059.001": record})
        return status.of(lib.technique("T1059.001"), platform)

    def test_no_plan_is_a_skeleton(self):
        lib = self.library()
        self.assertEqual(status.of(lib.technique("T1059.001"), "windows"), "skeleton")

    def test_no_steps_for_the_platform_is_a_skeleton(self):
        self.assertEqual(self.of(review() + run(), platform="Linux"), "skeleton")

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
        edited = PLAN.replace("fetch and run", "download and run")
        self.assertEqual(self.of(review() + run(), plan=edited), "drafted")
        self.assertEqual(self.of(review(sha="0" * 64) + run(sha="0" * 64)), "drafted")

    def test_a_self_review_does_not_count(self):
        for reviewer in ("writer-model", " Writer-Model "):
            self.assertEqual(self.of(review(reviewer=reviewer) + run()), "drafted")

    def test_a_malformed_record_counts_for_nothing_and_is_a_check_failure(self):
        for record, needle in (
            (review() + run(found='"yes"'), "found_positive must be true or false"),
            (review("maybe"), "verdict must be"),
            (review(date="9 Dec 2026"), "date must be YYYY-MM-DD"),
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
        self.library(records={"T9999": review()})
        self.assertIn("records/T9999.toml: not a live technique ID", checks.check(self.data))

    def test_list_by_status(self):
        lib = self.library({"T1059.001": PLAN}, {"T1059.001": review()})
        self.assertEqual(lib.list(status="reviewed"), ["T1059.001"])
        self.assertEqual(lib.list(status="reviewed", platform="windows"), ["T1059.001"])
        self.assertEqual(lib.list(status="reviewed", platform="linux"), [])
        self.assertIn("T1059.001", lib.list(status="skeleton", platform="linux"))
        self.assertEqual(lib.list(status="external"), ["T1595"])
        with self.assertRaises(ValueError):
            lib.list(status="proven")


if __name__ == "__main__":
    unittest.main()
