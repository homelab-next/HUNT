"""Evasion gaps grouped by the type of data that is missing."""

import contextlib
import io
import json
import unittest

from attackhunt import checks, gaps
from attackhunt.library import DATA, Library
from support import MODULE, PLAN, make_data
from test_cli import Base

TAXONOMY = '''[types.process-memory]
title = "Process memory"
what = "Memory captures."
ocsf = ["memory_activity"]

[types.email-mailbox]
title = "Email"
what = "Mailbox records."
ocsf = []

[types.other]
title = "Other"
what = "Anything else."
ocsf = []
'''


def gap(needs, how="The act leaves nothing."):
    return f'\n[[evasion]]\ndefeats = "all"\nhow = "{how}"\ngap = true\nneeds = "{needs}"\n'


OTHER_PLAN = PLAN.replace('basis = "analytic:AN1252"', 'basis = "writer"').replace('next = ["T1053.005"]', "next = []")


class ClassifierTest(unittest.TestCase):
    def test_what_is_named_first_decides(self):
        for needs, kind in (
            ("Memory capture of the process.", "process-memory"),
            ("API-level tracing, or analysis of the sample.", "api-call-tracing"),
            ("Mailbox item auditing for every access type", "email-mailbox"),
            ("Decrypted request content from an inspection point", "network-content"),
            ("File read auditing on those paths, or the script content.", "file-registry-audit"),
            ("Hypervisor and storage array audit logs", "backup-virtualisation"),
            ("An independent flash read of the firmware", "firmware-hardware"),
            ("Telephony records and staff reports of the contact.", "people-third-party"),
            ("Script block text", "script-command-capture"),
            ("zzz", "other"),
        ):
            with self.subTest(needs=needs):
                self.assertEqual(gaps.classify(needs), kind)

    def test_the_key_is_of_the_technique_and_the_words(self):
        entry = {"needs": "Memory  Capture", "how": "x"}
        first = gaps.key("T1059.001", entry)
        self.assertRegex(first, r"^T1059\.001:[0-9a-f]{16}$")
        self.assertEqual(first, gaps.key("T1059.001", {"needs": "memory capture", "how": "x"}))
        self.assertNotEqual(first, gaps.key("T1053.005", entry))
        self.assertNotEqual(first, gaps.key("T1059.001", {**entry, "how": "y"}))


class PackageDataTest(unittest.TestCase):
    def test_the_taxonomy_is_small_fixed_and_names_classes_of_the_binding(self):
        types, problems = gaps.load_taxonomy(DATA)
        self.assertEqual(problems, [])
        self.assertTrue(12 <= len(types) <= 20, len(types))
        self.assertIn("other", types)
        self.assertEqual({kind for kind, _ in gaps.RULES} | {"other"}, set(types))
        classes = {e["class"] for e in checks.load(DATA / "bindings" / "ocsf.toml")[0]["evidence"].values()}
        self.assertEqual({c for t in types.values() for c in t["ocsf"]} - classes, set())

    def test_the_committed_assignment_is_what_the_classifier_says(self):
        library = Library()
        self.assertEqual(gaps.load_assigned(DATA)[0], gaps.assign(library))
        self.assertEqual((DATA / "gaps" / "assigned.json").read_text(encoding="utf-8"), gaps.render(gaps.assign(library)))


class Typed(Base):
    PLANS = {"T1059.001": PLAN + gap("Memory capture of the process.") + gap("Mailbox item auditing."),
             "T1053.005": OTHER_PLAN + gap("A memory image of the host.", "Runs in memory only.")}
    MODULES = {"process-creation": MODULE}

    def setUp(self):
        super().setUp()
        (self.data / "gaps").mkdir()
        (self.data / "gaps" / "taxonomy.toml").write_text(TAXONOMY, encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(gaps.main(["--data", str(self.data)]), 0)

    def assigned(self):
        return json.loads((self.data / "gaps" / "assigned.json").read_text(encoding="utf-8"))

    def test_the_command_writes_the_assignment_and_check_is_clean(self):
        self.assertEqual(sorted(self.assigned().values()), ["email-mailbox", "process-memory", "process-memory"])
        self.assertEqual(checks.check(self.data), [])

    def test_types_ranked_by_gaps_and_techniques(self):
        code, out, err = self.hunt("gaps")
        self.assertEqual((code, err), (0, ""))
        lines = [line for line in out.splitlines() if not line.startswith(" ")]
        self.assertEqual([line.split(":")[0] for line in lines], ["process-memory", "email-mailbox"])
        self.assertIn("2 gaps, 2 techniques", lines[0])
        self.assertIn("1 gap, 1 technique", lines[1])
        self.assertIn("memory_activity", out)
        self.assertNotIn("Runs in memory only.", out)

    def test_one_type_listed(self):
        code, out, err = self.hunt("gaps", "--type", "process-memory")
        self.assertEqual((code, err), (0, ""))
        for needle in ("T1053.005 all steps: Runs in memory only.", "needs: A memory image of the host.", "T1059.001"):
            self.assertIn(needle, out)
        self.assertNotIn("Mailbox item auditing.", out)
        self.assertEqual(self.hunt("gaps", "--type", "other")[:2], (0, "no gap is recorded of this type\n"))
        code, _, err = self.hunt("gaps", "--type", "../x")
        self.assertEqual(code, 2)
        self.assertIn("process-memory", err)

    def test_two_gaps_in_the_same_words_are_both_listed(self):
        path = self.data / "techniques" / "T1059.001.toml"
        again = gap("Memory capture of the process.").replace('defeats = "all"', "defeats = 1")
        path.write_text(path.read_text(encoding="utf-8") + again, encoding="utf-8")
        self.assertIn("process-memory: 3 gaps, 2 techniques", self.hunt("gaps")[1])
        self.assertEqual(checks.check(self.data), [])

    def test_a_gap_without_a_type_is_flagged(self):
        path = self.data / "techniques" / "T1053.005.toml"
        path.write_text(path.read_text(encoding="utf-8") + gap("Physical inspection."), encoding="utf-8")
        found = checks.check(self.data)
        self.assertEqual(len(found), 1, found)
        self.assertIn("techniques/T1053.005.toml: evasion 2: the gap has no type", found[0])
        self.assertIn("unclassified", self.hunt("gaps")[1])
        self.assertIn("Physical inspection.", self.hunt("gaps", "--type", "unclassified")[1])

    def test_what_else_is_flagged(self):
        path = self.data / "gaps" / "assigned.json"
        assigned = self.assigned()
        first = sorted(assigned)[0]
        for text, needle in (
            (json.dumps({**assigned, first: "made-up"}), "unknown type 'made-up'"),
            (json.dumps({**assigned, "T1059.001:0000000000000000": "other"}), "no plan has this gap"),
            ("[]", "gaps/assigned.json"),
            ("{", "gaps/assigned.json"),
        ):
            with self.subTest(needle=needle):
                path.write_text(text, encoding="utf-8")
                found = checks.check(self.data)
                self.assertTrue(any(needle in p for p in found), found)
        path.unlink()
        self.assertEqual(len([p for p in checks.check(self.data) if "has no type" in p]), 3)
        (self.data / "gaps" / "taxonomy.toml").write_text("[types.x]\ntitle = 1\n", encoding="utf-8")
        self.assertTrue(any("gaps/taxonomy.toml" in p for p in checks.check(self.data)))


if __name__ == "__main__":
    unittest.main()
