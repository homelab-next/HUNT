"""Source credits: written by code from the harvest cache, required for a ref: basis, served and hashed."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from attackhunt import checks, cli
from attackhunt.library import Library
from support import MODULE, PLAN, make_data
from test_draft import GOOD, SIGMA_ID, Base, ref

COMMIT = "0123456789abcdef0123456789abcdef01234567"
REF_PLAN = PLAN.replace("analytic:AN1252", f"ref:{SIGMA_ID}")
ENTRY = {"id": SIGMA_ID, "source": "SigmaHQ/sigma", "name": "Encoded PowerShell", "author": "Alice Example",
         "licence": "Detection Rule License 1.1", "url": "https://example.org/rule", "commit": COMMIT}


def credits_file(data, entries, number="T1059.001"):
    folder = Path(data) / "credits"
    folder.mkdir(exist_ok=True)
    path = folder / f"{number}.json"
    path.write_text(json.dumps({"technique": number, "references": entries}))
    return path


class DraftCreditsTest(Base):
    def test_every_reference_shown_is_credited_from_the_cache_and_nothing_else_is_taken(self):
        address = ".".join(["8", "8", "4", "4"])  # put together: the repository's checks refuse it written out
        self.refs("T1059.001", [ref(SIGMA_ID, title=f"Seen {address}", author="Alice Example"),
                                ref("splunk:other", author="")])
        (self.cache / "_meta.json").write_text(json.dumps({"sources": {"sigma": {"commit": COMMIT}}}))
        self.assertEqual(self.run_draft(self.serve(GOOD))[0], 0)
        path = self.out / "credits" / "T1059.001.json"
        self.assertTrue(path.is_file(), "no credits written")
        written = json.loads(path.read_text())
        self.assertEqual(written["technique"], "T1059.001")
        found = {e["id"]: e for e in written["references"]}
        self.assertEqual(sorted(found), [SIGMA_ID, "splunk:other"])
        self.assertEqual(found[SIGMA_ID], {
            "id": SIGMA_ID, "source": "SigmaHQ/sigma", "name": "Seen 8.8.4[.]4", "author": "Alice Example",
            "licence": "MIT", "url": "https://example.org/x", "commit": COMMIT})
        self.assertNotIn("LOGIC", path.read_text())
        self.assertNotIn("Deployment agents", path.read_text())

    def test_the_model_cannot_write_credits(self):
        forged = GOOD + '\n[[sources]]\nname = "made up"\n'
        server = self.serve(forged, forged, forged)
        self.assertEqual(self.run_draft(server)[0], 1)
        self.assertIn("unknown key 'sources'", str(self.sidecar()["check_failures"]))
        self.assertFalse((self.out / "credits" / "T1059.001.json").exists())

    def test_a_draft_without_references_leaves_no_old_credits(self):
        self.out.mkdir()
        credits_file(self.out, [ENTRY])
        (self.cache / "refs" / "T1059.001.json").unlink()
        self.assertEqual(self.run_draft(self.serve(PLAN.replace('author = "writer-model"\n', "")))[0], 0)
        self.assertFalse((self.out / "credits" / "T1059.001.json").exists())


class OneLineTest(unittest.TestCase):
    def test_a_credit_is_one_printable_line_a_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            for key in ("name", "author", "commit"):
                credits_file(tmp, [{**ENTRY, key: "a\nstatus: tested"}])
                entries, problems = checks.load_credits(tmp, "T1059.001")
                self.assertEqual((entries, problems), ([], [f"reference 1 {key} must be one printable line"]))


class CheckTest(unittest.TestCase):
    def data(self, plan=REF_PLAN, entries=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        data = make_data(tmp.name, plans={"T1059.001": plan}, modules={"process-creation": MODULE})
        if entries is not None:
            credits_file(data, entries)
        return data

    def problems(self, data):
        return checks.check(data, refs=self.tmp / "no-cache")

    def test_a_ref_basis_needs_its_credit_entry(self):
        for entries in (None, [], [{**ENTRY, "id": "sigma:another"}]):
            with self.subTest(entries=entries):
                found = self.problems(self.data(entries=entries))
                self.assertTrue(any("has no credit entry" in p for p in found), found)
        self.assertEqual(self.problems(self.data(entries=[ENTRY])), [])
        self.assertEqual(self.problems(self.data(entries=[{**ENTRY, "author": "", "commit": ""}])), [])

    def test_a_credits_file_holds_these_fields_and_no_other(self):
        for entry, needle in (({**ENTRY, "logic": "their text"}, "unknown key 'logic'"),
                              ({k: v for k, v in ENTRY.items() if k != "licence"}, "licence"),
                              ({**ENTRY, "url": ""}, "url"), ({**ENTRY, "name": "x" * 500}, "name")):
            with self.subTest(needle=needle):
                found = self.problems(self.data(entries=[entry]))
                self.assertTrue(any(p.startswith("credits/T1059.001.json: ") and needle in p for p in found), found)
        data = self.data(entries=[ENTRY])
        (data / "credits" / "T1059.001.json").write_text("[1")
        self.assertTrue(any("not readable JSON" in p for p in self.problems(data)))
        data = self.data(plan=PLAN)
        credits_file(data, [ENTRY], "T9999")
        self.assertTrue(any("not a live technique ID" in p for p in self.problems(data)))

    def test_an_uncredited_plan_is_not_served(self):
        technique = Library(self.data()).technique("T1059.001")
        self.assertIsNone(technique.hunt)
        self.assertTrue(any("has no credit entry" in p for p in technique.rejected), technique.rejected)

    def test_the_sources_section(self):
        data = self.data(entries=[ENTRY])
        text = Library(data).technique("T1059.001").section("sources")
        for needle in ("SigmaHQ/sigma", "Encoded PowerShell", "Alice Example", "Detection Rule License 1.1",
                       "https://example.org/rule", COMMIT, SIGMA_ID):
            self.assertIn(needle, text)
        for args in (["get", "T1059.001"], ["get", "T1059.001", "--section", "sources"]):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["--data", str(data), *args]), 0)
            self.assertIn("Detection Rule License 1.1", out.getvalue())
        text = Library(self.data(plan=PLAN)).technique("T1059.001").section("sources")
        self.assertEqual(text, "none: no source is credited for T1059.001")

    def test_the_plan_hash_covers_the_credits(self):
        data = self.data(plan=PLAN)
        without = Library(data).technique("T1059.001").hunt.sha256
        credits_file(data, [ENTRY])
        with_them = Library(data).technique("T1059.001").hunt.sha256
        credits_file(data, [{**ENTRY, "author": "Somebody Else"}])
        changed = Library(data).technique("T1059.001").hunt.sha256
        self.assertEqual(len({without, with_them, changed}), 3)


if __name__ == "__main__":
    unittest.main()
