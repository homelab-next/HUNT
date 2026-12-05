"""`catalogue --json`: the library-catalogue/1 snapshot another library matches its tasks against."""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from attackhunt import __version__, status
from attackhunt.library import Library
from attackhunt.model import SECTIONS
from support import IDS, PLAN, make_data
from test_cli import Base

REPO = Path(__file__).resolve().parent.parent
MARK = "zzprivatemarker"
OVERLAY = f'''[[rules]]
type = "sigma"
id = "{MARK}-id"
name = "{MARK} rule"
source = "{MARK} source"
status = "deployed"
note = "{MARK} note"
'''


def canonical_sha256(value):
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class CatalogueTest(Base):
    def catalogue(self, *args):
        code, out, err = self.hunt("catalogue", "--json", *args)
        self.assertEqual(code, 0, err)
        return json.loads(out)

    def items(self, *args):
        return {item["id"]: item for item in self.catalogue(*args)["items"]}

    def test_the_document(self):
        found = self.catalogue()
        self.assertEqual(sorted(found), ["content_sha256", "items", "library", "schema", "version", "vocab"])
        self.assertEqual((found["schema"], found["library"], found["version"], found["vocab"]),
                         ("library-catalogue/1", "hunt", __version__, {}))
        self.assertEqual([item["id"] for item in found["items"]], sorted(IDS))
        for item in found["items"]:
            self.assertEqual(sorted(k for k in item if k != "plan_sha256"),
                             ["action_effect", "id", "kind", "sections", "sha256", "status", "title"])
            self.assertEqual((item["kind"], item["action_effect"]), ("plan", "read-only"))
            self.assertRegex(item["sha256"], r"^[0-9a-f]{64}$")
        body = {k: v for k, v in found.items() if k != "content_sha256"}
        self.assertEqual(found["content_sha256"], canonical_sha256(body))

    def test_the_version_is_the_package_s(self):
        said = (REPO / "pyproject.toml").read_text(encoding="utf-8")
        self.assertEqual(re.search(r'(?m)^version = "(.*)"$', said)[1], __version__)

    def test_a_plan_s_hash_is_the_one_hash_and_the_outcome_name(self):
        items = self.items()
        code, out, err = self.hunt("hash", "T1059.001")
        self.assertEqual(code, 0, err)
        self.assertEqual(items["T1059.001"].get("plan_sha256"), re.search(r'plan_sha256 = "(\w+)"', out)[1])
        _, record, _ = self.hunt("outcome", "new", "T1059.001", "--platform", "Windows")
        self.assertIn(f'plan_sha256 = "{items["T1059.001"].get("plan_sha256")}"', record)

    def test_an_item_with_no_plan_has_no_plan_hash(self):
        items = self.items()
        self.assertIn("plan_sha256", items["T1059.001"])
        self.assertNotIn("plan_sha256", items["T1053.005"])
        self.assertNotIn("plan_sha256", items["T1595"])

    def test_a_rejected_plan_has_no_plan_hash(self):
        (self.data / "techniques" / "T1059.001.toml").write_text('author = "x"\nsurprise = 1\n', encoding="utf-8")
        _, out, _ = self.hunt("catalogue", "--json")
        items = {i["id"]: i for i in json.loads(out)["items"]}
        self.assertNotIn("plan_sha256", items["T1059.001"])

    def test_status_per_platform_as_status_computes_it(self):
        items = self.items()
        library = Library(self.data)
        for number, item in items.items():
            technique = library.technique(number)
            self.assertEqual(item["status"], {p.lower(): status.of(technique, p) for p in technique.platforms})
            self.assertEqual(item["title"], technique.name)
        self.assertEqual(items["T1059.001"]["status"],
                         {"windows": "drafted", "linux": "not-covered", "macos": "not-covered"})
        self.assertEqual(items["T1053.005"]["status"], {"windows": "skeleton"})
        self.assertEqual(set(items["T1595"]["status"].values()), {"external"})

    def test_a_review_record_changes_status_and_hash(self):
        others = self.items()
        before = others.pop("T1059.001")
        sha = Library(self.data).technique("T1059.001").hunt.sha256
        (self.data / "records" / "T1059.001.toml").write_text(
            f'[[review]]\nplan_sha256 = "{sha}"\nreviewer = "second-model"\ndate = "2026-01-02"\n'
            'verdict = "pass"\nnotes = "read"\n', encoding="utf-8")
        everything = self.items()
        after = everything["T1059.001"]
        self.assertEqual(after["status"]["windows"], "reviewed")
        self.assertNotEqual(after["sha256"], before["sha256"])
        self.assertEqual((before.get("plan_sha256"), after.get("plan_sha256")), (sha, sha))
        self.assertEqual({k: v for k, v in everything.items() if k != "T1059.001"}, others)

    def test_sections_are_the_ones_the_item_has(self):
        items = self.items()
        written = items["T1059.001"]["sections"]
        for name in ("summary", "detection", "hypothesis", "steps", "benign", "disposition", "next", "blind"):
            self.assertIn(name, written)
        self.assertEqual(written, [name for name in SECTIONS if name in written])
        for name in ("evasion", "sources", "rules"):
            self.assertNotIn(name, written)
        self.assertNotIn("steps", items["T1053.005"]["sections"])
        self.assertIn("summary", items["T1053.005"]["sections"])
        self.assertIn("evidence", written)
        self.assertNotIn("hypothesis", items["T1595"]["sections"])

    def test_a_changed_plan_changes_only_its_own_hash(self):
        before = self.catalogue()
        (self.data / "techniques" / "T1059.001.toml").write_text(
            PLAN.replace("office program", "mail program"), encoding="utf-8")
        after = self.catalogue()
        changed = [a["id"] for a, b in zip(after["items"], before["items"]) if a != b]
        self.assertEqual(changed, ["T1059.001"])
        self.assertNotEqual(after["content_sha256"], before["content_sha256"])

    def test_the_date_is_an_argument(self):
        plain, dated = self.catalogue(), self.catalogue("--date", "2026-12-05")
        self.assertEqual(dated.pop("taken"), "2026-12-05")
        self.assertEqual(dated, plain)
        for bad in ("2026-13-01", "20261205", "today"):
            code, out, _ = self.hunt("catalogue", "--json", "--date", bad)
            self.assertEqual((code, out), (2, ""), bad)

    def test_json_must_be_asked_for_and_no_private_option_is_taken(self):
        self.assertEqual(self.hunt("catalogue", "--json")[0], 0)
        self.assertEqual(self.hunt("catalogue")[0], 2)
        self.assertEqual(self.hunt("catalogue", "--json", "--rules-dir", str(self.data))[0], 2)

    def test_the_private_overlay_and_tables_never_appear(self):
        plain = self.hunt("catalogue", "--json")
        self.assertEqual(plain[0], 0, plain[2])
        with tempfile.TemporaryDirectory() as private:
            overlay = Path(private) / f"{MARK}-overlay"
            overlay.mkdir()
            for number in IDS:
                (overlay / f"{number}.toml").write_text(OVERLAY, encoding="utf-8")
            tables = Path(private) / f"{MARK}.toml"
            tables.write_text(f'[tables]\n"*" = "{MARK}_table"\n', encoding="utf-8")
            # the overlay is one that get does show
            code, out, _ = self.hunt("get", "T1053.005", "--section", "rules", "--rules-dir", str(overlay))
            self.assertIn(MARK, out)
            with mock.patch.dict(os.environ, {"HUNT_RULES_DIR": str(overlay), "HUNT_TABLES": str(tables)}):
                seen = self.hunt("catalogue", "--json")
        self.assertEqual(seen, plain)
        self.assertNotIn(MARK, seen[1] + seen[2])

    def test_a_rejected_plan_is_named_and_its_hunt_is_not_listed(self):
        (self.data / "techniques" / "T1059.001.toml").write_text('author = "x"\nsurprise = 1\n', encoding="utf-8")
        code, out, err = self.hunt("catalogue", "--json")
        self.assertEqual(code, 3)   # served, with something left out
        self.assertIn("T1059.001", err)
        found = json.loads(out)
        body = {k: v for k, v in found.items() if k != "content_sha256"}
        self.assertEqual(found["content_sha256"], canonical_sha256(body))
        item = {i["id"]: i for i in found["items"]}["T1059.001"]
        self.assertEqual(set(item["status"].values()), {"rejected"})
        self.assertNotIn("steps", item["sections"])

    def test_a_rejected_plan_is_rejected_wherever_its_status_is_said(self):
        (self.data / "techniques" / "T1059.001.toml").write_text('author = "x"\nsurprise = 1\n', encoding="utf-8")
        _, out, _ = self.hunt("get", "T1059.001", "--section", "summary")
        self.assertEqual(out.splitlines()[0], "status: rejected (the plan of this technique fails its checks)")
        _, out, _ = self.hunt("list", "--status", "skeleton")
        self.assertNotIn("T1059.001", out)
        code, out, err = self.hunt("list", "--status", "rejected")
        self.assertEqual((code, out.split()[:1]), (0, ["T1059.001"]), err)


class ProcessTest(unittest.TestCase):
    def test_the_shipped_data_gives_the_same_bytes_in_every_process(self):
        outputs = []
        for seed, locale in (("1", "C"), ("2", "C.UTF-8")):
            env = {**os.environ, "PYTHONHASHSEED": seed, "LC_ALL": locale, "PYTHONDONTWRITEBYTECODE": "1"}
            done = subprocess.run([sys.executable, "-m", "attackhunt", "catalogue", "--json"], cwd=REPO, env=env,
                                  capture_output=True, timeout=600)
            self.assertEqual(done.returncode, 0, done.stderr[-500:])
            outputs.append(done.stdout)
        self.assertEqual(outputs[0], outputs[1])
        found = json.loads(outputs[0])
        self.assertEqual([i["id"] for i in found["items"]], sorted(Library().skeletons))


if __name__ == "__main__":
    unittest.main()
