import json, tempfile, unittest
from pathlib import Path

from attackhunt import credits


class CreditCommand(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.cache, self.data = root / "cache", root / "data"
        (self.cache / "refs").mkdir(parents=True)
        refs = [{"id": "sigma:aaa", "source": "sigma", "title": "One", "author": "A. Writer", "licence": "DRL 1.1", "url": "https://example.invalid/one"},
                {"id": "atomic:bbb", "source": "atomic", "title": "Two", "author": "B", "licence": "MIT", "url": "https://example.invalid/two"}]
        (self.cache / "refs" / "T1059.001.json").write_text(json.dumps({"technique": "T1059.001", "references": refs}))

    def tearDown(self):
        self.tmp.cleanup()

    def run_it(self, *args):
        return credits.main([*args, "--cache", str(self.cache), "--data", str(self.data)])

    def test_credits_the_ids_given_and_the_plans_ref_bases(self):
        plan = Path(self.tmp.name) / "T1059.001.toml"
        plan.write_text('[[steps]]\nbasis = "ref:sigma:aaa"\n')
        self.assertEqual(self.run_it("T1059.001", "--plan", str(plan), "--used", "atomic:bbb"), 0)
        got = json.loads((self.data / "credits" / "T1059.001.json").read_text())
        self.assertEqual([r["id"] for r in got["references"]], ["atomic:bbb", "sigma:aaa"])
        self.assertEqual(got["references"][1]["author"], "A. Writer")

    def test_an_id_the_cache_does_not_hold_is_refused(self):
        self.assertEqual(self.run_it("T1059.001", "--used", "sigma:nope"), 2)
        self.assertFalse((self.data / "credits" / "T1059.001.json").exists())


if __name__ == "__main__":
    unittest.main()
