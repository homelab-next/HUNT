"""`describe --json`: what a program that has never seen HUNT reads first."""
import contextlib
import io
import unittest

from attackhunt import __version__, cli, contract, describe, status
from attackhunt.model import HUNT_SECTIONS, SECTIONS


def hunt(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(args))
        except SystemExit as stop:
            code = stop.code
    return code, out.getvalue(), err.getvalue()


class DescribeTest(unittest.TestCase):
    def test_the_command_prints_the_document(self):
        self.assertEqual(hunt("describe", "--json"), (0, contract.dumps(describe.build()), ""))

    def test_no_data_folder_is_read(self):
        self.assertEqual(hunt("--data", "/no/such/folder", "describe", "--json"), hunt("describe", "--json"))

    def test_json_must_be_asked_for(self):
        self.assertEqual(hunt("describe")[0], 2)

    def test_the_head(self):
        said = describe.build()
        self.assertEqual((said.get("schema"), said.get("contract"), said.get("library"), said.get("version")),
                         ("library-describe/1", 1, "hunt", __version__))
        self.assertEqual(said.get("title"), "Hunt plans for MITRE ATT&CK techniques")

    def test_the_status_words_are_the_library_s(self):
        words = [entry["word"] for entry in describe.build()["vocab"]["status"]]
        self.assertEqual(len(words), len(set(words)))
        self.assertEqual(set(words), set(status.STATUSES))
        entries = describe.build()["vocab"]["status"]
        self.assertEqual({e["word"]: e["tier"] for e in entries},
                         {"not-covered": "none", "skeleton": "none", "external": "none", "rejected": "none",
                          "drafted": "draft", "reviewed": "checked", "tested": "proven"})
        ranks = [contract.TIERS.index(e["tier"]) for e in entries]
        self.assertEqual(ranks, sorted(ranks))   # weakest first
        self.assertTrue(all(e["means"] and "\n" not in e["means"] for e in entries))

    def test_a_new_word_with_nothing_usable_there_is_looked_at_by_who_matches_the_catalogue(self):
        # Strat2Task counts a match on one of these as weak (its model.WEAK); a new one must be added there first
        weak = {"not-covered", "skeleton", "external", "rejected"}
        self.assertEqual({word for word, tier, _ in describe.STATUS if tier == "none"}, weak)

    def test_the_other_words(self):
        vocab = describe.build()["vocab"]
        self.assertEqual([s["name"] for s in vocab.get("sections", [])], list(SECTIONS))
        self.assertEqual([s["name"] for s in vocab["sections"] if s["per_platform"]], list(HUNT_SECTIONS))
        self.assertTrue(all(s["title"] for s in vocab["sections"]))
        self.assertEqual((vocab.get("dispositions"), vocab.get("action_effect"), vocab.get("kinds"), vocab.get("gates"),
                          vocab.get("status_scope")),
                         (["confirm", "refute", "open"], ["read-only"], ["plan"], [], "platform"))

    def test_the_schemas_and_commands(self):
        said = describe.build()
        self.assertEqual(said["schemas"].get("library-catalogue/1"),
                         {"private": False, "hash": {"field": "content_sha256",
                                                     "without": ["content_sha256", "taken"]},
                          "maps": ["items[].status"]})
        self.assertIn("library-describe/1", said["schemas"])
        self.assertEqual((said["schemas"]["hunt-outcome/1"]["private"], said["schemas"]["hunt-outcome/1"]["form"]),
                         (True, "toml"))
        names = [command["name"] for command in said["commands"]]
        self.assertEqual(names[:2], ["describe", "catalogue"])
        self.assertEqual(said["exit"].get("3"), "served, incomplete")
        self.assertEqual(said["limits"], {"text": 60000, "list": 200})
        self.assertEqual(said["private_inputs"],
                         ["--data", "--rules-dir", "--tables", "--context", "HUNT_RULES_DIR", "HUNT_TABLES",
                          "FAMILY_PRIVATE_DIR"])


if __name__ == "__main__":
    unittest.main()
