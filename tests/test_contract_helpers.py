"""The shared helpers of the library contract: one canonical form, one hash, one answer shape."""
import json
import unittest

from attackhunt import __version__, catalogue, contract

SAMPLE = {"b": [1, {"d": "é", "c": None}], "a": {"z": True, "y": "x\n\t"}}
KEYS = ["command", "cut", "data", "library", "notes", "ok", "private", "schema", "trust", "version"]


class Constants(unittest.TestCase):
    def test_the_words_of_the_contract(self):
        self.assertEqual((contract.TOKEN, contract.CONTRACT), ("hunt", 1))
        self.assertEqual((contract.ANSWER, contract.DESCRIBE), ("library-answer/1", "library-describe/1"))
        self.assertEqual(contract.TIERS, ("none", "draft", "checked", "proven"))
        self.assertEqual(contract.ACTION_EFFECTS, ("read-only", "changes", "destructive"))
        self.assertEqual(contract.ERRORS, {
            "unknown-id": 2, "unknown-section": 2, "unknown-platform": 2, "unknown-argument": 2, "bad-input": 2,
            "rejected": 1, "incomplete": 3, "not-built": 1, "too-large": 1, "rate-limited": 1, "internal": 1})


class Bytes(unittest.TestCase):
    def test_canonical(self):
        self.assertEqual(contract.canonical({"b": 1, "a": "é"}), b'{"a":"\xc3\xa9","b":1}')
        with self.assertRaises(ValueError):
            contract.canonical(float("nan"))

    def test_the_hash_is_the_catalogue_s(self):
        self.assertEqual(contract.sha256(SAMPLE), catalogue._sha256(SAMPLE))

    def test_dumps_reads_back_and_ends_with_one_newline(self):
        found = contract.answer("get", SAMPLE)
        text = contract.dumps(found)
        self.assertEqual(json.loads(text), found)
        self.assertTrue(text.endswith("}\n") and not text.endswith("\n\n"))


class Answers(unittest.TestCase):
    def test_trust(self):
        self.assertEqual(contract.trust("drafted"), {"status": "drafted", "scope": None, "line": ""})
        self.assertEqual(contract.trust({"linux": "tested"}, "platform", "status: tested (linux)"),
                         {"status": {"linux": "tested"}, "scope": "platform", "line": "status: tested (linux)"})

    def test_an_answer(self):
        found = contract.answer("get", {"id": "T1001"})
        self.assertEqual(sorted(found), KEYS)
        self.assertEqual((found["schema"], found["library"], found["version"], found["command"]),
                         ("library-answer/1", "hunt", __version__, "get"))
        self.assertIs(found["ok"], True)
        self.assertEqual((found["private"], found["trust"], found["notes"], found["cut"]), (False, None, [], False))

    def test_a_failure(self):
        found = contract.failure("get", "unknown-id", "m", nearest=["T1699"])
        self.assertNotIn("data", found)
        self.assertIs(found["ok"], False)
        self.assertEqual(found["error"], {"code": "unknown-id", "message": "m", "problems": [], "nearest": ["T1699"]})
        self.assertEqual(sorted(found), sorted([*(k for k in KEYS if k != "data"), "error"]))
        with self.assertRaises(ValueError):
            contract.failure("get", "no-such-code", "m")

    def test_no_control_character_but_newline_and_tab_goes_out(self):
        dirty = "a\x1b[2J\rb\udcff\n\t "
        clean = "a [2J b \n\t "
        self.assertEqual(contract.answer("get", {"text": [dirty]}, notes=[dirty])["data"]["text"], [clean])
        self.assertEqual(contract.answer("get", {}, notes=[dirty])["notes"], [clean])
        found = contract.failure("get", "bad-input", dirty, problems=[dirty], nearest=[dirty])["error"]
        self.assertEqual((found["message"], found["problems"], found["nearest"]), (clean, [clean], [clean]))


if __name__ == "__main__":
    unittest.main()
