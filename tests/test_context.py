"""The context pack reader: it never raises for what is missing, and it checks every item."""
import json
import re
import tempfile
import unittest
from pathlib import Path

from attackhunt import context

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "context"
GOOD, EMPTY = FIXTURES / "good", FIXTURES / "empty"
SECRET_SHAPED = "AKIA" + "ABCDEFGHIJKLMNOP"

SOURCES = {"S1": {"title": "notes", "sha256": "a" * 64,
                  "lines": ["Intro.", "Nothing here.", "x", "The change-", "freeze runs till January."]}}
VOCAB = {"technique": {"T1053.005", "T1003"}, "platform": {"linux", "windows"}, "evidence": {"process-creation"}}


def item(**more):
    return {"id": "x-01", "origin": "supplied", "by": "person:a.rivera", "basis": "asserted", **more}


class Folder(tempfile.TemporaryDirectory):
    def __init__(self):
        import os
        super().__init__(dir="/dev/shm" if os.path.isdir("/dev/shm") else None)

    def __enter__(self):
        return self

    def write(self, name, text):
        path = Path(self.name) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path


class Loading(unittest.TestCase):
    def test_nothing_given_is_a_pack_with_no_items(self):
        with Folder() as bare, Folder() as notes:
            notes.write("a.txt", "some notes\n")
            for given in (None, "/no/such/folder", EMPTY, bare.name, notes.name):
                with self.subTest(given=given):
                    pack = context.load(given)
                    self.assertEqual(pack.items("people"), [])
                    self.assertTrue(pack.problems)
        self.assertIsNone(context.load(None).sha256)
        self.assertIsNone(context.load("/no/such/folder").sha256)

    def test_problems_hold_no_path(self):
        for given in ("/no/such/folder", EMPTY):
            self.assertNotIn(str(given), " ".join(context.load(given).problems))
            self.assertNotIn("/", " ".join(context.load(given).problems))

    def test_the_good_pack_loads_clean(self):
        pack = context.load(GOOD)
        self.assertEqual(pack.problems, [])
        self.assertEqual(pack.dropped, [])
        self.assertEqual(len(pack.items("objectives")), 2)
        self.assertRegex(pack.sha256, r"[0-9a-f]{64}")
        self.assertEqual(pack.sha256, context.load(GOOD).sha256)

    def test_key_order_does_not_change_the_hash(self):
        text = (GOOD / "context.toml").read_text(encoding="utf-8")
        flipped = re.sub(r'(?m)^(origin = .*)\n(by = .*)$', r"\2\n\1", text)
        self.assertNotEqual(text, flipped)
        with Folder() as one:
            one.write("context.toml", flipped)
            for name in ("sources/manifest.json", "sources/S1.txt", "acceptances.toml"):
                one.write(name, (GOOD / name).read_text(encoding="utf-8"))
            self.assertEqual(context.load(one.name).sha256, context.load(GOOD).sha256)

    def test_an_unknown_part_is_listed_and_is_not_a_problem(self):
        with Folder() as pack:
            pack.write("context.toml", 'schema = "library-context/1"\n[[zebra]]\nname = "x"\n')
            found = context.load(pack.name)
            self.assertEqual(found.unknown_parts, ["zebra"])
            self.assertEqual(found.problems, [])

    def test_a_file_that_is_not_toml_is_a_problem_not_a_crash(self):
        with Folder() as pack:
            pack.write("context.toml", "this = = is not toml")
            found = context.load(pack.name)
            self.assertTrue(found.problems)
            self.assertEqual(found.items("people"), [])

    def test_states_follow_the_acceptances(self):
        pack = context.load(GOOD)
        self.assertEqual({i["id"]: i["state"] for i in pack.items("objectives")}, {"o-01": "accepted", "o-02": "accepted"})
        self.assertEqual(pack.items("tests")[0]["state"], "proposed")
        self.assertEqual(pack.items("tools")[0]["origin"], "interpreted")


class Quotes(unittest.TestCase):
    def test_the_fold(self):
        self.assertTrue(context.quote_ok("Change  freeze", "the change-\nfreeze runs"))
        self.assertTrue(context.quote_ok("“freeze” runs", 'the "freeze" runs'))
        self.assertFalse(context.quote_ok("freeze lifted", "the freeze runs"))
        self.assertFalse(context.quote_ok("", "the freeze runs"))


class Checking(unittest.TestCase):
    def check(self, found, part="tools", by=None, **more):
        return context.check_item(found, part, more.get("sources", SOURCES), more.get("vocab", VOCAB), by)

    def test_a_quote_that_is_not_in_its_span(self):
        kept, why = self.check(item(basis="cited", cites=["S1:L2"], quote="change freeze runs", name="x"))
        self.assertIsNone(kept)
        self.assertEqual(why, "quote not found in S1:L2")
        kept, why = self.check(item(basis="cited", cites=["S1:L4-5"], quote="change freeze runs", name="x"))
        self.assertIsNotNone(kept, why)

    def test_a_quote_from_a_source_that_is_not_there(self):
        kept, why = self.check(item(basis="cited", cites=["S9:L1"], quote="a", name="x"))
        self.assertIsNone(kept)
        self.assertIn("S9", why)

    def test_a_model_cannot_assert(self):
        kept, why = self.check(item(by="model:x", origin="interpreted", basis="asserted", name="x"))
        self.assertIsNone(kept)
        self.assertIn("model:x", why)
        kept, _ = self.check(item(by="model:x", origin="interpreted", basis="inferred", name="x"))
        self.assertEqual(kept["basis"], "inferred")

    def test_a_model_cannot_write_a_state_or_say_supplied(self):
        self.assertIsNone(self.check(item(by="model:x", origin="interpreted", basis="inferred", state="accepted"))[0])
        self.assertIsNone(self.check(item(by="model:x", origin="supplied", basis="inferred"))[0])

    def test_nothing_may_relabel_or_relax(self):
        for key in ("status", "action_effect", "gate", "trust", "tier"):
            with self.subTest(key=key):
                kept, why = self.check(item(**{key: "tested"}), part="notes")
                self.assertIsNone(kept)
                self.assertIn(key, why)

    def test_a_default_is_only_ever_in_an_output(self):
        self.assertIsNone(self.check(item(origin="default"))[0])

    def test_defaults_for_what_is_missing(self):
        kept, _ = self.check({"name": "x"}, by="model:q")
        self.assertEqual((kept["origin"], kept["by"], kept["basis"]), ("interpreted", "model:q", "inferred"))
        kept, _ = self.check({"name": "x"}, by="person:p")
        self.assertEqual((kept["origin"], kept["basis"]), ("supplied", "asserted"))
        self.assertRegex(kept["id"], r"tools-[0-9a-f]{8}")

    def test_text_is_one_printable_line_and_capped(self):
        kept, note = self.check(item(name="a\nb\x00c\x1b[31m" + "z" * 900))
        self.assertTrue(kept["name"].isprintable())
        self.assertLessEqual(len(kept["name"]), 600)
        self.assertTrue(note)

    def test_a_secret_is_replaced_by_its_locator(self):
        kept, note = self.check(item(name="key " + SECRET_SHAPED, cites=["S1:L4"], quote="change-", basis="cited"))
        self.assertNotIn(SECRET_SHAPED, json.dumps(kept))
        self.assertIn("S1:L4", kept["name"])
        self.assertIn("secret", note)

    def test_the_wrong_type_is_dropped_and_an_unknown_key_is_noted(self):
        kept, why = self.check(item(priority="high"), part="objectives")
        self.assertIsNone(kept)
        self.assertIn("priority", why)
        kept, note = self.check(item(name="x", zebra="y"))
        self.assertNotIn("zebra", kept)
        self.assertIn("zebra", note)

    def test_ids_are_checked_in_the_vocabulary_and_never_substituted(self):
        kept, _ = self.check(item(attack=["t1053.005"]), part="objectives")
        self.assertEqual(kept["attack"], ["t1053.005"])
        found = context.unmapped(kept, "objectives", VOCAB)
        self.assertEqual(found[0]["value"], "t1053.005")
        self.assertEqual(found[0]["nearest"], ["T1053.005"])
        self.assertEqual(context.unmapped(item(attack=["T1053.005"]), "objectives", VOCAB), [])

    def test_a_float_is_refused(self):
        self.assertIsNone(self.check(item(priority=1.5), part="objectives")[0])


class States(unittest.TestCase):
    def setUp(self):
        self.item = item(name="x")
        self.row = {"item_sha256": context.item_sha256(self.item), "by": "person:b.chen", "date": "2026-12-06"}

    def test_accepted_only_by_a_person_with_a_matching_hash(self):
        self.assertEqual(context.state(self.item, [], SOURCES), "proposed")
        self.assertEqual(context.state(self.item, [self.row], SOURCES), "accepted")
        self.assertEqual(context.state(self.item, [{**self.row, "item_sha256": "0" * 64}], SOURCES), "proposed")
        self.assertEqual(context.state(self.item, [{**self.row, "by": "model:x"}], SOURCES), "proposed")
        self.assertEqual(context.state(self.item, [{**self.row, "by": "person:a.rivera"}], SOURCES), "proposed")

    def test_the_hash_ignores_the_state_and_key_order(self):
        self.assertEqual(context.item_sha256({**self.item, "state": "accepted"}), context.item_sha256(self.item))
        self.assertEqual(context.item_sha256(dict(reversed(list(self.item.items())))), context.item_sha256(self.item))

    def test_an_edited_item_that_was_accepted_is_stale(self):
        row = {**self.row, "item": "x-01"}
        edited = {**self.item, "name": "y"}
        self.assertEqual(context.state(edited, [row], SOURCES), "stale")

    def test_a_changed_source_makes_it_stale(self):
        cited = {**self.item, "cited_sha256": {"S1": "b" * 64}}
        row = {"item_sha256": context.item_sha256(cited), "by": "person:b.chen", "date": "2026-12-06"}
        self.assertEqual(context.state(cited, [row], {"S1": {"sha256": "b" * 64}}), "accepted")
        self.assertEqual(context.state(cited, [row], {"S1": {"sha256": "c" * 64}}), "stale")

    def test_an_old_as_of_is_stale_when_a_date_is_given(self):
        old = {**self.item, "as_of": "2024-01-01"}
        row = {"item_sha256": context.item_sha256(old), "by": "person:b.chen", "date": "2026-12-06"}
        self.assertEqual(context.state(old, [row], SOURCES), "accepted")
        self.assertEqual(context.state(old, [row], SOURCES, as_of="2026-12-06"), "stale")

    def test_acceptance_is_a_row_and_refuses_what_is_not_a_person(self):
        for who in ("model:x", "persona:y", "a.rivera", "person:", "person:a.rivera"):
            with self.subTest(who=who), self.assertRaises(ValueError):
                context.acceptance(self.item, who, "2026-12-06")
        with self.assertRaises(ValueError):
            context.acceptance(self.item, "person:b.chen", "yesterday")
        row = context.acceptance(self.item, "person:b.chen", "2026-12-06")
        self.assertEqual(set(row), {"item_sha256", "by", "date"})


class Block(unittest.TestCase):
    def test_no_pack_is_the_generic_block(self):
        self.assertEqual(context.block(context.load(None)),
                         {"pack_sha256": None, "fit": "generic", "used": [], "suggested": [], "defaults": [],
                          "missing": [], "refused": [], "unused": [], "questions": []})

    def test_fit_words(self):
        pack = context.load(GOOD)
        used = [{"part": "objectives", "item": "o-01", "state": "accepted"}]
        self.assertEqual(context.block(pack, used=used, parts_read=("objectives",))["fit"], "fitted")
        self.assertEqual(context.block(pack, used=used, parts_read=("objectives", "tests"))["fit"], "partly-fitted")
        proposed = [{"part": "objectives", "item": "o-01", "state": "proposed"}]
        self.assertEqual(context.block(pack, used=proposed, parts_read=("objectives",))["fit"], "partly-fitted")
        self.assertEqual(context.block(pack, parts_read=("objectives",))["fit"], "generic")

    def test_parts_the_library_does_not_read_are_unused(self):
        found = context.block(context.load(GOOD), parts_read=("objectives",))
        self.assertIn("people", found["unused"])
        self.assertNotIn("objectives", found["unused"])


class Source(unittest.TestCase):
    def test_what_the_module_may_not_touch(self):
        text = (Path(context.__file__)).read_text(encoding="utf-8")
        for name in ("import time", "import socket", "datetime.now", "os.environ", "import random", "urllib", "subprocess"):
            self.assertNotIn(name, text)
        self.assertNotRegex(text, r"/home/")


if __name__ == "__main__":
    unittest.main()
