"""Every TOML text HUNT writes reads back, whatever characters the input holds."""

import tomllib
import unittest

from attackhunt import context_cli, draft, outcome, rules, tomlstr

NASTY = "a\x7fb\x00c\x1bd\ne\"f\\g h\x85i"


class TomlStrTest(unittest.TestCase):
    def test_every_forbidden_character_is_escaped(self):
        for char in [chr(n) for n in range(0x20)] + ["\x7f", '"', "\\"]:
            self.assertEqual(tomllib.loads(f"k = {tomlstr.quote(char)}")["k"], char, repr(char))
        self.assertEqual(tomllib.loads(f"k = {tomlstr.quote([NASTY, 'x'])}")["k"], [NASTY, "x"])

    def test_half_a_character_is_refused(self):
        with self.assertRaises(ValueError):
            tomlstr.quote("a\ud800b")

    def test_the_rule_file_reads_back(self):
        entry = {"type": "sigma", "id": "i", "name": NASTY, "source": "s", "url": "u", "status": "public"}
        read = tomllib.loads(rules._toml([entry], {}, "h").decode("utf-8"))
        self.assertEqual(read["rules"][0]["name"], NASTY)

    def test_the_author_line_reads_back(self):
        read = tomllib.loads(draft.finalise('[plan]\nx = "y"\n', NASTY))
        self.assertEqual(read["author"], NASTY)

    def test_the_outcome_template_quote_reads_back(self):
        self.assertEqual(tomllib.loads(f"k = {outcome._quoted(NASTY)}")["k"], NASTY)

    def test_the_proposal_reads_back(self):
        proposal = {"schema": "s", "library": NASTY, "mode": "m", "by": "b", "item": [{"why": NASTY, "l": [NASTY]}]}
        read = tomllib.loads(context_cli.proposal_toml(proposal))
        self.assertEqual((read["library"], read["item"][0]["why"], read["item"][0]["l"]), (NASTY, NASTY, [NASTY]))


if __name__ == "__main__":
    unittest.main()
