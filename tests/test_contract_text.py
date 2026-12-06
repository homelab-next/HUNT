"""docs/contract.md, the public text of the library contract, says what the code and the conformance test hold."""
import re
import unittest
from pathlib import Path

from attackhunt import context, contract, describe

REPO = Path(__file__).resolve().parent.parent
TEXT = REPO / "docs" / "contract.md"


class ContractText(unittest.TestCase):
    def setUp(self):
        self.assertTrue(TEXT.is_file(), "docs/contract.md is not written")
        self.said = TEXT.read_text(encoding="utf-8")

    def test_it_states_the_contract_s_number_and_its_sixteen_parts(self):
        self.assertIn(f"Contract number: **{contract.CONTRACT}**", self.said)
        self.assertEqual(re.findall(r"(?m)^## (\d+)\. ", self.said), [str(n) for n in range(1, 18)])

    def test_every_shared_word_is_in_it(self):
        words = [*contract.ERRORS, *contract.TIERS, *contract.ACTION_EFFECTS, *(name for name in describe.SCHEMAS if name not in (context.CONTEXT, context.BRIEF, context.PROPOSAL)),
                 *(word for word, _, _ in describe.STATUS)]
        self.assertEqual([word for word in words if f"`{word}`" not in self.said], [])

    def test_every_conformance_test_is_in_its_table(self):
        held = re.findall(r"def (test_\w+)", (REPO / "tests" / "test_contract.py").read_text(encoding="utf-8"))
        self.assertEqual([name for name in held if f"| `{name}` |" not in self.said], [])


if __name__ == "__main__":
    unittest.main()
