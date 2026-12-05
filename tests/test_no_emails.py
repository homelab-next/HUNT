import re, unittest
from pathlib import Path

from attackhunt import credits, rules

DATA = Path(__file__).resolve().parent.parent / "attackhunt" / "data"
ADDRESS = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class NoEmailAddresses(unittest.TestCase):
    def test_a_name_is_kept_and_its_address_dropped(self):
        self.assertEqual(credits.names("Ann Writer <ann@example.com>, Bo (bo@example.org)"), "Ann Writer, Bo")
        self.assertEqual(credits.names("carol@example.net"), "carol")

    def test_no_committed_data_file_holds_one(self):
        hits = [str(p.relative_to(DATA)) for p in DATA.rglob("*") if p.is_file() and p.parts[-2] in ("credits", "rules")
                and ADDRESS.search(p.read_text("utf-8"))]
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
