"""Nothing in the repository may name a real address or a home folder."""
import re
import subprocess
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
ADDRESS = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d]|\.\d)")
HOME = re.compile(r"/home/[a-z][a-z0-9_-]*/|C:\\\\Users\\\\(?!(?:Public|foo|user|username|Default)(?![A-Za-z0-9]))[A-Za-z]")
DOCUMENTATION = {(192, 0, 2), (198, 51, 100), (203, 0, 113)}


def allowed(parts):
    return parts[0] == 127 or set(parts) <= {0} or set(parts) <= {255} or tuple(parts[:3]) in DOCUMENTATION


def tracked():
    out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=REPO, capture_output=True, text=True, check=True)
    for name in out.stdout.splitlines():
        path = REPO / name
        data = path.read_bytes() if path.is_file() else b""
        if b"\0" not in data:
            yield name, data.decode("utf-8", "replace")


class Hygiene(unittest.TestCase):
    def test_no_address_outside_loopback_and_the_documentation_ranges(self):
        hits = []
        for name, text in tracked():
            for number, line in enumerate(text.splitlines(), 1):
                for found in ADDRESS.finditer(line):
                    parts = [int(p) for p in found.groups()]
                    if all(p <= 255 for p in parts) and not allowed(parts):
                        hits.append(f"{name}:{number}")
        self.assertEqual(hits, [])

    def test_no_home_folder(self):
        self.assertEqual([name for name, text in tracked() if name != "tests/test_hygiene.py" and HOME.search(text)], [])


if __name__ == "__main__":
    unittest.main()
