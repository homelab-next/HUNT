"""The README's 'Try it' commands and the first-use section of docs/usage.md: every command in them runs, in a copy of the repository as a newcomer would."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
# not run here: they fetch from the network or install into an environment
SKIPPED = ("git clone", "cd HUNT", "python3 -m venv", ". .venv/bin/activate", "pip install")

DETECTION = """title: Example
id: 00000000-aaaa-bbbb-cccc-000000000001
tags:
    - attack.t1053.005
logsource:
    product: windows
detection:
    selection:
        a: b
    condition: selection
"""


def section(title="Start here", page="docs/usage.md"):
    text = (REPO / page).read_text(encoding="utf-8")
    found = re.search(rf"(?ms)^## {title}$(.*?)(?=^## )", text)
    return found[1] if found else ""


def commands_of(said):
    found = [line.split("  #")[0].strip()
             for block in re.findall(r"(?ms)^```sh\n(.*?)^```", said) for line in block.splitlines()]
    return [c for c in found if c and not c.startswith("#") and not c.startswith(SKIPPED)]


class ReadmeTest(unittest.TestCase):
    def test_what_the_section_covers(self):
        said = section()
        self.assertTrue(said, "docs/usage.md has no 'Start here' section")
        for needle in ("pip install", "python3 -m attackhunt", "--section", "skeleton", "drafted", "reviewed", "tested",
                       "external", "not-covered", "--binding ocsf", "--rules-dir", "HUNT_RULES_DIR", "gaps",
                       "docs/testing.md", "Apache", "Detection Rule License", "BSD", "MITRE"):
            self.assertIn(needle, said)

    def test_every_command_runs(self):
        commands = commands_of(section())
        self.assertGreater(len(commands), 10)
        self.run_all(commands)

    def test_what_the_section_for_programs_names(self):
        said = section("For programs")
        self.assertTrue(said, "docs/usage.md has no 'For programs' section")
        for needle in ("describe --json", "--json", "catalogue --json", "hunt_describe", "hunt_get", "docs/contract.md"):
            self.assertIn(needle, said)

    def test_every_command_for_programs_runs(self):
        commands = commands_of(section("For programs"))
        self.assertGreaterEqual(len(commands), 3)
        self.run_all(commands)

    def run_all(self, commands):
        with tempfile.TemporaryDirectory() as temporary:
            copy = Path(temporary) / "HUNT"
            shutil.copytree(REPO / "attackhunt", copy / "attackhunt", ignore=shutil.ignore_patterns("__pycache__"))
            (Path(temporary) / "my-detections").mkdir()
            (Path(temporary) / "my-detections" / "example.yml").write_text(DETECTION, encoding="utf-8")
            (Path(temporary) / "my-tables.toml").write_text('[tables]\nprocess_activity = "mine"\n', encoding="utf-8")
            env = {k: v for k, v in os.environ.items() if k not in ("HUNT_RULES_DIR", "HUNT_TABLES", "PYTHONPATH")}
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            for command in commands:
                # "hunt" is the installed name of the same program
                line = re.sub(r"(^|(?<= ))hunt(?= )", f"{sys.executable} -m attackhunt", command)
                line = re.sub(r"^python3(?= )", sys.executable, line)
                with self.subTest(command=command):
                    done = subprocess.run(["bash", "-c", line], cwd=copy, env=env, capture_output=True, text=True,
                                          timeout=120)
                    self.assertEqual(done.returncode, 0, done.stderr[-500:])

    def test_what_the_readme_names(self):
        text = (REPO / "README.md").read_text(encoding="utf-8")
        said = section("Try it", "README.md")
        self.assertTrue(said, "the README has no 'Try it' section")
        for heading in ("Status", "Try it", "Commands", "What it does not do", "In the family", "Read more"):
            self.assertIn(f"## {heading}\n", text)
        for needle in ("Apache License 2.0", "unittest discover", "docs/family.md"):
            self.assertIn(needle, text)
        for page in re.findall(r"`(docs/[\w./-]+\.md)`", text):
            self.assertTrue((REPO / page).is_file(), page)

    def test_every_command_in_the_readme_runs(self):
        commands = commands_of(section("Try it", "README.md"))
        self.assertGreaterEqual(len(commands), 5)
        self.run_all(commands)

    def test_what_a_build_leaves_is_ignored(self):
        ignored = (REPO / ".gitignore").read_text(encoding="utf-8").splitlines()
        for line in ("build/", "*.egg-info/", ".venv/"):
            self.assertIn(line, ignored)


if __name__ == "__main__":
    unittest.main()
