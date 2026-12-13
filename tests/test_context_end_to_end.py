"""A folder with one invented text file, to a fitted answer, with no model: and the README's commands run."""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from attackhunt import cli, context, context_cli, contract
from attackhunt.library import Library
from test_readme import commands_of, section

REPO = Path(__file__).resolve().parent.parent
PRIVATE = ("HUNT_RULES_DIR", "HUNT_TABLES", "FAMILY_PRIVATE_DIR")


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    clean = {k: v for k, v in os.environ.items() if k not in PRIVATE}
    from unittest import mock
    with mock.patch.dict(os.environ, clean, clear=True), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(args))
    return code, out.getvalue(), err.getvalue()


class EndToEnd(unittest.TestCase):
    def test_from_a_text_file_to_a_fitted_list_with_no_model(self):
        folder = tempfile.mkdtemp(dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
        try:
            notes = Path(folder, "notes.txt")
            notes.write_text("Incident review.\nWe saw T1059.001 used on the build host.\nNothing else.\n",
                             encoding="utf-8")
            pack = Path(folder, "pack")
            self.assertEqual(run("context", "intake", str(pack), str(notes))[0], 0)
            found = json.loads(run("context", "candidates", str(pack), "--json")[1])["data"]["candidates"]
            self.assertIn("T1059.001", [c["value"] for c in found])
            # the code interpreter writes a proposal
            library = Library()
            proposal = context_cli.propose(context.load(pack), library)
            self.assertEqual({i["by"] for i in proposal["item"]}, {"hunt:candidates"})
            Path(pack, "proposals").mkdir()
            Path(pack, "proposals", "candidates.toml").write_text(context_cli.proposal_toml(proposal), encoding="utf-8")
            checked = json.loads(run("context", "check", str(pack), str(Path(pack, "proposals", "candidates.toml")),
                                     "--json")[1])["data"]
            self.assertEqual([k["origin"] for k in checked["kept"]], ["derived"])
            self.assertEqual(checked["dropped"], [])
            # they choose an order, so they wait
            before = json.loads(run("list", "--context", str(pack), "--json")[1])
            self.assertEqual([s["item"] for s in before["context"]["suggested"]], ["cand-t1059-001"])
            self.assertEqual(before["context"]["used"], [])
            self.assertEqual(before["context"]["fit"], "generic")
            self.assertNotIn("asked_by", json.dumps(before["data"]["items"]))
            # a person accepts
            item = context.load(pack).items("threats")[0]
            row = {**context.acceptance(item, "person:test", "2026-12-06"), "item": item["id"]}
            context_cli.append_acceptances(pack, [row])
            after = json.loads(run("list", "--context", str(pack), "--json")[1])
            self.assertEqual([u["item"] for u in after["context"]["used"]], ["cand-t1059-001"])
            self.assertEqual(after["context"]["fit"], "partly-fitted")
            self.assertEqual(after["data"]["items"][0]["id"], "T1059.001")
            self.assertEqual(after["context"]["suggested"], [])
        finally:
            shutil.rmtree(folder)


class Readme(unittest.TestCase):
    def test_every_command_of_the_section_runs_and_exits_zero(self):
        commands = commands_of(section("Bring what you have", "docs/context.md"))
        self.assertGreaterEqual(len(commands), 7)
        temporary = tempfile.mkdtemp(dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
        try:
            copy = Path(temporary) / "HUNT"
            shutil.copytree(REPO / "attackhunt", copy / "attackhunt", ignore=shutil.ignore_patterns("__pycache__"))
            env = {k: v for k, v in os.environ.items() if k not in (*PRIVATE, "PYTHONPATH")}
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            for command in commands:
                line = re.sub(r"(^|(?<= ))hunt(?= )", f"{sys.executable} -m attackhunt", command)
                with self.subTest(command=command):
                    done = subprocess.run(["bash", "-c", line], cwd=copy, env=env, capture_output=True, text=True,
                                          timeout=120)
                    self.assertEqual(done.returncode, 0, done.stderr[-500:])
        finally:
            shutil.rmtree(temporary)

    def test_the_text_names_what_it_must(self):
        said = section("Bring what you have", "docs/context.md")
        for needle in ("--context", "FAMILY_PRIVATE_DIR", "docs/context.md", "context accept", "proposed"):
            self.assertIn(needle, said)

    def test_the_public_text_holds_the_schemas_and_the_one_folder_layout(self):
        text = (REPO / "docs" / "context.md").read_text(encoding="utf-8")
        for needle in (context.CONTEXT, context.BRIEF, context.PROPOSAL, "FAMILY_PRIVATE_DIR", "hunt/", "--rules-dir",
                       "HUNT_RULES_DIR"):
            self.assertIn(needle, text)


if __name__ == "__main__":
    unittest.main()
