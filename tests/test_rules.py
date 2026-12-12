"""Rules per technique: references only, a public layer from the harvest and a private overlay."""
import contextlib
import io
import json
import os
import re
import tarfile
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from attackhunt import checks, cli, rules
from attackhunt.library import DATA, Library
from support import MODULE, PLAN, TRIAGE, make_data, write_pins

REPO = Path(__file__).resolve().parent.parent

PUBLIC = '''more = { suricata = 7 }

[[rules]]
type = "sigma"
id = "aaaa1111-0000-0000-0000-000000000001"
name = "Encoded PowerShell"
source = "sigma"
url = "https://github.com/SigmaHQ/sigma/blob/abc/rules/x.yml"
status = "public"
author = "A. Writer"
licence = "Detection Rule License 1.1"

[[rules]]
type = "suricata"
id = "2000001"
name = "ET MALWARE Something"
source = "et-open"
status = "public"
'''

PRIVATE = '''[[rules]]
type = "sigma"
id = "bbbb2222-0000-0000-0000-000000000002"
name = "Our PowerShell rule"
source = "private"
status = "deployed"
note = "tuned for the admin hosts"
'''

SIGMA = '''title: Mine
id: cccc3333-0000-0000-0000-000000000003
author: Me
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    product: windows
detection:
    selection:
        CommandLine|contains: 'SECRET-BODY'
    condition: selection
'''

UNTAGGED = '''title: No tag
id: dddd4444-0000-0000-0000-000000000004
tags:
    - attack.execution
logsource:
    product: windows
detection:
    selection:
        a: b
    condition: selection
'''

SURICATA = ('alert tcp any any -> any any (msg:"LOCAL beacon; one"; content:"SECRET-BODY"; sid:9000001; rev:1; '
            'metadata:created_at 2026_01_01, mitre_technique_id T1059, mitre_technique_name x, '
            'mitre_technique_id T1053.005;)\n'
            'alert tcp any any -> any any (msg:"LOCAL untagged"; sid:9000002; rev:1;)\n'
            '#alert tcp any any -> any any (msg:"off"; sid:9000003; metadata:mitre_technique_id T1059;)\n')


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.data = make_data(tmp.name, plans={"T1059.001": PLAN, "T1136": TRIAGE},
                              modules={"process-creation": MODULE})
        (self.data / "rules").mkdir()
        (self.data / "rules" / "T1059.001.toml").write_text(PUBLIC, encoding="utf-8")
        self.private = self.tmp / "private"
        self.private.mkdir()
        (self.private / "T1059.001.toml").write_text(PRIVATE, encoding="utf-8")
        patch = mock.patch.dict(os.environ)
        patch.start()
        self.addCleanup(patch.stop)
        os.environ.pop("HUNT_RULES_DIR", None)

    def run_main(self, main, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(args)
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue(), err.getvalue()

    def hunt(self, *args):
        return self.run_main(cli.main, ["--data", str(self.data), *args])

    def rules(self, *args):
        return self.run_main(rules.main, list(args))


class SectionTest(Base):
    def test_the_public_layer(self):
        code, out, err = self.hunt("get", "T1059.001", "--section", "rules")
        self.assertEqual(code, 0, err)
        self.assertTrue(out.startswith("status: "), out)
        for needle in ("Encoded PowerShell", "A. Writer", "Detection Rule License 1.1",
                       "aaaa1111-0000-0000-0000-000000000001", "https://github.com/SigmaHQ/sigma/blob/abc",
                       "ET MALWARE Something", "2000001", "and 7 more suricata"):
            self.assertIn(needle, out)
        self.assertNotIn("PRIVATE", out)

    def test_the_private_overlay_by_flag_and_by_environment(self):
        code, out, err = self.hunt("get", "T1059.001", "--section", "rules", "--rules-dir", str(self.private))
        self.assertEqual(code, 0, err)
        self.assertIn("PRIVATE [sigma] Our PowerShell rule (deployed", out)
        self.assertIn("tuned for the admin hosts", out)
        self.assertIn("Encoded PowerShell", out)
        os.environ["HUNT_RULES_DIR"] = str(self.private)
        self.assertEqual(self.hunt("get", "T1059.001", "--section", "rules")[1], out)

    def test_a_private_entry_of_a_public_rule_is_shown_once(self):
        (self.private / "T1059.001.toml").write_text(
            PRIVATE.replace("bbbb2222-0000-0000-0000-000000000002", "aaaa1111-0000-0000-0000-000000000001"),
            encoding="utf-8")
        _, out, _ = self.hunt("get", "T1059.001", "--section", "rules", "--rules-dir", str(self.private))
        self.assertEqual(out.count("aaaa1111-0000"), 1)
        self.assertIn("PRIVATE", out)

    def test_none_and_the_sub_techniques(self):
        code, out, _ = self.hunt("get", "T1053.005", "--section", "rules")
        self.assertEqual(code, 0)
        self.assertIn("none: no rule is listed for T1053.005", out)
        _, out, _ = self.hunt("get", "T1059", "--section", "rules")
        self.assertIn("sub-techniques with rules: T1059.001 (9)", out)

    def test_not_part_of_the_whole_plan_or_the_hash(self):
        self.assertNotIn("Encoded PowerShell", self.hunt("get", "T1059.001")[1])
        before = Library(self.data).technique("T1059.001").hunt.sha256
        (self.data / "rules" / "T1059.001.toml").unlink()
        self.assertEqual(Library(self.data).technique("T1059.001").hunt.sha256, before)

    def test_a_missing_rules_folder_is_refused(self):
        code, out, err = self.hunt("get", "T1059.001", "--section", "rules", "--rules-dir", str(self.tmp / "nothing"))
        self.assertEqual((code, out), (2, ""))
        self.assertIn("rules folder", err)


class CheckTest(Base):
    def test_clean(self):
        self.assertEqual(self.hunt("check")[:2], (0, "clean\n"))
        self.assertEqual(self.hunt("check", "--rules-dir", str(self.private))[:2], (0, "clean\n"))

    def test_what_is_refused(self):
        for text, needle in (
            (PRIVATE.replace('"sigma"\nid', '"kql"\nid'), "type must be one of"),
            (PRIVATE.replace('"deployed"', '"live"'), "status must be one of"),
            (PRIVATE + 'detection = "x"\n', "unknown key 'detection'"),
            (PRIVATE.replace('id = "bbbb2222-0000-0000-0000-000000000002"\n', ""), "id must be"),
            (PRIVATE.replace("tuned for the admin hosts", "x" * 301), "note must be"),
            (PRIVATE.replace('"tuned for the admin hosts"', '"""a\nb"""'), "note must be"),
            (PRIVATE + 'url = "file:///x"\n', "url must be"),
            ("rules = 3\n", "rules must be a list of tables"),
        ):
            for folder, extra, label in ((self.data / "rules", [], "rules"),
                                         (self.private, ["--rules-dir", str(self.private)], "private rules")):
                with self.subTest(needle=needle, label=label):
                    path = folder / "T1059.001.toml"
                    old = path.read_text(encoding="utf-8")
                    path.write_text(text, encoding="utf-8")
                    code, out, _ = self.hunt("check", *extra)
                    self.assertEqual(code, 1)
                    self.assertIn(f"{label}/T1059.001.toml: ", out)
                    self.assertIn(needle, out)
                    code, out, err = self.hunt("get", "T1059.001", "--section", "rules", *extra)
                    self.assertEqual((code, out), (1, ""))
                    path.write_text(old, encoding="utf-8")

    def test_a_file_that_is_no_technique(self):
        (self.private / "T9999.toml").write_text(PRIVATE, encoding="utf-8")
        code, out, _ = self.hunt("check", "--rules-dir", str(self.private))
        self.assertEqual(code, 1)
        self.assertIn("private rules/T9999.toml: not a live technique ID", out)


class ImportTest(Base):
    def setUp(self):
        super().setUp()
        self.mine = self.tmp / "mine"
        (self.mine / "sub").mkdir(parents=True)
        (self.mine / "a.yml").write_text(SIGMA, encoding="utf-8")
        (self.mine / "sub" / "b.yaml").write_text(UNTAGGED, encoding="utf-8")
        (self.mine / "local.rules").write_text(SURICATA, encoding="utf-8")
        self.out = self.tmp / "overlay"

    def load(self, number):
        path = self.out / f"{number}.toml"
        self.assertTrue(path.is_file(), f"{number} was not written")
        return tomllib.loads(path.read_text(encoding="utf-8"))["rules"]

    def test_import(self):
        code, out, err = self.rules("import", str(self.mine), "--out", str(self.out), "--data", str(self.data))
        self.assertEqual(code, 0, err)
        found = {r["id"]: r for r in self.load("T1059.001")}
        self.assertEqual(found["cccc3333-0000-0000-0000-000000000003"]["name"], "Mine")
        self.assertEqual(found["cccc3333-0000-0000-0000-000000000003"]["status"], "candidate")
        self.assertEqual([(r["type"], r["id"], r["name"]) for r in self.load("T1059")],
                         [("suricata", "9000001", "LOCAL beacon; one")])
        self.assertEqual([r["id"] for r in self.load("T1053.005")], ["9000001"])
        for path in self.out.iterdir():
            self.assertNotIn("SECRET-BODY", path.read_text(encoding="utf-8"))
        self.assertIn("no technique tag", out)
        self.assertIn("dddd4444-0000-0000-0000-000000000004", out)
        self.assertIn("9000002", out)
        self.assertNotIn("9000003", out)
        self.assertEqual(self.hunt("check", "--rules-dir", str(self.out))[:2], (0, "clean\n"))

    def test_a_second_import_keeps_the_status_and_note_a_person_set(self):
        self.rules("import", str(self.mine), "--out", str(self.out), "--data", str(self.data))
        path = self.out / "T1059.001.toml"
        self.assertTrue(path.is_file(), "nothing was written")
        path.write_text(path.read_text(encoding="utf-8").replace('"candidate"', '"deployed"'), encoding="utf-8")
        self.rules("import", str(self.mine), "--out", str(self.out), "--data", str(self.data))
        self.assertEqual([r["status"] for r in self.load("T1059.001")], ["deployed"])

    def test_never_into_a_repository(self):
        for where in (REPO / "overlay-test", REPO / "attackhunt" / "data" / "rules", REPO, self.data / "rules"):
            with self.subTest(where=where):
                code, _, err = self.rules("import", str(self.mine), "--out", str(where), "--data", str(self.data))
                self.assertEqual(code, 2)
                self.assertIn("inside", err)
        self.assertFalse((REPO / "overlay-test").exists())
        link = self.tmp / "link"
        link.symlink_to(REPO)
        self.assertEqual(self.rules("import", str(self.mine), "--out", str(link / "o"))[0], 2)
        self.assertFalse((REPO / "o").exists())


class CoverageTest(Base):
    def test_coverage(self):
        code, out, err = self.rules("coverage", "--data", str(self.data))
        self.assertEqual(code, 0, err)
        self.assertIn("none: 8", out)
        self.assertIn("public only: 1", out)
        self.assertIn("deployed: 0", out)
        _, out, _ = self.rules("coverage", "--data", str(self.data), "--rules-dir", str(self.private))
        self.assertIn("public only: 0", out)
        self.assertIn("deployed: 1", out)
        (self.private / "T1053.005.toml").write_text(PRIVATE.replace('"deployed"', '"candidate"'), encoding="utf-8")
        os.environ["HUNT_RULES_DIR"] = str(self.private)
        _, out, _ = self.rules("coverage", "--data", str(self.data))
        self.assertIn("candidate only: 1", out)
        self.assertIn("none: 7", out)


class BuildTest(Base):
    # made up here so the file itself holds no address
    ADDRESS = ".".join(["10", "1", "2", "3"])

    def sources(self):
        cache = self.tmp / "cache"
        (cache / "refs").mkdir(parents=True)
        references = [{"id": f"sigma:id-{n:02}", "source": "sigma", "title": f"Rule {n:02} at {self.ADDRESS}",
                       "author": "A", "licence": "Detection Rule License 1.1", "url": f"https://example.org/{n}",
                       "logic": "SECRET-BODY"} for n in range(25)]
        references.append({"id": "splunk:x", "source": "splunk", "title": "not sigma", "author": "", "url": ""})
        (cache / "refs" / "T1059.001.json").write_text(
            json.dumps({"technique": "T1059.001", "references": references}), encoding="utf-8")
        (cache / "_meta.json").write_text(json.dumps({"sources": {"sigma": {"commit": "c" * 40}}}), encoding="utf-8")
        text = "".join(
            f'alert tcp any any -> any any (msg:"ET X {n}"; content:"SECRET-BODY"; sid:{2000000 + n}; '
            f'metadata:mitre_technique_id T1059, mitre_technique_name y;)\n' for n in range(23))
        # one outside the BSD range, one switched off, one without a tag
        text += ('alert tcp any any -> any any (msg:"GPL old"; sid:100; metadata:mitre_technique_id T1059;)\n'
                 '#alert tcp any any -> any any (msg:"off"; sid:2000900; metadata:mitre_technique_id T1059;)\n'
                 'alert tcp any any -> any any (msg:"plain"; sid:2000901;)\n')
        tarball = self.tmp / "emerging.rules.tar.gz"
        body = text.encode()
        with tarfile.open(tarball, "w:gz") as tar:
            info = tarfile.TarInfo("rules/emerging-x.rules")
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
        return cache, tarball

    def test_the_public_layer_is_built(self):
        cache, tarball = self.sources()
        (self.data / "rules" / "T1136.001.toml").write_text(PRIVATE, encoding="utf-8")
        code, out, err = self.rules("build", "--cache", str(cache), "--et", str(tarball), "--data", str(self.data),
                                      "--pins", write_pins(self.tmp / "pins.toml", {"et-open": tarball}))
        self.assertEqual(code, 0, err)
        self.assertFalse((self.data / "rules" / "T1136.001.toml").exists(), "a stale file stays")
        built = tomllib.loads((self.data / "rules" / "T1059.001.toml").read_text(encoding="utf-8"))
        self.assertEqual((len(built["rules"]), built["more"]), (rules.CAP, {"sigma": 25 - rules.CAP}))
        self.assertEqual(set(built["rules"][0]),
                         {"type", "id", "name", "source", "url", "status", "author", "licence"})
        et = tomllib.loads((self.data / "rules" / "T1059.toml").read_text(encoding="utf-8"))
        self.assertEqual((len(et["rules"]), et["more"]), (rules.CAP, {"suricata": 23 - rules.CAP}))
        # the newest first; only the three facts and where it is
        self.assertEqual(et["rules"][0], {
            "type": "suricata", "id": "2000022", "name": "ET X 22", "source": "et-open", "status": "public",
            "url": rules.ET_BASE + "/rules/emerging-x.rules"})
        for path in (self.data / "rules").iterdir():
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("SECRET-BODY", text)
            self.assertNotIn(self.ADDRESS, text)
            self.assertNotIn("GPL old", text)
        self.assertEqual(self.hunt("check")[:2], (0, "clean\n"))


class ShippedRulesTest(unittest.TestCase):
    def test_the_public_layer_holds_references_only(self):
        files = sorted((DATA / "rules").glob("T*.toml"))
        self.assertTrue(files, "no public rules are shipped")
        for path in files:
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(re.search(r"(?m)^\s*(alert|drop|detection|condition)\b|content:|\(msg:", text), path.name)
            data, broken = checks.load(path)
            self.assertIsNone(broken, path.name)
            for entry in data["rules"]:
                self.assertEqual(entry["status"], "public", path.name)


if __name__ == "__main__":
    unittest.main()
