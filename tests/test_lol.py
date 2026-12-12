"""Living off the land: three public lists harvested into the cache, and only their facts into the data folder."""

import contextlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from attackhunt import checks, cli, draft, lol
from attackhunt.library import DATA, Library
from attackhunt.model import load_attack
from support import MODULE, make_data, write_pins

COMMIT = "0123456789abcdef0123456789abcdef01234567"
IDS = ["T1005", "T1048", "T1059", "T1071", "T1059.001", "T1059.004", "T1068", "T1095", "T1105", "T1129", "T1218",
       "T1218.011", "T1565", "T1565.001", "T1685", "T1548", "T1548.001"]

# as upstream writes it: ids per kind, anchors the reader does not take, a kind with no id
FUNCTIONS = """shell:
  label: Shell
  mitre:
  - T1059
  extra:
    tty: &tty
      false: SECRETDESCRIPTION

reverse-shell:
  label: Reverse shell
  mitre:
  - T1059
  - T1071
  extra:
    tty: *tty

file-read:
  label: File read

download:
  label: Download
  mitre:
  - T1105

inherit:
  label: Inherit
"""

GTFO = {
    "_gtfobins/bash": """---
functions:
  shell:
  - code: |-
      bash SECRETCOMMAND
    contexts:
      sudo:
  - code: bash -p
  file-read:
  - code: |-
      bash -c 'echo SECRETCOMMAND'
  inherit:
  - from: less
...
""",
    "_gtfobins/rbash": "---\nalias: bash\n...\n",
    "_gtfobins/nc": "---\nfunctions:\n  reverse-shell:\n  - code: nc SECRETCOMMAND\n  teleport:\n  - code: x\n...\n",
}

LOLBAS = {"yml/OSBinaries/Certutil.yml": """---
Name: Certutil.exe
Description: SECRETDESCRIPTION of the tool.
Commands:
  - Command: certutil SECRETCOMMAND
    Description: SECRETDESCRIPTION fetches a file.
    Usecase: Download
    Category: Download
    MitreID: T1105
  - Command: certutil SECRETCOMMAND again
    Category: Download
    MitreID: T1105
  - Command: rundll32 x
    Category: Execute
    MitreID: T1218.011
  - Command: x
    Category: Tamper
    MitreID: T1562.001
  - Command: x
    Category: Execute
    MitreID: T9999
"""}

DRIVER_HASH = "ab" * 32
DRIVERS = {"yaml/11111111-aaaa-bbbb-cccc-000000000001.yaml": f"""Id: 11111111-aaaa-bbbb-cccc-000000000001
Tags:
- evil.sys
- {"cd" * 16}.sys
MitreID: T1068
Category: vulnerable driver
Commands:
    Command: sc.exe SECRETCOMMAND
    Description: SECRETDESCRIPTION of the driver.
    Usecase: Elevate privileges
KnownVulnerableSamples:
-   Filename: evil.sys
    SHA256: {DRIVER_HASH}
"""}


def tarball(path, root, files):
    with tarfile.open(path, "w:gz", format=tarfile.PAX_FORMAT, pax_headers={"comment": COMMIT}) as tar:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(f"{root}/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.data = make_data(tmp.name, modules={"process-creation": MODULE}, ids=IDS)
        self.cache = self.tmp / "cache"
        self.downloads = self.tmp / "dl"
        self.downloads.mkdir()

    def run_lol(self, gtfo=GTFO, lolbas=LOLBAS, drivers=DRIVERS, functions=FUNCTIONS, expect=0):
        if functions is not None:
            gtfo = {"_data/functions.yml": functions, **gtfo}
        for name, files in (("gtfobins", gtfo), ("lolbas", lolbas), ("loldrivers", drivers)):
            tarball(self.downloads / f"{name}.tar.gz", f"{name}-main", files)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            pins = write_pins(self.tmp / "pins.toml", {n: self.downloads / f"{n}.tar.gz" for n in lol.SOURCES})
            code = lol.main(["--downloads", str(self.downloads), "--cache", str(self.cache), "--data", str(self.data),
                             "--pins", pins])
        self.assertEqual(code, expect)
        return out.getvalue()

    def listed(self, number):
        path = self.data / "lol" / f"{number}.json"
        self.assertTrue(path.is_file(), f"no list for {number}")
        return json.loads(path.read_text())

    def facts(self, number):
        return {(e["name"], e["platform"], e["function"], e["technique"], e["source"])
                for e in self.listed(number)["entries"]}

    def hunt(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["--data", str(self.data), *args])
        return code, out.getvalue(), err.getvalue()


class HarvestTest(Base):
    def test_what_is_listed(self):
        self.run_lol()
        self.assertEqual(self.facts("T1059"), {
            ("bash", "Linux", "shell", "T1059", "gtfobins"),
            ("rbash", "Linux", "shell", "T1059", "gtfobins"),
            ("nc", "Linux", "reverse-shell", "T1059", "gtfobins")})
        self.assertIn(("nc", "Linux", "reverse-shell", "T1071", "gtfobins"), self.facts("T1071"))
        self.assertIn(("bash", "Linux", "file-read", "T1005", "gtfobins"), self.facts("T1005"))
        # two commands of one kind are one fact
        self.assertEqual([e["name"] for e in self.listed("T1105")["entries"]], ["Certutil.exe"])
        # the revoked id is read as the one that replaced it
        self.assertEqual(self.facts("T1685"), {("Certutil.exe", "Windows", "Tamper", "T1685", "lolbas")})
        # a driver: its file name and the source link; a name that is only a hash is left out
        (driver,) = self.listed("T1068")["entries"]
        self.assertEqual((driver["name"], driver["file"], driver["function"], driver["source"]),
                         ("evil.sys", "evil.sys", "vulnerable driver", "loldrivers"))
        self.assertEqual(driver["link"], f"https://github.com/magicsword-io/LOLDrivers/blob/{COMMIT}/"
                                         "yaml/11111111-aaaa-bbbb-cccc-000000000001.yaml")
        self.assertFalse((self.data / "lol" / "T9999.json").exists())

    def test_a_parent_has_what_its_sub_techniques_have(self):
        self.run_lol()
        self.assertEqual(self.facts("T1218"), self.facts("T1218.011"))

    def test_the_committed_files_hold_facts_only_and_the_cache_the_text(self):
        self.run_lol()
        committed = "".join(p.read_text() for p in (self.data / "lol").glob("*.json"))
        for needle in ("SECRETCOMMAND", "SECRETDESCRIPTION", DRIVER_HASH, "cd" * 16):
            self.assertNotIn(needle, committed)
        cached = "".join(p.read_text() for p in (self.cache / "lol").glob("*.json"))
        for needle in ("SECRETCOMMAND", "SECRETDESCRIPTION", DRIVER_HASH):
            self.assertIn(needle, cached)

    def test_the_list_is_capped_with_a_count_of_the_rest_and_the_sources_take_turns(self):
        many = {f"_gtfobins/tool{n:03}": "---\nfunctions:\n  download:\n  - code: x\n...\n" for n in range(60)}
        self.run_lol(gtfo=many)
        found = self.listed("T1105")
        self.assertEqual((len(found["entries"]), found["more"]), (lol.LIST_CAP, 61 - lol.LIST_CAP))
        self.assertIn("Certutil.exe", [e["name"] for e in found["entries"]])

    def test_a_run_again_removes_a_list_that_is_gone(self):
        self.run_lol()
        self.assertIn("T1005", [p.stem for p in (self.data / "lol").glob("*.json")])
        self.run_lol(gtfo={"_gtfobins/nc": GTFO["_gtfobins/nc"]})
        self.assertFalse((self.data / "lol" / "T1005.json").exists())

    def test_upstream_ids_are_used_and_ours_only_where_it_gives_none(self):
        self.run_lol()
        marks = {(e["name"], e["function"], e["technique"]): e.get("mapping")
                 for number in ("T1005", "T1059", "T1071") for e in self.listed(number)["entries"]}
        self.assertEqual(marks[("bash", "file-read", "T1005")], "ours")
        self.assertEqual({marks[("bash", "shell", "T1059")], marks[("nc", "reverse-shell", "T1071")]}, {None})
        self.assertIn("mapped by this project", Library(self.data).technique("T1005").section("lol"))
        self.assertNotIn("mapped by this project", Library(self.data).technique("T1059").section("lol"))
        # upstream's id wins over the table, a revoked one is read as its replacement
        wget = {"_gtfobins/wget": "---\nfunctions:\n  download:\n  - code: x\n...\n"}
        self.run_lol(gtfo=wget, functions=FUNCTIONS.replace("T1105", "T1562.001"))
        self.assertIn(("wget", "Linux", "download", "T1685", "gtfobins"), self.facts("T1685"))
        # an id that is not live is reported, not swapped for ours
        out = self.run_lol(gtfo=wget, functions=FUNCTIONS.replace("T1105", "T9998"))
        self.assertIn("T9998", out)
        self.assertEqual({f[4] for f in self.facts("T1105")}, {"lolbas"})

    def test_without_upstream_ids_to_read_nothing_is_written(self):
        for functions in (None, "shell:\n  mitre: [T1059]\n"):
            with self.subTest(functions=functions):
                self.run_lol(functions=functions, expect=1)
                self.assertFalse((self.data / "lol").exists())

    def test_every_mapped_id_exists_and_is_a_linux_technique(self):
        skeletons = load_attack(DATA)
        self.assertEqual(set(lol.GTFOBINS_TECHNIQUES), {
            "shell", "command", "reverse-shell", "bind-shell", "file-read", "file-write", "upload", "download",
            "library-load", "privilege-escalation"})
        for kind, numbers in lol.GTFOBINS_TECHNIQUES.items():
            for number in numbers:
                self.assertIn("Linux", skeletons.get(number, {}).get("platforms", []), f"{kind}: {number}")


class ServeTest(Base):
    def test_the_section(self):
        self.run_lol()
        code, out, _ = self.hunt("get", "T1105", "--section", "lol")
        self.assertEqual(code, 0)
        for needle in ("Certutil.exe", "Download", "LOLBAS", "GPL-3.0", "https://github.com/LOLBAS-Project/LOLBAS/"):
            self.assertIn(needle, out)
        self.assertNotIn("SECRET", out)
        text = Library(self.data).technique("T1059").section("lol", "linux")
        self.assertIn("GTFOBins", text)
        self.assertNotIn("LOLDrivers", text)
        self.assertIn("none", Library(self.data).technique("T1059.001").section("lol"))
        # not part of the whole plan: asked for by name
        self.assertNotIn("Certutil.exe", self.hunt("get", "T1105")[1])

    def test_the_section_counts_the_rest(self):
        many = {f"_gtfobins/tool{n:03}": "---\nfunctions:\n  download:\n  - code: x\n...\n" for n in range(60)}
        self.run_lol(gtfo=many)
        code, out, _ = self.hunt("get", "T1105", "--section", "lol")
        self.assertEqual(code, 0)
        self.assertIn(f"{61 - lol.LIST_CAP} more", out)

    def test_check_and_a_bad_file_is_not_served(self):
        self.run_lol()
        self.assertEqual(checks.check(self.data), [])
        path = self.data / "lol" / "T1105.json"
        good = self.listed("T1105")
        entry = good["entries"][0]
        for change, needle in (
            ({**entry, "command": "x"}, "unknown key 'command'"),
            ({**entry, "source": "other"}, "source"),
            ({**entry, "technique": "T1005"}, "T1005"),
            ({**entry, "link": "https://example.org/x"}, "link"),
            ({**entry, "function": "run x; rm"}, "function"),
            ({**entry, "name": "ef" * 32}, "name"),
            ({**entry, "mapping": "ours"}, "unknown key 'mapping'"),
        ):
            with self.subTest(needle=needle):
                path.write_text(json.dumps({**good, "entries": [change]}))
                problems = checks.check(self.data)
                self.assertTrue(any(p.startswith("lol/T1105.json: ") and needle in p for p in problems), problems)
                self.assertEqual(self.hunt("get", "T1105", "--section", "lol")[0], 1)
        ours = self.data / "lol" / "T1005.json"
        saved = ours.read_text()
        ours.write_text(saved.replace('"ours"', '"theirs"'))
        self.assertTrue(any("mapping" in p for p in checks.check(self.data)))
        ours.write_text(saved)
        path.write_text(json.dumps({**good, "entries": [entry] * (lol.LIST_CAP + 1)}))
        self.assertTrue(checks.check(self.data))
        path.write_text("{")
        self.assertTrue(checks.check(self.data))
        path.unlink()
        (self.data / "lol" / "T9999.json").write_text("{}")
        self.assertIn("lol/T9999.json: not a live technique ID", checks.check(self.data))


class PromptTest(Base):
    def test_the_prompt_has_the_cached_text_marked_as_context(self):
        self.run_lol()
        library = Library(self.data)
        asked = draft.build_prompt(library, "T1105", self.cache)[0][1]["content"]
        self.assertIn("living off the land", asked)
        self.assertIn("SECRETDESCRIPTION", asked)
        self.assertNotIn("living off the land",
                         draft.build_prompt(library, "T1059.001", self.cache)[0][1]["content"])


if __name__ == "__main__":
    unittest.main()
