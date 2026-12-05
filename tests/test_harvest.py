import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from attackhunt import harvest, yamlish

COMMIT = "0123456789abcdef0123456789abcdef01234567"
KNOWN = {"T1059", "T1059.001", "T1053.005", "T1136"}

SIGMA = r"""title: Encoded PowerShell
id: 11111111-aaaa-bbbb-cccc-000000000001
status: test
description: |
    Finds an encoded command.
    Second line.
references:
    - https://example.org/a
author: Alice Example, Bob (@b)
tags:
    - attack.execution
    # a comment
    - attack.t1059.001
    - attack.t9999
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains: ' -enc '
        Image|endswith: '\powershell.exe'
    condition: selection
falsepositives:
    - Administrator scripts
    - 'Software: deployment'
level: medium
"""

SPLUNK = """name: Encoded Command Seen
id: 22222222-aaaa-bbbb-cccc-000000000002
author: Carol Example, Vendor
status: production
description: |-
    The analytic finds encoded commands.
data_source:
    - Process events 4688
search: '| tstats count from datamodel=Endpoint.Processes where Processes.process="* -enc *"
    by Processes.dest'
how_to_implement: Collect process starts
    with command lines.
known_false_positives: Management agents.
drilldown_searches:
    - name: View "$dest$"
      search: '%x% | search dest = "$dest$"'
      latest_offset: $info_max_time$
mitre_attack_id:
    - T1059.001
asset_type: Endpoint
"""

ATOMIC = """attack_technique: T1059.001
display_name: "Command and Scripting Interpreter: PowerShell"
atomic_tests:
- name: Encoded run
  auto_generated_guid: 33333333-aaaa-bbbb-cccc-000000000003
  description: |
    Runs an encoded command.
  supported_platforms:
  - windows
  input_arguments:
    arg:
      description: an argument
      type: string
      default: "x"
  executor:
    command: |
      powershell.exe -enc #{arg}

      echo done
    name: command_prompt
- name: Manual one
  description: >
    Folded
    text.
  supported_platforms: [linux, macos]
  executor:
    steps: |
      1. Do it by hand.
    name: manual
"""

CAR = """---
title: Task Creation
id: CAR-2020-01-001
platforms:
  - Windows
contributors:
  - MITRE
description: |
  Looks for new tasks.
coverage:
  - technique: T1053
    tactics:
      - TA0003
    subtechniques:
      - T1053.005
    coverage: Moderate
  - technique: T1136
    coverage: Low
implementations:
  - name: Pseudocode
    description: search process creates
    code: |
      tasks = search Process:Create
    type: Pseudocode
"""

HEARTH = """---
id: H001
category: Flames
hypothesis: >-
  Adversaries run encoded PowerShell
  to hide.
tactics:
- Execution
tags:
- t1059_001
submitter:
  name: Dana Example
  link: https://example.org/d
false_positive_notes: |
  Deployment tools.
notes: Look at parents.
---

## Why
- It matters.

## References
- https://example.org/r
"""

ELASTIC = """[metadata]
maturity = "production"

[rule]
author = ["Vendor"]
description = "SECRET-ELASTIC-TEXT"
name = "Suspicious Encoded Command"
rule_id = "44444444-aaaa-bbbb-cccc-000000000004"
query = '''
SECRET-ELASTIC-QUERY
'''

[[rule.threat]]
framework = "MITRE ATT&CK"
[[rule.threat.technique]]
id = "T1059"
name = "Command and Scripting Interpreter"
[[rule.threat.technique.subtechnique]]
id = "T1059.001"
name = "PowerShell"

[rule.threat.tactic]
id = "TA0002"
"""

FILES = {
    "sigma": {"rules/windows/enc.yml": SIGMA, "rules-threat-hunting/x.yml": SIGMA.replace("000000000001", "00000000000a"),
              "deprecated/old.yml": SIGMA.replace("000000000001", "00000000000b")},
    "splunk": {"detections/endpoint/enc.yml": SPLUNK},
    "atomic": {"atomics/T1059.001/T1059.001.yaml": ATOMIC, "atomics/T1059.001/src/other.yaml": "a: b\n"},
    "car": {"analytics/CAR-2020-01-001.yaml": CAR},
    "hearth": {"Flames/H001.md": HEARTH, "README.md": "# no"},
    "elastic": {"rules/windows/enc.toml": ELASTIC},
}


def tarball(path, files, links=()):
    with tarfile.open(path, "w:gz", format=tarfile.PAX_FORMAT, pax_headers={"comment": COMMIT}) as tar:
        for name, text in files.items():
            data = text.encode("utf-8") if isinstance(text, str) else text
            info = tarfile.TarInfo(f"repo-main/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for name, target in links:
            info = tarfile.TarInfo(f"repo-main/{name}")
            info.type, info.linkname = tarfile.SYMTYPE, target
            tar.addfile(info)
    return path


class YamlishTest(unittest.TestCase):
    def read(self, text):
        return {key: yamlish.value(block) for key, block in yamlish.split(text).items()}

    def test_the_shapes_the_sources_use(self):
        got = self.read("---\na: plain  # comment\nb: 'it''s: here'\nc: \"q\\\\x \\\"y\\\"\"\n"
                        "d: [x, 'y, z']\ne:\n- one\n- k: v\n  l: |\n    two\n     three\n\n    four\n"
                        "f: >-\n  folded\n  text\n\n  next\ng: starts here\n  and goes on\nh:\ni: 'over\n  two lines'\n")
        self.assertEqual(got, {"a": "plain", "b": "it's: here", "c": 'q\\x "y"', "d": ["x", "y, z"],
                               "e": ["one", {"k": "v", "l": "two\n three\n\nfour"}], "f": "folded text\nnext",
                               "g": "starts here and goes on", "h": "", "i": "over two lines"})

    def test_a_folded_block_keeps_the_breaks_around_a_deeper_line(self):
        got = self.read("a: >\n  one\n    deeper\n\n  two\n  three\n\n  four\n")
        self.assertEqual(got, {"a": "one\n  deeper\n\ntwo three\nfour"})

    def test_what_it_cannot_read_is_refused(self):
        for text in ("a: &x 1\n", "a: *x\n", "a: {b: c}\n", "a: 'unclosed\n", "just words\n", "a: 1\na: 2\n",
                     "a:\n\t- b\n", "a: 1\n---\nb: 2\n", "a:\n  b: 1\n   c: 2\n  - d\n", "a: " + "[" * 5000 + "\n",
                     "a:\n" + "".join(" " * n + "-\n" for n in range(1, 3000))):
            with self.subTest(text=text[:30]):
                with self.assertRaises(yamlish.Unreadable):
                    self.read(text)


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def read(self, source, files=None, **kwargs):
        return harvest.read_tarball(tarball(self.tmp / f"{source}.tar.gz", files or FILES[source]), source, KNOWN,
                                    **kwargs)

    def one(self, source, number="T1059.001"):
        refs, _ = self.read(source)
        self.assertIn(number, refs)
        return refs[number][0]


class SourcesTest(Base):
    def test_sigma(self):
        refs, stats = self.read("sigma")
        self.assertEqual(sorted(r["id"][-1] for r in refs.get("T1059.001", [])), ["1", "a"])
        ref = next(r for r in refs["T1059.001"] if r["id"].endswith("1"))
        self.assertEqual(ref["id"], "sigma:11111111-aaaa-bbbb-cccc-000000000001")
        self.assertEqual((ref["title"], ref["author"]), ("Encoded PowerShell", "Alice Example, Bob (@b)"))
        self.assertEqual(ref["licence"], "Detection Rule License 1.1")
        self.assertEqual(ref["platforms"], ["windows"])
        self.assertIn("CommandLine|contains: ' -enc '", ref["logic"])
        self.assertIn("category: process_creation", ref["logic"])
        self.assertEqual(ref["false_positives"], "Administrator scripts\nSoftware: deployment")
        self.assertEqual(ref["url"], f"https://github.com/SigmaHQ/sigma/blob/{COMMIT}/rules/windows/enc.yml")
        self.assertEqual((stats["files"], stats["parsed"], stats["unknown_ids"]), (2, 2, ["T9999"]))

    def test_splunk(self):
        ref = self.one("splunk")
        self.assertEqual(ref["id"], "splunk:22222222-aaaa-bbbb-cccc-000000000002")
        self.assertIn("by Processes.dest", ref["logic"])
        self.assertEqual(ref["false_positives"], "Management agents.")
        self.assertEqual(ref["how_to"], "Collect process starts with command lines.")
        self.assertEqual(ref["licence"], "Apache-2.0")

    def test_atomic(self):
        ref = self.one("atomic")
        self.assertEqual((ref["id"], ref["licence"]), ("atomic:T1059.001", "MIT"))
        self.assertEqual([t["name"] for t in ref["tests"]], ["Encoded run", "Manual one"])
        self.assertEqual(ref["tests"][0]["command"], "powershell.exe -enc #{arg}\n\necho done")
        self.assertEqual(ref["tests"][1]["command"], "1. Do it by hand.")
        self.assertEqual(ref["tests"][1]["description"], "Folded text.")
        self.assertEqual(ref["platforms"], ["linux", "macos", "windows"])

    def test_car_maps_to_the_sub_technique_when_there_is_one(self):
        refs, _ = self.read("car")
        self.assertEqual(sorted(refs), ["T1053.005", "T1136"])
        self.assertEqual(refs["T1136"][0]["id"], "car:CAR-2020-01-001")
        self.assertIn("tasks = search Process:Create", refs["T1136"][0]["logic"])

    def test_hearth(self):
        ref = self.one("hearth")
        self.assertEqual((ref["id"], ref["author"]), ("hearth:H001", "Dana Example"))
        self.assertEqual(ref["description"], "Adversaries run encoded PowerShell to hide.")
        self.assertEqual(ref["false_positives"], "Deployment tools.")
        self.assertIn("It matters.", ref["how_to"])

    def test_elastic_is_a_link_only(self):
        ref = self.one("elastic")
        self.assertEqual(set(ref), {"id", "source", "title", "url", "licence", "link_only"})
        self.assertEqual(ref["title"], "Suspicious Encoded Command")
        self.assertNotIn("SECRET", json.dumps(ref))


class TarballTest(Base):
    def test_a_file_that_cannot_be_read_is_skipped_and_counted(self):
        refs, stats = self.read("sigma", {"rules/bad.yml": "title: &a x\n", "rules/bytes.yml": b"\xff\xfe\x00",
                                          "rules/good.yml": SIGMA})
        self.assertEqual((stats.get("files"), stats.get("parsed"), stats.get("skipped")), (3, 1, 2))
        self.assertEqual(len(refs.get("T1059.001", [])), 1)

    def test_a_large_member_and_a_link_are_not_read(self):
        path = tarball(self.tmp / "s.tar.gz", {"rules/big.yml": SIGMA + "#" * 5000},
                       links=[("rules/link.yml", "/etc/passwd")])
        refs, stats = harvest.read_tarball(path, "sigma", KNOWN, cap=2000)
        self.assertEqual((refs, stats.get("too_large"), stats.get("files")), ({}, 1, 1))

    def test_harvest_writes_one_file_per_technique_and_records_what_it_read(self):
        paths = {s: tarball(self.tmp / f"{s}.tar.gz", f) for s, f in FILES.items()}
        out = self.tmp / "cache"
        (out / "refs").mkdir(parents=True)
        (out / "refs" / "T9998.json").write_text("{}")
        meta = harvest.harvest(paths, out, KNOWN)
        written = sorted(p.name for p in (out / "refs").iterdir())
        self.assertEqual(written, ["T1053.005.json", "T1059.001.json", "T1136.json"])
        refs = json.loads((out / "refs" / "T1059.001.json").read_text())["references"]
        self.assertEqual(sorted({r["source"] for r in refs}), ["atomic", "elastic", "hearth", "sigma", "splunk"])
        sigma = meta["sources"]["sigma"]
        self.assertEqual(sigma["commit"], COMMIT)
        self.assertEqual(sigma["sha256"], hashlib.sha256(paths["sigma"].read_bytes()).hexdigest())
        self.assertEqual(meta["coverage"]["techniques"], 4)
        self.assertEqual(meta["coverage"]["with_text"], 3)
        self.assertEqual(meta["coverage"]["with_atomic_test"], 1)
        self.assertEqual(json.loads((out / "_meta.json").read_text()), meta)

    def test_the_cache_is_ignored_by_git(self):
        ignore = Path(__file__).parent.parent / ".gitignore"
        self.assertTrue(ignore.is_file() and ".cache/" in ignore.read_text().split())


if __name__ == "__main__":
    unittest.main()
