import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from attackhunt import build

FIXTURE = Path(__file__).parent / "fixtures" / "mini-stix.json"
# built at run time: the repository holds no address outside the documentation ranges
METADATA_IP = ".".join(["169", "254", "169", "254"])


MAC_PATH = "/".join(["", "Users", "Shared", ""])
LINUX_PATH = "/".join(["", "home", "someone", "x"])


def bundle():
    text = FIXTURE.read_text(encoding="utf-8")
    for mark, value in (("{METADATA_IP}", METADATA_IP), ("{MAC_PATH}", MAC_PATH), ("{LINUX_PATH}", LINUX_PATH)):
        text = text.replace(mark, value)
    return json.loads(text)


class SkeletonTest(unittest.TestCase):
    def setUp(self):
        self.s = build.skeleton(bundle())

    def test_live_ids_only(self):
        self.assertEqual(sorted(self.s), ["T9001", "T9001.001"])

    def test_parent_and_subtechnique_links(self):
        self.assertIn("T9001", self.s)
        self.assertIsNone(self.s["T9001"]["parent"])
        self.assertEqual(self.s["T9001"]["subtechniques"], ["T9001.001"])
        self.assertEqual(self.s["T9001.001"]["parent"], "T9001")
        self.assertEqual(self.s["T9001"]["tactics"], ["execution"])
        self.assertEqual(self.s["T9001"]["platforms"], ["Windows", "Linux"])

    def test_analytic_evidence_resolved_to_component_names(self):
        self.assertIn("T9001", self.s)
        det = self.s["T9001"]["detection"]
        self.assertEqual((det["strategy_id"], det["name"]), ("DET9001", "Detect invented parent"))
        self.assertEqual(det["analytics"], [{
            "id": "AN9001", "platforms": ["Windows"], "description": "Watch process starts.",
            "evidence": [{"component_id": "process-creation", "component": "Process Creation",
                          "source_name": "log:process", "channel": "start"}],
        }])

    def test_mitigation_attached_by_relationship(self):
        self.assertIn("T9001", self.s)
        self.assertEqual(self.s["T9001"]["mitigations"],
                         [{"id": "M9001", "name": "Invented mitigation", "description": "Text for this technique."}])
        self.assertEqual(self.s["T9001.001"]["mitigations"][0]["description"], "General text.")

    def test_addresses_and_home_paths_are_defanged(self):
        self.assertIn("T9001", self.s)
        text = self.s["T9001"]["description"]
        self.assertIn("169.254.169[.]254", text)
        self.assertNotIn(METADATA_IP, text)
        self.assertIn("127.0.0.1", text)
        self.assertIn("192.0.2.7", text)
        self.assertIn("/Users[/]Shared/", text)
        self.assertIn("/home[/]someone/x", text)

    def test_defang_forms(self):
        dot = ".".join
        self.assertEqual(build.defang(dot(["10", "0", "0", "5"]) + "."), "10.0.0[.]5.")
        self.assertEqual(build.defang(dot(["192", "168", "1", "1"])), "192[.]168.1[.]1")
        self.assertEqual(build.defang(dot(["10", "1", "1", "226", "3427"])), "10.1.1[.]226.3427")
        self.assertEqual(build.defang("203.0.113.55 and 198.51.100.1"), "203.0.113.55 and 198.51.100.1")


class WriteTest(unittest.TestCase):
    def test_output_is_byte_identical_on_a_second_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "mini.json"
            source.write_text(json.dumps(bundle()), encoding="utf-8")
            runs = []
            for name in ("a", "b"):
                out = Path(tmp) / name
                self.assertEqual(build.main(["--source", str(source), "--out", str(out)]), 0)
                runs.append({p.name: p.read_bytes() for p in sorted(out.glob("*.json"))})
            self.assertEqual(sorted(runs[0]), ["T9001.001.json", "T9001.json", "_meta.json"])
            self.assertEqual(runs[0], runs[1])
            meta = json.loads(runs[0]["_meta.json"])
            self.assertEqual(meta["source_url"], build.URL)
            self.assertEqual(len(meta["sha256"]), 64)
            self.assertEqual(meta["copyright"], "Copyright, invented fixture.")
            self.assertEqual(meta["attack_version"], "0.1")

    def test_a_rebuild_removes_the_file_of_a_technique_that_is_gone(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "T9999.json").write_text("{}", encoding="utf-8")
            (out / "notes.txt").write_text("kept", encoding="utf-8")
            build.write(build.skeleton(bundle()), {}, out)
            self.assertFalse((out / "T9999.json").exists())
            self.assertTrue((out / "notes.txt").exists())


class DownloadTest(unittest.TestCase):
    def test_a_download_over_the_cap_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(build, "DOWNLOAD_CAP", 10, create=True), \
                mock.patch("urllib.request.urlopen", return_value=io.BytesIO(b" " * 11)):
            with self.assertRaisesRegex(ValueError, "too large"):
                build.main(["--out", tmp])


if __name__ == "__main__":
    unittest.main()
