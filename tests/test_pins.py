"""The downloads are checked against the commit and the sha256 pinned beforehand. No network is used: the opener is a
local fake that serves bytes."""
import contextlib
import hashlib
import io
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from attackhunt import harvest, lol, pins, rules
from support import write_pins

BODY = b"the tarball of a commit"
DIGEST = hashlib.sha256(BODY).hexdigest()
COMMIT = "1" * 40


class FakeOpener:
    def __init__(self, body):
        self.body, self.asked = body, []

    def open(self, request, timeout=None):
        self.asked.append(request.full_url)
        return io.BytesIO(self.body)


def pinned(sha="", name="sigma"):
    return {name: {"name": name, "repo": "a/b", "commit": COMMIT, "sha256": sha}}


class ShippedPins(unittest.TestCase):
    def test_every_download_has_a_pin_and_the_recorded_facts_are_in_it(self):
        found = pins.read()
        self.assertEqual(set(found), set(harvest.SOURCES) | set(lol.SOURCES) | {"et-open"})
        meta = tomllib.loads(Path(rules.__file__).with_name("pins.toml").read_text(encoding="utf-8"))
        recorded = __import__("json").loads((Path(rules.__file__).parent / "data/rules/_meta.json").read_text())
        self.assertEqual(found["sigma"]["commit"], recorded["sigma"]["commit"])
        self.assertEqual(found["et-open"]["sha256"], recorded["et-open"]["sha256"])
        self.assertEqual(found["et-open"]["url"], recorded["et-open"]["url"])
        self.assertEqual(len(meta["source"]), len(found))


class Fetch(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def fetch(self, pin, body=BODY, **more):
        fake = FakeOpener(body)
        with mock.patch.object(pins, "opener", return_value=fake):
            return pins.fetch("sigma", self.tmp, pin, 1000, **more), fake

    def test_it_asks_for_the_pinned_commit_not_a_branch(self):
        path, fake = self.fetch(pinned(DIGEST))
        self.assertEqual(fake.asked, [f"https://codeload.github.com/a/b/tar.gz/{COMMIT}"])
        self.assertEqual(path.read_bytes(), BODY)

    def test_a_tarball_that_does_not_match_is_refused_and_not_kept(self):
        with self.assertRaisesRegex(ValueError, "hashes to"):
            self.fetch(pinned("0" * 64))
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_a_pin_with_no_hash_is_refused_without_record(self):
        with self.assertRaisesRegex(ValueError, "the pin says nothing"):
            self.fetch(pinned(""))
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_record_accepts_an_empty_pin_but_not_a_wrong_one(self):
        path, _ = self.fetch(pinned(""), record=True)
        self.assertEqual(pins.sha256_of(path), DIGEST)
        other = tempfile.TemporaryDirectory()
        self.addCleanup(other.cleanup)
        with mock.patch.object(pins, "opener", return_value=FakeOpener(BODY)), \
                self.assertRaises(ValueError):
            pins.fetch("sigma", other.name, pinned("0" * 64), 1000, record=True)

    def test_a_tarball_already_there_is_checked_too(self):
        (self.tmp / "sigma.tar.gz").write_bytes(b"swapped")
        with self.assertRaisesRegex(ValueError, "hashes to"):
            self.fetch(pinned(DIGEST))

    def test_a_download_over_the_cap_is_refused(self):
        with self.assertRaisesRegex(ValueError, "larger than"):
            self.fetch(pinned(DIGEST), body=b"x" * 2000)
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_a_redirect_off_the_list_of_hosts_is_refused(self):
        with self.assertRaises(ValueError):
            pins.check_url("https://example.invalid/x.tar.gz")
        with self.assertRaises(ValueError):
            pins.check_url("http://codeload.github.com/x")

    def test_a_pin_without_a_full_commit_is_refused_at_read(self):
        path = self.tmp / "p.toml"
        path.write_text('[[source]]\nname = "x"\nrepo = "a/b"\ncommit = "main"\nsha256 = ""\n', encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "40-character"):
            pins.read(path)


class Commands(unittest.TestCase):
    def test_a_command_given_a_wrong_pin_stops_before_reading(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "emerging.rules.tar.gz").write_bytes(b"not the ruleset")
            pinfile = tmp / "pins.toml"
            write_pins(pinfile, {"et-open": tmp / "emerging.rules.tar.gz"})
            (tmp / "emerging.rules.tar.gz").write_bytes(b"changed afterwards")
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                code = rules.main(["build", "--et", str(tmp / "emerging.rules.tar.gz"), "--pins", str(pinfile),
                                   "--data", str(tmp), "--cache", str(tmp)])
            self.assertEqual(code, 2)
            self.assertIn("hashes to", err.getvalue())
            self.assertFalse((tmp / "rules").exists())

    def test_record_writes_nothing_and_prints_the_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "emerging.rules.tar.gz").write_bytes(BODY)
            pinfile = tmp / "pins.toml"
            pinfile.write_text('[[source]]\nname = "et-open"\nurl = "https://rules.emergingthreats.net/x.tar.gz"\n'
                               'sha256 = ""\n', encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = rules.main(["build", "--et", str(tmp / "emerging.rules.tar.gz"), "--pins", str(pinfile),
                                   "--record", "--data", str(tmp)])
            self.assertEqual((code, out.getvalue().strip()), (0, f"et-open {DIGEST}"))
            self.assertFalse((tmp / "rules").exists())
            self.assertEqual(pinfile.read_text(encoding="utf-8").count('sha256 = ""'), 1, "no pin is rewritten")


if __name__ == "__main__":
    unittest.main()
