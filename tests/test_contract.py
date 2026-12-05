"""Conformance with the shared library contract, version 1. Standard library only.

Copy this file unchanged into tests/. Set RUN and MCP below; everything else is read from `<command> describe --json`.
The first run with CONTRACT_WRITE_SHAPES=1 writes tests/contract_shapes.json; commit it. After that a key that goes
away or changes type fails here until the schema's number goes up.
"""

import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RUN = [sys.executable, "-m", "attackhunt"]            # this library's command
MCP = None                                             # its MCP server, or None

HERE = Path(__file__).resolve().parent
SHAPES = HERE / "contract_shapes.json"
SCHEMA = re.compile(r"[a-z][a-z0-9]*(-[a-z0-9]+)+/[1-9][0-9]*")
TOKEN = re.compile(r"[a-z][a-z0-9]{1,15}")
SHA = re.compile(r"[0-9a-f]{64}")
TIERS = ("none", "draft", "checked", "proven")
ACTION_EFFECTS = ("read-only", "changes", "destructive")
ERROR_CODES = ("unknown-id", "unknown-section", "unknown-platform", "unknown-argument", "bad-input", "rejected",
               "incomplete", "not-built", "too-large", "rate-limited", "internal")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}")


def _pairs(pairs):
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a key is given twice")
    return out


def _constant(name):
    raise ValueError(f"{name} is not JSON")


def loads(text):
    return json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def run(argv, env=None, cwd=None):
    base = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(HERE.parent)}
    done = subprocess.run([*RUN, *argv], capture_output=True, env={**base, **(env or {})}, cwd=cwd or HERE.parent,
                          timeout=300)
    return done.returncode, done.stdout, done.stderr


def walk(value, path=""):
    """(path, value) of everything in a JSON value; a list's members share the path 'x[]'."""
    yield path, value
    if isinstance(value, dict):
        for key, inner in value.items():
            yield from walk(inner, f"{path}.{key}" if path else key)
    elif isinstance(value, list):
        for inner in value:
            yield from walk(inner, f"{path}[]")


def shape(value, maps):
    """{path: sorted type names}. Under a path named in maps the keys are data, so they count as one: 'x.*'."""
    found = {}
    for path, inner in walk(value):
        for prefix in maps:
            if path.startswith(prefix + "."):
                rest = path[len(prefix) + 1:]
                cut = re.match(r"[^.\[]*", rest).end()
                path = f"{prefix}.*{rest[cut:]}"
        found.setdefault(path, set()).add(type(inner).__name__)
    return {path: sorted(kinds) for path, kinds in sorted(found.items())}


class Contract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        code, out, err = run(["describe", "--json"])
        assert code == 0, f"describe --json: exit {code}: {err.decode()[:300]}"
        cls.said = loads(out.decode("utf-8"))
        cls.outputs = {}
        for command in cls.said["commands"]:
            code, out, _ = run(command["example"])
            cls.outputs[command["name"]] = (command, code, out)

    def documents(self):
        for name, (command, code, out) in self.outputs.items():
            yield name, command, code, loads(out.decode("utf-8"))

    def test_describe(self):
        said = self.said
        self.assertEqual(said["schema"], "library-describe/1")
        self.assertEqual(said["contract"], 1)
        self.assertRegex(said["library"], TOKEN)
        self.assertIsInstance(said["version"], str)
        words = [entry["word"] for entry in said["vocab"]["status"]]
        self.assertEqual(len(words), len(set(words)))
        for entry in said["vocab"]["status"]:
            self.assertIn(entry["tier"], TIERS)
            self.assertTrue(entry["means"])
        for name, rule in said["schemas"].items():
            self.assertRegex(name, SCHEMA)
            self.assertIsInstance(rule.get("maps", []), list)
        for command in said["commands"]:
            self.assertIn(command["emits"], said["schemas"])

    def test_envelope(self):
        for name, command, code, found in self.documents():
            with self.subTest(command=name):
                self.assertIn(code, (0, 3))
                self.assertEqual(found["schema"], command["emits"])
                self.assertEqual(found["library"], self.said["library"])
                self.assertEqual(found["version"], self.said["version"])
                if found["schema"] == "library-answer/1":
                    self.assertIs(found["ok"], True)
                    self.assertEqual(found["command"], name)
                    self.assertIn("trust", found)
                    self.assertIsInstance(found["data"], dict)
                    self.assertIsInstance(found["private"], bool)

    def test_same_bytes_anywhere(self):
        with tempfile.TemporaryDirectory(dir="/dev/shm" if os.path.isdir("/dev/shm") else None) as elsewhere:
            other = {"TZ": "Pacific/Kiritimati", "LANG": "C", "LC_ALL": "C", "HOME": elsewhere, "COLUMNS": "40"}
            for name, (command, code, out) in self.outputs.items():
                with self.subTest(command=name):
                    self.assertEqual(run(command["example"], env=other)[1], out)

    def test_hash(self):
        for name, command, _, found in self.documents():
            rule = self.said["schemas"][command["emits"]].get("hash")
            if rule is None:
                continue
            with self.subTest(command=name):
                holder, key = found, rule["field"]
                *above, key = key.split(".")
                for part in above:
                    holder = holder[part]
                self.assertRegex(holder[key], SHA)
                body = json.loads(json.dumps(found))
                for dotted in rule["without"]:
                    inner, *above = body, *dotted.split(".")
                    for part in above[:-1]:
                        inner = inner[part]
                    inner.pop(above[-1], None)
                self.assertEqual(hashlib.sha256(canonical(body)).hexdigest(), holder[key])

    def test_nothing_of_the_machine(self):
        secret = [str(Path.home()), str(HERE.parent), socket.gethostname()]
        for name, (command, _, out) in self.outputs.items():
            text = out.decode("utf-8")
            with self.subTest(command=name):
                for value in secret:
                    if len(value) >= 4:
                        self.assertNotIn(value, text)
                self.assertNotIn("Traceback (most recent call last)", text)
                self.assertIsNone(EMAIL.search(text))
                legacy = self.said["schemas"][command["emits"]].get("legacy_keys", [])
                for path, inner in walk(loads(text)):
                    self.assertNotIsInstance(inner, float, path)
                    if isinstance(inner, str):
                        self.assertFalse(any(ord(c) < 32 and c not in "\n\t" for c in inner), path)
                    if path.rsplit(".", 1)[-1] == "effect":
                        self.assertIn(path, legacy, "a bare key 'effect': say action_effect")

    def test_vocabulary(self):
        words = {entry["word"] for entry in self.said["vocab"]["status"]}
        for name, _, _, found in self.documents():
            for path, inner in walk(found):
                key = path.rsplit(".", 1)[-1].replace("[]", "")
                with self.subTest(command=name, path=path):
                    # a list of the words (describe's vocabulary) is held member by member
                    if key == "action_effect" and not isinstance(inner, list):
                        self.assertIn(inner, ACTION_EFFECTS)
                    if path == "trust.status" or path.endswith("items[].status"):
                        given = inner.values() if isinstance(inner, dict) else [] if inner is None else [inner]
                        self.assertLessEqual(set(given), words)

    def test_refusal(self):
        for command in self.said["commands"]:
            if "unknown" not in command:
                continue
            with self.subTest(command=command["name"]):
                code, out, err = run(command["unknown"])
                found = loads(out.decode("utf-8"))
                self.assertEqual(code, 2)
                self.assertEqual(found["schema"], "library-answer/1")
                self.assertIs(found["ok"], False)
                self.assertIn(found["error"]["code"], ERROR_CODES)
                self.assertTrue(found["error"]["message"])
                self.assertNotIn(b"Traceback", err)

    def test_shapes_only_grow(self):
        now = {}
        for name, command, _, found in self.documents():
            maps = self.said["schemas"][command["emits"]].get("maps", [])
            now[f"{command['emits']} {name}"] = shape(found, maps)
        if os.environ.get("CONTRACT_WRITE_SHAPES") == "1":
            SHAPES.write_text(json.dumps(now, sort_keys=True, indent=1) + "\n", encoding="utf-8")
        self.assertTrue(SHAPES.is_file(), "run once with CONTRACT_WRITE_SHAPES=1 and commit tests/contract_shapes.json")
        for name, kept in json.loads(SHAPES.read_text(encoding="utf-8")).items():
            self.assertIn(name, now, "a command or its schema is gone: that needs a new schema number")
            for path, kinds in kept.items():
                with self.subTest(output=name, path=path):
                    self.assertIn(path, now[name], "a key is gone: that needs a new schema number")
                    self.assertLessEqual(set(kinds), set(now[name][path]), "a key changed type")

    @unittest.skipIf(MCP is None, "no MCP server")
    def test_mcp(self):
        token = self.said["library"]
        asked = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
                 {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                 {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": f"{token}_describe"}}]
        sent = "".join(json.dumps(one) + "\n" for one in asked).encode()
        done = subprocess.run(MCP, input=sent, capture_output=True, timeout=300, cwd=HERE.parent,
                              env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(HERE.parent)})
        replies = {reply["id"]: reply for reply in map(json.loads, done.stdout.decode().splitlines())}
        tools = replies[2]["result"]["tools"]
        self.assertEqual({tool["name"] for tool in tools}, {tool["name"] for tool in self.said["tools"]})
        for tool in tools:
            self.assertTrue(tool["name"].startswith(token + "_"), tool["name"])
            self.assertIs(tool["annotations"]["readOnlyHint"], True)
        result = replies[3]["result"]
        self.assertIs(result["isError"], False)
        self.assertEqual(result["structuredContent"], self.said)


if __name__ == "__main__":
    unittest.main()
