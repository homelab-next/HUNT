"""The MCP server, driven over pipes as a client would."""

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from attackhunt import __version__, describe, gaps, mcp
from attackhunt.library import DATA, Library
from attackhunt.mcp import Tools
from support import MODULE, PLAN, make_data

REPO = Path(__file__).resolve().parent.parent
MODERN = "2026-07-28"
LEGACY = "2025-11-25"
GAP = '''
[[evasion]]
defeats = "all"
how = "Script text is built in memory from harmless-looking pieces."
gap = true
needs = "Memory capture of the process."
'''
BINDING = '''[evidence.process-creation]
source = "lake"
table = "processes"
fields = { "command line" = "cmd" }
'''
OLD_TOOLS = ["hunt_describe", "hunt_find", "hunt_gaps", "hunt_get", "hunt_list", "hunt_outcome"]
CONTEXT_TOOLS = ["hunt_context_brief", "hunt_context_check", "hunt_context_show"]
TOOLS = sorted(OLD_TOOLS + CONTEXT_TOOLS)


def meta(version=MODERN):
    return {"io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientCapabilities": {}}


def request(method, params=None, number=1):
    message = {"jsonrpc": "2.0", "id": number, "method": method}
    if params is not None:
        message["params"] = params
    return message


HELLO = [request("initialize", {"protocolVersion": LEGACY, "capabilities": {},
                                "clientInfo": {"name": "t", "version": "0"}}, 0),
         {"jsonrpc": "2.0", "method": "notifications/initialized"}]


def call(name, arguments=None, number=1):
    return request("tools/call", {"name": name, **({} if arguments is None else {"arguments": arguments})}, number)


class Server(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)
        self.data = make_data(self.tmp, {"T1059.001": PLAN + GAP}, {"process-creation": MODULE},
                              bindings={"lake": BINDING})
        (self.data / "gaps").mkdir()
        (self.data / "gaps" / "taxonomy.toml").write_bytes((DATA / "gaps" / "taxonomy.toml").read_bytes())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(gaps.main(["--data", str(self.data)]), 0)

    def environment(self, **extra):
        env = {k: v for k, v in os.environ.items() if k not in ("HUNT_RULES_DIR", "HUNT_TABLES", "FAMILY_PRIVATE_DIR")}
        return {**env, "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1", **extra}

    def command(self):
        return [sys.executable, "-m", "attackhunt.mcp", "--data", str(self.data)]

    def raw(self, sent, **env):
        done = subprocess.run(self.command(), input=sent, capture_output=True, timeout=60, cwd=self.tmp,
                              env=self.environment(**env))
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        self.assertNotIn(b"Traceback", done.stderr)
        replies = [json.loads(line) for line in done.stdout.splitlines()]
        for reply in replies:
            self.assertEqual(reply["jsonrpc"], "2.0")
        return replies

    def talk(self, *messages, **env):
        return self.raw(b"".join(json.dumps(m).encode() + b"\n" for m in messages), **env)

    def tool(self, name, arguments=None, **env):
        """(whether it is an error, the text) of one call after a handshake."""
        reply = self.talk(*HELLO, call(name, arguments), **env)[-1]
        self.assertIn("result", reply, reply)
        content = reply["result"]["content"]
        self.assertEqual([c["type"] for c in content], ["text"])
        self.assertTrue(content[0]["text"].startswith("status: "), content[0]["text"][:200])
        return reply["result"]["isError"], content[0]["text"]


class ProtocolTest(Server):
    def test_the_handshake_ping_and_the_tool_list(self):
        replies = self.talk(*HELLO, request("ping", number="p"), request("tools/list", {}, 2))
        self.assertEqual([r["id"] for r in replies], [0, "p", 2])  # the notification has no reply
        first = replies[0]["result"]
        self.assertEqual(first["protocolVersion"], LEGACY)
        self.assertEqual(first["capabilities"], {"tools": {}})
        self.assertEqual(first["serverInfo"]["name"], "hunt")
        self.assertNotIn("instructions", first)
        self.assertEqual(replies[1]["result"], {})
        tools = replies[2]["result"]["tools"]
        self.assertEqual(sorted(t["name"] for t in tools), TOOLS)
        for tool in tools:
            self.assertEqual(tool["inputSchema"]["type"], "object")
            self.assertIs(tool["inputSchema"]["additionalProperties"], False)
            self.assertIs(tool["annotations"]["readOnlyHint"], True)
        self.assertNotIn("rules_dir", json.dumps(tools))
        self.assertNotIn("tables", json.dumps(tools))

    def test_an_older_or_unknown_handshake_version(self):
        for asked, given in (("2025-06-18", "2025-06-18"), ("1999-01-01", LEGACY)):
            reply = self.talk(request("initialize", {"protocolVersion": asked}))[0]
            self.assertEqual(reply["result"]["protocolVersion"], given)
        self.assertEqual(self.talk(request("initialize", {}))[0]["error"]["code"], -32602)

    def test_the_stateless_version(self):
        replies = self.talk(request("server/discover", {"_meta": meta()}, 1),
                            request("tools/list", {"_meta": meta()}, 2),
                            request("tools/call", {"_meta": meta(), "name": "hunt_get",
                                                   "arguments": {"id": "T1059.001"}}, 3),
                            request("tools/list", {"_meta": meta("1900-01-01")}, 4),
                            request("tools/list", {"_meta": {"io.modelcontextprotocol/protocolVersion": MODERN}}, 5),
                            request("ping", {"_meta": meta()}, 6))
        discover, listed, called, version, capabilities, ping = replies
        self.assertEqual(discover["result"]["supportedVersions"], [MODERN])
        for reply in (discover, listed):
            self.assertEqual((reply["result"]["resultType"], reply["result"]["cacheScope"]), ("complete", "private"))
            self.assertGreaterEqual(reply["result"]["ttlMs"], 0)
        self.assertEqual(called["result"]["resultType"], "complete")
        self.assertIn("T1059.001 PowerShell", called["result"]["content"][0]["text"])
        self.assertEqual(version["error"]["code"], -32022)
        self.assertEqual(version["error"]["data"]["requested"], "1900-01-01")
        self.assertIn(MODERN, version["error"]["data"]["supported"])
        self.assertEqual(capabilities["error"]["code"], -32602)
        self.assertEqual(ping["error"]["code"], -32601)

    def test_no_handshake_and_no_meta(self):
        reply = self.talk(request("tools/list"))[0]
        self.assertEqual(reply["error"]["code"], -32602)
        self.assertIn(MODERN, reply["error"]["message"])

    def test_bad_input_never_stops_it(self):
        bad = [
            (b"not json", -32700), (b"\xff\xfe", -32700), (b"[" * 100_000, -32700), (b'{"id": NaN}', -32700),
            (b"[]", -32600), (b"7", -32600), (b'{"id": 1, "method": "ping"}', -32600),
            (b'{"jsonrpc": "2.0", "id": null, "method": "ping"}', -32600),
            (b'{"jsonrpc": "2.0", "id": 1.5, "method": "ping"}', -32600),
            (b'{"jsonrpc": "2.0", "id": true, "method": "ping"}', -32600),
            (b'{"jsonrpc": "2.0", "id": "' + b"x" * 5000 + b'", "method": "ping"}', -32600),
            (b'{"jsonrpc": "2.0", "id": 1, "method": 5}', -32600),
            (b'{"jsonrpc": "2.0", "id": 1}', -32600),
            (b'{"jsonrpc": "2.0", "id": 1, "method": "ping", "params": []}', -32602),
            (b'{"jsonrpc": "2.0", "id": 1, "method": "no/such"}', -32601),
            (b"x" * 2_000_000, -32600),
        ]
        silent = [b"", b"   ", b'{"jsonrpc": "2.0", "method": "no/such"}', b'{"jsonrpc": "2.0", "id": 9, "result": {}}']
        last = json.dumps(request("ping", number="last")).encode()
        replies = self.raw(b"\n".join([*(line for line, _ in bad), *silent, last]) + b"\n")
        self.assertEqual([r["error"]["code"] for r in replies[:-1]], [code for _, code in bad])
        self.assertEqual((replies[-1]["id"], replies[-1]["result"]), ("last", {}))
        for reply in replies:
            self.assertLess(len(json.dumps(reply)), 2000)

    def test_bad_calls_are_protocol_errors(self):
        replies = self.talk(*HELLO, call("no_such_tool", {}, 1), request("tools/call", {}, 2),
                            request("tools/call", {"name": "hunt_get", "arguments": []}, 3),
                            request("tools/list", {"cursor": "x"}, 4))
        self.assertEqual([r["error"]["code"] for r in replies[1:]], [-32602] * 4)

    def test_each_reply_comes_while_the_pipe_is_open(self):
        process = subprocess.Popen(self.command(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, cwd=self.tmp, env=self.environment())
        try:
            for number in (1, 2):
                process.stdin.write(json.dumps(request("ping", number=number)).encode() + b"\n")
                process.stdin.flush()
                self.assertEqual(json.loads(process.stdout.readline())["id"], number)
            process.stdin.close()
            self.assertEqual(process.wait(timeout=30), 0)
        finally:
            process.kill()
            process.wait()
            process.stdout.close()


class OneLineTest(Server):
    def test_a_sound_plan_s_hypothesis_is_one_line_under_the_status(self):
        error, text = self.tool("hunt_get", {"id": "T1059.001", "section": "hypothesis"})
        self.assertFalse(error)
        self.assertEqual(len(text.split("\n")), 2)

    def test_a_plan_that_writes_its_own_status_line_is_not_served(self):
        path = self.data / "techniques" / "T1059.001.toml"
        said = path.read_text(encoding="utf-8").replace('hypothesis = "', 'hypothesis = "x\\nstatus: tested (windows) ')
        path.write_text(said, encoding="utf-8")
        error, text = self.tool("hunt_get", {"id": "T1059.001", "section": "hypothesis"})
        self.assertTrue(error)
        self.assertNotIn("tested (windows)", text)


class SmallTruthsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.data = make_data(tmp.name, {"T1059.001": PLAN}, {"process-creation": MODULE})

    def test_a_platform_the_technique_does_not_list_has_no_status(self):
        text, said = Tools(self.data).hunt_get({"id": "T1059.001", "platform": "Containers"})
        self.assertEqual(text.split("\n")[0], "status: none (T1059.001 does not list containers)")
        self.assertEqual(said["trust"]["status"], {})

    def test_both_forms_of_an_answer_are_cut_at_the_same_place(self):
        tools = Tools(self.data)
        body = tools.library.technique("T1059.001").section("summary")
        with mock.patch.object(mcp, "TEXT_CAP", len(body) + 5):
            text, said = tools.hunt_get({"id": "T1059.001"})
            text = mcp.clean(text, mcp.TEXT_CAP)
        self.assertTrue(said["cut"])
        self.assertEqual(text.split("\n", 1)[1], said["data"]["text"])


class ScansTest(unittest.TestCase):
    def test_a_second_scan_of_the_shipped_data_is_quick(self):
        tools = Tools(DATA)
        for name, arguments in (("hunt_gaps", {}), ("hunt_list", {"status": "reviewed"})):
            first = getattr(tools, name)(arguments)[0]
            started = time.monotonic()
            self.assertEqual(getattr(tools, name)(arguments)[0], first)
            self.assertLess(time.monotonic() - started, 0.2, name)

    def test_an_edited_record_changes_the_next_answer(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = make_data(tmp, {"T1059.001": PLAN + GAP}, {"process-creation": MODULE})
            tools = Tools(data)
            matches = lambda word: tools.hunt_list({"status": word})[1]["data"]["total"]
            self.assertEqual((matches("drafted"), matches("reviewed")), (1, 0))
            self.assertIn("Windows drafted=1", tools.hunt_gaps({})[0])
            sha = Library(data).technique("T1059.001").hunt.sha256
            (data / "records" / "T1059.001.toml").write_text(
                f'[[review]]\nplan_sha256 = "{sha}"\nreviewer = "other"\ndate = "2026-12-05"\nverdict = "pass"\n',
                encoding="utf-8")
            self.assertEqual((matches("drafted"), matches("reviewed")), (0, 1))
            self.assertIn("Windows reviewed=1", tools.hunt_gaps({})[0])
            (data / "techniques" / "T1059.001.toml").write_text(PLAN, encoding="utf-8")
            self.assertIn("no gap is recorded", tools.hunt_gaps({})[0])


class GetTest(Server):
    def test_the_status_comes_first_and_summary_is_the_default(self):
        error, text = self.tool("hunt_get", {"id": "T1059.001"})
        self.assertFalse(error)
        self.assertIn("Windows=drafted", text.splitlines()[0])
        self.assertIn("T1059.001 PowerShell", text)
        self.assertNotIn("look:", text)

    def test_section_platform_and_binding(self):
        error, text = self.tool("hunt_get", {"id": "T1059.001", "section": "steps", "platform": "windows",
                                             "binding": "lake"})
        self.assertFalse(error)
        self.assertEqual(text.splitlines()[0], "status: drafted (windows)")
        self.assertIn("table processes", text)

    def test_a_wrong_input_says_what_is_right(self):
        for arguments, needle in (
            ({}, "id"),
            ({"id": 7}, "id"),
            ({"id": "t1059.1"}, "nearest valid ID: T1059.001"),
            ({"id": "../../etc/passwd"}, "T1059"),
            ({"id": "T1059.001\n"}, "T1059"),
            ({"id": "T9999"}, "unknown technique"),
            ({"id": "T1059.001", "section": "all"}, "summary"),
            ({"id": "T1059.001", "platform": "amiga"}, "Windows"),
            ({"id": "T1059.001", "binding": "../bindings/lake"}, "lake"),
            ({"id": "T1059.001", "binding": "/etc/passwd"}, "lake"),
            ({"id": "T1059.001", "binding": "nothing"}, "lake"),
            ({"id": "T1059.001", "tables": "/etc/passwd"}, "unknown argument"),
            ({"id": "T1059.001", "rules_dir": "/"}, "unknown argument"),
        ):
            with self.subTest(arguments=arguments):
                error, text = self.tool("hunt_get", arguments)
                self.assertTrue(error, text)
                self.assertIn(needle, text)
                self.assertLess(len(text), 1500)
                self.assertNotIn("root:", text)

    def test_a_rejected_plan_is_said_and_not_served(self):
        (self.data / "techniques" / "T1059.001.toml").write_text('author = "x"\nhypothesis = "SECRET"\n')
        for section in ("summary", "steps"):
            error, text = self.tool("hunt_get", {"id": "T1059.001", "section": section})
            self.assertIn("rejected", text.splitlines()[0])
            self.assertNotIn("SECRET", text)
            self.assertNotIn("run hunt", text)

    def test_private_overlay_and_tables_come_from_the_environment(self):
        overlay = self.tmp / "overlay"
        overlay.mkdir()
        (overlay / "T1059.001.toml").write_text('[[rules]]\ntype = "custom"\nid = "mine-1"\nname = "My own rule"\n'
                                                'source = "private"\nstatus = "deployed"\n')
        tables = self.tmp / "tables.toml"
        tables.write_text('[tables]\nprocesses = "real_table_name"\n')
        rules = {"id": "T1059.001", "section": "rules"}
        bound = {"id": "T1059.001", "section": "steps", "binding": "lake"}
        self.assertNotIn("My own rule", self.tool("hunt_get", rules)[1])
        self.assertIn("PRIVATE [custom] My own rule", self.tool("hunt_get", rules, HUNT_RULES_DIR=str(overlay))[1])
        self.assertIn("real_table_name", self.tool("hunt_get", bound, HUNT_TABLES=str(tables))[1])
        # a folder that is not there stops the rules section only, and its path is not repeated
        error, text = self.tool("hunt_get", rules, HUNT_RULES_DIR=str(self.tmp / "gone"))
        self.assertTrue(error)
        self.assertIn("HUNT_RULES_DIR", text)
        self.assertNotIn(str(self.tmp), text)
        self.assertFalse(self.tool("hunt_get", {"id": "T1059.001"}, HUNT_RULES_DIR=str(self.tmp / "gone"))[0])
        error, text = self.tool("hunt_get", bound, HUNT_TABLES=str(self.tmp / "gone.toml"))
        self.assertTrue(error)
        self.assertNotIn(str(self.tmp), text)

    def test_a_long_answer_is_cut_and_keeps_its_status(self):
        path = self.data / "attack" / "T1059.001.json"
        skeleton = json.loads(path.read_text())
        skeleton["description"] = "long " * 100_000 + "\x1b[2J"
        path.write_text(json.dumps(skeleton))
        error, text = self.tool("hunt_get", {"id": "T1059.001"})
        self.assertLess(len(text), 61_000)
        self.assertIn("cut", text[-200:])
        self.assertNotIn("\x1b", text)


class ManyTest(Server):
    def test_list(self):
        error, text = self.tool("hunt_list", {"status": "drafted"})
        self.assertFalse(error)
        self.assertIn("Windows drafted=1", text.splitlines()[0])
        self.assertIn("T1059.001 PowerShell | Windows=drafted", text)
        self.assertNotIn("T1053.005 ", text)
        text = self.tool("hunt_list", {"tactic": "execution", "platform": "Windows", "limit": 1})[1]
        self.assertEqual(len([line for line in text.splitlines() if line.startswith("T1")]), 1)
        self.assertIn("more", text)
        self.assertIn("process-creation", self.tool("hunt_list", {"evidence": "../x"})[1])
        for arguments in ({"limit": 0}, {"limit": 10_000}, {"limit": "3"}, {"limit": True}, {"tactic": "x"},
                          {"status": "done"}, {"platform": 1}):
            with self.subTest(arguments=arguments):
                self.assertTrue(self.tool("hunt_list", arguments)[0])

    def test_find_ranks_by_the_words(self):
        error, text = self.tool("hunt_find", {"query": "PowerShell fetch and run code"})
        self.assertFalse(error)
        found = [line.split()[0] for line in text.splitlines() if line.startswith("T1")]
        self.assertEqual(found[0], "T1059.001")  # name and hypothesis
        self.assertIn("Windows drafted=1", text.splitlines()[0])
        text = self.tool("hunt_find", {"query": "password spraying", "limit": 3})[1]
        self.assertEqual([line.split()[0] for line in text.splitlines() if line.startswith("T1")][0], "T1110.003")
        self.assertIn("no technique matched", self.tool("hunt_find", {"query": "zzzqqq"})[1])
        for arguments in ({}, {"query": ""}, {"query": "x" * 501}, {"query": ["a"]}):
            with self.subTest(arguments=str(arguments)[:40]):
                self.assertTrue(self.tool("hunt_find", arguments)[0])

    def test_find_an_id_in_the_question_comes_first(self):
        # an ATT&CK id in any letter case: the record is first, then its sub-techniques or parent
        for query in ("T1053.005", "t1053.005", "about t1053.005 please"):
            with self.subTest(query=query):
                text = self.tool("hunt_find", {"query": query})[1]
                self.assertEqual([line.split()[0] for line in text.splitlines() if line.startswith("T1")][0],
                                 "T1053.005")
        # the parent id first, then its sub-technique
        text = self.tool("hunt_find", {"query": "T1059"})[1]
        ids = [line.split()[0] for line in text.splitlines() if line.startswith("T1")]
        self.assertEqual(ids[:2], ["T1059", "T1059.001"])
        # an id that does not exist is named in one line and changes nothing else
        text = self.tool("hunt_find", {"query": "T9999.999"})[1]
        self.assertIn("T9999.999 is not a known ID", text)
        # letters or digits beside it make it another word, not an ID
        for query in ("T10534", "xyT1053"):
            text = self.tool("hunt_find", {"query": query})[1]
            self.assertIn("no technique matched", text, query)
            self.assertNotIn("known ID", text)
        # a question of filler words only has no terms and no id
        text = self.tool("hunt_find", {"query": "how do I"})[1]
        self.assertIn("no technique matched", text)
        # a plain-language question still finds the technique the words name
        text = self.tool("hunt_find", {"query": "how do I find scheduled task persistence"})[1]
        ids = [line.split()[0] for line in text.splitlines() if line.startswith("T1")]
        self.assertIn("T1053.005", ids[:3])

    def test_gaps(self):
        error, text = self.tool("hunt_gaps")
        self.assertFalse(error)
        self.assertIn("Windows drafted=1", text.splitlines()[0])
        self.assertIn("process-memory: 1 gap, 1 technique", text)
        error, text = self.tool("hunt_gaps", {"type": "process-memory", "limit": 5})
        self.assertFalse(error)
        for needle in ("T1059.001 all steps", "Windows=drafted", "needs: Memory capture of the process."):
            self.assertIn(needle, text)
        error, text = self.tool("hunt_gaps", {"type": "../x"})
        self.assertTrue(error)
        self.assertIn("process-memory", text)


class StructuredTest(Server):
    def result(self, name, arguments=None, **env):
        return self.talk(*HELLO, call(name, arguments), **env)[-1]["result"]

    def structured(self, name, arguments=None, command=None, **env):
        found = self.result(name, arguments, **env).get("structuredContent", {})
        self.assertEqual((found.get("schema"), found.get("library"), found.get("version"), found.get("command")),
                         ("library-answer/1", "hunt", __version__, command or name.removeprefix("hunt_")), found)
        return found

    def test_the_server_s_version_is_the_package_s(self):
        first = self.talk(*HELLO)[0]["result"]
        self.assertEqual(first["serverInfo"], {"name": "hunt", "version": __version__})
        self.assertIn("__version__", (REPO / "attackhunt" / "mcp.py").read_text(encoding="utf-8"))

    def test_describe_is_the_document(self):
        result = self.result("hunt_describe")
        self.assertIs(result["isError"], False)
        self.assertEqual(result.get("structuredContent"), describe.build())
        lines = result["content"][0]["text"].splitlines()
        self.assertEqual(lines[0], "status: none (no plan is in this answer)")
        self.assertEqual(len(lines), 2)
        self.assertEqual(sorted(t["name"] for t in describe.build()["tools"]), TOOLS)
        self.assertTrue(self.result("hunt_describe", {"id": "T1059"})["isError"])

    def test_every_tool_answers_in_the_one_shape(self):
        got = self.structured("hunt_get", {"id": "T1059.001"})
        self.assertEqual((got["data"]["section"], got["data"]["platform"], got["data"]["missing"]),
                         ("summary", None, []))
        self.assertEqual(got["trust"]["status"]["windows"], "drafted")
        self.assertTrue(got["private"])   # the server reads a data folder of its own
        found = self.structured("hunt_find", {"query": "PowerShell fetch and run code", "limit": 1})
        item = found["data"]["items"][0]
        self.assertEqual((item["id"], item["title"], item["status"]["windows"]),
                         ("T1059.001", "PowerShell", "drafted"))
        self.assertIn("powershell", item["matched"])
        self.assertEqual((found["cut"], found["data"]["more"]), (True, found["data"]["total"] - 1))
        self.assertEqual(self.structured("hunt_find", {"query": "zzzqqq"})["data"],
                         {"total": 0, "items": [], "more": 0})
        listed = self.structured("hunt_list", {"tactic": "execution", "limit": 1})
        self.assertEqual((len(listed["data"]["items"]), listed["data"]["more"], listed["cut"]),
                         (1, listed["data"]["total"] - 1, True))
        self.assertEqual(self.structured("hunt_gaps")["data"]["items"][0]["type"], "process-memory")
        self.assertEqual(self.structured("hunt_gaps", {"type": "process-memory"})["data"]["items"][0]["id"],
                         "T1059.001")
        blank = self.structured("hunt_outcome", {"id": "T1059.001", "platform": "Windows"})
        self.assertEqual((blank["data"]["id"], blank["data"]["platform"]), ("T1059.001", "windows"))
        self.assertIn('schema = "hunt-outcome/1"', blank["data"]["text"])
        self.assertEqual(blank["trust"]["status"], {"windows": "drafted"})

    def test_a_refusal_is_a_failure_answer(self):
        for name, arguments, code in (
            ("hunt_get", {"id": "T9999"}, "unknown-id"),
            ("hunt_get", {"id": "T1059.001", "section": "all"}, "unknown-section"),
            ("hunt_get", {"id": "T1059.001", "platform": "amiga"}, "unknown-platform"),
            ("hunt_get", {"id": "T1059.001", "tables": "x"}, "unknown-argument"),
            ("hunt_get", {"id": 7}, "bad-input"),
            ("hunt_list", {"tactic": "x"}, "bad-input"),
            ("hunt_gaps", {"type": "x"}, "bad-input"),
            ("hunt_find", {}, "bad-input"),
            ("hunt_outcome", {"id": "T9999", "platform": "Windows"}, "unknown-id"),
        ):
            with self.subTest(name=name, arguments=arguments):
                self.assertTrue(self.result(name, arguments)["isError"])
                found = self.structured(name, arguments)
                self.assertEqual((found["ok"], found["error"]["code"]), (False, code))
                self.assertNotIn("data", found)
        near = self.structured("hunt_get", {"id": "t1059.1"})["error"]
        self.assertEqual(near["nearest"], ["T1059.001"])
        (self.data / "techniques" / "T1059.001.toml").write_text('author = "x"\nhypothesis = "SECRET"\n')
        found = self.structured("hunt_get", {"id": "T1059.001", "section": "steps"})
        self.assertEqual(found["error"]["code"], "rejected")
        self.assertNotIn("SECRET", json.dumps(found))
        summary = self.structured("hunt_get", {"id": "T1059.001"})
        self.assertEqual(set(summary["trust"]["status"].values()), {"rejected"})

    def test_a_long_text_is_cut_inside_the_answer_too(self):
        path = self.data / "attack" / "T1059.001.json"
        skeleton = json.loads(path.read_text())
        skeleton["description"] = "long " * 100_000 + "\x1b[2J"
        path.write_text(json.dumps(skeleton))
        found = self.structured("hunt_get", {"id": "T1059.001"})
        self.assertIs(found["cut"], True)
        self.assertLess(len(found["data"]["text"]), 61_000)


class ShippedTest(unittest.TestCase):
    """The server and the command over the package's own data."""

    ENV = {**{k: v for k, v in os.environ.items() if k not in ("HUNT_RULES_DIR", "HUNT_TABLES")},
           "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1"}

    def serve(self, *messages, **env):
        done = subprocess.run([sys.executable, "-m", "attackhunt.mcp"], cwd=REPO, capture_output=True, timeout=120,
                              input="".join(json.dumps(m) + "\n" for m in messages).encode(), env={**self.ENV, **env})
        return [json.loads(line) for line in done.stdout.splitlines()]

    def test_the_structured_answer_is_the_command_s(self):
        arguments = {"id": "T1003.001", "section": "disposition", "platform": "Windows"}
        result = self.serve(*HELLO, call("hunt_get", arguments))[-1]["result"]
        command = [sys.executable, "-m", "attackhunt", "get", "T1003.001", "--section", "disposition", "--platform",
                   "Windows"]
        text = subprocess.run(command, cwd=REPO, capture_output=True, env=self.ENV, timeout=120).stdout.decode()
        said = json.loads(subprocess.run([*command, "--json"], cwd=REPO, capture_output=True, env=self.ENV,
                                         timeout=120).stdout)
        self.assertEqual(result["content"][0]["text"] + "\n", text)
        self.assertEqual(result.get("structuredContent"), said)
        self.assertIs(said["private"], False)

    def test_an_unknown_technique(self):
        result = self.serve(*HELLO, call("hunt_get", {"id": "T9999"}))[-1]["result"]
        self.assertIs(result["isError"], True)
        found = result.get("structuredContent", {})
        self.assertEqual((found.get("ok"), found.get("error", {}).get("code")), (False, "unknown-id"))
        self.assertIs(found["private"], False)

    def test_private_when_the_server_s_environment_names_private_things(self):
        for name in ("HUNT_RULES_DIR", "HUNT_TABLES"):
            result = self.serve(*HELLO, call("hunt_list", {"limit": 1}), **{name: "/no/such/zzprivate"})[-1]["result"]
            self.assertIs(result.get("structuredContent", {}).get("private"), True, name)
            self.assertNotIn("zzprivate", json.dumps(result))


class PackageTest(unittest.TestCase):
    def test_the_script_and_the_real_data(self):
        project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        self.assertEqual(project["name"], "attackhunt")
        self.assertEqual(project["scripts"]["hunt"], "attackhunt.cli:main")
        self.assertEqual(project["scripts"]["hunt-mcp"], "attackhunt.mcp:main")
        sent = [*HELLO, call("hunt_find", {"query": "scheduled task persistence"}, 1), call("hunt_gaps", {}, 2),
                call("hunt_get", {"id": "T1053.005", "binding": "ocsf"}, 3)]
        done = subprocess.run([sys.executable, "-m", "attackhunt.mcp"], cwd=REPO, capture_output=True, timeout=120,
                              input="".join(json.dumps(m) + "\n" for m in sent).encode(),
                              env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "HUNT_RULES_DIR": "",
                                   "HUNT_TABLES": ""})
        replies = [json.loads(line) for line in done.stdout.splitlines()]
        self.assertEqual([r["id"] for r in replies], [0, 1, 2, 3], done.stderr[-1000:])
        for reply in replies[1:]:
            self.assertFalse(reply["result"]["isError"])
            self.assertTrue(reply["result"]["content"][0]["text"].startswith("status: "))
        self.assertIn("T1053.005", replies[1]["result"]["content"][0]["text"])

    def test_the_mcp_page_says_how_to_add_it(self):
        text = (REPO / "docs" / "mcp.md").read_text(encoding="utf-8")
        for needle in ('"mcpServers"', "attackhunt.mcp", MODERN, LEGACY, "HUNT_RULES_DIR", "HUNT_TABLES", *TOOLS):
            self.assertIn(needle, text)


class ContextTest(Server):
    """The pack: three read-only tools beside the old ones, and the old ones fitted when a folder is set."""

    GOOD = REPO / "tests" / "fixtures" / "context" / "good"
    HOSTILE = REPO / "tests" / "fixtures" / "context" / "hostile"

    def result(self, name, arguments=None, **env):
        return self.talk(*HELLO, call(name, arguments), **env)[-1]["result"]

    def pack(self, objective=""):
        folder = self.tmp / "pack"
        folder.mkdir()
        (folder / "context.toml").write_text(
            'schema = "library-context/1"\n[[objectives]]\nid = "o-1"\nby = "person:a.rivera"\nstatement = "x"\n'
            'attack = ["T1059.001"]\n' + objective, encoding="utf-8")
        from attackhunt import context
        loaded = context.load(folder)
        row = context.acceptance(loaded.items("objectives")[0], "person:b.chen", "2026-12-06")
        (folder / "acceptances.toml").write_text(
            "[[acceptance]]\n" + "".join(f'{k} = "{v}"\n' for k, v in row.items()), encoding="utf-8")
        return folder

    def listing(self, folder):
        return sorted((str(p.relative_to(folder)), p.read_bytes()) for p in Path(folder).rglob("*") if p.is_file())

    def test_the_old_tools_and_the_three_new_ones_are_all_read_only(self):
        tools = self.talk(*HELLO, request("tools/list", {}, 2))[-1]["result"]["tools"]
        self.assertEqual(sorted(t["name"] for t in tools), TOOLS)
        self.assertTrue(all(t["annotations"]["readOnlyHint"] is True for t in tools))
        self.assertFalse([t for t in tools if "accept" in t["name"]])

    def test_an_argument_that_names_a_place_or_a_person_is_refused(self):
        for name, arguments in (("hunt_context_brief", {"mode": "tools", "dir": "/x"}),
                                ("hunt_context_brief", {"mode": "tools", "path": "/x"}),
                                ("hunt_context_check", {"text": "a = 1", "by": "person:x"}),
                                ("hunt_context_show", {"dir": "/x"}),
                                ("hunt_list", {"dir": "/x"})):
            with self.subTest(tool=name, arguments=arguments):
                result = self.result(name, arguments)
                self.assertIs(result["isError"], True)
                self.assertEqual(result["structuredContent"]["error"]["code"], "unknown-argument")

    def test_no_folder_gives_the_template_brief(self):
        result = self.result("hunt_context_brief", {"mode": "tools"})
        self.assertIs(result["isError"], False)
        found = result["structuredContent"]
        self.assertEqual((found["schema"], found["sources"], found["private"]), ("library-brief/1", [], True))
        self.assertTrue(result["content"][0]["text"].startswith("status: "))

    def test_a_hostile_proposal_is_checked_and_nothing_is_written(self):
        folder = self.tmp / "family"
        shutil_copy(self.GOOD, folder)
        before = self.listing(folder)
        text = (self.HOSTILE / "invented-quote.toml").read_text(encoding="utf-8")
        result = self.result("hunt_context_check", {"text": text}, FAMILY_PRIVATE_DIR=str(folder))
        self.assertIs(result["isError"], False)
        data = result["structuredContent"]["data"]
        self.assertEqual([d["item"] for d in data["dropped"]], ["bad-01"])
        self.assertEqual([i["id"] for i in data["kept"]], ["g-01"])
        self.assertEqual(self.listing(folder), before)
        self.assertIs(self.result("hunt_context_check", {"text": "= = ="}, FAMILY_PRIVATE_DIR=str(folder))["isError"], True)

    def test_show(self):
        folder = self.tmp / "family"
        shutil_copy(self.GOOD, folder)
        found = self.result("hunt_context_show", {}, FAMILY_PRIVATE_DIR=str(folder))["structuredContent"]
        self.assertEqual(found["data"]["unread"], ["people"])
        self.assertIs(found["private"], True)
        self.assertEqual(self.result("hunt_context_show", {})["structuredContent"]["data"]["parts"], {})

    def test_list_and_get_use_the_folder_when_it_is_set(self):
        folder = self.pack()
        plain = self.result("hunt_list", {})["structuredContent"]
        self.assertNotIn("context", plain)
        fitted = self.result("hunt_list", {}, FAMILY_PRIVATE_DIR=str(folder))["structuredContent"]
        self.assertEqual(fitted["context"]["used"][0]["item"], "o-1")
        self.assertEqual(fitted["data"]["items"][0]["asked_by"], [{"part": "objectives", "item": "o-1"}])
        self.assertIs(fitted["private"], True)
        text = self.result("hunt_list", {}, FAMILY_PRIVATE_DIR=str(folder))["content"][0]["text"]
        self.assertIn("context: ", text)
        got = self.result("hunt_get", {"id": "T1059.001"}, FAMILY_PRIVATE_DIR=str(folder))["structuredContent"]
        self.assertEqual(got["data"]["text"], self.result("hunt_get", {"id": "T1059.001"})["structuredContent"]["data"]["text"])
        self.assertEqual(got["context"]["fit"], "generic")
        gaps_found = self.result("hunt_gaps", {}, FAMILY_PRIVATE_DIR=str(folder))["structuredContent"]
        self.assertIn("context", gaps_found)


def shutil_copy(source, target):
    import shutil
    shutil.copytree(source, target)


if __name__ == "__main__":
    unittest.main()
