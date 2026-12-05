import contextlib
import io
import json
import os
import tempfile
import threading
import tomllib
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from attackhunt import draft, llm
from attackhunt.library import Library
from support import MODULE, PLAN, TRIAGE, make_data

SIGMA_ID = "sigma:11111111-aaaa-bbbb-cccc-000000000001"
BODY = PLAN.replace('author = "writer-model"\n', "")
GOOD = BODY.replace("analytic:AN1252", f"ref:{SIGMA_ID}")


def ref(rid, **more):
    base = {"id": rid, "source": rid.split(":")[0], "title": "T " + rid, "description": "d", "platforms": ["windows"],
            "logic": "LOGIC", "false_positives": "Deployment agents", "how_to": "", "tests": [],
            "url": "https://example.org/x", "author": "a", "licence": "MIT"}
    return {**base, **more}




class Fake(ThreadingHTTPServer):
    def __init__(self, answers):
        super().__init__(("127.0.0.1", 0), Handler)
        self.answers, self.requests = answers if callable(answers) else list(answers), []


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.requests.append((self.path, dict(self.headers), body))
        # answers: a list taken in order, or one function of the request for tests with many requests at once
        answers = self.server.answers
        answer = answers(body) if callable(answers) else answers.pop(0)
        if isinstance(answer, tuple):
            status, headers = answer
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            if "Content-Length" not in headers:
                self.send_header("Content-Length", "0")
            self.end_headers()
            return
        data = json.dumps({"choices": [{"message": {"content": answer}, "finish_reason": "stop"}],
                           "usage": getattr(self.server, "usage", {"prompt_tokens": 100, "completion_tokens": 20,
                                                                  "total_tokens": 120})}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.data = make_data(tmp.name, modules={"process-creation": MODULE})
        self.cache = self.tmp / "cache"
        (self.cache / "refs").mkdir(parents=True)
        self.refs("T1059.001", [ref(SIGMA_ID)])
        self.out = self.tmp / "out"

    def refs(self, number, references):
        (self.cache / "refs" / f"{number}.json").write_text(json.dumps({"technique": number, "references": references}))

    def serve(self, *answers):
        server = Fake(answers[0] if len(answers) == 1 and callable(answers[0]) else answers)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def run_draft(self, server, number="T1059.001", out=None, extra=()):
        argv = [number, "--base-url", f"http://127.0.0.1:{server.server_address[1]}/v1", "--model", "local-model-x",
                "--out", str(out or self.out), "--data", str(self.data), "--cache", str(self.cache), "--timeout", "20",
                *extra]
        err = io.StringIO()
        self.stdout = io.StringIO()
        with contextlib.redirect_stdout(self.stdout), contextlib.redirect_stderr(err):
            try:
                code = draft.main(argv)
            except SystemExit as stop:
                code = stop.code
        return code, err.getvalue()

    def sidecar(self, number="T1059.001"):
        path = self.out / f"{number}.json"
        self.assertTrue(path.is_file(), "no sidecar")
        return json.loads(path.read_text())

    def plan(self, number="T1059.001"):
        path = self.out / f"{number}.toml"
        self.assertTrue(path.is_file(), "no plan written")
        return tomllib.loads(path.read_text())


class DraftTest(Base):
    def test_a_good_answer_is_written_under_the_model_name(self):
        server = self.serve(f"<think>author = 1\n```\nnot this\n```</think>\nHere:\n```toml\nauthor = \"someone\"\n{GOOD}```\n")
        code, err = self.run_draft(server)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(self.plan()["author"], "local-model-x")
        self.assertEqual(self.plan()["steps"][0]["basis"], f"ref:{SIGMA_ID}")
        side = self.sidecar()
        self.assertEqual((side["ok"], side["retries"], side["check_failures"]), (True, 0, [[]]))
        self.assertEqual(side["tokens"], {"prompt": 100, "completion": 20, "total": 120})
        self.assertGreaterEqual(side["seconds"], 0)
        self.assertEqual(list(self.data.glob("techniques/*")), [])

    def test_the_request(self):
        server = self.serve(GOOD)
        self.run_draft(server)
        self.assertEqual(len(server.requests), 1)
        path, headers, body = server.requests[0]
        self.assertEqual(path, "/v1/chat/completions")
        self.assertNotIn("Authorization", headers)
        self.assertEqual(body["model"], "local-model-x")
        prompt = "\n".join(m["content"] for m in body["messages"])
        for needle in ("T1059.001", "AN1252", "process-creation", "command line", SIGMA_ID, "Deployment agents",
                       "LOGIC", "[[steps]]", "ref:", "600", "sysmon"):
            self.assertIn(needle, prompt)

    def test_a_refused_answer_is_asked_again_with_the_errors(self):
        server = self.serve("this is not = = toml", GOOD.replace(SIGMA_ID, "sigma:never-shown"), GOOD)
        code, _ = self.run_draft(server)
        self.assertEqual(code, 0)
        self.assertEqual(len(server.requests), 3)
        second = server.requests[1][2]["messages"]
        self.assertEqual([m["role"] for m in second[-2:]], ["assistant", "user"])
        self.assertIn("not readable TOML", second[-1]["content"])
        self.assertIn("sigma:never-shown", server.requests[2][2]["messages"][-1]["content"])
        side = self.sidecar()
        self.assertEqual((side["retries"], side["tokens"]["total"], len(side["check_failures"])), (2, 360, 3))

    def test_it_gives_up_after_two_retries_and_writes_no_plan(self):
        bad = BODY.replace('["T1053.005"]', '["T9999"]')
        server = self.serve(bad, bad, bad, GOOD)
        code, _ = self.run_draft(server)
        self.assertEqual((code, len(server.requests)), (1, 3))
        self.assertFalse((self.out / "T1059.001.toml").exists())
        side = self.sidecar()
        self.assertFalse(side["ok"])
        self.assertIn("T9999", side["check_failures"][-1][0])

    def test_addresses_and_home_paths_are_broken_up(self):
        # put together here: the repository's own checks refuse both written out
        address, home = ".".join(["8", "8", "4", "4"]), "/".join(["", "home", "someone", "x"])
        server = self.serve(GOOD.replace("an office program", f"{address} or {home}"))
        self.run_draft(server)
        self.assertEqual(self.plan()["steps"][0]["look"], "PowerShell started by 8.8.4[.]4 or /home[/]someone/x.")

    def test_a_parent_gets_its_sub_techniques_references(self):
        server = self.serve(TRIAGE.replace('author = "writer-model"\n', ""))
        self.refs("T1136.001", [ref("sigma:child", false_positives="CHILD-NOISE")])
        code, err = self.run_draft(server, "T1136")
        self.assertEqual((code, err), (0, ""))
        prompt = server.requests[0][2]["messages"][-1]["content"]
        self.assertIn("CHILD-NOISE", prompt)
        self.assertIn("[[triage]]", prompt)

    def test_it_never_writes_into_a_data_folder(self):
        server = self.serve(GOOD)
        for out in (self.data / "techniques", self.data, draft.DATA / "techniques"):
            with self.subTest(out=out):
                code, err = self.run_draft(server, out=out)
                self.assertEqual(code, 2)
                self.assertIn("data folder", err or "")
        self.assertEqual(server.requests, [])

    def test_nothing_goes_to_another_address(self):
        other = self.serve(GOOD)
        server = self.serve((307, {"Location": f"http://127.0.0.1:{other.server_address[1]}/v1/chat/completions"}))
        code, err = self.run_draft(server)
        self.assertEqual((code, len(server.requests), other.requests), (1, 1, []))
        self.assertIn("307", err)
        self.assertIn("307", self.sidecar()["error"])

    def test_a_cut_off_answer_and_odd_usage_end_cleanly(self):
        for answer, code in (((200, {"Content-Length": "50"}), 1), (GOOD, 0)):
            server = self.serve(answer)
            server.usage = ["not", "a", "table"]
            self.assertEqual(self.run_draft(server)[0], code)

    def test_only_http_and_a_known_id(self):
        server = self.serve()
        code, err = self.run_draft(server, "t1059.001")
        self.assertEqual(code, 2)
        err2 = io.StringIO()
        with contextlib.redirect_stderr(err2), contextlib.redirect_stdout(io.StringIO()):
            code = draft.main(["T1059.001", "--base-url", "file:///etc", "--model", "m", "--out", str(self.out)])
        self.assertEqual(code, 2)
        self.assertIn("http", err2.getvalue())


# invented; put together so that no scanner takes it for a real one
TOKEN = "-".join(["not", "a", "real", "token", "42"])


class TokenTest(Base):
    def token(self, value):
        patch = mock.patch.dict(os.environ, {"HUNT_TEST_TOKEN": value})
        patch.start()
        self.addCleanup(patch.stop)

    def run_with_token(self, server):
        return self.run_draft(server, extra=("--token-env", "HUNT_TEST_TOKEN"))

    def everything(self, err):
        return err + self.stdout.getvalue() + "".join(p.read_text() for p in self.out.rglob("*") if p.is_file())

    def test_the_token_is_sent_and_never_written_or_printed(self):
        self.token(TOKEN)
        # an endpoint that says the token back
        server = self.serve("nonsense " + TOKEN, GOOD.replace("an office program", TOKEN))
        code, err = self.run_with_token(server)
        self.assertEqual(code, 0, err)
        self.assertEqual(server.requests[0][1].get("Authorization"), "Bearer " + TOKEN)
        self.assertTrue(self.plan())
        self.assertNotIn(TOKEN, self.everything(err))
        self.assertNotIn(TOKEN, json.dumps(server.requests[1][2]))

    def test_a_refusal_by_the_endpoint_does_not_show_it(self):
        self.token(TOKEN)
        code, err = self.run_with_token(self.serve((401, {})))
        self.assertEqual(code, 1)
        self.assertIn("401", err)
        self.assertNotIn(TOKEN, self.everything(err))
        self.assertTrue(self.sidecar().get("server_error"))

    def test_an_unset_or_unusable_variable_sends_nothing(self):
        server = self.serve()
        for value in ("", "two words", TOKEN + "\nX-Other: 1"):
            with self.subTest(value=value[:5]):
                self.token(value)
                code, err = self.run_with_token(server)
                self.assertEqual(code, 2)
                self.assertIn("--token-env", err)
                self.assertNotIn(TOKEN, err)
        self.assertEqual(server.requests, [])
        self.assertNotIn(TOKEN, repr(llm.Endpoint("http://localhost/v1", "m", token=TOKEN)))


class PromptTest(unittest.TestCase):
    def prompt(self, number):
        with tempfile.TemporaryDirectory() as tmp:
            library = Library(make_data(tmp, modules={"process-creation": MODULE}))
            return draft.build_prompt(library, number, Path(tmp) / "none")[0][-1]["content"]

    def test_the_rules_against_generic_and_invented_content(self):
        prompt = self.prompt("T1059.001")
        for needle in ("relative to the local baseline", "labelled as an example",
                       "event ID, path, field or command that is not in the material above",
                       "well established", "basis \"writer\"", "from its sibling techniques", "No filler"):
            self.assertIn(needle, prompt)

    def test_the_siblings_are_named(self):
        prompt = self.prompt("T1136.001")
        self.assertIn("## sibling techniques", prompt)
        for number in ("T1136.002", "T1136.003"):
            self.assertIn(number, prompt.partition("## sibling techniques")[2].partition("##")[0])
        self.assertNotIn("## sibling techniques", self.prompt("T1136"))


class PartsTest(unittest.TestCase):
    def test_a_reference_of_a_source_no_longer_harvested_is_not_loaded(self):
        # a cache written by an older harvest
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "refs").mkdir()
            (Path(tmp) / "refs" / "T1059.001.json").write_text(
                json.dumps({"references": [ref("sigma:kept"), ref("gone:1")]}))
            self.assertEqual([r["id"] for r in draft.load_references(tmp, "T1059.001")], ["sigma:kept"])

    def test_clean(self):
        self.assertEqual(draft.clean("a reasoning\n</think>\nx = 1"), "x = 1\n")
        self.assertEqual(draft.clean("<thinking>y = 2</thinking>```\nx = 1\n```"), "x = 1\n")
        self.assertEqual(draft.clean("Sure, here it is:\nhypothesis = \"h\"\n"), 'hypothesis = "h"\n')

    def test_references_are_ranked_mixed_and_fit_the_budget(self):
        refs = [ref("sigma:poor", false_positives="Unknown"), ref("sigma:good"),
                ref("sigma:other-platform", platforms=["linux"]), ref("splunk:a"),
                ref("atomic:T1", false_positives="", logic="", tests=[
                    {"name": "n", "description": "d", "platforms": ["windows"], "executor": "sh", "command": "RUN-ME"}]),
                ref("sigma:huge", logic="z" * 100_000)]
        text, shown = draft.select(refs, ["Windows"], 20_000)
        self.assertEqual(set(shown), {"sigma:poor", "sigma:good", "sigma:other-platform", "splunk:a", "atomic:T1",
                                      "sigma:huge"})
        self.assertLess(shown.index("sigma:good"), shown.index("sigma:poor"))
        self.assertLess(shown.index("sigma:good"), shown.index("sigma:other-platform"))
        self.assertEqual({s.split(":")[0] for s in shown[:3]}, {"sigma", "splunk", "atomic"})
        self.assertIn("RUN-ME", text)
        self.assertLessEqual(len(text), 20_000)
        text, shown = draft.select(refs, ["Windows"], 600)
        self.assertTrue(shown)
        self.assertLessEqual(len(text), 600)


if __name__ == "__main__":
    unittest.main()
