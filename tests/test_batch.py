"""Many drafts at once: concurrent, resumable, summed up, and stopped when the endpoint keeps failing."""

import contextlib
import io
import json
import threading
import unittest

from attackhunt import batch
from support import PLAN
from test_draft import Base

LEAF = PLAN.replace('author = "writer-model"\n', "").replace("analytic:AN1252", "writer") \
    .replace('["T1053.005"]', "[]").replace('platform = "Windows"\n\n[[steps]]',
                                            'platform = "Windows"\nwhy = "w"\n\n[[steps]]')
EXTERNAL = 'external = "Public reports."\n'
IDS = ["T1053.005", "T1059.001", "T1595"]


def asked(body):
    """The technique a request is about, and whether it is the critic's."""
    text = "\n".join(m["content"] for m in body["messages"])
    number = text.partition("for MITRE ATT&CK technique ")[2].split()[0]
    return number, body["messages"][0]["content"].startswith("You are a hostile reviewer")


def good(body):
    number, critic = asked(body)
    if critic:
        return '{"defects": []}'
    return EXTERNAL if number == "T1595" else LEAF


class BatchTest(Base):
    def run_batch(self, server, ids=IDS, extra=(), out=None):
        if ids is not None:
            listed = self.tmp / "ids.txt"
            listed.write_text("# a comment\n" + "\n".join(ids) + "\n\n")
            which = ["--ids", str(listed)]
        else:
            which = ["--all-missing"]
        argv = [*which, "--base-url", f"http://127.0.0.1:{server.server_address[1]}/v1", "--model", "local-model-x",
                "--out", str(out or self.out), "--data", str(self.data), "--cache", str(self.cache), "--timeout", "20",
                *extra]
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            try:
                code = batch.main(argv)
            except SystemExit as stop:
                code = stop.code
        return code, err.getvalue()

    def summary(self):
        path = self.out / "summary.json"
        self.assertTrue(path.is_file(), "no summary")
        return json.loads(path.read_text())

    def written(self, folder=None):
        return sorted(p.stem for p in (folder or self.out).glob("*.toml"))

    def test_it_drafts_every_id_and_sums_up(self):
        code, err = self.run_batch(self.serve(good))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.written(), IDS)
        summary = self.summary()
        self.assertEqual((summary["total"], summary["done"], summary["counts"], summary["stopped"]),
                         (3, 3, {"ok": 3, "skipped": 0, "failed": 0, "not_run": 0}, None))
        self.assertEqual(sorted(summary["results"]), IDS)
        self.assertEqual(summary["tokens"]["total"], 360)
        self.assertEqual(list(self.data.glob("techniques/*")), [])

    def test_a_run_again_skips_what_is_there_and_checks_clean(self):
        self.run_batch(self.serve(good))
        self.assertEqual(self.written(), IDS)
        (self.out / "T1059.001.toml").write_text("half a pl")
        server = self.serve(good)
        code, _ = self.run_batch(server)
        self.assertEqual(code, 0)
        self.assertEqual([asked(body)[0] for _, _, body in server.requests], ["T1059.001"])
        self.assertEqual(self.summary()["counts"], {"ok": 1, "skipped": 2, "failed": 0, "not_run": 0})

    def test_all_missing_leaves_out_what_is_written(self):
        (self.data / "techniques" / "T1059.001.toml").write_text("x")
        server = self.serve(lambda body: (500, {}))
        self.run_batch(server, ids=None, extra=("--max-errors", "100", "--workers", "1"))
        ids = {asked(body)[0] for _, _, body in server.requests}
        self.assertIn("T1053.005", ids)
        self.assertNotIn("T1059.001", ids)
        self.assertEqual((self.data / "techniques" / "T1059.001.toml").read_text(), "x")

    def test_requests_run_at_the_same_time(self):
        together = threading.Barrier(2, timeout=10)

        def answer(body):
            try:
                together.wait()
            except threading.BrokenBarrierError:
                return (500, {})
            return good(body)

        self.assertEqual(self.run_batch(self.serve(answer), ids=IDS[:2], extra=("--workers", "2"))[0], 0)

    def test_it_stops_after_repeated_server_errors(self):
        server = self.serve(lambda body: (503, {}))
        code, err = self.run_batch(server, extra=("--workers", "1", "--max-errors", "2"))
        self.assertEqual((code, len(server.requests)), (3, 2))
        summary = self.summary()
        self.assertIn("503", summary["stopped"])
        self.assertEqual(summary["counts"], {"ok": 0, "skipped": 0, "failed": 2, "not_run": 1})
        self.assertIn("stopped", err)

    def test_a_plan_the_checks_refuse_is_a_failure_and_no_server_error(self):
        server = self.serve(lambda body: "nonsense")
        code, _ = self.run_batch(server, extra=("--workers", "1", "--max-errors", "1"))
        self.assertEqual((code, self.summary()["counts"]["failed"], self.summary()["stopped"]), (1, 3, None))

    def test_with_critique_the_second_version_goes_to_v2_and_is_resumed_too(self):
        server = self.serve(good)
        code, err = self.run_batch(server, extra=("--critique", "--critic-model", "critic-y"))
        self.assertEqual(code, 0, err)
        self.assertEqual(self.written(self.out / "v2"), IDS)
        self.assertEqual(sum(asked(body)[1] for _, _, body in server.requests), 3)
        again = self.serve(good)
        self.run_batch(again, extra=("--critique",))
        self.assertEqual(again.requests, [])
        # a changed draft is criticised again
        path = self.out / "T1059.001.toml"
        path.write_text(path.read_text() + "# changed by hand\n")
        third = self.serve(good)
        self.run_batch(third, extra=("--critique",))
        self.assertEqual([asked(body) for _, _, body in third.requests], [("T1059.001", True)])

    def test_bad_input_sends_nothing(self):
        server = self.serve(good)
        for ids, extra, out in ((["T9999"], (), None), (IDS, ("--workers", "0"), None),
                                (IDS, (), self.data / "techniques"), (IDS, ("--all-missing",), None)):
            with self.subTest(ids=ids, extra=extra, out=out):
                self.assertEqual(self.run_batch(server, ids=ids, extra=extra, out=out)[0], 2)
        self.assertEqual(server.requests, [])


if __name__ == "__main__":
    unittest.main()
