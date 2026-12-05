import argparse, json, unittest
from unittest import mock

from attackhunt import llm


def parsed(*extra):
    p = argparse.ArgumentParser()
    llm.add_arguments(p)
    return p.parse_args(["--base-url", "http://127.0.0.1:9/v1", "--model", "m", *extra])


def sent(endpoint):
    seen = {}

    class Stop(Exception):
        pass

    def capture(request, *a, **k):
        seen.update(json.loads(request.data))
        raise Stop

    with mock.patch.object(llm.urllib.request.OpenerDirector, "open", capture), mock.patch.object(llm.urllib.request, "urlopen", capture):
        try:
            llm.chat(endpoint, [{"role": "user", "content": "x"}])
        except Exception:
            pass
    return seen


class ReasoningEffort(unittest.TestCase):
    def test_it_is_sent_when_asked_and_absent_otherwise(self):
        self.assertEqual(sent(llm.endpoint(parsed("--reasoning-effort", "low"))).get("reasoning_effort"), "low")
        self.assertNotIn("reasoning_effort", sent(llm.endpoint(parsed())))

    def test_only_known_levels(self):
        with self.assertRaises(SystemExit):
            parsed("--reasoning-effort", "tiny")


if __name__ == "__main__":
    unittest.main()
