"""Text a caller gives and an error repeats is printable and bounded."""
import contextlib
import io
import unittest

from attackhunt import cli


def run(*args):
    err = io.StringIO()
    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
        code = cli.main(list(args))
    return code, err.getvalue()


class EchoedText(unittest.TestCase):
    def test_a_long_unknown_id_is_cut(self):
        for words in (("get",), ("get", "T1003.001", "--platform"), ("get", "T1003.001", "--section"), ("list", "--tactic")):
            code, said = run(*words, "Z" * 5000)
            self.assertNotEqual(code, 0)
            self.assertLess(len(said), 600, words)

    def test_control_characters_do_not_reach_the_terminal(self):
        for words in (("get",), ("get", "T1003.001", "--platform"), ("get", "T1003.001", "--section"), ("list", "--tactic")):
            code, said = run(*words, "X\x1b[31m\n\x7fY")
            self.assertNotEqual(code, 0)
            self.assertEqual([c for c in said if c != "\n" and not c.isprintable()], [], words)
            self.assertEqual(said.count("\n"), 1, words)


if __name__ == "__main__":
    unittest.main()
