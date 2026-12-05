"""Draft, and with --critique then criticise and revise, the plans of many techniques.

    python -m attackhunt.batch --ids FILE|--all-missing --base-url URL --model NAME --out DIR [--critique] [--workers N]

--ids names a file with one technique ID a line ("#" starts a comment); --all-missing takes every technique that has
no written plan in the data folder. The drafts go to DIR as draft.py writes them, the second versions to DIR/v2 as
critique.py writes them, and DIR/summary.json says how every ID went. Run again with the same DIR it skips what is
there and still checks clean; a second version is redone when its draft has changed. Nothing is written into a data
folder. Exit 0, 1 when some ID has no plan, 2 for input it does not know, 3 when it stopped on server errors.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

from . import checks, llm, run
from .critique import critique, why_not
from .draft import Checker, add_common, check_out, draft, warn_without_cache
from .library import Library


def clean_plan(library, cache, number, folder):
    """Whether folder holds a plan of this technique that, with its credits, passes the checks."""
    try:
        text = (Path(folder) / f"{number}.toml").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return False
    credited, faults = checks.load_credits(folder, number)
    return not faults and not Checker(library, cache, number, [e["id"] for e in credited]).problems(text)


def _criticised(library, cache, number, out):
    """Whether out/v2 has a sound second version of the draft as it is now."""
    try:
        side = json.loads((out / "v2" / f"{number}.json").read_text(encoding="utf-8"))
        same = side["draft_sha256"] == hashlib.sha256((out / f"{number}.toml").read_bytes()).hexdigest()
    except (OSError, ValueError, KeyError, TypeError):
        return False
    return same and clean_plan(library, cache, number, out / "v2")


def make_work(library, endpoint, critic, args):
    """critic: the endpoint of the second pass, or None for drafts only."""
    out = Path(args.out)

    def work(number, stop):
        steps = {"draft": "skipped"}
        tokens, called = 0, False
        if not clean_plan(library, args.cache, number, out):
            side = draft(number, endpoint, out, library.data_dir, args.cache, args.budget, library)
            tokens, called = side["tokens"]["total"], True
            steps["draft"] = "ok" if side["ok"] else "failed"
            if not side["ok"]:
                why = side["error"] or "; ".join(side["check_failures"][-1][:3])
                return run.result("failed", True, side["server_error"], why, tokens, **steps)
        if critic is not None:
            steps["critique"] = "skipped"
            if not _criticised(library, args.cache, number, out):
                if stop.is_set():
                    steps["critique"] = "not_run"
                    return run.result("not_run", called, tokens=tokens, **steps)
                side = critique(number, endpoint, critic, out, out / "v2", library.data_dir, args.cache, args.budget,
                                library)
                tokens += side["critic"]["tokens"]["total"] + side["revision"]["tokens"]["total"]
                called = True
                steps["critique"] = "ok" if side["ok"] else "failed"
                if not side["ok"]:
                    return run.result("failed", True, side["server_error"], why_not(side), tokens, **steps)
        return run.result("ok" if called else "skipped", called, tokens=tokens, **steps)

    return work


def wanted(library, args):
    """The technique IDs to do, each once."""
    if args.all_missing:
        return [n for n in sorted(library.skeletons) if not (library.data_dir / "techniques" / f"{n}.toml").is_file()]
    lines = Path(args.ids).read_text(encoding="utf-8").splitlines()
    found = list(dict.fromkeys(line.partition("#")[0].strip() for line in lines))
    found = [n for n in found if n]
    unknown = [n for n in found if n not in library.skeletons]
    if unknown:
        raise ValueError(f"unknown technique IDs in {args.ids}: {', '.join(unknown[:10])}")
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m attackhunt.batch", description=__doc__.splitlines()[0])
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--ids", help="a file of technique IDs, one a line")
    which.add_argument("--all-missing", action="store_true", help="every technique with no written plan")
    parser.add_argument("--critique", action="store_true", help="also the adversarial pass, into --out/v2")
    parser.add_argument("--critic-model", help="another model to attack the drafts (with --critique)")
    add_common(parser)
    run.add_arguments(parser)
    args = parser.parse_args(argv)
    try:
        run.check_arguments(args)
        endpoint = llm.endpoint(args)
        critic = None
        if args.critique:
            critic = endpoint if args.critic_model is None else llm.endpoint(args, args.critic_model, "--critic-model")
        elif args.critic_model is not None:
            raise ValueError("--critic-model is only with --critique")
        check_out(args.out, args.data)
        library = Library(args.data)
        numbers = wanted(library, args)
        warn_without_cache(args.cache, "batch")
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        summary = run.run(numbers, make_work(library, endpoint, critic, args), out / "summary.json", args.workers,
                          args.max_errors, {"model": endpoint.model, "critic_model": critic and critic.model})
    except (ValueError, OSError) as error:
        print(f"batch: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("batch: interrupted; run it again to go on", file=sys.stderr)
        return 130
    return run.finish(summary, out / "summary.json", "batch")


if __name__ == "__main__":
    raise SystemExit(main())
