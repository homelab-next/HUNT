"""Run one piece of work for many items with several requests at once, summed up as it goes.

The summary file is rewritten after every item. After --max-errors answers in a row that were server errors no new item
is started; the ones in flight finish and the rest are reported as not run.
"""

import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .draft import write_json

WORKERS = 4
MAX_ERRORS = 3
STOPPED = 3            # the exit code of a run stopped by server errors


def add_arguments(parser):
    parser.add_argument("--workers", type=int, default=WORKERS, help=f"requests at the same time (default {WORKERS})")
    parser.add_argument("--max-errors", type=int, default=MAX_ERRORS,
                        help=f"stop after this many server errors in a row (default {MAX_ERRORS})")


def check_arguments(args):
    if not 1 <= args.workers <= 64:
        raise ValueError("--workers must be from 1 to 64")
    if args.max_errors < 1:
        raise ValueError("--max-errors must be at least 1")


def result(status, called=False, server_error=False, error=None, tokens=0, **more):
    """What a piece of work says of one item. status: ok, skipped, failed or not_run; called: a model was asked."""
    return {"status": status, "called": called, "server_error": server_error, "error": error, "tokens": tokens,
            **more}


def run(items, work, summary_path, workers, max_errors, base):
    """work(item, stop) -> result(); returns the summary, which is also in summary_path. stop is set when no further
    request should be made."""
    items = list(items)
    stop, lock = threading.Event(), threading.Lock()
    summary = {**base, "total": len(items), "done": 0, "counts": dict.fromkeys(("ok", "skipped", "failed", "not_run"), 0),
               "tokens": {"total": 0}, "seconds": 0.0, "stopped": None, "results": {}}
    in_a_row = 0
    started = time.monotonic()
    write_json(summary_path, summary)

    def one(item):
        nonlocal in_a_row
        if stop.is_set():
            found = result("not_run")
        else:
            try:
                found = work(item, stop)
            except Exception as error:          # one item's fault does not end the run
                found = result("failed", error=f"{type(error).__name__}: {error}"[:300])
        with lock:
            if found["server_error"]:
                in_a_row += 1
                if in_a_row >= max_errors and not stop.is_set():
                    summary["stopped"] = f"{in_a_row} server errors in a row, the last: {found['error']}"
                    stop.set()
            elif found["called"]:
                in_a_row = 0
            summary["counts"][found["status"]] += 1
            summary["done"] += found["status"] != "not_run"
            summary["tokens"]["total"] += found["tokens"]
            summary["results"][item] = {k: v for k, v in found.items() if k not in ("called", "server_error")}
            summary["seconds"] = round(time.monotonic() - started, 2)
            write_json(summary_path, summary)
            if found["status"] != "not_run":
                print(f"{summary['done']}/{len(items)} {item} {found['status']}"
                      + (f": {found['error']}" if found["error"] else ""), file=sys.stderr)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(one, item) for item in items]
        try:
            for future in futures:
                future.result()
        except KeyboardInterrupt:
            stop.set()
            pool.shutdown(cancel_futures=True)
            raise
    return summary


def finish(summary, summary_path, program):
    """Say how it went; returns the exit code."""
    counts = ", ".join(f"{n} {name}" for name, n in summary["counts"].items())
    print(f"{summary_path}: {counts}")
    if summary["stopped"]:
        print(f"{program}: stopped: {summary['stopped']}", file=sys.stderr)
        return STOPPED
    return 1 if summary["counts"]["failed"] else 0
