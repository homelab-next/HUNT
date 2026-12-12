# Testing a hunt plan: how a plan earns `tested`

Goal: anyone (a person, CASE, or another executor) can repeat a test later, on updated plans, and get the same answer for the same
inputs. **HUNT runs nothing.** It holds the plan, the test case and the record; the executor does the running.

## What `tested` means (enforced by `status.py` today)
Per technique **and platform**. All of:
- the latest review of the plan's current hash passes, by someone other than its author (names compared by their
  letters and digits only);
- the latest test run on that platform, for the current plan hash, has `found_positive = true` and `flagged_lookalike = false`;
- for both, "latest" is by date, except that a fail written in the record file after the last pass wins whatever the
  dates say: add new records at the end;
- the binding it ran through still exists, is unchanged (by hash) and covers the evidence the plan requires;
- the platform's test case still passes its checks, is not `manual_only`, has the hash the run records, and the run's
  `guids` are its tests in its order.

Editing the plan, a module it names, MITRE's detection, the test case or its look-alike script drops the status
automatically.

## Safety rules (not negotiable)
- Attack tests run **only** on throwaway lab machines made for it. Never on a work, production or personal machine.
- The lab has no route to any real network. Internet, if a test needs it, goes to a stand-in you control.
- Snapshot before, revert after. A machine that ran an attack test is never reused without reverting.
- A person approves each run (technique, test IDs, machine). The executor refuses without it.
- Tests that destroy data, firmware or hardware, or that cannot be reverted, are listed as `manual-only` and not automated.

## Fixed inputs (what makes a run repeatable)
| Input | Pinned by |
|---|---|
| Plan | `plan_sha256` from `hunt hash` |
| Binding (which source and field holds each piece of evidence) | name and `binding_sha256` |
| Attack tests | Atomic Red Team **commit** and each test's **GUID** and arguments |
| Lab image | image name, OS build, snapshot ID |
| Telemetry | collector versions, their configuration's hash, audit policy export |
| Time | clock synchronised; every run records UTC start and end |

All of these go into the record's `data_build`.

## Lab
- One Windows VM and one Linux VM to start; others as plans need them.
- Windows audit settings turned on and exported with the image: process creation with command line, PowerShell script block
  logging, logon and logoff including "other logon/logoff events", object access where a plan needs it.
- A canary: a harmless, known action run first in every session. If its record does not arrive, the run is **invalid**, not failed.

## Test case (one file per technique and platform)
`attackhunt/data/testcases/<ID>.<platform-slug>.toml`; the slug is the platform in lower case with `-` for spaces
(`windows`, `network-devices`). Example: `T1053.005.windows.toml` (not yet run).
```toml
technique = "T1053.005"            # as the file is named
platform = "Windows"               # one the technique lists
manual_only = false

[positive]
atomics_commit = "<40 hex digits>"
tests = ["<guid>"]                 # run in this order
needs = ["<precondition>"]         # optional
arguments = { "<guid>" = { "<argument>" = "<value>" } }   # optional; otherwise the test's defaults at that commit

[lookalike]                        # legitimate activity with the same shape; a script kept in the repository
script = "lookalikes/T1053.005.windows.ps1"               # inside the testcases folder
why = "a software updater registering its own task"

[[expect]]                         # one per plan step that must fire; a fixed predicate, not a judgement
step = 1                           # as `get <ID> --section steps --platform <platform>` numbers it
evidence = "scheduled-job-creation"
where = [{ attribute = "command", matches = "<pattern>" }]   # all of them, on one record
min_records = 1
```
A case that must not be automated has only `technique`, `platform`, `manual_only = true` and `reason`: no tests, no
look-alike, no expectations.

Predicates use evidence modules' plain attribute names, so the same case runs through any binding. There are three:
`matches` (a Python regular expression, searched for in the value), `equals` and `contains`. Predicates should say
what the plan calls suspicious, not a name only the attack test uses, or the look-alike can never be flagged.

`python3 -m attackhunt testcases --list <ID>` prints the GUIDs and names the harvest has. `check` takes a case only
when the technique and platform exist, each GUID is a 36-character GUID listed once, `atomics_commit` is 40 hex digits,
each expectation names a step of the plan for the platform, an evidence module and attributes it has, each `matches`
compiles, and the caps hold: 10 tests, 10 `needs` of 200 characters, 20 arguments a test of 500, 16 expectations of
8 predicates of 200 characters, `min_records` 1 to 1000, `why` and `reason` 600, a script of 20,000 bytes. Like all
written text, a case names no security product. With a harvest in `.cache/`, each GUID must also be a test of that
technique (for Windows, Linux and macOS, of that platform) and each argument one the test has. The harvest is not
checked against `atomics_commit`: the executor must run the tests at that commit.

`case_sha256` covers the case file and its look-alike script. `hunt hash <ID>` prints it for each of the technique's
cases.

## Procedure (the same every time)
1. Check the case: plan, binding, test GUIDs and pinned commit all resolve. Stop if any does not.
2. Get the person's approval for this run.
3. Revert to the snapshot. Record the fixed inputs.
4. Run the canary and confirm its record arrived.
5. Wait the quiet period (default 5 minutes) with nothing run.
6. **Look-alike run:** execute the script; wait the settle time (default 5 minutes); export the window's records.
7. Revert. Repeat steps 4 and 5.
8. **Positive run:** execute the tests in order; wait; export the window's records.
9. Run each test's cleanup, then revert regardless of its result.
10. Evaluate: apply every `expect` predicate to each export through the binding.
11. Write the record.

## Verdict
- `found_positive`: every `expect` predicate matched at least `min_records` records in the positive window.
- `flagged_lookalike`: the case's `expect` entries **all** matched in the look-alike window too.
- **Invalid** (no record written): canary missing, an input differs from what was recorded, a test failed to execute, or the
  records are incomplete. Invalid is never counted as pass or fail.
- Keep both exports with their hashes, outside the repository (they hold lab hostnames and accounts).

## Record (`attackhunt/data/records/<ID>.toml`)
Each `[[test]]` has `plan_sha256, platform, binding, binding_sha256, data_build, runner, date, found_positive,
flagged_lookalike, case_sha256, exports_sha256, guids`, all required:
```toml
case_sha256 = "<from hunt hash>"
exports_sha256 = { positive = "<sha256>", lookalike = "<sha256>" }
guids = ["<the executed tests, in order>"]
```

## When to re-test
- Automatically stale (status drops by itself): the plan, a module it names, MITRE's detection, the binding, the test
  case or its look-alike script changed.
- Not detected by the library, so re-run deliberately: a new Atomic Red Team commit, an operating system update, a new
  telemetry configuration. Re-run the whole `tested` set when any of these changes.

## Order of work
1. Done: the harvest keeps each test's GUID, arguments, elevation need, cleanup and dependencies.
2. Done: the test case format, its checks and the record fields. One example case, not yet run.
3. A lab binding (private) and an evaluator that applies predicates to exported records.
4. Build the lab image and the canary.
5. First cases: the eight pilot techniques. Then techniques with a public atomic test (353 today), most used first.
6. Techniques with no public test stay `reviewed` until someone writes one. That is shown, not hidden.

## Not covered here
Testing the **evasion** entries (does the plan still see the technique done the evasive way) and testing hardening: these belong
to ASSESS (a sibling library that exists and is read-only), and can reuse this procedure, case format and record.
