# Testing a hunt plan: how a plan earns `tested`

Goal: anyone (a person, CASE, or another executor) can repeat a test later, on updated plans, and get the same answer for the same
inputs. **HUNT runs nothing.** It holds the plan, the test case and the record; the executor does the running.

## What `tested` means (enforced by `status.py` today)
Per technique **and platform**. All of:
- the latest review of the plan's current hash passes, by someone other than its author;
- the latest test run on that platform, for the current plan hash, has `found_positive = true` and `flagged_lookalike = false`;
- the binding it ran through still exists, is unchanged (by hash) and covers the evidence the plan requires.

Editing the plan, a module it names or MITRE's detection drops the status automatically.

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

## Test case (one file per technique and platform) — format to build
`attackhunt/data/testcases/<ID>.<platform>.toml`
```toml
technique = "T1053.005"
platform = "Windows"
manual_only = false

[positive]
atomics_commit = "<commit>"
tests = ["<guid>"]                 # run in this order, with these arguments
needs = ["<precondition>"]

[lookalike]                        # legitimate activity with the same shape; a script kept in the repository
script = "lookalikes/T1053.005.windows.ps1"
why = "a software updater registering its own task"

[[expect]]                         # one per plan step that must fire; a fixed predicate, not a judgement
step = 1
evidence = "scheduled-job-creation"
where = [{ attribute = "task action", matches = "<pattern>" }]
min_records = 1
```
Predicates use evidence modules' plain attribute names, so the same case runs through any binding.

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
- `flagged_lookalike`: the plan's predicates **all** matched in the look-alike window too.
- **Invalid** (no record written): canary missing, an input differs from what was recorded, a test failed to execute, or the
  records are incomplete. Invalid is never counted as pass or fail.
- Keep both exports with their hashes, outside the repository (they hold lab hostnames and accounts).

## Record (`attackhunt/data/records/<ID>.toml`)
`plan_sha256, platform, binding, binding_sha256, data_build, runner, date, found_positive, flagged_lookalike` — the format that
exists today. To add: `case_sha256`, `exports_sha256`, and the executed GUIDs.

## When to re-test
- Automatically stale (status drops by itself): the plan, a module it names, MITRE's detection or the binding changed.
- Not detected by the library, so re-run deliberately: a new Atomic Red Team commit, an operating system update, a new
  telemetry configuration. Re-run the whole `tested` set when any of these changes.

## Order of work
1. Keep each test's GUID, arguments, elevation need and cleanup in the harvest (it keeps only name and command today).
2. Add the test case format and its checks; add the two record fields.
3. A lab binding (private) and an evaluator that applies predicates to exported records.
4. Build the lab image and the canary.
5. First cases: the eight pilot techniques. Then techniques with a public atomic test (353 today), most used first.
6. Techniques with no public test stay `reviewed` until someone writes one. That is shown, not hidden.

## Not covered here
Testing the **evasion** entries (does the plan still see the technique done the evasive way) and testing hardening: these belong
to ASSESS, and can reuse this procedure, case format and record.
