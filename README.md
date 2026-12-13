# HUNT: Hypothesize, Uncover, Narrow, Triage

A hunt plan for every MITRE ATT&CK technique, for an analyst or an agent chasing an investigation. Each plan has a
**hypothesis** that can be disproved, the evidence and steps to **uncover** it, the harmless look-alikes that **narrow**
it, and how to **triage** the result and where to hunt next.

Apache License 2.0. Python 3.11 or later and its standard library only. The package is `attackhunt`; the command is `hunt`.

Uses MITRE ATT&CK (Enterprise 20.1, https://attack.mitre.org), © The MITRE Corporation, under MITRE's terms of use: the full notice is in `NOTICE` and `docs/licences.md`.

## Status

Version 0.1.0, early. The plans are drafts written by language models from MITRE's data and public detection material.

- All 706 techniques of ATT&CK Enterprise 20.1 (227 techniques, 479 sub-techniques) have a file. `check` passes.
- `drafted` (passes the mechanical checks): 532 techniques have a plan at this level on at least one platform.
- `reviewed` (someone other than the author passed it): 76 techniques. Every review so far was by a model.
- `tested` (a recorded run found the technique and did not flag a harmless look-alike): none yet.
- Check event IDs, paths and thresholds against your own environment before you rely on a plan.

The counts come from `hunt list --status ...` today and move as plans are written.

## Try it

From a clone of this repository (nothing to install):

```sh
python3 -m attackhunt check                                    # prints "clean"
python3 -m attackhunt get T1053.005 --platform windows         # the status first, then the plan
python3 -m attackhunt get T1053.005 --section steps --platform windows
python3 -m attackhunt list --tactic persistence --platform linux --status drafted
python3 -m attackhunt gaps                                     # what hunts cannot see, by type of missing data
python3 -m attackhunt describe --json                          # what HUNT emits, for a program
```

The first line of a plan is always its status: `status: reviewed (windows)`. To have `hunt` as a command, run
`pip install .` in a virtual environment (needs a package index for the build). More commands: `docs/usage.md`.

## Commands

| command | what it does |
|---|---|
| `get ID` | one technique's plan, or one `--section` of it, for a `--platform` and an optional `--binding` |
| `list` | techniques that match a `--tactic`, `--platform`, `--evidence` or `--status` |
| `check` | check every written file; a plan that fails is not served |
| `gaps` | the evasion gaps, ranked by the type of data that is missing |
| `hash` | the hashes a review or test record names |
| `testcases` | the public tests a test case can name |
| `outcome new` / `outcome check` | write and check a hunt's result as `hunt-outcome/1`, the record CLEAR reads |
| `catalogue` | every item as `library-catalogue/1`, for another library to match against |
| `describe` | what HUNT emits, for a program that has never seen it |
| `context ...` | bring your own plans, lists and notes in one private folder |
| `hunt-mcp` | an MCP server (stdio, read-only) that serves the plans to an agent |

## What it does not do

HUNT runs no hunt and no test, sends nothing and changes no system: a person or an agent reads a plan and does the
work. It reads no network except when you run `harvest`, `lol`, `rules build`, `build` or the drafting commands (each is
a command for a person, from a clone, and every download is checked against a pinned commit and hash). Owner-specific
data lives in a separate private folder (`--context`, `FAMILY_PRIVATE_DIR`), never in this repository.

## In the family

HUNT is one of a family of libraries. A hunt's result can be handed to CLEAR (response) as a `hunt-outcome/1` record,
and ASSESS (testing detections and hardening) can reuse HUNT's test procedure. See
[the family page in HUB](https://github.com/homelab-next/HUB/blob/main/docs/family.md).

## Read more

- `docs/usage.md`: pulling plans, what a status means, bindings, rules, gaps, licences, JSON for programs.
- `docs/outcomes.md`: handing a hunt's result on to CLEAR.
- `docs/mcp.md`: the MCP server and its tools.
- `docs/catalogue.md`: the `library-catalogue/1` snapshot.
- `docs/context.md`: bringing your own material, and the private folder.
- `docs/data-files.md`: how the data files, harvested references, rules and living-off-the-land lists are written and built.
- `docs/drafting.md`: drafting plans and evidence modules with a model.
- `docs/testing.md`: how a plan earns `tested`.
- `docs/contract.md`: the library contract (shapes, exit codes, compatibility).
- `docs/specs/2026-12-04-hunt-plans-design.md`: the design.
- `docs/licences.md`: licences and the MITRE ATT&CK notice. This repository is Apache License 2.0 (`LICENSE`, `NOTICE`).

Tests: `python3 -m unittest discover -s tests` from the repository's folder.

Before a push: `tools/check` (the privacy scan, the copies, the suite).
Pre-push hook: `tools/install-prepush-hook.sh`.
