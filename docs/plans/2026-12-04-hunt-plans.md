# Hunt Plans Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A dependency-free Python library giving a pullable hunt plan for every MITRE ATT&CK technique, with eight written pilot plans for the owner to review.

**Architecture:** A generator turns MITRE's pinned STIX file into one JSON skeleton per technique. Hand/model-written TOML files add evidence modules, hunt plans, bindings and review records. A small library merges them, computes status, and serves one section at a time through Python and a CLI.

**Tech Stack:** Python >= 3.11 standard library only (`json`, `tomllib`, `sqlite3`, `argparse`, `urllib`, `unittest`).

**Spec:** `docs/superpowers/specs/2026-12-04-hunt-plans-design.md`

## Global Constraints
- No runtime or test dependencies. Everything lives under `hunts/`; nothing in it imports from CASE.
- ATT&CK Enterprise **20.1** only; record the source URL and SHA-256; include MITRE's copyright statement in `hunts/README.md` and `data/attack/_meta.json`.
- Public repository: invented or MITRE-published content only; no home paths; no IPv4 outside loopback and 192.0.2/198.51.100/203.0.113 (the generator writes any other as `a.b.c[.]d`).
- Written plans name no security product, SIEM or vendor field name; operating-system artefacts and attacker tools are allowed.
- Status is computed, never typed. Per technique AND platform.
- Tests first, seen failing on an assertion. Run: `cd hunts && python3 -m unittest discover -s tests -v`.
- Written format is TOML (the standard library cannot read YAML; this replaces the spec's "YAML").
- The SQLite index is built in memory from the files on load; no index file is committed.

## Review Focus
- An ID asked in another spelling (`t1059.001`, ` T1059.001`, `T1059.1`) → refused with the nearest valid ID, never silently matched.
- A platform the technique lists but MITRE has no analytic for (T1059.001 Linux) → "not covered", never the Windows content.
- A written plan whose text or section is huge → rejected by the cap, not truncated.
- A review or test record naming an older version of a plan → status falls back; edits invalidate earlier review.
- A binding missing required evidence → the pulled plan says so before the steps.

## Layout
```
hunts/
  pyproject.toml  README.md
  attackhunt/ __init__.py  cli.py  __main__.py  build.py  library.py  model.py  checks.py  status.py
  attackhunt/data/ attack/<ID>.json, attack/_meta.json
                   evidence/<id>.toml  techniques/<ID>.toml  bindings/synthetic-stack.toml  records/<ID>.toml
  tests/ fixtures/mini-stix.json  test_build.py  test_library.py  test_checks.py  test_status.py  test_cli.py
```

### Task 1: Skeleton generator
**Files:** Create `attackhunt/build.py`, `tests/test_build.py`, `tests/fixtures/mini-stix.json`, `pyproject.toml`, `README.md`.
**Produces:** `build.skeleton(bundle: dict) -> dict[str, dict]` keyed by technique ID; `build.write(skeletons, meta, outdir)`; `python -m attackhunt.build [--source FILE] --out DIR` (downloads the pinned URL when no `--source`).
Each skeleton: `id, name, description, tactics[], platforms[], parent (or null), subtechniques[], detection{strategy_id, name, analytics[{id, platforms[], description, evidence[{component_id, component, source_name, channel}]}]}, mitigations[{id, name, description}]`. Evidence `component_id` is the slug of the component name (`process-creation`). Revoked and deprecated objects are left out.
- [ ] Failing tests on a mini bundle (one technique, one sub-technique, one revoked): IDs present, revoked absent, parent/subtechnique links, analytic evidence resolved to component names, mitigation attached by `mitigates` relationship, output byte-identical on a second run, the cloud metadata address in a description comes out `169.254.169[.]254`, `127.0.0.1` and `192.0.2.7` unchanged.
- [ ] Implement; generate the real 20.1 skeleton into `attackhunt/data/attack/` (expected 706 files, 227 techniques, 479 sub-techniques).
- [ ] Commit (generator, then data, as two commits).

### Task 2: Library
**Files:** Create `attackhunt/library.py`, `model.py`, `__init__.py`; Test `tests/test_library.py`.
**Produces:** `Library(data_dir: Path | None = None)`; `.technique(id: str) -> Technique` (exact ID only; `UnknownTechnique` message names the closest ID); `.list(tactic=None, evidence=None, platform=None, status=None) -> list[str]` sorted; `Technique.id/name/tactics/platforms/detection/mitigations/hunt (Hunt | None)`; `Technique.section(name, platform=None) -> str` with names `summary, detection, mitigations, hypothesis, evidence, steps, benign, disposition, next, blind`.
- [ ] Failing tests: the Review Focus ID spellings; T1059.001 `detection` on `linux` returns the text `not covered: MITRE has no analytic for linux`; `list(evidence="process-creation")` contains T1059.001; `section("hunt-nothing")` raises with the valid names.
- [ ] Implement with an in-memory SQLite index (tables `technique`, `tactic`, `platform`, `evidence`). Commit.

### Task 3: Written formats and checks
**Files:** Create `attackhunt/checks.py`; extend `model.py`; Test `tests/test_checks.py`.
**Formats:**
`evidence/<component_id>.toml`: `title, what, attributes = [plain names], retention, blind_spots, benign_noise`.
`techniques/<ID>.toml`: `hypothesis`; `[[evidence]] id, need ("required"|"helpful"), platform`; `[[steps]] platform, look, suspicious, carry, basis` where `basis` is `analytic:<AN id>`, `evidence:<component_id>` or `writer`; `benign`, `disposition.confirm/refute/open`, `next = [IDs]`, `blind`. A parent with sub-techniques instead has `triage = [{if, then = "<sub ID>"}]` and no `steps`. A technique whose tactics are only reconnaissance/resource-development has `external` text only.
Caps (characters): hypothesis 300; one step 600; steps per platform 8; benign, blind, each disposition field 600.
**Produces:** `checks.check(data_dir) -> list[str]` (empty = clean).
- [ ] Failing tests, one per rule: unknown module; unknown technique in `next`; `basis` naming an analytic of another technique; platform not on the technique; each cap at and one over; a denied term (list in `checks.py`: common SIEM and EDR product names and vendor field prefixes such as `data.win.`, `winlog.`, `_source.`); required evidence that no analytic of that platform names unless the entry carries `why`; a file whose name is not a live ID; an unknown key.
- [ ] Implement. Commit.

### Task 4: Status and command line
**Files:** Create `attackhunt/status.py`, `cli.py`, `__main__.py`; Test `tests/test_status.py`, `tests/test_cli.py`.
**Records** `records/<ID>.toml`: `[[review]] plan_sha256, reviewer, date, verdict ("pass"|"fail"), notes`; `[[test]] plan_sha256, platform, binding, binding_sha256, data_build, runner, date, found_positive, flagged_lookalike`. `plan_sha256` covers the plan file, every evidence module it names and the skeleton's detection; `binding_sha256` is the binding file's; `hunt hash ID [--binding B]` prints both. A test counts only while its binding is unchanged, passes the checks and has the required evidence for the platform. A listed platform with no analytic is `not-covered`.
**Produces:** `status.of(technique, platform) -> str`: `external` (recon/resource-development only); else `skeleton` (no plan or no steps/triage for the platform); `tested` (a test on the current plan hash with `found_positive` true and `flagged_lookalike` false, and a passing review of that hash); `reviewed` (latest review of the current hash passes); else `drafted`. A reviewer equal to the plan's `author` key does not count.
CLI: `hunt get ID [--section S] [--platform P] [--binding B]`, `hunt list [--tactic][--evidence][--platform][--status]`, `hunt check`. `get` prints the status line first. Exit 2 on unknown input.
- [ ] Failing tests: each status; stale hash falls back to `drafted`; self-review ignored; CLI output for get/list and exit codes. Implement. Commit.

### Task 5: Bindings
**Files:** extend `library.py`, `cli.py`; Create `data/bindings/synthetic-stack.toml`; Test in `test_cli.py`.
`[evidence.<component_id>] source, table, fields = {plain attribute = field}`, names taken from CASE's `synth/catalogue-stack/sources/`.
- [ ] Failing tests: `get --binding` shows source/table/fields beside each step's evidence; a required module with no entry produces the first line `missing evidence here: <ids>`; unknown binding exits 2; a binding naming an attribute the module lacks is a check failure. Implement. Commit.

### Task 6: Evidence modules for the pilot
- [ ] Write one module for every data component referenced by the analytics of T1110.003, T1566.001, T1059.001, T1053.005, T1136 (and sub-techniques), T1021.001, T1048, T1496. `hunt check` clean. Commit.

### Task 7: Eight pilot plans and their review
- [ ] Write the eight plans (T1136, T1048, T1496 as parent triage where they have sub-techniques), `author` recorded, every step with a `basis`. `hunt check` clean. Commit.
- [ ] A different model reviews each: unsupported claim, step that would read the same under a sibling technique, wrong platform, missing benign look-alike. Record each verdict; fix and re-review failures. Commit.
- [ ] STOP: hand the eight plans to the owner. No bulk writing. Testing (`tested` status) follows their review.

## Not in this plan
The CASE adapter, test data and test runs for `tested`, evidence modules beyond the pilot, bulk drafting.
