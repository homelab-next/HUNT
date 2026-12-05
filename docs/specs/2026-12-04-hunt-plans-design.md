# Hunt plans: design

Date: 2026-12-04. Status: draft, awaiting the owner's approval.

## Intent
Every MITRE ATT&CK technique and sub-technique gets a hunt plan that an analyst, or an agent in a CASE loop, can pull while chasing an investigation. It is the next major piece after loops. It must be **portable**: it will be taken to a different environment than the one it is written in.

## Goals
- Pull one plan, or one part of one plan, by technique ID. Cheap in model context.
- One plan per live technique and sub-technique of ATT&CK Enterprise (v20.1: 706).
- Plans name the **evidence** they need, never a vendor's table or field. A per-environment **binding** turns evidence into queries.
- Shared material is written once.
- Every plan says how far it can be trusted, and no draft can pass for a proven one.

## Non-goals (first version)
- Writing or shipping detection rules, SIEM content or response actions.
- A hunt loop that runs plans by itself (a later step; the pull interface is built for it).
- Mobile and ICS ATT&CK domains.
- Free-text or vector search (can be added later from the same files).

## Anti-goals: these would make it a failure
- 706 plausible, generic plans that nobody can tell apart.
- Vendor or environment names inside a plan.
- A "tested" label that was not earned on data with a known answer.
- Any real environment's mapping, host or field names in the public repository.

## Constraints
- CASE is a public repository: invented or MITRE-published content only. Work bindings stay private.
- ATT&CK content is used under MITRE's terms: keep their copyright statement and record the version used.
- Generation is paced for tokens: cheap models draft, in batches that can stop at any point and still leave a usable library.

## Approaches
1. **Small files in git plus a generated index (picked by the owner).** Reviewable, diffable, portable as plain files; costs a build step.
2. Database (SQL or graph) as the real copy. Good cross-cutting queries; hard to review and carry. The index in 1 answers those queries.
3. Vector store (txtai) as the real copy. Good when the ID is unknown; approximate, depends on a lab service and an embedding model. Possible later search layer.
4. One Markdown file per tactic: rejected, 145 techniques belong to several tactics, and a part would still have to be cut out.

## Design

### What comes from where
- **From MITRE, by code, never by a model** (pinned STIX bundle): IDs, names, tactics, platforms, the detection strategy and its analytics, and each analytic's data components. Regenerated on a version bump; hand-written text is never overwritten.
- **Written by a model, reviewed:** the hunting reasoning.

### Files
```
hunts/
  attack/            generated skeleton, one file per technique (do not edit)
  evidence/          one module per data component used (about 98; the top 40 cover 94% of references)
  techniques/        one written plan per technique, referring to modules
  status.json        generated from review and test records, never hand-set
```
**Evidence module:** what the evidence is, the minimum attributes it must carry (plain names: "process image", "parent process", "command line"), how long it is typically needed, common blind spots, and benign noise.

**Technique plan** (sections, each separately pullable):
- `hypothesis`: one or two sentences, falsifiable.
- `evidence`: module ids, each marked required or helpful, by platform.
- `steps`: ordered; what to look for, what makes it suspicious, which values to carry to the next step.
- `benign`: legitimate activity that looks the same, and how to tell it apart.
- `disposition`: what would confirm, refute, or leave it open.
- `next`: related techniques to hunt if confirmed.
- `blind`: what this hunt cannot see.

Each section has a size cap so a pulled plan stays small. Repeated text belongs in a module.

### Status, one per plan
- `skeleton`: only MITRE's structure exists.
- `drafted`: written, mechanical checks pass, not reviewed.
- `reviewed`: a second model, which did not write it, found no unsupported or generic content.
- `tested`: run on data with a known answer, both with and without the technique present; found the one and did not flag the other.
- `external`: happens outside the defender's own telemetry (reconnaissance and resource development, 97 techniques): short plan saying what outside source could show it.

Status is computed from records, never typed.

### Pulling
- Command: `hunt get T1059.001 [--section steps] [--platform windows]`, `hunt list [--tactic X] [--evidence Y] [--status Z]`.
- An agent tool with the same two operations, for use inside a loop, and the existing skill mechanism for pinning a plan to a stage.
- A generated SQLite index answers both; it is rebuilt from the files and never edited.

### Bindings (per environment)
A binding maps an evidence module's attributes to a source, table and fields (or to CASE catalogue pivots). The public repository ships one binding, for the synthetic company. `hunt get --binding <name>` shows each step with the bound source, and lists the **evidence this environment lacks**; a plan whose required evidence is missing says so up front.

### Checks (mechanical, in tests)
Every technique has exactly one file; referenced modules and techniques exist; required evidence is a subset of the MITRE analytic's components or states why not; no vendor or product field names (deny list); section caps; no status above what the records support; generated files match a rebuild.

## Order of work
1. Skeleton generator, evidence-module format, plan format, checks, index, pull command.
2. **Pilot: 8 techniques end to end**, chosen to be testable on synthetic data and to differ in evidence type: T1110.003 password spraying, T1566.001 spearphishing attachment, T1059.001 PowerShell, T1053.005 scheduled task, T1136 create account, T1021.001 remote desktop, T1048 exfiltration over alternative protocol, T1496 resource hijacking. **The owner reviews these before any bulk writing.**
3. Evidence modules for the top 40 data components.
4. Bulk drafting in batches, most useful first (initial access, execution, persistence, credential access, lateral movement, exfiltration), each batch reviewed by a second model.
5. Testing grows as synthetic scenarios are added; most plans will stay `reviewed` for a long time, and that is shown honestly.

## Calls made by the writer (correct any)
- The library lives in the CASE repository under `hunts/`, not in PATH.
- ATT&CK Enterprise v20.1 only.
- Written plans are YAML with Markdown text blocks.
- `reviewed` uses a different model from the author (local model, Codex or Claude), recorded.

## Settled after the builder check (the writer's calls: correct any)
- **What earns `tested`:** a recorded run of the plan's steps through the shipped binding, by an agent or a person, on one synthetic scenario that holds the technique and one that holds only a benign look-alike. It must find the first and not flag the second. The record names who ran it, the model if any, and the data build.
- **Status is per technique AND platform.** A plan tested on Windows says nothing about Linux. A platform with no analytic from MITRE (T1059.001 has only a Windows one) is shown as not covered.
- **Test data:** the synthetic `stack` layout. Where a pilot technique has no positive or look-alike data, the generator in PATH is extended; that is part of the pilot.
- **Binding output (first version):** annotates each step with source, table and fields and lists missing evidence. Runnable queries come later.
- **Vendor names:** the generated MITRE skeleton is exempt and is shown only on request. Written plans may name operating-system artefacts and attacker tools (PowerShell, schtasks, event IDs); they may not name security products, SIEMs or their field names.
- **Generic or unsupported:** every step cites the MITRE analytic, evidence module or harvested public reference (`ref:`) it rests on, or is marked as the writer's own knowledge. Review rejects a step that would read the same under a sibling technique. The owner's pilot approval is the reference standard.
- **Parent techniques** with sub-techniques get a short triage plan: how to tell which sub-technique this is, then pointers.

## Python library (owner: "Python is fine"; at work nothing else is assumed)
- `hunts/` is a self-contained Python package plus its data files, with **no runtime dependencies**, so it can be copied or split into its own repository. CASE gets a thin adapter on top. This replaces "CASE command" above: the command and the pull tool are the package's.
- Interface in the style of **pyattck** (the owner's example), for instance `attack.technique("T1059.001").hunt.steps`, plus the command line `hunt get` / `hunt list`.
- **Not built on pyattck itself:** it has been archived since 2023-10 (last release 2023-05), before ATT&CK's detection strategies and analytics. Its idea and style are reused, not its code.
- The skeleton generator reads MITRE's published STIX file with the standard library alone. MITRE's own `mitreattack-python` is maintained but brings many dependencies; it is not required.
- **Mitigations** are added to the generated skeleton from MITRE's data, as their own pullable section next to detection (MITRE's) and the hunt (ours).

## Left to the builder
Exact file schemas, section size caps, the index schema, the deny list, and which cheap model drafts.
