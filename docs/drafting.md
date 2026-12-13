# Drafting with a model

The commands that call a model to write plans and evidence modules. A person runs them, from a clone, and they write only to a folder you name.

## Drafting with a model

```sh
python3 -m attackhunt.draft T1059.001 --base-url http://localhost:8080/v1 --model NAME --out DIR
```

The endpoint is any OpenAI-compatible `/chat/completions`; no proxy is used and no redirect is followed. No key is
sent unless `--token-env VARIABLE` names an environment variable that holds a bearer token; it goes in the
`Authorization` header only and is never printed or written. Every command that calls a model does it this way.
The prompt holds MITRE's skeleton, the sibling techniques, the evidence modules, the references (ranked, trimmed to
`--budget` characters), the plan format with its rules, and rules against bare-number thresholds, invented artefacts,
sibling confusion and filler. The answer is checked as `check` would check it, and asked again with the errors at most
twice. `DIR/<ID>.toml` is written only when it passes, with the model as `author`, and `DIR/credits/<ID>.json` with
it; `DIR/<ID>.json` records time, tokens, retries and check failures either way. `DIR` may not be inside a data folder.
A passing draft is only `drafted`: the checks cannot tell whether a step really rests on its basis, so review does.

A plan that rests on a reference carries that source's licence terms; the basis names which one.

## The adversarial pass

```sh
python3 -m attackhunt.critique T1059.001 --draft DIR --out DIR2 --base-url URL --model NAME --critic-model NAME2
```

A critic (`--critic-model`, else the writer) gets the draft and the writer's whole brief and is told to attack it:
factual errors, unsupported artefacts, missing or flooding thresholds, missing benign look-alikes and platforms,
sibling confusion, filler. The writer then answers every defect, fixed or rejected with a reason, in a revision that
passes the same checks and retry loop. `DIR2/<ID>.toml` is that v2 (author: the writer), `DIR2/<ID>.json` holds the
defects and what was done with each. With `--evasion` the critic is also asked how an adversary would avoid each step, those answers are recorded in the
sidecar as defects of category `evasion`, and the revision writes the `[[evasion]]` section under the same checks and
retries; a parent's triage plan and an external one are criticised without it. `batch` does not pass the flag yet.
It is **not a review**: no record is written, "fixed" is the writer's own claim,
and the plan stays `drafted`.

## Many at once

```sh
python3 -m attackhunt.batch --all-missing --base-url URL --model NAME --out DIR --critique --workers 8
```

`--ids FILE` (one ID a line) instead of `--all-missing` (every technique with no written plan). Drafts go to `DIR`,
second versions to `DIR/v2`, and `DIR/summary.json` is rewritten after every ID. Run again with the same `DIR`, it
skips what is there and checks clean, and criticises again a draft that has changed. After `--max-errors` (3) server
errors in a row it starts nothing new and exits 3. It never writes into a data folder.

## Evidence modules with a model

```sh
python3 -m attackhunt.draft_module --all-missing --base-url URL --model NAME --out DIR --workers 8
```

Or one `COMPONENT_ID`. The prompt holds the component's name, the MITRE analytics that refer to it and harvested
references of their techniques; the same check-and-retry loop, run, summary and stop as above. A module that is in the
data folder is never written again. `DIR/<component_id>.toml` is for a person to review before it is copied to
`data/evidence/`; `DIR/<component_id>.json` names the model and the references it was shown.
