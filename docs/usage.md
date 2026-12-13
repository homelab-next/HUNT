# Using HUNT

The commands, one by one: how to pull a plan, what a status means, bindings, rules, gaps and the JSON
for programs. The README holds the first few commands; this page holds the rest.

## Start here

For someone who has never seen this repository. You need Python 3.11 or later and nothing else at run time.

### Install

```sh
git clone <the URL of this repository> HUNT
cd HUNT
python3 -m attackhunt check        # prints "clean"
```

That is enough: from the repository's folder `python3 -m attackhunt` is the command. To have it as `hunt` from anywhere:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install .                      # installs the distribution `attackhunt`; needs a package index, to fetch setuptools for the build
hunt check
```

An installed `hunt` reads the data that was installed with it: after changing files, install again (or use
`pip install -e .`). The commands that rebuild data (`harvest`, `lol`, `rules build`) are run from the repository.

### Pull a plan, or one part of it

A plan is asked for by its ATT&CK ID, spelled as MITRE spells it. The first line is always how far to trust it.

```sh
python3 -m attackhunt get T1053.005
python3 -m attackhunt get T1053.005 --section steps --platform windows
python3 -m attackhunt get T1053.005 --section benign
python3 -m attackhunt get T1053.005 --section detection      # MITRE's own text
python3 -m attackhunt list --tactic persistence --platform linux --status drafted
python3 -m attackhunt list --evidence process-creation --platform windows
```

Sections: `summary`, `detection`, `mitigations`, `hypothesis`, `evidence`, `steps`, `benign`, `disposition`, `next`,
`blind`, `evasion`, `lol` (living-off-the-land programs), `rules` and `sources` (whose public material it drew on).

### What a status means

One per technique **and platform**, computed from the files, never typed.

| status | meaning | what to do with it |
|---|---|---|
| `skeleton` | MITRE's structure only, nothing written for the platform | write the hunt yourself |
| `drafted` | written by a model or a person; passes the mechanical checks | read it as a lead, check every artefact |
| `reviewed` | someone other than its author (another model or a person) passed this version | still unproven on real data |
| `tested` | a recorded run found the technique and did not flag a harmless look-alike | proven for that binding only |
| `external` | happens outside your own telemetry (reconnaissance, resource development) | use outside sources |
| `not-covered` | the technique lists the platform, MITRE has no analytic for it | anything shown is unsupported by MITRE |

Most plans are `drafted` and, today, none is `tested`. How a plan earns it: `docs/testing.md`. HUNT runs nothing and
sends nothing: it is read by a person or an agent.

### Bindings: where the evidence is

A plan names kinds of evidence, never your product's fields. A binding says where each kind is. The `ocsf` one gives
an OCSF event class and attribute paths:

```sh
python3 -m attackhunt get T1053.005 --platform windows --binding ocsf
python3 -m attackhunt get T1053.005 --section steps --binding ocsf --tables ../my-tables.toml
```

The first line then names any required evidence the binding does not have, and each step shows the class, table and
fields, with `no field for:` what has none. Table names are placeholders; put yours in a private file such as
`../my-tables.toml` (see "Written files" in `docs/data-files.md`). To map another environment, copy the data folder, add
`bindings/<name>.toml` and read it with `--data`, which goes before the command:

```sh
cp -r attackhunt/data ../my-data
python3 -m attackhunt --data ../my-data check
python3 -m attackhunt --data ../my-data get T1053.005 --binding ocsf
```

Keep that copy private: it describes your environment.

### Detection rules, public and your own

The `rules` section points at public Sigma and Emerging Threats Open rules; it never holds rule text.

```sh
python3 -m attackhunt get T1053.005 --section rules
python3 -m attackhunt.rules coverage
```

Your own rules go in a private folder outside the repository. Import your Sigma (`attack.tXXXX` tags) and Suricata
(`mitre_technique_id` metadata) files from, say, `../my-detections`, then read with `--rules-dir`, or set
`HUNT_RULES_DIR` once:

```sh
python3 -m attackhunt.rules import ../my-detections --out ../my-overlay
python3 -m attackhunt get T1053.005 --section rules --rules-dir ../my-overlay
python3 -m attackhunt check --rules-dir ../my-overlay
python3 -m attackhunt.rules coverage --rules-dir ../my-overlay
HUNT_RULES_DIR=../my-overlay python3 -m attackhunt get T1053.005 --section rules
```

Imported rules start as `candidate`. Set `status = "deployed"` in the overlay's files for the ones that really run;
importing again keeps it.

### Gaps: what a hunt cannot see

`blind` says it in words; `evasion`, where a plan has it, says how a step is avoided and what would still show it.
`gaps` ranks the types of missing data by the number of gaps and techniques they would touch, with the OCSF event
classes that would hold such data; `--type` lists one type's gaps.

```sh
python3 -m attackhunt get T1059.001 --section blind
python3 -m attackhunt get T1059.001 --section evasion
python3 -m attackhunt gaps
python3 -m attackhunt gaps --type process-memory
```

A gap's type is set by keyword rules over its "needs" words (`attackhunt/gaps.py`), from the first thing it names.
The types are in `data/gaps/taxonomy.toml`, the result in `data/gaps/assigned.json`; no model is used. It is right
about four times in five (a hand-read sample of 125 gaps the rules had not been tuned on: 99 right; the rules were
then adjusted for those misses, which was not measured again), so read a type's
list as a lead, not a count to the last gap. After writing or changing a gap run `python3 -m attackhunt.gaps`;
`check` names a gap that has no type.

### Licences

- This repository: Apache License 2.0 (`LICENSE`, `NOTICE`).
- MITRE ATT&CK content: MITRE's terms, with their copyright statement (`docs/licences.md` and `NOTICE`).
- Plans that drew on public detection material credit it (`--section sources`); those sources keep their licences.
- Rules listed: Sigma under the Detection Rule License 1.1 (name the author); Emerging Threats Open under the BSD
  licence in `NOTICE`. Take a rule from its own source, under its own licence.
- Living-off-the-land lists: names and links only; GTFOBins and LOLBAS are GPL-3.0, LOLDrivers Apache-2.0.
- OCSF class and attribute names: Apache-2.0.

## Using it

```sh
python3 -m attackhunt get T1059.001                                       # the status first, then the plan
python3 -m attackhunt get T1059.001 --section steps --platform windows
python3 -m attackhunt list --tactic execution --evidence process-creation  # also --platform, --status
python3 -m attackhunt check                                               # the written files
python3 -m attackhunt gaps                                                # evasion gaps, by type of missing data
python3 -m attackhunt hash T1059.001 --binding synthetic-stack            # what a record names
```

`hunt` is the same command once the package is installed; `--data DIR` reads another data folder. An ID is taken
only as MITRE spells it. A plan that fails `check` is not served. From Python:
`Library().technique("T1059.001").section("steps", "windows")`.

## For programs

Another program (a GUI, an agent, another library) reads HUNT as JSON, without parsing its text:

```sh
python3 -m attackhunt describe --json                          # what HUNT emits: schemas, commands, tools, words
python3 -m attackhunt get T1003.001 --section steps --platform windows --json
python3 -m attackhunt list --tactic persistence --json
python3 -m attackhunt catalogue --json > ../hunt.json         # every item, with its hashes
```

`--json` on `get`, `list`, `gaps`, `hash` and `outcome check` prints one `library-answer/1`, a refusal too, and so does
a command line that cannot be read. The [MCP server](mcp.md)'s tools (`hunt_describe`,
`hunt_get`, `hunt_list`, `hunt_find`, `hunt_gaps`, `hunt_outcome`) give the same objects as `structuredContent`. The
shapes, exit codes and compatibility rules are in `docs/contract.md`.

## How a status is computed

One per technique and platform, computed from the files: `external`; `not-covered` (the technique lists the platform
but no analytic of its MITRE detection strategy does, whatever is written or recorded; a parent technique goes by its
own strategy); `skeleton` (nothing written for the platform); `drafted`; `reviewed` (the latest review of this version of the plan, by someone other than its author (another model or a person), passes; names are compared by their letters and digits only, and a fail written
in the record file after the last pass wins whatever the dates say, for test runs too);
`tested` (reviewed, and the latest test run of this version on the platform found the technique and did not flag the
look-alike; a run counts only while its binding is there, passes `check`, is unchanged and has the evidence the hunt
requires on the platform, and while the platform's test case is sound, unchanged and the one it ran). A plan that fails
`check` is `rejected` on every platform. `list --status` without `--platform` matches a technique that has the status on any of its platforms.
