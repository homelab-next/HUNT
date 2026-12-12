# HUNT: Hypothesize, Uncover, Narrow, Triage

A hunt plan for every MITRE ATT&CK technique, for an analyst or an agent chasing an investigation. Each plan runs the
way the name says: a **hypothesis** that can be disproved, the evidence and steps to **uncover** it, the harmless
look-alikes that **narrow** it, and how to **triage** the result and where to hunt next.

> **Status: early.** Most plans are drafts written by language models from MITRE's data and public detection material.
> `drafted` means it passes mechanical checks; `reviewed` means someone other than the author (another model or a person) passed it; none is `tested` yet. Check
> event IDs, paths and thresholds against your own environment before relying on them.

The package is `attackhunt`; the command is `hunt`. HUNT is a public library; owner-specific data lives in a separate
private overlay (`FAMILY_PRIVATE_DIR` / `--context`, `docs/context.md`).

It is one of a family of libraries: HUNT (finding), CLEAR (response; exists), HARDEN (hardening; exists) and ASSESS
(testing detections and hardening; exists, read-only, and it runs nothing).

How a plan earns `tested`, step by step: `docs/testing.md`.

New here: start at [Start here](#start-here).

A hunt plan for every technique, pulled by ID, one section at a time. Python 3.11 or later and its standard library
only; this folder can be copied elsewhere as it is. The design is in
`docs/specs/2026-12-04-hunt-plans-design.md`.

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
`../my-tables.toml` (see "Written files" below). To map another environment, copy the data folder, add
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
- MITRE ATT&CK content: MITRE's terms, with their copyright statement (below and in `NOTICE`).
- Plans that drew on public detection material credit it (`--section sources`); those sources keep their licences.
- Rules listed: Sigma under the Detection Rule License 1.1 (name the author); Emerging Threats Open under the BSD
  licence in `NOTICE`. Take a rule from its own source, under its own licence.
- Living-off-the-land lists: names and links only; GTFOBins and LOLBAS are GPL-3.0, LOLDrivers Apache-2.0.
- OCSF class and attribute names: Apache-2.0.

## Outcomes: handing a hunt's result on

HUNT runs nothing. Whoever ran a hunt, a person or an agent, records its result as `hunt-outcome/1`, the small TOML
record that CLEAR (the response library, which exists) reads.

```sh
python3 -m attackhunt outcome new T1003.001 --platform Windows > ../hunt-T1003.001.toml
python3 -m attackhunt outcome check ../hunt-T1003.001.toml     # prints "sound", or what is wrong
```

Keep a filled outcome out of every repository: it names your hosts.

`new` fills in the technique, the platform, the plan's hash and, per step, its number and evidence ids. It leaves the
result empty, and copies none of the steps' words (read those with `hunt get`).

| key | what goes in it |
|---|---|
| `disposition` | `confirm`, `refute` or `open`. CLEAR takes it as a confirmed, refuted or suspected finding. |
| `[carry]` `host` | the one host the result is about; needed. Another host is another file. |
| `[carry]` `time` | when, in UTC (`YYYY-MM-DDTHH:MM:SSZ`), or empty |
| `[[steps]]` `carried`, `note` | the values a step said to carry, and a remark. Remove the steps you did not run. |

CLEAR makes findings from `technique`, `platform`, `disposition` and `[carry]` only; it ignores `[[steps]]`, though it
reads their text as source material, so an address in `carried` has to be accounted for in its record.

`check` reads a plain file of at most 100,000 bytes and refuses unknown keys, a step or evidence id the plan does not
have, and what CLEAR's reader would drop (for example a key that is not on a line of its own). It also refuses
anything that would let a line CLEAR cites say other than the record does: multi-line strings (three quotes), a `note`
or `carried` value that is not printable, and a first `technique =` or `disposition =` line without the value. An outcome of an older
plan is reported as `stale:` and is not a failure. Exit 0 sound, 1 problems, 2 a file it cannot read. It checks the
form, never whether the result is true.

The test that passes a filled outcome through CLEAR's own adapter runs only when `HUNT_CLEAR_PATH` names a copy of CLEAR;
otherwise the default run reports it as skipped ("SKIPPED, NOT RUN", shown by `-v`). CLEAR reads a hunt outcome only
when a person declares it at intake (`clearplan intake ... --kind NAME=hunt-outcome`); the test does the same:

```sh
HUNT_CLEAR_PATH=../CLEAR python3 -m unittest discover -s tests -k Clear
```

## MCP server: the plans for an agent

`python3 -m attackhunt.mcp` (installed: `hunt-mcp`) serves the plans over the
[Model Context Protocol](https://modelcontextprotocol.io) on stdio, read-only and with the standard library only. It
implements protocol version `2026-07-28` (stateless: `server/discover`, `tools/list`, `tools/call`) and, for clients
that open with `initialize`, `2025-11-25` and `2025-06-18` (with `initialized` and `ping`).

Add it to a client that takes the usual JSON form. Give the folder you cloned as `PYTHONPATH`; after `pip install .`,
`"command": "hunt-mcp"` with the full path of that program does without `args` and `PYTHONPATH`:

```json
{
  "mcpServers": {
    "hunt": {
      "command": "python3",
      "args": ["-m", "attackhunt.mcp"],
      "env": {"PYTHONPATH": "/path/to/HUNT"}
    }
  }
}
```

Every answer starts with `status:`, the trust status per platform: of the one plan asked for, or counted over the plans
in the answer, where each entry also carries its own. A platform the technique does not list has no status
(`status: none`, and nothing in `trust.status`).

Each result also has `structuredContent`, the same answer as JSON (`library-answer/1`, what `--json` prints on the
command line).

| tool | arguments | what it returns |
|---|---|---|
| `hunt_describe` | none | what HUNT emits: schemas, tools, status words and sections (`library-describe/1`) |
| `hunt_get` | `id`; `section` (default `summary`), `platform`, `binding` | one section of one plan, as `hunt get` prints it |
| `hunt_list` | `tactic`, `platform`, `evidence`, `status`, `limit` (50, at most 200), `all_platforms` | matching IDs, names and statuses |
| `hunt_find` | `query`; `limit` (10, at most 50) | IDs ranked by keyword score over names, hypotheses and descriptions; no model |
| `hunt_gaps` | `type`, `limit` (20, at most 100) | the types of missing data ranked; with `type`, its gaps |
| `hunt_outcome` | `id`, `platform` | a blank [outcome record](#outcomes-handing-a-hunts-result-on); the file is every line after the `status:` line |
| `hunt_context_brief` | `mode`; `page` | a `library-brief/1` for your context folder: the form for one part, the vocabulary, the source lines as quoted data (with no folder, the manual template) |
| `hunt_context_check` | `text` | a proposal given as text, checked item by item in code; nothing is written and nothing is accepted |
| `hunt_context_show` | none | the context folder as HUNT reads it, each item with its origin, author, basis and state |

Private things are set by you, in the server's `env`, never by a tool's arguments: `HUNT_RULES_DIR` (your rules
overlay) and `HUNT_TABLES` (your table names, used with `binding`), and `FAMILY_PRIVATE_DIR` (your one private folder: the context
pack, and in its `hunt/` the rules overlay and table names when those two are not set; `hunt_get`, `hunt_list` and
`hunt_gaps` then add a `context` block, and there is no tool that accepts an item). **What they hold is then sent to the client, and so
to its model.** `--data DIR` in `args` serves another data folder. Answers are cut at 60,000 characters and say so, a
message over 1,000,000 bytes is refused, and more than 600 tool calls in a minute are not run. A plan that fails
`check` is not served. Logs go to stderr.

## The catalogue: HUNT's items for another library

```sh
python3 -m attackhunt catalogue --json > ../hunt.json
python3 -m attackhunt catalogue --json --date 2026-12-05      # records the day it was taken, as "taken"
```

A `library-catalogue/1` snapshot, for a library that matches its tasks to HUNT's plans without running HUNT:

| key | value |
|---|---|
| `schema`, `library`, `version` | `library-catalogue/1`, `hunt`, the package's version |
| `taken` | the `--date` given; left out without one, as nothing here reads the clock |
| `content_sha256` | SHA-256 of the canonical JSON (keys sorted, no spaces, UTF-8) of everything but itself and `taken` |
| `vocab` | `{}` |
| `items` | one per technique, sorted by ID |

An item has `id`, `kind` (`plan`), `title` (the technique's name), `sections` (those it has something in, as
`get --section` takes them), `status` (platform in lower case to status, computed as above; `rejected` on every
platform of a plan that fails `check`, as in every other answer), `action_effect`
(`read-only`) and `sha256` (of the item and the text of its sections, so it changes when either does).
Where a plan is served it also has `plan_sha256`, the hash `hunt hash` prints and a
[hunt outcome](#outcomes-handing-a-hunts-result-on) names, so a hunt's result can be joined to the item it ran from.

No section's text is in it, and no private thing: it takes no rules overlay (`HUNT_RULES_DIR` is not read), table
names or binding. The same data gives the same bytes. When something fails `check` the snapshot is still written,
without what is rejected, the IDs go to stderr and the exit is 3 (served, with something left out).

## Bring what you have

You may already have a response plan, a test list, tool preferences, objectives or notes. None of it is required, and
none has to be in a particular shape: put it in one private folder (outside this repository; the same folder serves
every library of the family) and name it with `--context DIR` or `FAMILY_PRIVATE_DIR`. HUNT reads the shared top of the
folder and its own `hunt/` subfolder, and writes nothing into it. Without `--context` every command prints what it
always did; with it, the plans, their hashes and their status words are the same and only the order, what is folded and
the notes beside them change, each one said in a `context` block. The full text is `docs/context.md`.

```sh
printf 'We saw T1053.005 used for persistence on Linux.\n' > notes.txt
hunt context intake my-context notes.txt             # takes text and Markdown in, with locators
hunt context candidates my-context                   # what code finds in it: technique IDs, platforms, evidence
hunt context brief my-context --mode threats         # a library-brief/1 for an agent or a person to answer
hunt context check my-context                        # checks context.toml item by item; nothing is required
hunt context show my-context                         # the pack as HUNT reads it
hunt list --context my-context --tactic persistence  # the same list, with its context block named
hunt get T1053.005 --context my-context
```

An agent's answer is a `library-proposal/1`; `hunt context check my-context proposal.toml` keeps what is quoted from
your documents and drops the rest with the reason, and the kept items wait as `proposed`. Items that only add a note or
narrow what is shown (an inventory, a forbidden tool, your own runbook) count at once and are labelled; items that
choose an order (objectives, tests, incidents, threats) count when a person accepts them, at a terminal, with
`hunt context accept my-context ITEM --by person:name --date YYYY-MM-DD`. No agent and no MCP tool can. Nothing in a
pack lowers a rule or changes a status word.

## For programs

Another program (a GUI, an agent, another library) reads HUNT as JSON, without parsing its text:

```sh
python3 -m attackhunt describe --json                          # what HUNT emits: schemas, commands, tools, words
python3 -m attackhunt get T1003.001 --section steps --platform windows --json
python3 -m attackhunt list --tactic persistence --json
python3 -m attackhunt catalogue --json > ../hunt.json         # every item, with its hashes
```

`--json` on `get`, `list`, `gaps`, `hash` and `outcome check` prints one `library-answer/1`, a refusal too, and so does
a command line that cannot be read. The [MCP server](#mcp-server-the-plans-for-an-agent)'s tools (`hunt_describe`,
`hunt_get`, `hunt_list`, `hunt_find`, `hunt_gaps`, `hunt_outcome`) give the same objects as `structuredContent`. The
shapes, exit codes and compatibility rules are in `docs/contract.md`.

## Regenerating the skeletons

The files under `attackhunt/data/attack/` are generated from MITRE's ATT&CK Enterprise 20.1 STIX file. Do not edit
them; written text lives in other folders and is never overwritten.

```sh
python3 -m attackhunt.build --out attackhunt/data/attack                  # downloads the pinned file
python3 -m attackhunt.build --source FILE --out attackhunt/data/attack    # uses a file already downloaded
```

The source URL and the file's SHA-256 are recorded in `attackhunt/data/attack/_meta.json`. Example addresses outside
the documentation ranges are written broken up (`a.b.c[.]d`), and so are home paths (`/Users[/]Shared/`).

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

## Written files

All under `attackhunt/data/`, in TOML. `attackhunt/checks.py` holds the rules and the size caps. Every written text,
credit and record value is one printable line: no line break, control or direction mark, so that a file cannot write a
line of an answer.

- `evidence/<component_id>.toml`: `title`, `what`, `attributes` (a list of plain names), `retention`, `blind_spots`,
  `benign_noise`.
- `techniques/<ID>.toml`: `author`, `hypothesis`, `benign`, `blind`, `next`, `[disposition]` (`confirm`, `refute`,
  `open`), `[[evidence]]` (`id`, `need`, `platform`, `why`) and `[[steps]]` (`platform`, `look`, `suspicious`,
  `carry`, `basis`). `basis` is what the step rests on: `analytic:<AN id>` (an analytic of this technique),
  `evidence:<module>`, `ref:<source>:<id>` (a harvested reference, below) or `writer`. A technique with sub-techniques has `[[triage]]` (`if`, `then`), and may have
  steps only for a platform it lists, has a MITRE analytic for and none of its sub-techniques lists (triage has nowhere
  to send those; such steps need `[[evidence]]`). A reconnaissance
  or resource-development technique has `author` and `external` only.
- The plan of a technique without sub-techniques may also have `[[evasion]]` (at most 12): `defeats` (a step's number in the file, from 1, or
  `"all"`), `how` (what an adversary does differently, at the level a defender needs: no instructions, no commands),
  and exactly one of `still_seen` with `module` (what would still show it, in which evidence module) or `gap = true`
  with `needs` (the data it would take). `get ID --section evasion` shows it, a plan that has it shows it in `get`,
  and `gaps` groups every gap across the plans by the type of data `needs` names (`data/gaps/`; run
  `python3 -m attackhunt.gaps` after changing one). The checks cannot tell a
  description from an instruction; review does. The plan's hash covers it and the modules it names.
- `records/<ID>.toml`: `[[review]]` (`plan_sha256`, `reviewer`, `date`, `verdict`, `notes`); the `reviewer` field names who reviewed, a model or a person, and `get` does not show it, so read the record file to see which. Today every record's reviewer is a model and `[[test]]`
  (`plan_sha256`, `platform`, `binding`, `binding_sha256`, `data_build`, `runner`, `date`, `found_positive`,
  `flagged_lookalike`, `case_sha256`, `exports_sha256`, `guids`). Take the three hashes of the plan, binding and case
  from `hunt hash`. `plan_sha256` covers the plan file, every evidence module
  it names and the technique's MITRE detection, so a change to any of them leaves earlier records behind. A date is a
  real calendar date, `YYYY-MM-DD`.

- `testcases/<ID>.<platform-slug>.toml`, with look-alike scripts in `testcases/lookalikes/`: what a test run does and
  what its records must show; the format is in `docs/testing.md`. HUNT runs nothing.

- `bindings/<name>.toml`: one `[evidence.<component_id>]` per kind of evidence an environment holds: `source`,
  `table`, `fields` (plain attribute = field) and, when it holds only for some, `platforms`. An attribute must be one
  of the module's; an entry whose module is not written yet is checked once it is. The package ships `ocsf`
  (below) and `synthetic-stack`, for PATH's invented "stack" lake. A real environment's binding is private: keep it in a copy of
  the data folder and read it with `--data`.

`bindings/ocsf.toml` is for environments that keep their records in [OCSF](https://schema.ocsf.io) 1.10.0: per module
an event class (`class`, `class_uid`) and attribute paths, or a line under `[no_home]` saying why OCSF has no class for
it (87 modules mapped to 25 classes, 11 with no home). Which class holds what is this project's judgement; that the
class, uid and every path exist is checked:

```sh
python3 -m attackhunt get T1059.001 --binding ocsf
python3 -m attackhunt get T1059.001 --binding ocsf --tables my-tables.toml   # or HUNT_TABLES=my-tables.toml
python3 -m attackhunt.ocsf        # after editing the binding: verify against schema.ocsf.io, write data/ocsf.json
```

The table names in it are placeholders, `<class name>`. Your real ones go in a private file, which is never part of
the repository:

```toml
[tables]
process_activity = "your_index_or_table"
"*" = "everything_else"       # optional: every class not named
```

`get ... --binding <name>` says under each step where its evidence is. When required evidence has no entry, the first
line is `missing evidence here: <modules>`. A step's evidence is the module its basis names; otherwise the plan's
evidence for the step's platform, narrowed to what its basis analytic names.

## Harvested references

```sh
python3 -m attackhunt.harvest                      # downloads five public repositories, writes .cache/
python3 -m attackhunt.harvest --downloads DIR      # keeps the tarballs, and uses those already there
```

Every download (`harvest`, `lol`, `rules build`) is checked against the commit and the sha256 in `attackhunt/pins.toml`
before a byte is read, the way CLEAR's `tools/refcache/fetch.py` does: the tarball asked for is the pinned commit's, never a
branch, and one that does not hash to its pin is refused and deleted. The commits are those the shipped data was built from;
the sha256 of a tarball is empty where this repository never recorded one, and such a source is refused until a person runs
the same command with `--record` (it fetches, prints each hash and writes nothing else), reads the hash and types it into
`pins.toml`. Moving to a newer commit is that same deliberate edit; no command rewrites the pins.

Per technique, `.cache/refs/<ID>.json` holds what public repositories say: title, description, platforms, detection
logic, false positives, how-to notes, atomic tests, source URL, author and licence. `.cache/_meta.json` records each
repository's commit, tarball SHA-256, skipped files and the coverage; for the atomic tests also how many were kept,
had a GUID or could not be read. `python3 -m attackhunt testcases --list <ID>` prints a technique's test GUIDs and
names. HUNT never runs a harvested command. **`.cache/` is ignored by git and is never
committed**: it is other people's text, and it holds addresses that the repository's checks refuse.

| source id | repository | licence |
|---|---|---|
| `sigma` | SigmaHQ/sigma | Detection Rule License 1.1 |
| `splunk` | splunk/security_content | Apache-2.0 |
| `atomic` | redcanaryco/atomic-red-team | MIT |
| `car` | mitre-attack/car | Apache-2.0 |
| `hearth` | THORCollective/HEARTH | MIT |

`attackhunt/yamlish.py` reads the little YAML those sources use; a file it cannot read is skipped and counted.

A `ref:` basis must be one of the technique's references when `.cache/` is there; without it only the form is checked.
Only `check` and the drafter look: serving a plan never depends on the local cache.

## Source credits

`data/credits/<ID>.json` says who the references behind a plan are from: for every reference that was put in the
prompt, its id, repository, rule or test name, author, licence, URL and commit, and nothing else of its text
(addresses and home paths broken up). Code writes it from `.cache/`; a model never does. `check` fails, and the plan is
not served, when a `ref:` basis has no entry there. `get` shows it, also as `--section sources`. A plan's hash covers
it, so a changed credit leaves earlier records behind. To bring a draft in, copy `<ID>.toml` to `data/techniques/`
and `credits/<ID>.json` to `data/credits/`.

## Living off the land

```sh
python3 -m attackhunt.lol                          # downloads three public lists, writes data/lol/ and .cache/lol/
python3 -m attackhunt get T1105 --section lol      # also --platform
```

| list | repository | licence | technique ids |
|---|---|---|---|
| GTFOBins | GTFOBins/GTFOBins.github.io | GPL-3.0 | its `mitre` ids per function kind (`_data/functions.yml`) |
| LOLBAS | LOLBAS-Project/LOLBAS | GPL-3.0 | its `MitreID` per command |
| LOLDrivers | magicsword-io/LOLDrivers | Apache-2.0 | its `MitreID` per driver |

`data/lol/<ID>.json` is committed and holds **facts only**: name, platform, function kind, technique id, source and
link (a driver also its file name). For a GTFOBins function kind it gives no id, the table in `attackhunt/lol.py` is
used and the entry says `"mapping": "ours"`; if its ids cannot be read, nothing is written. No command, description or hash is copied, because two of the lists are GPL-3.0
and this repository is Apache-2.0; `check` refuses any other key. A parent technique has its sub-techniques' entries
too. A list is cut at 40, the sources taking turns, with a count of the rest. A driver sample known only by a hash is
not listed, GTFOBins `inherit` entries (a pointer to another program) are not followed, and an id that ATT&CK 20.1 has
revoked without a mapped replacement is left out. The commands, descriptions and hashes stay in `.cache/lol/`, which
is never committed; a drafter or critic prompt includes a little of it as context that is no basis. The section is
asked for by name, is not part of the whole plan and is not part of a plan's hash.

## Rules

Per technique, references to detection rules and **never their text**. `data/rules/<ID>.toml`:

```toml
more = { suricata = 7 }          # optional: how many of a type are not listed

[[rules]]
type = "sigma"                   # sigma, suricata, yara, custom or other
id = "<rule uuid or sid>"
name = "<title or message>"
source = "<where it is from>"
url = "https://..."              # optional
status = "public"                # public, candidate, deployed or retired
note = "<one line, 300 at most>" # optional; also author and licence
```

```sh
python3 -m attackhunt get T1059.001 --section rules
python3 -m attackhunt get T1059.001 --section rules --rules-dir DIR   # or HUNT_RULES_DIR=DIR
python3 -m attackhunt check --rules-dir DIR
python3 -m attackhunt.rules coverage --rules-dir DIR                  # --list "none" names them
python3 -m attackhunt.rules import PATH --out DIR                     # your Sigma and Suricata files
python3 -m attackhunt.rules build                                     # the public layer; needs the harvest cache
```

**Public layer** (`data/rules/`, written by `build`; do not edit it): the Sigma rules the harvest found tagged with the
technique (title, id, author, licence, link) and the Emerging Threats Open Suricata rules whose metadata names it
(`mitre_technique_id`; sid, message and the file that holds it). At most 20 of each type per technique, ET rules the
newest first, with a count of the rest. ET Open rules with sids 2000000 to 2799999 are BSD licensed (`NOTICE`); no
other ET sid is listed, nor a rule that is switched off. Sigma rules are under the Detection Rule License 1.1.
`data/rules/_meta.json` records what was read.

**Private overlay:** a folder of `<ID>.toml` files of the same form, kept outside the repository, given with
`--rules-dir` or `HUNT_RULES_DIR`. It is merged when read, its entries are marked `PRIVATE` and listed first, and an
entry for a public rule takes that rule's place. HUNT never writes it into the repository.

`import PATH --out DIR` reads Sigma files (`attack.tXXXX` tags) and Suricata files
(`metadata: mitre_technique_id TXXXX`) and writes references into `DIR` (which may not be inside the repository), as
`candidate` unless `--status` says otherwise. Running it again keeps the status, note, url and source you set. It
lists the rules that carry no technique tag. A parent technique has only the rules tagged with its own ID; the
section names the sub-techniques that have some.

Rules are not part of a plan's hash or status.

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

## Status

One per technique and platform, computed from the files: `external`; `not-covered` (the technique lists the platform
but no analytic of its MITRE detection strategy does, whatever is written or recorded; a parent technique goes by its
own strategy); `skeleton` (nothing written for the platform); `drafted`; `reviewed` (the latest review of this version of the plan, by someone other than its author (another model or a person), passes; names are compared by their letters and digits only, and a fail written
in the record file after the last pass wins whatever the dates say, for test runs too);
`tested` (reviewed, and the latest test run of this version on the platform found the technique and did not flag the
look-alike; a run counts only while its binding is there, passes `check`, is unchanged and has the evidence the hunt
requires on the platform, and while the platform's test case is sound, unchanged and the one it ran). A plan that fails
`check` is `rejected` on every platform. `list --status` without `--platform` matches a technique that has the status on any of its platforms.

## Tests

```sh
python3 -m unittest discover -s tests -v          # from the repository's folder
```

## MITRE ATT&CK

The files under `attackhunt/data/attack/` reproduce content of MITRE ATT&CK.

Copyright 2015-2026, The MITRE Corporation. MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation.

The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research,
development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce
MITRE's copyright designation and this license in any such copy.

"© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

MITRE does not claim ATT&CK enumerates all possibilities for the types of actions and behaviors documented as part
of its adversary model and framework of techniques. Using the information contained within ATT&CK to address or cover
full categories of techniques will not guarantee full defensive coverage as there may be undisclosed techniques or
variations on existing techniques not documented by ATT&CK.

ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE
ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS,
AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT
THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR
FITNESS FOR A PARTICULAR PURPOSE.

## Licence

Apache License 2.0 (`LICENSE`). MITRE ATT&CK content is used under MITRE's terms (see `NOTICE`). Plans that drew on
public detection material credit it in `attackhunt/data/credits/<ID>.json`; those sources keep their own licences.
The lists under `attackhunt/data/lol/` name entries of GTFOBins (GPL-3.0), LOLBAS (GPL-3.0) and LOLDrivers
(Apache-2.0) and link to them; their text is not redistributed here.
