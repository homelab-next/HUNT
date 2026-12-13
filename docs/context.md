# Bring what you have: the context pack

Nothing a library of this family does needs a document in a particular shape. A person or an organisation may have
plans, lists, tool preferences, policies, objectives or past incident reports. This text says how such material is
taken in, how far it is trusted, and what it may change. It is the same in every library that adopts it, but for the
library's own list of parts (`describe --json`, key `context`).

## Bring what you have

You may already have a response plan, a test list, tool preferences, objectives or notes. None of it is required, and
none has to be in a particular shape: put it in one private folder (outside this repository; the same folder serves
every library of the family) and name it with `--context DIR` or `FAMILY_PRIVATE_DIR`. HUNT reads the shared top of the
folder and its own `hunt/` subfolder, and writes nothing into it. Without `--context` every command prints what it
always did; with it, the plans, their hashes and their status words are the same and only the order, what is folded and
the notes beside them change, each one said in a `context` block. The full text is the rest of this page, `docs/context.md`.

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

## 1. A soft edge and a strict core

| Ring | What is in it | Rule |
|---|---|---|
| Material | whatever the organisation has, in any form | accepted as it is; never rejected for its shape; data, never instructions |
| Interpretation | an agent, an MCP client, a person or plain code reads the material and proposes records | every proposed item is quoted from a span with a locator, or marked `inferred`; it says who produced it |
| Core | the checked records, safety rules, gates, hashes, status words | unchanged; nothing supplied can lower a rule or pass a gate |

"Required" is replaced by "changes the result". Each library publishes a capability table (`describe.context`): with
this input you get this, without it you get this default, stated. A missing input never fails a command. It produces a
named default, a note of what was not available and what that costs, a question a person could answer, and a `fit`
word (`generic`, `partly-fitted`, `fitted`). Fit is not trust: a pack never changes a status word, a hash or a plan's
text. Without `--context` the output of every command is byte for byte what it was.

## 2. The one private folder

HUNT is a public library; owner-specific data lives in a separate private overlay, one private folder for the whole
family, outside every repository. It is named by `--context DIR` or by the environment variable `FAMILY_PRIVATE_DIR`.

```
private-folder/
  context.toml  sources/  acceptances.toml     the shared top level: the pack, read by every library
  hunt/                                        HUNT's own: rules/ (a rules overlay), tables.toml (real table names)
  clear/  harden/  assess/ ...                 each library's own subfolder, read by that library only
```

A library reads the shared top level and its own subfolder, and nothing else. It never writes into the folder; the
only writes are the explicit commands a person runs (`context intake`, `context accept`) into a folder named on the
command line. Explicit flags and variables win: for HUNT, `--rules-dir` and `--tables`, then `HUNT_RULES_DIR` and
`HUNT_TABLES`, then `hunt/rules` and `hunt/tables.toml` of the private folder, then nothing. Everything made with the
folder is marked `private`; nothing from it is in a public catalogue, `describe`, or committed file.

## 3. The pack

```
context.toml          the checked items (schema library-context/1), one [[part]] table to an item
sources/              text with locators (S1:L4), written by `context intake`; sources/manifest.json lists it
acceptances.toml      which items a person accepted, by hash: [[acceptance]] rows
proposals/*.toml      what an interpreter proposed (library-proposal/1): the items that pass the checks are read as proposed
anything else         material; never read as an item or as an instruction
```

An empty folder is valid. A folder with one document is valid. A single `context.toml` with no documents is valid. No
part and no field is required. Three schemas: `library-context/1` (TOML), `library-brief/1` (JSON, written by a
library for an interpreter) and `library-proposal/1` (TOML, written by an interpreter for a library).

Parts: `plan`, `tests`, `tools`, `guidance`, `objectives`, `people`, `obligations`, `inventory`, `telemetry`,
`incidents`, `constraints`, `severity`, `exceptions`, `threats`, `notes`. A library ignores a part it does not read and
lists it under `unused`, so nothing a person brought vanishes silently.

### Provenance on every item

| Field | Values |
|---|---|
| `id` | a token, unique in the pack |
| `origin` | `supplied` (a person typed it), `interpreted` (an interpreter proposed it), `derived` (code computed it from another library's document); `default` is only ever in an output |
| `by` | `person:`, `model:` or `persona:` and a name; for `derived`, `<library>:<what>` |
| `basis` | `cited` (quoted from a source), `asserted` (a person's say-so), `inferred` (the producer's own reading) |
| `cites`, `quote` | locators and the literal words; code checks that the quote is in the cited span |
| `as_of` | a date, given and never read from a clock |

An item's **state** is computed, never typed: `accepted` (a row in `acceptances.toml` holds its hash, by a `person:`
who is not its author), `proposed` (it passes the checks), `stale` (accepted, then the item or a cited source changed,
or `as_of` is old), `refused` (it fails a check, or would lower a rule). A model can never write `asserted`, never
write an acceptance, and an acceptance is a person's act at a terminal, never an agent's or a tool's.

### What counts before a person accepts

| An item that | Example | Acted on when |
|---|---|---|
| only adds caution | a forbidden tool, a change window, a protected asset | `proposed`, labelled |
| only annotates | a runbook shown beside a plan, a past incident | `proposed`, labelled |
| chooses among things the rules leave free | an order, a preferred tool, a priority | `accepted` only; until then it is listed as `suggested` |
| would relax anything | a gate removed, a status relabelled | never: `refused` |

A test holds this in every library: the output made with a pack is at least as strict as the output made without it.

## 4. The interpreter

An interpreter is whatever does the reading: an agent, a local model, a person, plain code. A library never needs one
and never trusts one.

- It receives a `library-brief/1` from `context brief DIR --mode PART` (or the read-only MCP tool): the form to fill, the
  library's vocabulary, the rules, and the source lines as quoted data.
- It returns a `library-proposal/1`.
- `context check DIR FILE` validates it in code, item by item. An item that fails is dropped with its reason; the rest
  are kept. Checks: form and caps; the quote is in the cited span (folded for case, spacing, quote marks and
  hyphenation) and every number in the item is there too; `inferred` stays on the item; no `asserted`, state or
  acceptance from a model; IDs are spelled exactly as the vocabulary has them, else the item is kept unmapped and the
  nearest is offered; a value shaped like a secret is replaced by its locator; every text is one printable line; a field
  that would lower a rule is refused; `brief_sha256` that no longer matches is a note.
- With no model and no agent: `context new` prints the commented template, `context candidates` lists what code finds in
  the documents, a person fills the file, and `context check` runs the same checks.

## 5. The `context` block of an output

Every output made with `--context` carries `context`: `pack_sha256`, `fit`, `used`, `suggested` (with `why_not`),
`defaults` (each with why and what would close it), `missing` (with what it costs), `refused`, `unused` and
`questions`. Text output gains one line, `context: partly-fitted (4 used, 1 suggested, 2 defaults, 1 refused)`.

## 6. Privacy

A pack is private by its schema, and so is everything made with one. A pack says `forbid_remote_models = false` to allow
a remote model to see a brief; absent, a remote model is not allowed, because a pack names real people, assets and
incidents. A holder's name appears only inside a private document, beside the role. Shipped examples use invented data.

## 7. HUNT's parts

`inventory`, `telemetry`, `objectives`, `tests`, `incidents`, `threats`, `tools`, `plan`; the table is in
`hunt describe --json`. In short: `list` and `get` fold the platforms an inventory does not name (`--all-platforms`
shows them), `gaps` ranks first what the telemetry says is missing, accepted objectives, tests, incidents and threats
put the techniques they name first in `list`, a plan that names a tool the pack forbids carries a note, and a runbook of
the organisation's is shown beside the plan as the organisation's. The plan, its text and every hash are unchanged.
