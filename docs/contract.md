# The library contract

Contract number: **1**.

What a library of hunt, response or planning content emits, so that a program that has never seen the library can read
it: stable, versioned, documented JSON, with a command line and a read-only MCP server as its two front ends. HUNT is
the first library written to it. Nothing here asks a library to change its text output.

## 1. Documents and answers

- A **document** is something stored, hashed and handed on: a catalogue, a plan, a record. It is emitted bare, with the
  reserved keys of part 2.
- An **answer** is the reply to one question (`get`, `list`, `find`, `gaps`, `check`, `hash`): not stored, no hash.
  Every answer of every library has one shape, `library-answer/1` (part 5).

## 2. Reserved keys of every JSON document

| key | rule |
|---|---|
| `schema` | required: `<owner>-<thing>/<n>`, lower case, `n` a whole number from 1. `<owner>` is the library's token, or `library` for the shared schemas. A reader checks it first. |
| `library` | the emitting library's token |
| `version` | the emitting library's release, a text such as `"0.1.0"`; never the schema's number |
| the document's own hash | where `describe` says it is (part 9). New schemas use top-level `sha256`. |
| `taken` | optional, a date the caller gave; never inside a hash |

The shared schemas are `library-catalogue/1`, `library-describe/1` and `library-answer/1`. A TOML record a person
fills (such as `hunt-outcome/1`) names its `schema`; its other keys are its own.

A `library-catalogue/1` document has the top keys `schema`, `library`, `version`, `content_sha256`, `items` and
`vocab`; `vocab` may be `{}`. Each item has the keys `id`, `kind`, `title`, `sections`, `status` and `sha256`.
`sections` is a list, empty where an item has none. `status` is one word, a map of scope to word, or `null` where the
library states none. An `id` is unique within one catalogue, whatever the kind. A library may add keys (part 3).

## 3. Compatibility

Within one schema number a library may add a key anywhere, and add a word to a vocabulary that `describe` lists.

It never removes or renames a key, changes a key's JSON type or meaning, changes what a hash covers other than by the
keys added, or makes an optional key required. Any of those is a new schema number.

A reader:

- checks `schema` first and refuses a number it does not know;
- ignores keys it does not know in JSON that a library wrote, and never passes them on into a command (strictness about
  unknown keys is for files a person types, where it catches a misspelling);
- treats a word it does not know as the most cautious one: an unknown status has tier `none`, an unknown
  `action_effect` is `destructive`, an unknown gate is the strictest the reader knows.

An addition changes the hash of every document that carries it, so what was stored against the old hash shows as stale.
A test holds the rule (part 17).

## 4. One token per library

A library has a token, `[a-z][a-z0-9]{1,15}` (HUNT's is `hunt`). It is the prefix of its schemas and MCP tools, its
`library` value and the prefix of a reference to it.

## 5. The answer: `library-answer/1`

```json
{"schema": "library-answer/1", "library": "hunt", "version": "0.1.0", "command": "get", "ok": true,
 "private": false,
 "trust": {"status": {"windows": "reviewed"}, "scope": "platform", "line": "status: reviewed (windows)"},
 "data": {"id": "T1003.001", "title": "LSASS Memory", "section": "steps", "platform": "windows",
          "text": "1. ...", "missing": []},
 "notes": [], "cut": false}
```

| key | rule |
|---|---|
| `command` | the command or tool that answered, without the token |
| `ok` | `true` with `data`, or `false` with `error` (part 10) and no `data` |
| `private` | part 11 |
| `trust` | part 7; `null` when the answer is about no single item |
| `data` | an object |
| `notes` | texts a person should see that are not errors |
| `cut` | `true` when a cap shortened the answer; `data.more` says how many entries were left out |

`data.text` is what the text form prints after the status line. On the command line an answer is asked for with
`--json`; without it nothing changes.

HUNT's `data`:

| command | `data` |
|---|---|
| `get` | `id, title, section, platform, text, missing`; `section` and `platform` are `null` when none was asked for |
| `list` | `total, items[] {id, title, status}, more` |
| `find` (MCP only) | `total, items[] {id, title, status, matched}, more` |
| `gaps` | `items[] {type, title, gaps, techniques}, more`; with a type, `type, items[] {id, step, how, needs}, more` |
| `hash` | `plan_sha256`, and `binding_sha256` and `case_sha256 {platform: hash}` where there are any |
| `outcome check` | `problems, record` |
| `outcome` (MCP only) | `id, platform, text` |

## 6. IDs and references

- An ID is matched in exactly the library's spelling. Another spelling is refused, with the nearest valid ID as a hint,
  never substituted.
- An ID that goes into a command is a plain token: `[A-Za-z0-9][A-Za-z0-9._:-]{0,99}`.
- A **reference** to another library's item is `{library, id, sections?, platform?, item_sha256?,
  snapshot_sha256?}`; the hashes are left out where no catalogue was at hand. As one text it is `<token>:<id>`
  (`hunt:T1053.005`).
- A platform in JSON is lower case (`windows`). `hunt-outcome/1` keeps MITRE's spelling (`Windows`). Input is matched
  without regard to case.
- A hash that names something else is `<thing>_sha256`.
- A HUNT catalogue item with a hunt plan has `plan_sha256`: the hash that `hunt hash` prints and that a
  `hunt-outcome/1` names. A reference to the item can so be joined to the outcome of the hunt: find the item in the
  snapshot the reference names, and compare its `plan_sha256` with the outcome's. The item's `sha256` is a different
  number, of the item and its section texts.
- An ID made inside a private document may hold private values; it is as private as the document.

## 7. Trust status

Each library keeps its own status words; none is translated into another's. Shared are:

1. **Position.** Text output starts `status:`; JSON has `trust.status`. A status is computed from records that name a
   hash, never typed.
2. **Shape.** `trust.status` is one word, or a map from scope to word (HUNT: per platform), or `null`; `trust.scope`
   names what the map's keys are.
3. **A declared vocabulary.** `describe` lists every word the library can emit, weakest first, each with its meaning
   and a **tier**: `none` (nothing usable is there), `draft` (written, unchecked), `checked` (someone other than the
   author passed it, or a person confirmed it), `proven` (run against the real thing and recorded).

The tier is for showing, never for gating. HUNT's words:

| tier | words |
|---|---|
| `none` | `not-covered`, `skeleton`, `external`, `rejected` |
| `draft` | `drafted` |
| `checked` | `reviewed` |
| `proven` | `tested` |

An answer about no plan has `trust: null`. A document composed from several libraries says what it rests on separately,
never merged into its own status.

## 8. Action effect

- `action_effect` says what doing a thing does to a system: `read-only`, `changes` or `destructive`. Where a library
  knows it, `reversible` (`yes`, `partly`, `no`) goes with it. Every step of a HUNT plan is `read-only`.
- No shared schema uses a bare key `effect`. A library that already has one declares its path in the schema's
  `legacy_keys` and adds `action_effect` beside it with the same value.
- A gate is computed from the label by the library and enforced by the host. The words are the library's; a string
  gate vocabulary has `none` for no gate. HUNT has no gates.

## 9. Hashing and determinism

- **The hash of a value** is SHA-256, in lower-case hex, of its canonical JSON as UTF-8:
  `json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)`.
- **The hash of a file** is SHA-256 of its bytes, used only for a file the same library wrote or reads in place.
- A reader checks a document by canonicalising what it parsed, never by hashing the file, so indentation and escaping
  of the written bytes do not matter.
- Which keys a document's own hash leaves out is declared in `describe` and does not change within a schema number
  (`library-catalogue/1`: `content_sha256` without `content_sha256` and `taken`).
- A hashed document holds JSON types only: no floating-point number, no NaN, no key twice.
- The same input gives the same bytes: no clock, host name, user name, absolute path, random number, locale or
  dictionary order. A date is an argument. Dates are `YYYY-MM-DD`; times are UTC, `YYYY-MM-DDTHH:MM:SSZ`.
- Item hashes in a catalogue are the library's own and cannot be recomputed from it; a reader only compares them.

## 10. Errors and exit codes

With `--json`, a failure is an answer on standard output, with the same exit code as without:

```json
{"schema": "library-answer/1", "library": "hunt", "version": "0.1.0", "command": "get", "ok": false,
 "private": false, "trust": null, "notes": [], "cut": false,
 "error": {"code": "unknown-id", "message": "unknown technique 'T9999'; nearest valid ID: T1699",
           "problems": [], "nearest": ["T1699"]}}
```

| `error.code` | meaning | exit |
|---|---|---|
| `unknown-id`, `unknown-section`, `unknown-platform`, `bad-input` | input the library does not know; the message says what would be right | 2 |
| `unknown-argument` | a command line that cannot be read: an unknown flag or command, a missing argument | 2 |
| `rejected` | the thing is there and fails its checks, so it is not served; `problems` lists why | 1 |
| `incomplete` | served, with something left out | 3 |
| `not-built` | the library does not do this yet | 1 |
| `too-large`, `rate-limited` | a cap | 1 |
| `internal` | a fault; the detail is on standard error only | 1 |

Exit 0 is done, 1 refused or a failed check, 2 input not known, 3 served with something left out: the document or the
answer is still printed, and the exit says it is not whole. `message` is for a person, `code` for a program. A traceback
never reaches standard output or an MCP result.

For `unknown-argument`, `command` is the command that could be made out, else `unknown`, and the message repeats no
value the caller typed.

In HUNT: `catalogue --json` with rejected parts prints the whole snapshot without them and exits 3. `get`, `list`,
`gaps`, `hash` and `outcome check` answer every failure as above. `catalogue --json` with a date it cannot read prints
nothing on standard output and exits 2.

## 11. Privacy: what a library never emits

Through any front end:

1. a secret, a credential, or the value of an environment variable;
2. an absolute path of its own, the machine's name, the operating-system user, the working directory;
3. the time or place the output was made;
4. a traceback, or an operating-system error text that holds a path (standard error only);
5. a control character other than newline and tab;
6. the path of a private folder back to an MCP client;
7. anything of a private overlay in a public document (HUNT refuses to make a catalogue with one; `describe` reads no
   data folder);
8. in a document that asks for work to be done: a host, an account, an address or a time window;
9. in a request that leaves the workspace: anything but a closed, documented list of fields;
10. real names or addresses in shipped examples: invented data and documentation ranges only.

`private` on an answer is `false` only when everything in it came from the package's own data. A document made from a
private folder is private by its schema, and `describe` says so per schema. A host uses the flag to decide what may be
shown to whom and what may be sent to a remote model.

A library has no sign-in and never asks the machine who is at the keyboard (part 13).

## 12. MCP

- stdio, read-only; every tool `readOnlyHint: true`, `openWorldHint: false`.
- Names are `<token>_<verb>`. The shared verbs are `describe`, `get`, `list`, `find`, `gaps`; a library adds its own
  (`hunt_outcome`).
- Arguments use the same names for the same thing (`id`, `section`, `platform`, `query`, `type`, `status`, `limit`),
  with `additionalProperties: false`.
- A result keeps its text in `content[0].text`, status line first, and has `structuredContent`: the object the
  equivalent command prints with `--json`. A refusal has `isError: true` and a failure answer. Protocol faults are
  JSON-RPC errors.
- `<token>_describe` takes no argument and returns the `library-describe/1` document.
- Private folders and overlays come from the server's environment, never from a tool's argument.
- No tool records a decision. Confirming, approving, reviewing and answering are not tools, and a person's name is
  never a tool argument.
- Answers are capped (HUNT: 60,000 characters of text, 1,000,000 bytes a message, 600 calls a minute). Structured
  data is shortened by `limit`, never by cutting JSON; `cut` and `data.more` say so.
- `serverInfo.version` is the package's version.

## 13. Decisions are functions; identity comes from the host

Every rule a host may need to apply is a plain function of data that reads no clock, environment or terminal and writes
nothing; it is also reachable by the command line with `--json`, and, where it only reads, by an MCP tool.

A function that records what a person decided takes the person as an argument and returns the row to store; writing
the file is a separate step. The person is a **principal**: `person:<name>`, `model:<name>` or `persona:<name>` (a
simulated seat). The library applies its own rules to the principal it is given and does not check that it is real;
that is the host's work. A bare name in an older record is read as "kind not stated" and never upgraded.

## 14. Discovery: `library-describe/1`

`<command> describe --json`, and `<token>_describe` over MCP. It reads no data folder and is public. In outline:

```json
{"schema": "library-describe/1", "contract": 1, "library": "hunt", "version": "0.1.0",
 "title": "Hunt plans for MITRE ATT&CK techniques",
 "schemas": {"library-catalogue/1": {"private": false, "maps": ["items[].status"],
              "hash": {"field": "content_sha256", "without": ["content_sha256", "taken"]}},
             "hunt-outcome/1": {"private": true, "form": "toml", "hash": null}},
 "commands": [{"name": "get", "emits": "library-answer/1", "arguments": ["id", "section", "platform", "binding"],
               "example": ["get", "T1003.001", "--section", "summary", "--json"],
               "unknown": ["get", "T9999", "--json"]}],
 "tools": [{"name": "hunt_get", "command": "get"}],
 "vocab": {"status": [{"word": "tested", "tier": "proven", "means": "..."}], "status_scope": "platform",
           "sections": [{"name": "steps", "title": "Steps", "per_platform": true}],
           "kinds": ["plan"], "action_effect": ["read-only"], "gates": [], "dispositions": ["confirm", "refute", "open"]},
 "private_inputs": ["--data", "--rules-dir", "--tables", "HUNT_RULES_DIR", "HUNT_TABLES"],
 "exit": {"0": "done", "1": "refused or a failed check", "2": "input it does not know", "3": "served, incomplete"},
 "limits": {"text": 60000, "list": 200}}
```

The library schemas `library-answer/1` and `library-describe/1` are listed in `schemas` too. `schemas.<name>.maps`
names the paths whose keys are data (a platform), so that a reader does not take them for fields; `legacy_keys` names
paths that break a naming rule and are kept.

## 15. Showing a library a program has never seen

1. Read `describe`. Check `contract`. Keep `vocab`.
2. List what there is: `catalogue --json`, or `list --json`.
3. Colour a status by its word's tier, show the word and its `means`. A word not in `vocab.status` is shown as written,
   with tier `none`.
4. Show `action_effect` as its own mark: `read-only` plain, `changes` a warning, `destructive` or unknown a stop.
5. Open an item with `get <id> --section <name> --json` for each of its `sections`; show `trust.line` first, `notes`
   beside it, and `data.text` as preformatted text.
6. Follow a reference by asking that library for the item; if the item's hash now differs from `item_sha256`, say that
   it changed since this was written.
7. Do not send `private: true` (or a private schema) to a remote model or outside the workspace unasked.
8. On `ok: false` show `error.message` and offer `error.nearest`; never retry with a guessed ID.
9. For a document schema it does not know, show the reserved keys and the JSON.
10. Show a gate and obtain it from a person; never work one out.

## 16. Hand-off records

A hand-off record is a small versioned file one library writes and another reads:

- it names its `schema`;
- it names what it rests on by hash (`plan_sha256`);
- a stale hash is a note, not an error: the reader says so and goes on;
- it is written by code, or by a person from a template code printed and code then checks;
- a file a person fills is TOML; what code writes for a program is JSON; a TOML record has a JSON reading
  (`outcome check FILE --json` returns it parsed inside an answer);
- one subject to a file, and no absolute path inside it.

HUNT writes two: `library-catalogue/1` (JSON, `hunt catalogue --json`) and `hunt-outcome/1` (TOML, filled by a person
or an agent from `hunt outcome new`, checked by `hunt outcome check`).

## 17. The conformance test

`tests/test_contract.py` is one file, standard library only, copied unchanged into each library's `tests/`; only its
lines `RUN` and `MCP` differ. It asks the library to describe itself and holds it to what it said. Run it once with
`CONTRACT_WRITE_SHAPES=1`, and commit the `tests/contract_shapes.json` it writes.

| test | what it holds |
|---|---|
| `test_describe` | the describe document's own shape; tiers from the four; every command names a declared schema |
| `test_envelope` | every example parses with no key twice and no NaN; `schema`, `library`, `version`; an answer's keys |
| `test_same_bytes_anywhere` | the same bytes under another time zone, locale, home folder and width |
| `test_hash` | each document's own hash, recomputed from the rule `describe` states |
| `test_nothing_of_the_machine` | no home folder, repository path, host name, traceback, e-mail address, control character, floating-point number or bare `effect` key |
| `test_vocabulary` | every status is a declared word; every `action_effect` is one of the three, each member of a list of them too |
| `test_refusal` | an unknown ID: exit 2, an answer with `ok: false`, a known `error.code`, no traceback |
| `test_shapes_only_grow` | no key path of `tests/contract_shapes.json` is gone or has changed type |
| `test_mcp` | tool names match `describe`, start with the token and are read-only; `_describe` returns the same document |
