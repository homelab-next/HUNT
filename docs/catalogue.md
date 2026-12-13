# The catalogue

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
`get --section` takes them), `status` (platform in lower case to status, computed as in `docs/usage.md`; `rejected` on every
platform of a plan that fails `check`, as in every other answer), `action_effect`
(`read-only`) and `sha256` (of the item and the text of its sections, so it changes when either does).
Where a plan is served it also has `plan_sha256`, the hash `hunt hash` prints and a
[hunt outcome](outcomes.md#outcomes-handing-a-hunts-result-on) names, so a hunt's result can be joined to the item it ran from.

No section's text is in it, and no private thing: it takes no rules overlay (`HUNT_RULES_DIR` is not read), table
names or binding. The same data gives the same bytes. When something fails `check` the snapshot is still written,
without what is rejected, the IDs go to stderr and the exit is 3 (served, with something left out).
