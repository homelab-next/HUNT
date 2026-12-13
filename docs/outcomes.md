# Outcomes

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
