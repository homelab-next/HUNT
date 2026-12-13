# MCP server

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
| `hunt_outcome` | `id`, `platform` | a blank [outcome record](outcomes.md#outcomes-handing-a-hunts-result-on); the file is every line after the `status:` line |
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
