# Lob0toMY

Keep security-work context out of your AI agent's everyday memory.

If you do pentest, bug bounty or research, your agent remembers it. That memory index is loaded into every session, so a question about a CSS bug can reach the model next to a list of exploits, and a model with strict cyber safeguards may flag it. Lob0toMY finds those entries and quarantines them, or moves them into a dedicated security project.

Everything runs locally: no network calls, no telemetry, no dependencies beyond Python 3.9+.

## Install

From a clone of this repository:

```
pipx install .
```

Without installing: `python3 -m lob0tomy`.

## Quick start

```
lob0tomy run                       # start Claude Code without auto memory or MCP servers, changes nothing
lob0tomy scan                      # list risky entries, changes nothing
lob0tomy auto --dry-run            # preview
lob0tomy auto --to ~/pentest       # move all risky memories into the ~/pentest project
lob0tomy auto                      # or quarantine them
lob0tomy restore <operation>       # undo
lob0tomy web                       # same thing in the browser
```

Try `run` first. If the model stops flagging harmless questions there, memory or MCP servers were the cause.

After `auto --to ~/pentest`, start your agent from `~/pentest` for security work and from anywhere else for the rest. Start a new session after cleaning: open and resumed sessions keep what they already loaded.

## Commands

| Command | Effect |
|---|---|
| `scan [--all] [--json]` | List risky entries |
| `auto [--to DIR] [--dry-run] [--include-instructions]` | Process every risky entry |
| `show ID` | Print one entry in full |
| `cut ID...` | Quarantine chosen entries |
| `move ID... --to DIR` | Move chosen entries to a project's memory |
| `allow ID`, `unallow ID` | Always keep an entry, or stop keeping it |
| `zone DIR [--remove]` | Mark a project as a security zone, which is never cleaned |
| `history`, `restore ID` | List and undo operations |
| `web [--port N] [--no-open]` | Local web interface |
| `run [-- ARGS]` | Start Claude Code without auto memory or MCP servers |

`scan` and `auto` accept `--profile strict|normal|loose` or `--threshold N`. Global options go before the command: `--lang`, `--home DIR` (work on a copy), `--project DIR` (also read that project's instruction files).

Languages: English, French, Spanish, German, Portuguese, Russian, Chinese, Japanese. The system language is used by default; override it with `--lang` or `LOB0TOMY_LANG`.

## What is scanned

- Claude Code memories (`projects/*/memory`), including with `CLAUDE_CONFIG_DIR`
- Markdown memories in `~/.codex/memories` and `~/.hermes/memories`
- Instruction files: `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules` and similar. `auto` leaves them alone unless you pass `--include-instructions`
- Claude Code MCP server names, reported only

Your rules and preferences ("never do X") are protected, so cleaning does not remove your agent's limits.

## Custom rules

`~/.lob0tomy/config.json`:

```json
{
  "rules": [{"category": "custom", "weight": 4, "label": "client", "regex": "acme corp"}],
  "disabled": ["payload"]
}
```

## Limits

- The score is a keyword heuristic. It does not know how any vendor's classifier decides, and a clean scan does not guarantee that nothing gets flagged.
- Entries are moved verbatim, never reworded. This tool separates unrelated work. It does not disguise security work to get it past safeguards, and security requests may still be flagged.
- Skills, plugins, hooks and conversation history are not scanned.

## Privacy

Quarantined entries and backups stay in `~/.lob0tomy`, readable only by you on Linux and macOS. They hold your original notes in clear text, so never commit or share that folder, nor the output of `scan` or `show`. The web interface listens on 127.0.0.1 only and needs the token in the printed URL.

## Tests

```
python3 -m unittest discover tests
```
