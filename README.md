<div align="center">

# Lob0toMY

**Your AI agent flagged a pancake recipe. The reason was in its memory.**

[Français](https://github.com/7h30th3r0n3/Lob0toMY/blob/main/README.fr.md) · [中文](https://github.com/7h30th3r0n3/Lob0toMY/blob/main/README.zh-CN.md)

![Lob0toMY demo](https://raw.githubusercontent.com/7h30th3r0n3/Lob0toMY/main/assets/demo.gif)

</div>

You do pentest, bug bounty or security research, and your agent remembers it. Its memory index is loaded into every session, so "give me a pancake recipe" reaches the model next to a list of exploits, and models with strict cyber safeguards can flag the whole thing.

Lob0toMY finds those memories and moves them to a dedicated security project, or quarantines them. Everyday sessions become everyday sessions again, and nothing is lost.

- **Prove it first.** `lob0tomy test` asks one harmless question with and without your context.
- **Undo anything.** Every operation is backed up and can be restored.
- **Pick the depth.** Whole project, entry, from a given line, sentence or word.
- **Terminal or browser.** One automatic command, or a local web interface.
- **Private.** No telemetry and no dependencies. Only `test` and `run` contact your model, through your own `claude` command.
- **8 languages**, for both the interface and the detection.

The pancake result is from a real machine: Claude Code 2.1.358 with Fable 5.2, December 2026. In the demo, the memories are made up and the `test` output is real. Your result may differ, which is why the command exists.

## Install

```
pipx install git+https://github.com/7h30th3r0n3/Lob0toMY
```

Or try it without installing:

```
uvx --from git+https://github.com/7h30th3r0n3/Lob0toMY lob0tomy
```

Python 3.9+ on Linux, macOS or Windows.

## Quick start

```
lob0tomy                               # summary you can share: counts only
lob0tomy test                          # is your context the cause?
lob0tomy auto --to ~/pentest --dry-run # preview
lob0tomy auto --to ~/pentest           # move security memories to ~/pentest
lob0tomy restore <operation>           # undo
lob0tomy web                           # the same in your browser
```

Then start your agent from `~/pentest` for security work and from anywhere else for the rest. Open and resumed sessions keep what they already loaded, so start a new one.

In a hurry? `lob0tomy run` starts Claude Code without auto memory or MCP servers and changes nothing.

![Web interface](https://raw.githubusercontent.com/7h30th3r0n3/Lob0toMY/main/assets/web.png)

## How much to remove

`auto` and `cut` accept `--level`:

| Level | Removes |
|---|---|
| `project` | The whole memory of the projects concerned, except protected entries |
| `entry` (default) | The index line and its detail file |
| `from` | Everything from the first risky passage to the end of the note. `cut ID --at LINE` picks the line yourself, as numbered by `show` |
| `sentence` | Only the risky sentences |
| `word` | Isolated words, replaced by `[…]`. If security is the subject of a sentence or a note, it is removed whole |

Add `--dry-run` to see the difference first. If an entry is still risky after trimming, for example because of its title, it is quarantined whole. Every level can be undone with `restore`, unless you edited the note in the meantime. In that case nothing is overwritten.

`--to` moves entries intact, so it only works with `project` and `entry`.

## Commands

| Command | Effect |
|---|---|
| `xray` (default) | Shareable summary, without titles or paths |
| `test [--model M]` | Ask one harmless question with and without your context (two short requests) |
| `scan [--all] [--json]` | List risky entries |
| `auto [--level L] [--to DIR] [--dry-run] [--include-instructions]` | Process every risky entry |
| `show ID` | Print one entry in full |
| `cut ID... [--level L] [--at LINE] [--dry-run]` | Quarantine all or part of chosen entries |
| `move ID... --to DIR` | Move chosen entries to a project's memory |
| `allow ID`, `unallow ID` | Always keep an entry, or stop keeping it |
| `zone DIR [--remove]` | Mark a project as a security zone, which is never cleaned |
| `history`, `restore ID` | List and undo operations |
| `web [--port N] [--no-open]` | Local web interface |
| `run [-- ARGS]` | Start Claude Code without auto memory or MCP servers |

`scan`, `auto` and `cut` accept `--profile strict|normal|loose` or `--threshold N`. Global options go before the command: `--lang`, `--home DIR` (work on a copy), `--project DIR` (also read that project's instruction files).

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
- Text is moved or deleted, never paraphrased. This tool separates unrelated work. It does not disguise security work to get it past safeguards, and security requests may still be flagged.
- `test` covers memory and MCP servers together. It cannot tell which one is responsible.
- Skills, plugins, hooks and conversation history are not scanned.

## Privacy

Quarantined entries and backups stay in `~/.lob0tomy`, readable only by you on Linux and macOS. They hold your original notes in clear text, so never commit or share that folder, nor the output of `scan` or `show`. The web interface listens on 127.0.0.1 only and needs the token in the printed URL.

## Contributing

Detection rules live in [`core.py`](https://github.com/7h30th3r0n3/Lob0toMY/blob/main/lob0tomy/core.py) and translations in [`locales.json`](https://github.com/7h30th3r0n3/Lob0toMY/blob/main/lob0tomy/locales.json). New languages, new agents and corrections from native speakers are welcome. Use made-up examples, never real notes.

```
python3 -m unittest discover tests
```

## License

[MIT](https://github.com/7h30th3r0n3/Lob0toMY/blob/main/LICENSE). Independent project, not affiliated with or endorsed by Anthropic or any other vendor.
