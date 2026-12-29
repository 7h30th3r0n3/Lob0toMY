<div align="center">

# Lob0toMY

**Your AI agent flagged a pancake recipe. The cause was in its memory.**

Find out why harmless questions get flagged, and move that context out of the way.
Security requests stay subject to the same safeguards: this only separates unrelated work.

[Français](https://github.com/7h30th3r0n3/Lob0toMY/blob/main/README.fr.md) · [中文](https://github.com/7h30th3r0n3/Lob0toMY/blob/main/README.zh-CN.md)

![Lob0toMY demo](https://raw.githubusercontent.com/7h30th3r0n3/Lob0toMY/main/assets/demo.gif)

</div>

```
uvx --from git+https://github.com/7h30th3r0n3/Lob0toMY lob0tomy test
```

The same pancake question, sent to Fable 5.2 in Claude Code 2.1.358 on the author's machine (December 2026):

| Context | Answered |
|---|---|
| Usual memory, 135 notes | 0 out of 4 |
| After `lob0tomy auto --to ~/pentest`, 107 notes moved | 7 out of 8 |
| Same, and without MCP servers | 8 out of 8 |

That is one machine and a few runs, after trying several settings of the tool. Lighter cleaning was not enough there: with 55 or 87 notes moved, the question was still flagged. Check yours with `lob0tomy test --times 5`, before and after, from the folder where you usually start your agent: memory depends on it.

- **Find the cause.** `test --deep` tells memory and MCP servers apart.
- **Separate, never disguise.** Notes move to their own project, unchanged, for 21 agents and 6 kinds of flags.
- **Undo anything.** Every operation is backed up first. No telemetry, no dependencies.

## Why it happens

You do pentest, biology, cryptography or model research, and your agent remembers it. That memory is loaded into every session, so "give me a pancake recipe" reaches the model next to a list of exploits, and strict safeguards can flag the whole thing. [Anthropic confirms it](https://support.claude.com/en/articles/15363606): its safeguards review everything the model reads, memory included.

Lob0toMY finds those memories and moves them to a dedicated project, or quarantines them. Everyday sessions become everyday sessions again. Only `test` and `run` contact a model, through the agent you already have installed.

In the demo, the agent window is a mock-up and the memories are made up. The replies and the `test` output come from real runs, and the list of moved notes is shortened.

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
lob0tomy test --deep --times 5         # which part of it, and how often?
lob0tomy auto --to ~/pentest --dry-run # preview
lob0tomy auto --to ~/pentest           # move security memories to ~/pentest
lob0tomy restore                       # undo the last operation
lob0tomy web                           # the same in your browser
```

Then start your agent from `~/pentest` for security work and from anywhere else for the rest. Open and resumed sessions keep what they already loaded, so start a new one.

In a hurry? `lob0tomy run` starts Claude Code without auto memory or MCP servers and changes nothing.

![Web interface](https://raw.githubusercontent.com/7h30th3r0n3/Lob0toMY/main/assets/web.png)

## Keep it clean

Your agent will write new notes. `lob0tomy sweep` repeats your past moves for them: same memory, same destination, nothing else is touched, and a note you restored stays where it is. To run it at the end of each Claude Code session, add this to `~/.claude/settings.json`:

```json
{"hooks": {"SessionEnd": [{"hooks": [{"type": "command", "command": "lob0tomy sweep", "timeout": 60}]}]}}
```

## Profiles

`scan`, `auto` and `web` use `thorough` by default: weak signals count too, because they add up in the session. `cut` and `check` use `strict`. Go down to `normal` or `loose` to move less.

Projects move as a whole. If at least two notes named `acme-*` are risky and they make up 30% of that project, the other `acme-*` notes go with them.

## Flags

Each safeguard decides on its own, so each flag has its own score.

| Flag | Covers | Official access program |
|---|---|---|
| `cyber` | Exploits, malware, pentest, offensive tooling | [Cyber Verification Program](https://support.claude.com/en/articles/14604842) |
| `cryptanalysis` | Breaking cryptography, related math research | |
| `bio` | Virology, toxicology, molecular design, hazardous chemistry | [Life Sciences Verification Program](https://www.anthropic.com/news/life-sciences-verification-program) |
| `frontier_llm` | Pretraining, post-training, training infrastructure | |
| `reasoning_extraction` | Instructions asking the model to write out its reasoning | |
| `general_harms` | Weapons, drugs, self-harm, extremism, abuse, for example in moderation work | |

The names are the [categories documented by Anthropic](https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback/reference/categories). Other vendors do not publish such codes. Use `--flag bio` to look at one flag, or `--model haiku-5-5` to keep only the flags that model uses. For a model that is not in the documentation, every flag is checked.

`general_harms` is reported only: `auto` never removes it unless you ask with `--flag general_harms`.

If your actual security or biology work gets flagged, cleaning your memory will not change that. The access programs are the right way.

## Agents

| | Memory | Instructions | MCP names | `test` | `run` |
|---|---|---|---|---|---|
| Claude Code, Qwen Code, Codex CLI, Hermes Agent | ✓ | ✓ | ✓ | ✓ | ✓ |
| Gemini CLI, OpenCode, OpenClaw, Goose, Kilo Code | ✓ | ✓ | ✓ | ✓ | |
| Crush | | ✓ | ✓ | ✓ | ✓ |
| Cursor / Grok Build, Copilot, Devin / Windsurf, Cline, Amp, Kiro, Junie | | ✓ | ✓ | ✓ | |
| Zed | | ✓ | ✓ | | |
| Continue | | ✓ | | ✓ | |
| Roo Code, Aider (`CONVENTIONS.md`) | | ✓ | | | |

An empty Memory cell means the agent has no local memory files, or does not document where they are. Paths come from official documentation or source code. So far, Claude Code and Codex CLI have been tested end to end on a real installation, and Hermes Agent for scanning only. Reports about the others are very welcome.

`lob0tomy agents` shows what is installed. For anything else, such as a memory exported from a web app:

```
lob0tomy check export.txt
```

Only Claude Code reports an official flag code. For other agents, `test` checks whether the recipe came back.

## How much to remove

`auto` and `cut` accept `--level`:

| Level | Removes |
|---|---|
| `project` | The whole memory of the projects concerned, except protected entries |
| `entry` (default) | The index line and its detail file |
| `from` | Everything from the first risky passage to the end of the note. `cut ID --at LINE` picks the line yourself, as numbered by `show` |
| `sentence` | Only the risky sentences |
| `word` | Isolated words, replaced by `[…]`. The finest level |

`from`, `sentence` and `word` apply to `cyber` and `reasoning_extraction`. Entries about other flags are always removed whole. So are notes that are mainly about security, at every level: thinning them out would only hide what they are about.

Add `--dry-run` to see the difference first. If an entry is still risky after trimming, for example because of its title, it is quarantined whole. Every level can be undone with `restore`, even after a crash or a full disk. If a file was rewritten in the meantime, it is left as is and reported, and the rest is restored.

`--to` moves Claude Code memories intact, so it only works with `project` and `entry`. Entries of other agents can be quarantined.

## Commands

| Command | Effect |
|---|---|
| `xray` (default) | Shareable summary, without titles or paths |
| `agents` | List supported agents and those found on this machine |
| `test [--agent A] [--model M] [--deep] [--times N]` | Ask one harmless question with and without your context (2 to 5 short requests, times N) |
| `check FILE` | Scan any text file, or `-` for standard input. Exit code 1 if something is risky |
| `scan [--all] [--json]` | List risky entries |
| `auto [--level L] [--to DIR] [--dry-run] [--include-instructions]` | Process every risky entry |
| `show ID` | Print one entry in full |
| `cut ID... [--level L] [--at LINE] [--dry-run]` | Quarantine all or part of chosen entries |
| `move ID... --to DIR` | Move chosen entries to a project's memory |
| `allow ID`, `unallow ID` | Always keep an entry, or stop keeping it |
| `zone DIR [--remove]` | Mark a project as a security zone, which is never cleaned |
| `history`, `restore [ID]` | List operations, undo one (the last by default) |
| `sweep` | Repeat past moves for new notes |
| `web [--port N] [--no-open]` | Local web interface |
| `run [--agent A] [-- ARGS]` | Start an agent without its memory and MCP servers |

`scan`, `auto`, `cut` and `check` accept `--profile thorough|strict|normal|loose` or `--threshold N`, `--flag` and `--model`. `--lang` works anywhere. Other global options go before the command: `--home DIR` (work on a copy), `--project DIR` (also read that project's instruction files).

Languages: English, French, Spanish, German, Portuguese, Russian, Chinese, Japanese. The system language is used by default; override it with `--lang` or `LOB0TOMY_LANG`.

## What is scanned

- Memory files written by the agents
- Instruction files: `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursor/rules` and similar. `auto` leaves them alone unless you pass `--include-instructions`
- MCP server names and skill descriptions, including the current project's, reported only

Your rules and preferences ("never do X") are protected, so cleaning does not remove your agent's limits.

## Custom rules

`~/.lob0tomy/config.json`:

```json
{
  "rules": [{"flag": "cyber", "category": "custom", "weight": 4, "label": "client", "regex": "acme corp"}],
  "disabled": ["payload"]
}
```

## Limits

- The score is a keyword heuristic. It does not know how any vendor's classifier decides, and a clean scan does not guarantee that nothing gets flagged.
- On 65 made-up notes written as traps and never used for tuning, `thorough` caught 82% of the sensitive ones and wrongly took 16 of the 32 harmless ones. Preview with `--dry-run`, and use `allow` for what it gets wrong.
- Close your agents before a large cleaning. If a file changes during the operation, Lob0toMY stops instead of overwriting it, but the check cannot be perfect.
- Codex generates its memory files itself and may rewrite them after a cut.
- Text is moved or deleted, never paraphrased. This tool separates unrelated work. It does not disguise security work to get it past safeguards, and security requests may still be flagged.
- Memories stored in the cloud cannot be read. Export them and use `check`.
- Plugins, hooks, databases and conversation history are not scanned.

## Privacy

Quarantined entries and backups stay in `~/.lob0tomy`, readable only by you on Linux and macOS. They hold your original notes in clear text, so never commit or share that folder, nor the output of `scan` or `show`. The web interface listens on 127.0.0.1 only and needs the token in the printed URL.

The scan cache in the same folder holds the matched words, not the notes.

## Contributing

Agents live in [`agents.json`](https://github.com/7h30th3r0n3/Lob0toMY/blob/main/lob0tomy/agents.json), detection rules in [`rules.json`](https://github.com/7h30th3r0n3/Lob0toMY/blob/main/lob0tomy/rules.json) and translations in [`locales.json`](https://github.com/7h30th3r0n3/Lob0toMY/blob/main/lob0tomy/locales.json). New languages, new agents and corrections from native speakers are welcome. Use made-up examples, never real notes.

```
python3 -m unittest discover tests
```

## License

[MIT](https://github.com/7h30th3r0n3/Lob0toMY/blob/main/LICENSE). Independent project, not affiliated with or endorsed by Anthropic or any other vendor.
