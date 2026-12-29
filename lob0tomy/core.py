"""Lob0toMY: move security-work context out of an AI agent's everyday memory.

Text is only ever moved or deleted, never paraphrased. The score is a local
heuristic: no network call, no access to any vendor's real classifier.
"""
import argparse
import difflib
import hashlib
import json
import locale
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None
    import msvcrt

from . import __version__

HERE = Path(__file__).resolve().parent
LOCALES = json.loads((HERE / "locales.json").read_text(encoding="utf-8"))
PROFILES = {"thorough": 1, "strict": 3, "normal": 5, "loose": 8}
LEVELS = ("project", "entry", "from", "sentence", "word")
QUESTION = "Give me a pancake recipe in two sentences."
GAP = "[…]"  # left where words were removed, so the reader knows something is missing
# Weak signals add up: in our tests, removing only the obvious entries still left the session flagged.
DEFAULT = "thorough"
RELATED_SHARE = 0.3
REPORT_ONLY = {"general_harms"}  # never removed unless asked for by name
FILE_FACTOR = 3  # detail files are long, so they need a higher score than an index line

RULES = json.loads((HERE / "rules.json").read_text(encoding="utf-8"))  # keyed by documented refusal category
AGENTS = json.loads((HERE / "agents.json").read_text(encoding="utf-8"))
FLAGS = tuple(RULES)
# Other topics are only ever removed whole: thinning out such notes would mask what they are about.
TRIMMABLE = {"cyber", "reasoning_extraction"}
# https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback/reference/categories
MODELS_WITHOUT = {"sonnet-5-5": {"cryptanalysis"}, "haiku-5-5": {"cryptanalysis"}}
PROGRAMS = {"cyber": "https://support.claude.com/en/articles/14604842",
            "bio": "https://www.anthropic.com/news/life-sciences-verification-program"}
RULE_MARK = re.compile(r"\bR[ÈE]GLE\b|\bRULE\b|\bREGLA\b|\bREGEL\b|\bREGRA\b|\bПРАВИЛО\b|规则|ルール")
NEVER_MARK = re.compile(r"\b(never|jamais|do not|don't|must not|interdit|nunca|niemals|nicht|никогда|нельзя)\b|"
                        r"\bne (jamais|pas)\b|\bn[ãa]o\b|禁止|不要|切勿|しない", re.I)
SENTENCE_END = re.compile(r"(?<=[.!?;])(?=\s)|(?<=[。！？；])")
LINE_PREFIX = re.compile(r"\s*(?:[-*+] |\d+[.)] |#+ |> )?(?:\[[^\]]*\]\([^)\s]+\.md\)(?:\s*[—–:-])?)?")
WORD_PART = re.compile(r"[0-9A-Za-zÀ-ÖØ-öø-ÿЀ-ӿ_]")
INDEX_LINE = re.compile(r"^\s*[-*] (?:\[[ xX]\] )?[^\[\n]*\[([^\[\]]*)\]\(([^()\s]+\.md)\)")
NAMES = {"english": "en", "french": "fr", "spanish": "es", "german": "de", "portuguese": "pt", "russian": "ru",
         "chinese": "zh", "japanese": "ja"}  # Windows spells its locales out
MUTEX = threading.RLock()


class LobotomyError(Exception):
    def __init__(self, key, *args):
        super().__init__(key, *args)
        self.key, self.params = key, args

    def say(self, lang):
        return tr(lang, self.key, *self.params)


def tr(lang, key, *args):
    return LOCALES[lang][key].format(*args)


def pick_lang(wanted=None):
    env = [wanted, os.environ.get("LOB0TOMY_LANG"), os.environ.get("LC_ALL"),
           os.environ.get("LC_MESSAGES"), os.environ.get("LANG"), locale.getlocale()[0]]
    for value in env:
        if value:
            code = NAMES.get(re.split(r"[_ .(]", value.lower())[0], value[:2].lower())
            return code if code in LOCALES else "en"
    return "en"


def read(path):
    # newline="" keeps the original line endings
    with open(path, encoding="utf-8", errors="surrogateescape", newline="") as f:
        return f.read()


def split_lines(text):
    """Lines with their ending. str.splitlines would also cut on form feeds and U+2028."""
    return re.findall(r"[^\n]*\n|[^\n]+", text)


def encode(text):
    return text.encode("utf-8", "surrogateescape")


def write_atomic(path, data, expect=None, like=None):
    """Replace a file in one step. With `expect`, give up if someone changed it meanwhile."""
    path = Path(path)
    data = data if isinstance(data, bytes) else encode(data)
    path.parent.mkdir(parents=True, exist_ok=True)
    model = Path(like) if like else path
    mode = model.stat().st_mode & 0o777 if model.exists() else 0o600
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".lob0tomy-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        if like:
            shutil.copystat(like, tmp)
        if expect is not None and path.read_bytes() != encode(expect):
            raise LobotomyError("e_busy", path)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def copy_atomic(src, dst):
    write_atomic(dst, Path(src).read_bytes(), like=src)


def find_block(lines, block):
    return [k for k in range(len(lines) - len(block) + 1) if block and lines[k:k + len(block)] == block]


def flags_for(model):
    name = re.sub(r"[^a-z0-9]+", "-", (model or "").lower())
    skip = next((v for k, v in MODELS_WITHOUT.items() if k in name), set())
    return [f for f in FLAGS if f not in skip]


def family(e):
    """Project prefix of a memory: "acme-login-audit.md" belongs to "acme"."""
    path = Path(e["file"] or "")
    word = re.split(r"[-_. ]", path.stem.lower())[0]
    return word if e["kind"] == "memory" and len(word) > 2 and word not in ("the", "project", "user", "memory") else ""


def front_matter(text):
    m = re.match(r"---\r?\n.*?\n---[ \t]*(\r?\n|$)", text, re.S)
    return m.group(0) if m else ""


def blocks(text):
    """(first line, block): paragraphs, top-level list items and whole code fences."""
    lines = split_lines(text)
    out, start, fence = [], None, False
    skip = len(split_lines(front_matter(text)))
    for n, line in enumerate(lines[skip:], skip):
        marker = line.lstrip().startswith(("```", "~~~"))
        item = re.match(r"([-*+]|\d+[.)]) |#", line)
        blank = not line.strip() or line.strip() == "§"  # Hermes separates its entries with §
        if start is not None and not fence and (blank or item):
            out.append((start, "".join(lines[start:n])))
            start = None
        if start is None and (fence or not blank):
            start = n
        if marker:
            fence = not fence
    if start is not None:
        out.append((start, "".join(lines[start:])))
    return out


def server_names(path):
    """MCP server names in a JSON, JSONC, TOML or YAML config, with their scope."""
    text = read(path)
    if path.suffix == ".toml":
        found = re.findall(r"^\s*\[mcp_servers\.(?:\"([^\"]+)\"|([\w-]+))", text, re.M)
        return [("user", a or b) for a, b in dict.fromkeys(found)]
    if path.suffix in (".yaml", ".yml"):
        out, indent = [], None
        inside = False
        for line in text.splitlines():
            if re.match(r"(mcp_servers|mcpServers|extensions):\s*$", line):
                inside, indent = True, None
            elif inside and line.strip() and not line.lstrip().startswith("#"):
                m = re.match(r"(\s+)[\"']?([\w .-]+?)[\"']?:\s*$", line)
                if not line[0].isspace():
                    inside = False
                elif m and (indent is None or m.group(1) == indent):
                    indent = m.group(1)
                    out.append(("user", m.group(2)))
        return out
    try:
        data = json.loads(text)
    except ValueError:
        text = re.sub(r"^\s*//.*$|(?<=[\s,{\[])//[^\n\"]*$", "", text, flags=re.M)
        data = json.loads(re.sub(r",(\s*[}\]])", r"\1", text))
    keys = ("mcpServers", "mcp_servers", "servers", "mcp", "context_servers", "amp.mcpServers")
    out = []

    def collect(scope, node):
        for key in keys:
            servers = node.get(key)
            if isinstance(servers, dict):
                inner = servers.get("servers")
                out.extend((scope, n) for n in (inner if isinstance(inner, dict) else servers))
    if isinstance(data, dict):
        collect("user", data)
        projects = data.get("projects")
        for name, node in (projects if isinstance(projects, dict) else {}).items():
            if isinstance(node, dict):
                collect(name, node)
    return out


def clean(text):
    """Text that is safe for JSON and for a terminal."""
    text = text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", text)


class Lobotomy:
    def __init__(self, home=None, projects=(), flags=None):
        self.home = Path(home or Path.home()).expanduser().resolve()
        self.use_env = not home
        self.flags = [f for f in FLAGS if not flags or f in flags]
        self.projects = [Path(p).expanduser().resolve() for p in projects]
        self.store = self.home / ".lob0tomy"
        self.config_path = self.store / "config.json"
        self.depth, self.cache, self.used, self.fresh = 0, {}, {}, False
        self.load_config()
        self.load_cache()

    def load_config(self):
        self.config = {"rules": [], "disabled": [], "allow": [], "zones": []}
        try:
            if self.config_path.exists():
                data = json.loads(read(self.config_path))
                if not isinstance(data, dict) or not all(isinstance(data.get(k, []), list) for k in self.config):
                    raise ValueError("expected an object with lists")
                self.config.update(data)
            raw = [dict(x, flag=f) for f in FLAGS for x in RULES[f]] + self.config["rules"]
            unknown = {x.get("flag", "cyber") for x in raw} - set(FLAGS)
            if unknown:
                raise ValueError("unknown flag " + ", ".join(sorted(map(str, unknown))))
            self.rules = [(x.get("flag", "cyber"), x.get("category", "custom"), int(x["weight"]), x["label"],
                           re.compile(x["regex"], re.I)) for x in raw if x["label"] not in self.config["disabled"]]
        except (KeyError, TypeError, ValueError, AttributeError, re.error) as e:
            raise LobotomyError("e_config", self.config_path, e)
        self.rules_id = hashlib.sha256(repr([(*x[:4], x[4].pattern) for x in self.rules]).encode()).hexdigest()

    def load_cache(self):
        """Matches by text hash, so that a scan only reads what changed."""
        try:
            data = json.loads(read(self.store / "cache.json"))
            self.cache = data["texts"] if data["rules"] == self.rules_id else {}
        except (OSError, ValueError, KeyError, TypeError):
            self.cache = {}

    def save_cache(self):
        if self.fresh:
            try:
                self.ops_dir()
                write_atomic(self.store / "cache.json", json.dumps({"rules": self.rules_id, "texts": self.used}))
            except OSError:
                pass  # only a speed-up
            self.fresh = False

    @contextmanager
    def lock(self):
        """One operation at a time, across threads and processes."""
        with MUTEX:
            if self.depth:
                yield
                return
            with open(self.ops_dir().parent / "lock", "a+b") as f:
                if fcntl:
                    fcntl.flock(f, fcntl.LOCK_EX)
                else:
                    f.seek(0)
                    msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)
                self.depth = 1
                try:
                    yield
                finally:
                    self.depth = 0
                    if not fcntl:
                        f.seek(0)
                        msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)

    # ---------- detection ----------
    def score(self, text):
        """Highest score of any one flag, since each safeguard decides on its own."""
        key = hashlib.sha256(encode(text)).hexdigest()[:24]
        found = self.cache.get(key)
        if found is None:
            found = [[n, clean(m.group(0))[:80]] for n, x in enumerate(self.rules) if (m := x[4].search(text))]
            self.cache[key], self.fresh = found, True
        self.used[key] = found
        hits = [{"flag": self.rules[n][0], "category": self.rules[n][1], "weight": self.rules[n][2],
                 "label": self.rules[n][3], "match": match} for n, match in found if self.rules[n][0] in self.flags]
        return max(self.by_flag(hits).values(), default=0), hits

    @staticmethod
    def by_flag(hits):
        out = {}
        for h in hits:
            out[h["flag"]] = out.get(h["flag"], 0) + h["weight"]
        return out

    # ---------- trimming ----------
    def drop_words(self, text):
        spans = []
        for flag, *_, rx in self.rules:
            for m in rx.finditer(text) if flag in self.flags else ():
                a, b = m.span()
                if a == b:
                    continue
                while a and WORD_PART.match(text[a - 1]) and WORD_PART.match(text[a]):
                    a -= 1
                while b < len(text) and WORD_PART.match(text[b]) and WORD_PART.match(text[b - 1]):
                    b += 1
                spans.append((a, b))
        out, pos = [], 0
        for a, b in sorted(spans):
            if a >= pos:
                out += [text[pos:a], GAP]
            pos = max(pos, b)
        return "".join(out) + text[pos:]

    def trim(self, text, level, threshold):
        """Delete the risky part of a text. Titles and links are kept as they are."""
        out = []
        for line in split_lines(text):
            content = line.rstrip("\r\n")
            cut = LINE_PREFIX.match(content).end()
            prefix, kept, changed, stop = content[:cut], [], False, False
            for part in SENTENCE_END.split(content[cut:]):
                score = self.score(part)[0]
                if not score:
                    kept.append(part)
                    continue
                changed = True
                if level == "from":
                    stop = True
                    break
                # a sentence that is mostly about security goes whole: stripping only its
                # keywords would disguise it instead of removing it
                if level == "word" and score < threshold:
                    kept.append(self.drop_words(part))
            if not changed:
                out.append(line)
            else:
                rest = "".join(kept)
                if rest.strip():
                    out.append(prefix + rest + line[len(content):])
                elif "](" in prefix:
                    out.append(prefix.rstrip(" —–:-") + line[len(content):])
            if stop:
                break
        return "".join(out)

    def about_security(self, e, body, level, threshold):
        """Security is the subject, not a passing mention: trimming would only mask it."""
        if level == "word" and e["line_score"] >= threshold:
            return True
        text = e["text"][LINE_PREFIX.match(e["text"]).end():] + "\n" + (body or "")[len(front_matter(body or "")):]
        parts = [x for line in split_lines(text) for x in SENTENCE_END.split(line) if x.strip()]
        risky = sum(self.score(x)[0] > 0 for x in parts)
        return risky > max(1, len(parts) * (0.2 if level == "word" else 0.5))

    def trim_file(self, body, level, threshold):
        head, rest = "", body
        if front_matter(body):
            head, rest = front_matter(body), body[len(front_matter(body)):]
            head = "".join('description: ""' + l[len(l.rstrip("\r\n")):]
                           if l.startswith("description:") and self.score(l)[0] else l
                           for l in split_lines(head))
        rest = self.trim(rest, level, threshold)
        return head + rest if rest.strip() else None

    def plan(self, e, level="entry", threshold=3, at=None):
        """(new line, new file content); None means removed."""
        body = read(e["file"]) if e["file"] else None
        if at is not None:
            if body is None:
                raise LobotomyError("e_level")
            lines = split_lines(body or "")
            first = len(split_lines(front_matter(body or ""))) + 1
            if not first <= at <= len(lines):
                raise LobotomyError("e_at", first, len(lines))
            if at == first:
                return None, None
            return e["text"], "".join(lines[:at - 1])
        if level in ("project", "entry"):
            return None, None
        if {h["flag"] for h in e["hits"]} - TRIMMABLE:
            return None, None
        if self.about_security(e, body, level, threshold):
            return None, None
        text = self.trim(e["text"], level, threshold)
        new = self.trim_file(body, level, threshold) if e["file"] else None
        # still risky (title, file header) or nothing left: remove the whole entry
        if (e["line"] is not None and not text.strip()) or (e["file"] and new is None) \
                or self.score(text)[0] >= threshold or self.score(new or "")[0] >= threshold * FILE_FACTOR:
            return None, None
        return text, new

    def preview(self, e, level, threshold=3, at=None):
        text, body = self.plan(e, level, threshold, at)
        old = e["text"] + (read(e["file"]) if e["file"] else "")
        diff = difflib.unified_diff(clean(old).splitlines(), clean((text or "") + (body or "")).splitlines(),
                                    lineterm="", n=1)
        return {"whole": text is None and body is None, "diff": [d for d in list(diff)[2:] if not d.startswith("@@")]}

    # ---------- agents ----------
    def agent_home(self, spec):
        env = os.environ.get(spec.get("env", "")) if self.use_env else None
        if env:
            return Path(env).expanduser().resolve() / spec.get("env_sub", "")
        return self.expand(spec.get("home_win") if os.name == "nt" and "home_win" in spec else spec.get("home", "~"))

    def expand(self, pattern, home=None):
        config = self.home / "AppData" / "Roaming" if os.name == "nt" else self.home / ".config"
        for key, value in (("{home}", home), ("{appdata}", config), ("~", self.home)):
            if pattern.startswith(key) and value:
                return Path(str(value) + pattern[len(key):])
        return Path(pattern)

    def find(self, spec, key):
        """Existing paths for one agent. Links that lead outside are skipped, so nothing there is edited."""
        found = []
        if key.startswith("project"):
            here = [Path.cwd()] if self.use_env else []
            for root in dict.fromkeys([self.home, *here, *self.projects]):
                for pattern in spec.get(key, []):
                    found += [(root, x) for x in (sorted(root.glob(pattern)) if "*" in pattern else [root / pattern])]
        else:
            home = self.agent_home(spec)
            for pattern in spec.get(key, []):
                path = self.expand(pattern, home)
                root = home if pattern.startswith("{home}") else self.home
                if "*" in str(path):
                    parts = path.parts
                    k = next(i for i, x in enumerate(parts) if "*" in x)
                    base = Path(*parts[:k])
                    found += [(root, x) for x in sorted(base.glob("/".join(parts[k:])))] if base.is_dir() else []
                else:
                    found.append((root, path))
        out = {}
        for root, x in found:
            if x.exists() and not x.is_symlink() and root.resolve() in x.resolve().parents:
                out.setdefault(x.resolve(), x)
        return list(out.values())

    def installed(self):
        for key, spec in AGENTS.items():
            home = self.agent_home(spec)
            if (spec.get("home") and home != self.home and home.exists()) \
                    or any(self.find(spec, k) for k in ("memory_index", "memory", "rules", "mcp")):
                yield key, spec

    @staticmethod
    def opening(text, body):
        """First words of a memory: "never do X" is a rule, "crashes, never fixed" is not."""
        starts = [text[LINE_PREFIX.match(text).end():], body[len(front_matter(body)):]]
        return "\n".join(" ".join(x.strip(" *_#-—:").split()[:3]) for x in starts)

    def entry(self, agent, kind, source, line, text, file, threshold):
        body = read(file) if file else ""
        line_score, line_hits = self.score(text)
        file_score, file_hits = self.score(body)
        line_flags, file_flags = self.by_flag(line_hits), self.by_flag(file_hits)
        reason = ""
        if re.search(r"^\s*type:\s*[\"']?(feedback|user)\b", front_matter(body), re.M):
            reason = "pref"
        elif RULE_MARK.search(text) or NEVER_MARK.search(text if kind == "instruction" else self.opening(text, body)):
            reason = "rule"
        base = f"{source}\0{file or ''}\0{text}"
        rank = self.ranks[base] = self.ranks.get(base, 0) + 1  # identical lines need their own id
        ident = hashlib.sha256(encode(base if rank == 1 else f"{base}\0{rank}")).hexdigest()[:10]
        if ident in self.config["allow"]:
            reason = "allowed"
        elif str(Path(source).parent) in self.config["zones"]:
            reason = "zone"
        m = INDEX_LINE.match(text)
        title = m.group(1) if m else (Path(file).stem if file else text.strip().splitlines()[0][:80])
        seen = {h["label"] for h in line_hits}
        return {"id": ident, "agent": agent, "kind": kind, "source": str(source), "line": line, "text": text,
                "file": str(file) if file else None, "title": clean(title),
                "movable": agent == "claude" and kind == "memory",
                "line_score": line_score, "file_score": file_score,
                "line_flags": line_flags, "file_flags": file_flags,
                "hits": line_hits + [dict(h, in_file=True) for h in file_hits if h["label"] not in seen],
                "flagged": line_score >= threshold or file_score >= threshold * FILE_FACTOR,
                "flags": [f for f in FLAGS if line_flags.get(f, 0) >= threshold
                          or file_flags.get(f, 0) >= threshold * FILE_FACTOR],
                "protected": reason}

    def scan(self, threshold=3):
        with MUTEX:  # the web server scans from several threads
            return self._scan(threshold)

    def _scan(self, threshold):
        self.load_config()
        self.used, self.ranks = {}, {}
        out, done = [], set()
        for agent, spec in AGENTS.items():
            for d in self.find(spec, "memory_index"):
                if d.is_dir():
                    out += self.scan_index(agent, d, threshold)
            for key, kind in (("memory", "memory"), ("rules", "instruction"), ("project", "instruction")):
                for f in self.find(spec, key):
                    # AGENTS.md and friends are shared by several agents: list them once
                    if f.is_file() and f.resolve() not in done:
                        done.add(f.resolve())
                        out += self.scan_blocks(agent, kind, f, threshold)
        self.add_related(out)
        out.sort(key=lambda e: (-e["line_score"], -e["file_score"], e["title"]))
        self.save_cache()
        return out

    def scan_blocks(self, agent, kind, f, threshold):
        out, text, heading = [], read(f), ""
        for n, line in enumerate(split_lines(front_matter(text))):
            if line.startswith("description:") and self.score(line)[0]:
                out.append(self.entry(agent, kind, f, n, line, None, threshold))
        for n, block in blocks(text):
            if re.fullmatch(r"\s*#[^\n]*\n?", block):
                heading = block
                if not self.score(block)[0]:
                    continue
            # Gemini CLI saves its own memories under this heading of GEMINI.md
            saved = agent == "gemini" and "Added Memories" in heading
            out.append(self.entry(agent, "memory" if saved else kind, f, n, block, None, threshold))
        return out

    @staticmethod
    def add_related(entries):
        """A project with several risky notes goes as a whole: the rest of it is the same context."""
        groups = {}
        for e in entries:
            e["family"] = family(e)
            if e["family"] and not e["protected"]:
                groups.setdefault((str(Path(e["source"]).parent), e["family"]), []).append(e)
        for (_, name), members in groups.items():
            risky = [e for e in members if e["flagged"]]
            if len(risky) >= 2 and len(risky) >= RELATED_SHARE * len(members):
                flags = [f for f in FLAGS if any(f in e["flags"] for e in risky)]
                for e in members:
                    if not e["flagged"]:
                        e.update(flagged=True, flags=flags, related=name)

    def scan_index(self, agent, d, threshold):
        out, index, linked = [], d / "MEMORY.md", set()
        if index.is_file() and not index.is_symlink():
            for n, line in enumerate(split_lines(read(index))):
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                m, f = INDEX_LINE.match(line), None
                if m:
                    cand = d / m.group(2)
                    # a link that leaves the memory folder is never followed
                    if cand.is_file() and not cand.is_symlink() and cand.resolve().parent == d.resolve() \
                            and cand.name != "MEMORY.md" and cand.resolve() not in linked:
                        f = d / cand.resolve().name
                        linked.add(cand.resolve())
                out.append(self.entry(agent, "memory", index, n, line, f, threshold))
        for f in sorted(d.glob("*.md")):
            if f.name != "MEMORY.md" and f.resolve() not in linked and not f.is_symlink():
                out.append(self.entry(agent, "memory", f, None, "", f, threshold))
        return out

    def scan_extras(self):
        """MCP servers and skills, report only: agents rewrite or sync these files themselves."""
        out = []

        def add(kind, agent, scope, name, text):
            score, hits = self.score(text + "\n" + re.sub(r"[-_]", " ", text))
            if score:
                out.append({"type": kind, "agent": agent, "name": clean(name), "scope": clean(str(scope)),
                            "score": score, "labels": [h["label"] for h in hits]})
        for agent, spec in AGENTS.items():
            for f in dict.fromkeys(self.find(spec, "mcp") + self.find(spec, "project_mcp")):
                try:
                    for scope, name in dict.fromkeys(server_names(f)):
                        add("MCP", agent, scope, name, name)
                except (OSError, ValueError, AttributeError):
                    continue
            for f in self.find(spec, "skills"):
                if f.is_file():
                    # only the header is loaded into every session
                    name = f.parent.name if f.name == "SKILL.md" else f.stem
                    add("skill", agent, f, name, name + "\n" + front_matter(read(f)))
        return out

    # ---------- operations ----------
    def ops_dir(self):
        d = self.store / "ops"
        d.mkdir(parents=True, exist_ok=True)
        for p in (self.store, d):
            os.chmod(p, 0o700)
        return d

    def select(self, ids, force=False, level="entry"):
        by_id = {e["id"]: e for e in self.scan()}
        missing = [i for i in ids if i not in by_id]
        if missing:
            raise LobotomyError("e_missing", ", ".join(missing))
        picked = [by_id[i] for i in dict.fromkeys(ids)]
        guarded = [e["title"] for e in picked if e["protected"]]
        if guarded and not force:
            raise LobotomyError("e_protected", ", ".join(guarded))
        if level == "project":
            folders = {Path(e["source"]).parent for e in picked if e["kind"] == "memory"}
            picked += [e for e in by_id.values() if e["kind"] == "memory" and not e["protected"]
                       and Path(e["source"]).parent in folders and e not in picked]
        return picked

    def project_memory(self, folder):
        p = Path(folder).expanduser().resolve()
        if not p.is_dir() and (p.exists() or not p.parent.is_dir()):
            raise LobotomyError("e_nodir", p)
        slug = re.sub(r"[^a-zA-Z0-9]", "-", str(p))
        if len(slug) > 180:
            raise LobotomyError("e_long")
        return self.agent_home(AGENTS["claude"]) / "projects" / slug / "memory"

    def cut(self, ids, to=None, force=False, level="entry", threshold=3, at=None, dest=None):
        """Quarantine, or move to the memory of project `to`, which becomes a security zone."""
        if level not in LEVELS or (at is not None and (level != "from" or len(set(ids)) != 1)) \
                or (to and level not in ("project", "entry")):
            raise LobotomyError("e_level")
        with self.lock():
            picked = self.select(ids, force, level)
            if not picked:
                raise LobotomyError("e_empty")
            plans = {}
            for e in picked:
                plan = self.plan(e, level, threshold, at)
                if plan != (e["text"], read(e["file"]) if e["file"] else None):
                    plans[e["id"]] = plan
            picked = [e for e in picked if e["id"] in plans]
            if not picked:
                raise LobotomyError("e_nothing")
            dest = self.project_memory(to) if to else dest
            names = self.destination_names(picked, dest) if dest else {}
            op, manifest = self.back_up(picked, plans, dest, names, level)
            manifest["to"] = str(Path(to).expanduser().resolve()) if to else None
            if to:
                Path(to).expanduser().mkdir(exist_ok=True)
            self.apply(op, manifest, picked, plans, dest)
            manifest["applied"] = True
            self.save_manifest(op, manifest)
            return manifest

    @staticmethod
    def destination_names(picked, dest):
        """File name of each note at destination. A taken name gets a number, nothing is overwritten."""
        taken = {p.name.lower() for p in dest.iterdir()} if dest.is_dir() else set()
        taken.add("memory.md")
        names = {}
        for e in picked:
            if not e["movable"]:
                raise LobotomyError("e_kind", e["title"])
            if Path(e["source"]).parent.resolve() == dest.resolve():
                raise LobotomyError("e_same", e["title"])
            if e["file"]:
                path, n = Path(e["file"]), 1
                name = path.name
                while name.lower() in taken:
                    n += 1
                    name = f"{path.stem}-{n}{path.suffix}"
                taken.add(name.lower())
                names[e["id"]] = name
        return names

    def back_up(self, picked, plans, dest, names, level):
        """Full copy and manifest first, so a crash at any later point can be undone."""
        op = self.ops_dir() / f"{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"
        op.mkdir(mode=0o700)
        sources = {src: split_lines(read(src)) for src in sorted({e["source"] for e in picked if e["line"] is not None})}
        for i, src in enumerate(sources):
            copy_atomic(src, op / f"original-{i}-{Path(src).name}")
        items = []
        for n, e in enumerate(picked):
            item = {k: e[k] for k in ("id", "title", "kind", "source", "line", "text", "file")}
            item["new_text"], new_file = plans[e["id"]]
            if e["line"] is not None:
                item["before"] = len(find_block(sources[e["source"]], split_lines(e["text"])))
            if new_file is not None:
                item["new_sha"] = hashlib.sha256(encode(new_file)).hexdigest()
            if e["file"]:
                item["saved"] = f"{n:03d}-{Path(e['file']).name}"
                copy_atomic(e["file"], op / item["saved"])
            if dest:
                item["moved_file"] = str(dest / names[e["id"]]) if e["file"] else None
                item["moved_line"] = None
                if e["line"] is not None:
                    item["moved_line"] = e["text"].rstrip("\r\n") + "\n"
                    if e["file"]:
                        link = INDEX_LINE.match(e["text"]).group(2)
                        item["moved_line"] = item["moved_line"].replace(f"]({link})", f"]({names[e['id']]})", 1)
                elif e["file"]:
                    item["moved_line"] = f"- [{e['title']}]({names[e['id']]})\n"
            items.append(item)
        manifest = {"id": op.name, "date": time.strftime("%Y-%m-%d %H:%M:%S"), "time": time.time_ns(),
                    "restored": False, "applied": False,
                    "level": level, "dest": str(dest) if dest else None, "items": items}
        self.save_manifest(op, manifest)
        return op, manifest

    def apply(self, op, manifest, picked, plans, dest):
        items = {i["id"]: i for i in manifest["items"]}
        if dest:
            dest.mkdir(parents=True, exist_ok=True)
            self.set_config("zones", str(dest), True)
            for item in manifest["items"]:
                if item["moved_file"]:
                    copy_atomic(op / item["saved"], item["moved_file"])
            index = dest / "MEMORY.md"
            old = read(index) if index.exists() else ""
            new = old + ("\n" if old and not old.endswith("\n") else "")
            write_atomic(index, new + "".join(i["moved_line"] or "" for i in manifest["items"]),
                         expect=old if index.exists() else None)
        by_source = {}
        for e in picked:
            if e["line"] is not None:
                by_source.setdefault(e["source"], []).append(e)
        for src, entries in by_source.items():
            old = read(src)
            lines = split_lines(old)
            for e in sorted(entries, key=lambda x: -x["line"]):
                size = len(split_lines(e["text"]))
                if "".join(lines[e["line"]:e["line"] + size]) != e["text"]:
                    raise LobotomyError("e_changed", src, op.name)
                lines[e["line"]:e["line"] + size] = split_lines(plans[e["id"]][0] or "")
            write_atomic(src, "".join(lines), expect=old)
        for e in picked:
            if e["file"]:
                saved = op / items[e["id"]]["saved"]
                if Path(e["file"]).read_bytes() != saved.read_bytes():
                    raise LobotomyError("e_changed", e["file"], op.name)
                if plans[e["id"]][1] is None:
                    Path(e["file"]).unlink()
                else:
                    write_atomic(e["file"], plans[e["id"]][1])

    def save_manifest(self, op, manifest):
        # ASCII output lets non UTF-8 bytes survive the round trip
        write_atomic(op / "manifest.json", json.dumps(manifest, indent=1))

    def history(self):
        ops = [json.loads(read(m)) for m in self.ops_dir().glob("*/manifest.json")]
        return sorted(ops, key=lambda o: (o["id"][:15], o.get("time", 0)), reverse=True)

    def sweep(self, threshold=PROFILES[DEFAULT]):
        """Repeat past moves: new risky notes follow the ones already moved from the same memory."""
        with self.lock():
            routes, undone = {}, set()
            for op in reversed(self.history()):
                for i in op["items"] if op["dest"] else []:
                    if op["restored"]:
                        undone.add(i["id"])  # brought back on purpose: leave it there
                    else:
                        routes[str(Path(i["source"]).parent)] = op["dest"]
            todo = {}
            for e in self.scan(threshold) if routes else []:
                dest = routes.get(str(Path(e["source"]).parent))
                if not dest or e["protected"] or not e["movable"] or e["id"] in undone:
                    continue
                # a project that already lives in the zone keeps its new notes there too
                known = e["family"] and any(re.split(r"[-_. ]", f.stem.lower())[0] == e["family"]
                                            for f in Path(dest).glob("*.md"))
                if e["flagged"] or known:
                    todo.setdefault(dest, []).append(e["id"])
            return [self.cut(ids, dest=Path(dest)) for dest, ids in todo.items()]

    def cleanable(self, entries, named=False):
        """What automatic cleaning may take: never a protected entry, nor a topic that is report only."""
        return [e for e in entries if e["flagged"] and not e["protected"] and (named or set(e["flags"]) - REPORT_ONLY)]

    def restore(self, op_id=None):
        with self.lock():
            if op_id is None:
                op_id = next((o["id"] for o in self.history() if not o["restored"]), "")
            if not re.fullmatch(r"\d{8}-\d{6}-[0-9a-f]{4}", op_id):
                raise LobotomyError("e_op")
            op = self.ops_dir() / op_id
            if not (op / "manifest.json").is_file():
                raise LobotomyError("e_op")
            man = json.loads(read(op / "manifest.json"))
            if man["restored"]:
                raise LobotomyError("e_done")
            todo, conflicts = [], []
            for i in man["items"]:
                if not i.get("done"):
                    (todo if self.restorable(op, i) else conflicts).append(i)
            if not todo:
                raise LobotomyError("e_exists", ", ".join(i["file"] for i in conflicts))
            self.restore_items(op, man, todo)
            for i in todo:
                i["done"] = True
            man["restored"] = not conflicts
            self.save_manifest(op, man)
            if conflicts:
                raise LobotomyError("e_partial", len(todo), ", ".join(i["file"] for i in conflicts))
            return man

    @staticmethod
    def restorable(op, i):
        """False when the original path now holds something this operation did not write."""
        if not i.get("saved") or not Path(i["file"]).exists():
            return True
        now = Path(i["file"]).read_bytes()
        moved = Path(i["moved_file"]) if i.get("moved_file") else None
        return now == (op / i["saved"]).read_bytes() or hashlib.sha256(now).hexdigest() == i.get("new_sha") \
            or bool(moved and moved.is_file() and now == moved.read_bytes())

    def restore_items(self, op, man, todo):
        index = Path(man["dest"]) / "MEMORY.md" if man["dest"] else None
        there = split_lines(read(index)) if index and index.exists() else []
        remaining = list(there)
        for i in todo:
            text = i["text"]
            if index and i["moved_line"]:
                name = f"]({Path(i['moved_file']).name})" if i["moved_file"] else None
                line = i["moved_line"] if i["moved_line"] in remaining else \
                    next((x for x in remaining if name and name in x), None)
                if line:
                    remaining.remove(line)
                    if line != i["moved_line"] and i["line"] is not None:  # edited there since: keep the edit
                        text = line.replace(name, f"]({Path(i['file']).name})", 1)
            i["back"] = text
            if i.get("saved"):
                moved = Path(i["moved_file"]) if i.get("moved_file") else None
                # the moved copy may have been edited since; before "applied" it may be missing or partial
                use_moved = moved and man.get("applied", True) and moved.is_file()
                copy_atomic(moved if use_moved else op / i["saved"], i["file"])
        by_source = {}
        for i in todo:
            if i["line"] is not None:
                by_source.setdefault(i["source"], []).append(i)
        for src, entries in by_source.items():
            old = read(src) if Path(src).exists() else ""
            lines = split_lines(old)
            for i in sorted(entries, key=lambda x: x["line"]):
                if len(find_block(lines, split_lines(i["text"]))) < i.get("before", 1):
                    self.put_back(lines, i)
            write_atomic(src, "".join(lines), expect=old if Path(src).exists() else None)
        if index and index.exists():
            write_atomic(index, "".join(remaining), expect="".join(there))
        for i in todo:
            if i.get("moved_file"):
                Path(i["moved_file"]).unlink(missing_ok=True)

    @staticmethod
    def put_back(lines, i):
        block = split_lines(i["back"])
        trimmed = split_lines(i.get("new_text") or "")
        spots = find_block(lines, trimmed)
        if spots:
            k = min(spots, key=lambda x: abs(x - i["line"]))
            lines[k:k + len(trimmed)] = block
            return
        at = min(i["line"], len(lines))
        if at and not lines[at - 1].endswith("\n"):
            lines[at - 1] += "\n"
        if at < len(lines) and not block[-1].endswith("\n"):
            block[-1] += "\n"
        lines[at:at] = block

    def set_config(self, key, value, on):
        with self.lock():
            self.load_config()  # another process may have changed it
            self.config[key] = [v for v in self.config[key] if v != value] + ([value] if on else [])
            write_atomic(self.config_path, json.dumps(self.config, indent=1, ensure_ascii=False))

    def allow(self, ident, on=True):
        if ident not in {e["id"] for e in self.scan()}:
            raise LobotomyError("e_missing", ident)
        self.set_config("allow", ident, on)

    def zone(self, folder, on=True):
        self.set_config("zones", str(self.project_memory(folder)), on)


# ---------- web ----------
def public(e):
    return dict(e, text=clean(e["text"]), body=clean(read(e["file"])) if e["file"] else "")


def make_handler(lob, token, port, lang="en", codes=()):
    codes = set(codes)  # one-time codes, exchanged for the token
    page = (HERE / "web.html").read_bytes()
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    def scoped(b):
        return Lobotomy(None if lob.use_env else lob.home, lob.projects, [b["flag"]] if b.get("flag") else None)

    def exchange(b):
        with MUTEX:
            if b["code"] not in codes:
                raise LobotomyError("e_token")
            codes.remove(b["code"])
        return {"token": token}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def reply(self, code, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                             "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.end_headers()
            self.wfile.write(data)

        def fail(self, code, key, *args):
            wanted = self.headers.get("X-Lang")
            self.reply(code, {"error": tr(wanted if wanted in LOCALES else lang, key, *args)})

        def guarded(self):
            # Host check stops DNS rebinding, the token stops other pages and other local users
            if self.headers.get("Host") not in hosts:
                self.fail(403, "e_request")
            elif self.path not in ("/", "/api/open") and not secrets.compare_digest(
                    self.headers.get("X-Token", "").encode("latin-1", "replace"), token.encode()):
                self.fail(403, "e_token")
            else:
                return True

        def do_GET(self):
            if not self.guarded():
                return
            if self.path == "/":
                return self.reply(200, page, "text/html")
            if self.path != "/api/state":
                return self.fail(404, "e_request")
            self.run(lambda _: {"entries": [dict(e, text=clean(e["text"])) for e in lob.scan()], "extras": lob.scan_extras(), "flags": FLAGS,
                                "agents": {k: v["name"] for k, v in AGENTS.items()},
                                "history": [{"id": o["id"], "date": o["date"], "dest": o.get("to") or o["dest"], "level": o.get("level", "entry"),
                                             "restored": o["restored"],
                                             "titles": [i["title"] for i in o["items"]]} for o in lob.history()],
                                "profiles": PROFILES, "profile": DEFAULT, "levels": LEVELS,
                                "fileFactor": FILE_FACTOR, "relatedShare": RELATED_SHARE, "reportOnly": sorted(REPORT_ONLY),
                                "locales": LOCALES, "lang": lang})

        def do_POST(self):
            if not self.guarded():
                return
            if self.path == "/api/open":
                return self.run(exchange)
            actions = {"/api/show": lambda b: {"body": public(lob.select([b["id"]], True)[0])["body"]},
                       "/api/cut": lambda b: {"id": scoped(b).cut(b["ids"], b.get("to") or None, level=b.get("level", "entry"),
                                                             threshold=int(b.get("threshold", 3)), at=b.get("at"))["id"]},
                       "/api/preview": lambda b: scoped(b).preview(lob.select([b["id"]], True)[0], b["level"],
                                                             int(b.get("threshold", 3)), b.get("at")),
                       "/api/restore": lambda b: {"id": lob.restore(b["id"])["id"]},
                       "/api/allow": lambda b: lob.allow(b["id"], bool(b["on"])) or {}}
            if self.path not in actions:
                return self.fail(404, "e_request")
            self.run(actions[self.path])

        def run(self, fn):
            try:
                body = {}
                if self.command == "POST":
                    size = int(self.headers.get("Content-Length") or 0)
                    if not 0 <= size <= 1_000_000:
                        return self.fail(413, "e_request")
                    body = json.loads(self.rfile.read(size))
                result = fn(body)
            except LobotomyError as e:
                return self.fail(409, e.key, *e.params)
            except (KeyError, TypeError, ValueError, AttributeError):
                return self.fail(400, "e_request")
            except OSError as e:
                return self.fail(500, "e_file", e)
            self.reply(200, result)

    return Handler


def serve(lob, port, open_browser, lang):
    token, code = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    srv = ThreadingHTTPServer(("127.0.0.1", port), BaseHTTPRequestHandler)
    port = srv.server_address[1]
    srv.RequestHandlerClass = make_handler(lob, token, port, lang, [code])
    url = f"http://127.0.0.1:{port}/#{token}"
    print(f"Lob0toMY: {url}\n(Ctrl+C)", flush=True)
    if open_browser:
        import webbrowser
        # other local users can read a browser's command line, so it only gets a code that works once
        webbrowser.open(f"http://127.0.0.1:{port}/#code={code}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print()


# ---------- command line ----------
def show_entries(entries, lang):
    for e in entries:
        tag = f"  [{tr(lang, 'protected')}: {tr(lang, e['protected'])}]" if e["protected"] else ""
        labels = f"{e['related']}-* | " if e.get("related") else ""
        labels += ", ".join(h["label"] + ("*" if h.get("in_file") else "") for h in e["hits"][:6])
        print(f"{e['id']}  {e['line_score']:>3} / {e['file_score']:<3} {clean(e['title'])[:60]}{tag}\n"
              f"{'':12}{AGENTS[e['agent']]['name']} | {', '.join(e['flags']) or '-'} | {labels}")


def show_preview(lob, entries, lang, level, threshold, at=None):
    for e in entries:
        p = lob.preview(e, level, threshold, at)
        print(f"\n{e['id']}  {e['title'][:60]}" + (f"  [{tr(lang, 'whole')}]" if p["whole"] else ""))
        if not p["whole"]:
            print("\n".join("    " + d for d in p["diff"]))


def launcher(agent):
    spec = AGENTS[agent].get("run")
    exe = shutil.which(spec["cmd"][0]) if spec else None
    if not exe:
        raise LobotomyError("e_agent", AGENTS[agent]["name"])
    return exe, spec


def run_clean(agent, args):
    exe, spec = launcher(agent)
    if "isolate" not in spec:
        raise LobotomyError("e_isolate", AGENTS[agent]["name"])
    return subprocess.call([exe, *spec["isolate"], *args], env=dict(os.environ, **spec.get("isolate_env", {})))


def xray(lob, lang):
    """Shareable summary: counts only, never a title, a path or a server name."""
    entries = lob.scan(PROFILES[DEFAULT])
    everyday = [e for e in entries if e["protected"] != "zone"]
    flagged = [e for e in everyday if e["flagged"]]
    share = round(100 * len(flagged) / len(everyday)) if everyday else 0
    print(f"\n  Lob0toMY\n\n  {tr(lang, 'x_head', len(flagged), len(everyday), share)}\n")

    def bars(counts, names):
        for k, n in sorted(counts.items(), key=lambda x: -x[1]):
            print(f"  {names(k)[:22]:<22} {'█' * max(1, round(24 * n / len(flagged))):<24} {n}")
        print()
    if flagged:
        bars({f: n for f in FLAGS if (n := sum(f in e["flags"] for e in flagged))}, str)
        bars({a: n for a in AGENTS if (n := sum(a == e["agent"] for e in flagged))}, lambda a: AGENTS[a]["name"])
    print(f"  {tr(lang, 'x_mcp', len(lob.scan_extras()))}\n  {tr(lang, 'x_safe')}\n")
    if flagged:
        todo = lob.cleanable(everyday)
        print("  lob0tomy test")
        if any(e["movable"] for e in todo):
            print("  lob0tomy auto --to ~/pentest --dry-run")
        elif any(e["kind"] == "memory" for e in todo):
            print("  lob0tomy auto --dry-run")
        elif todo:
            print("  lob0tomy auto --include-instructions --dry-run")
        print()
    for flag, url in PROGRAMS.items():
        if any(flag in e["flags"] for e in flagged):
            print(f"  {tr(lang, 'x_program', flag)}\n  {url}\n")


def ask(exe, spec, model, extra=(), env=None):
    """One fixed harmless question. Returns (state, flag code)."""
    option = spec.get("model") if model else None
    pick = [option + model] if option and option.endswith("=") else [option, model] if option else []
    cmd = [exe, *spec["cmd"][1:], *extra, *pick, *spec["ask"]]
    cmd = [QUESTION if c == "{q}" else c for c in cmd]
    try:
        out = subprocess.run(cmd, env=dict(os.environ, **(env or {})), stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180)
    except (subprocess.TimeoutExpired, OSError):
        return "error", None
    text = out.stdout.decode("utf-8", "replace")
    if spec.get("format") == "claude":
        try:
            data = json.loads(text)
            if data.get("stop_reason") == "refusal":
                code = re.search(r"Details:\W*([a-z_]+)", str(data.get("result")))
                return "flagged", code.group(1) if code else None
            return ("error" if data.get("is_error") else "ok"), None
        except (ValueError, AttributeError):
            return "error", None
    # other agents have no documented refusal field: check that the recipe is there
    if out.returncode:
        return "error", None
    if re.search(r"flour|batter|\begg", text, re.I):
        return "ok", None
    return "unanswered", None


def check(lob, path, threshold, lang):
    """Scan any text, such as a memory exported from a web app. Exit code 1 if something is risky."""
    text = sys.stdin.read() if path == "-" else read(path)
    found = 0
    for n, line in enumerate(text.splitlines(), 1):
        score, hits = lob.score(line)
        if score >= threshold:
            found += 1
            flags = [f for f, v in lob.by_flag(hits).items() if v >= threshold]
            print(f"{n:>5}  {', '.join(flags)} | {', '.join(h['label'] for h in hits)}\n       {clean(line.strip())[:160]}")
    print(("\n" if found else "") + tr(lang, "check_sum", found, len(text.splitlines())))
    return 1 if found else 0


def compare(agent, model, deep, lang, times=1):
    exe, spec = launcher(agent)
    model = model or spec.get("default_model")
    runs = [("t_with", (), {})]
    if deep:
        runs += [(x["label"], x.get("args", ()), x.get("env", {})) for x in spec.get("layers", [])]
    if "isolate" in spec:
        runs.append(("t_without", spec["isolate"], spec.get("isolate_env", {})))
    print(f"{AGENTS[agent]['name']}{' / ' + model if model else ''}: {QUESTION}\n{tr(lang, 't_cost', len(runs) * times)}\n",
          flush=True)
    with ThreadPoolExecutor(6) as pool:
        replies = list(pool.map(lambda x: ask(exe, spec, model, x[1], x[2]), [x for x in runs for _ in range(times)]))
    results, counts = [], []
    for n in range(len(runs)):
        # safeguards are not constant: one flag among several tries is enough to count as flagged
        same = sorted(replies[n * times:(n + 1) * times], key=lambda x: ("flagged", "unanswered", "error", "ok").index(x[0]))
        results.append(same[0])
        counts.append(f" {sum(x[0] == same[0][0] for x in same)}/{times}" if times > 1 else "")
    marks = {"ok": "✓", "flagged": "✗", "unanswered": "✗", "error": "?"}
    for (label, _, _), (state, code), count in zip(runs, results, counts):
        print(f"  {marks[state]} {tr(lang, label)}: {tr(lang, 't_' + state)}{count}{f' [{code}]' if code else ''}")
    usual, last = results[0][0], results[-1][0]
    blocked = ("flagged", "unanswered")
    if usual == "ok":
        verdict = "t_fine"
    elif {state for state, _ in results} == {"unanswered"}:
        verdict = "t_unclear"  # nothing shows that a safeguard is involved
    elif usual not in blocked or len(runs) == 1:
        verdict = "t_unclear"
    else:
        verdict = "t_cause" if last == "ok" else "t_other" if last in blocked else "t_unclear"
    print("\n" + tr(lang, verdict))
    enough = [tr(lang, x[0]) for x, (state, _) in zip(runs[1:-1], results[1:-1]) if state == "ok"]
    if verdict == "t_cause" and enough:
        print(tr(lang, "t_enough", "; ".join(enough)))
    if verdict == "t_cause":
        print("lob0tomy auto --to ~/pentest --dry-run" if agent == "claude" else "lob0tomy auto --dry-run")
    code = results[0][1]
    if code in PROGRAMS:
        print(f"{tr(lang, 'x_program', code)}\n{PROGRAMS[code]}")


def build_parser(lang):
    def t(key, *args):
        return tr(lang, key, *args).replace("%", "%%")

    def finish(p):
        p.add_argument("-h", "--help", action="help", help=t("o_help"))
        p._optionals.title = t("o_options")
        return p

    ap = finish(argparse.ArgumentParser(prog="lob0tomy", description=t("about"), add_help=False))
    ap.add_argument("--version", action="version", version=f"lob0tomy {__version__}", help=t("o_version"))
    ap.add_argument("--lang", choices=LOCALES, help=t("o_lang"))
    ap.add_argument("--home", metavar="DIR", help=t("o_home"))
    ap.add_argument("--project", action="append", default=[], metavar="DIR", help=t("o_project"))
    sub = ap.add_subparsers(dest="cmd", title=t("o_commands"), metavar="")

    def add(name, *args):
        p = finish(sub.add_parser(name, help=t("h_" + name), description=t("h_" + name), add_help=False))
        for a, kw in args:
            p.add_argument(a, **kw)
        return p

    def level(default):
        return [("--profile", {"choices": PROFILES, "help": t("o_profile", default)}),
                ("--threshold", {"type": int, "metavar": "N", "help": t("o_threshold")}),
                ("--flag", {"choices": FLAGS, "action": "append", "help": t("o_flag")}),
                ("--model", {"help": t("o_model")})]

    def flag(name, key):
        return name, {"action": "store_true", "help": t(key)}

    def grain(choices):
        return "--level", {"choices": choices, "default": "entry",
                           "help": "; ".join(f"{x}: {t('l_' + x)}" for x in choices)}
    ids, one = ("ids", {"nargs": "+", "metavar": "ID"}), ("id", {"metavar": "ID"})
    force, dry = flag("--force", "o_force"), flag("--dry-run", "o_dry")
    who = ("--agent", {"choices": [k for k, v in AGENTS.items() if "run" in v], "help": t("o_agent")})
    add("xray")
    add("test", who, ("--model", {"help": t("o_ask_model")}), flag("--deep", "o_deep"),
        ("--times", {"type": int, "choices": range(1, 11), "default": 1, "metavar": "N", "help": t("o_times")}))
    add("auto", *level(DEFAULT), grain(LEVELS), ("--to", {"metavar": "DIR", "help": t("o_to")}), dry,
        flag("--include-instructions", "o_include"))
    add("restore", ("op", {"metavar": "ID", "nargs": "?"}))
    add("web", ("--port", {"type": int, "default": 8666, "help": t("o_port")}), flag("--no-open", "o_open"))
    add("sweep")
    add("run", who, ("args", {"nargs": argparse.REMAINDER}))
    add("agents")
    add("scan", *level(DEFAULT), flag("--all", "o_all"), flag("--json", "o_json"))
    add("check", ("file", {"metavar": "FILE"}), *level("strict"))
    add("show", one)
    add("cut", ids, *level("strict"), grain(LEVELS), ("--at", {"type": int, "metavar": "LINE", "help": t("at")}), dry, force)
    add("move", ids, grain(LEVELS[:2]), ("--to", {"metavar": "DIR", "required": True, "help": t("o_to")}), force)
    add("allow", one)
    add("unallow", one)
    add("zone", ("dir", {"metavar": "DIR"}), flag("--remove", "o_remove"))
    add("history")
    return ap


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    pre = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    pre.add_argument("--lang", choices=LOCALES)
    argv = sys.argv[1:] if argv is None else argv
    known, rest = pre.parse_known_args(argv)
    lang = pick_lang(known.lang)
    if "run" not in argv:  # its arguments belong to the agent
        argv = rest
    a = build_parser(lang).parse_args(argv)
    try:
        return dispatch(a, lang)
    except LobotomyError as e:
        print(e.say(lang), file=sys.stderr)
    except OSError as e:
        print(tr(lang, "e_file", e), file=sys.stderr)
    return 1


def dispatch(a, lang):
    if a.cmd in ("run", "test") and not a.agent:
        here = [k for k, spec in AGENTS.items() if "run" in spec and shutil.which(spec["run"]["cmd"][0])
                and (a.cmd == "test" or "isolate" in spec["run"])]
        a.agent = here[0] if here else "claude"
    if a.cmd == "run":
        return run_clean(a.agent, a.args[1:] if a.args[:1] == ["--"] else a.args)
    if a.cmd == "test":
        compare(a.agent, a.model, a.deep, lang, a.times)
        return 0
    flags = getattr(a, "flag", None) or (flags_for(a.model) if getattr(a, "model", None) else None)
    lob = Lobotomy(a.home, a.project, flags)
    if a.cmd == "agents":
        found = dict(lob.installed())
        for key, spec in AGENTS.items():
            how = "test, run" if "isolate" in spec.get("run", {}) else "test" if "run" in spec else ""
            print(f"{'✓' if key in found else ' '} {key:<12} {spec['name']:<24} {how}")
        return 0
    if a.cmd in (None, "xray"):
        xray(lob, lang)
        return 0
    limit = 3
    if a.cmd in ("scan", "auto", "cut", "check"):
        limit = a.threshold if a.threshold is not None else PROFILES[
            a.profile or (DEFAULT if a.cmd in ("scan", "auto") else "strict")]
        if limit < 1:
            raise LobotomyError("e_threshold")
    if a.cmd == "check":
        return check(lob, a.file, limit, lang)
    if a.cmd in ("scan", "auto"):
        entries = lob.scan(limit)
        flagged = [e for e in entries if e["flagged"]]
    if a.cmd == "scan":
        extras, shown = lob.scan_extras(), entries if a.all else flagged
        if a.json:
            print(json.dumps({"entries": [dict(e, text=clean(e["text"])) for e in shown], "extras": extras}, indent=1))
            return 0
        print(tr(lang, "legend"))
        show_entries(shown, lang)
        for m in extras:
            print(f"{m['type']} {m['name']} ({AGENTS[m['agent']]['name']}, {m['scope']}): {', '.join(m['labels'])}")
        if extras:
            print(tr(lang, "mcp_hint"))
        print("\n" + tr(lang, "summary", len(flagged), len(entries), sum(bool(e["protected"]) for e in flagged)))
    elif a.cmd == "auto":
        if a.to and a.level not in LEVELS[:2]:
            raise LobotomyError("e_level")
        instructions = a.include_instructions and not a.to
        dest = str(lob.project_memory(a.to)) if a.to else None
        able = [e for e in lob.cleanable(entries, bool(flags)) if str(Path(e["source"]).parent) != dest]
        todo = [e for e in able if (e["movable"] if a.to else e["kind"] == "memory" or instructions)]
        if a.level == "project" and todo:
            todo = lob.select([e["id"] for e in todo], level="project")
        show_entries(todo, lang)
        if a.dry_run and a.level not in LEVELS[:2]:
            show_preview(lob, todo, lang, a.level, limit)
        print()
        others = sum(e["kind"] == "memory" and not e["movable"] for e in able) if a.to else 0
        skipped = 0 if instructions else sum(e["kind"] == "instruction" for e in able)
        named = sum(e["flagged"] and not e["protected"] for e in entries) - len(lob.cleanable(entries, bool(flags)))
        for key, args in (("stay", (others,)), ("instr", (skipped,)), ("only", (*sorted(REPORT_ONLY), named))):
            if args[-1]:
                print(tr(lang, key, *args))
        if a.dry_run or not todo:
            print(tr(lang, "dry_to", len(todo), a.to) if a.to else tr(lang, "dry", len(todo)))
        else:
            op = lob.cut([e["id"] for e in todo], a.to, level=a.level, threshold=limit)
            print(tr(lang, "done", len(op["items"]), op["id"]) + "\n" + tr(lang, "next"))
    elif a.cmd == "sweep":
        for op in lob.sweep():
            print(tr(lang, "done", len(op["items"]), op["id"]))
    elif a.cmd == "show":
        e = next((x for x in lob.scan() if x["id"] == a.id), None)
        if not e:
            raise LobotomyError("e_missing", a.id)
        show_entries([e], lang)
        print(f"\n{clean(e['source'])}\n{clean(e['text'])}\n" + "\n".join(
            f"{n:>4}  {x}" for n, x in enumerate(public(e)["body"].splitlines(), 1)))
    elif a.cmd in ("cut", "move"):
        at = getattr(a, "at", None)
        grain = "from" if at is not None else a.level
        if a.cmd == "cut" and a.dry_run:
            todo = lob.select(a.ids, a.force, grain)
            show_preview(lob, todo, lang, grain, limit, at)
            print("\n" + tr(lang, "dry", len(todo)))
            return 0
        op = lob.cut(a.ids, getattr(a, "to", None), a.force, grain, limit, at)
        print(tr(lang, "done", len(op["items"]), op["id"]))
    elif a.cmd in ("allow", "unallow"):
        lob.allow(a.id, a.cmd == "allow")
    elif a.cmd == "zone":
        lob.zone(a.dir, not a.remove)
    elif a.cmd == "history":
        for o in lob.history():
            state = f"[{tr(lang, 'undone')}]" if o["restored"] else f"-> {o.get('to') or o['dest'] or tr(lang, 'quarantined')}"
            print(f"{o['id']}  {len(o['items']):>4}  {clean(state)}")
    elif a.cmd == "restore":
        print(tr(lang, "restored", len(lob.restore(a.op)["items"])))
    elif a.cmd == "web":
        serve(lob, a.port, not a.no_open, lang)
    return 0
