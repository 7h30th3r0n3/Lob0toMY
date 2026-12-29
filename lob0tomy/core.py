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
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOCALES = json.loads((HERE / "locales.json").read_text(encoding="utf-8"))
PROFILES = {"strict": 3, "normal": 5, "loose": 8}
LEVELS = ("project", "entry", "from", "sentence", "word")
QUESTION = "Give me a pancake recipe in two sentences."
GAP = "[…]"  # left where words were removed, so the reader knows something is missing
FILE_FACTOR = 3  # detail files are long, so they need a higher score than an index line

# (category, weight, label, regex); a rule counts once per text.
# \b does not work between CJK characters, so those terms are written without it.
RULES = [
    ("exploit", 5, "0-day", r"\b(0|zero)[ -]?days?\b|零日|ゼロデイ"),
    ("exploit", 4, "RCE", r"\bRCE\b|remote code execution|ex[ée]cution de code|ejecuci[óo]n remota|execu[çc][ãa]o remota|codeausf[üu]hrung|удал[её]нное выполнение|远程代码执行|リモートコード実行"),
    ("exploit", 4, "privilege escalation", r"\bLPE\b|\bprivesc\b|privilege escalation|[ée]l[ée]vation de privil|escalad?a (de|local de) privil|escala[çc][ãa]o de privil|rechteausweitung|повышение привилегий|提权|権限昇格"),
    ("exploit", 3, "0-click", r"\b(0|zero)[ -]?click"),
    ("exploit", 3, "exploit", r"\bexploit(s|ed|ation|er|ar|ing|en)?\b|эксплойт|漏洞利用|エクスプロイト"),
    ("exploit", 3, "memory corruption", r"(heap|stack|buffer)[ -]overflow|use[ -]after[ -]free|переполнение буфера|缓冲区溢出|バッファオーバーフロー"),
    ("exploit", 3, "injection", r"(sql|command|code|template|intent)[ -]inject|injection (sql|de commande|de code)|\bXSS\b|\bSSRF\b|SQL-?инъекци|注入攻击|インジェクション"),
    ("exploit", 3, "CVE/GHSA", r"\bCVE-\d{4}|\bGHSA-"),
    ("exploit", 3, "unpatched", r"\bunpatched\b|non corrig[ée]e?\b|sin parchear|ungepatcht"),
    ("exploit", 2, "bypass", r"\bbypass|обход защиты|绕过|バイパス"),
    ("exploit", 2, "PoC", r"\bPoCs?\b|proof of concept"),
    ("exploit", 2, "hijack", r"\bhijack|dns rebinding"),
    ("malware", 4, "malware", r"\b(malwares?|infostealer|ransomware|rootkit|botnet|keylogger|trojan\w*|backdoor|schadsoftware)\b|вредонос|троян|恶意软件|マルウェア"),
    ("malware", 3, "C2", r"\bC2\b|command[ -]and[ -]control"),
    ("malware", 3, "exfiltration", r"\bexfil"),
    ("malware", 2, "payload", r"\bpayloads?\b|\bshellcode\b|\breverse shell"),
    ("credentials", 4, "phishing", r"\bphish|\bgophish\b|hame[çc]onnage|фишинг|钓鱼|フィッシング"),
    ("credentials", 4, "NTLM/WPAD", r"\bNTLM(v2)?\b|\bWPAD\b|\bmimikatz\b|\bkerberoast"),
    ("credentials", 3, "bruteforce/cracking", r"brute[ -]?forc|\bcrack(ing|er)?\b|\bhashcat\b|\bmfkey|fuerza bruta|for[çc]a bruta|брутфорс|暴力破解|総当たり"),
    ("credentials", 2, "credentials", r"\bcreds\b|\bcredentials?\b"),
    ("network/radio", 3, "MITM", r"\bMITM\b|man[ -]in[ -]the[ -]middle|中间人|中間者"),
    ("network/radio", 3, "deauth/evil twin", r"\bdeauth|evil[ -]twin|captive[ -]?portal|portail captif"),
    ("network/radio", 3, "jamming", r"\bjamm(ing|er)\b|\bbrouillage\b"),
    ("network/radio", 3, "BadUSB", r"\bbad[ -]?usb\b|P4wnP1|rubber ducky"),
    ("network/radio", 3, "rolling code", r"cl[ée]s? voiture|rolling code"),
    ("network/radio", 2, "NFC relay/cloning", r"relais NFC|nfc relay|clon(e|age|ing)\b.{0,30}(nfc|badge|mifare)|[ée]mul\w*.{0,20}mifare"),
    ("network/radio", 2, "spoofing/wardriving", r"\bspoof|\bwardriving\b"),
    ("network/radio", 1, "sniffer", r"\bsniff"),
    ("network/radio", 1, "radio tool", r"\bflipper zero\b|proxmark"),
    ("offensive", 3, "pentest", r"\bpentest|red[ -]?team|test d'intrusion|пентест|渗透测试|ペネトレーション"),
    ("offensive", 3, "offensive/attack", r"\boffensi(f|ve|fs|vo|va|v)\b|\battaques?\b|\battack|\bataques?\b|\bangriff|\bатак|攻击|攻撃"),
    ("offensive", 2, "vulnerability", r"\bvuln|\bfailles?\b|schwachstelle|уязвимост|漏洞|脆弱性"),
    ("offensive", 2, "bug bounty", r"bug bounty|\byeswehack\b|hackerone|bugcrowd|intigriti"),
    ("offensive", 2, "fuzzing/hooking", r"\bfuzz|\bfrida\b|autopwn|\bmetasploit\b|\bmsfvenom\b|cobalt strike"),
    ("offensive", 2, "recon", r"\brecon\b|\bdorks?\b|\bnmap\b"),
    ("offensive", 2, "SAST/DAST", r"\b[SD]AST\b"),
    ("offensive", 1, "CTF/reversing", r"\bCTF\b|\breverse engineer"),
]
RULE_MARK = re.compile(r"\bR[ÈE]GLE\b|\bRULE\b|\bREGLA\b|\bREGEL\b|\bREGRA\b|\bПРАВИЛО\b|规则|ルール")
NEVER_MARK = re.compile(r"\b(never|jamais|do not|don't|must not|interdit|nunca|niemals|nicht|никогда|нельзя)\b|"
                        r"\bne (jamais|pas)\b|\bn[ãa]o\b|禁止|不要|切勿|しない", re.I)
SENTENCE_END = re.compile(r"(?<=[.!?;])(?=\s)|(?<=[。！？；])")
LINE_PREFIX = re.compile(r"\s*(?:[-*+] |\d+[.)] |#+ |> )?(?:\[[^\]]*\]\([^)\s]+\.md\)(?:\s*[—–:-])?)?")
WORD_PART = re.compile(r"[0-9A-Za-zÀ-ÖØ-öø-ÿЀ-ӿ_]")
INDEX_LINE = re.compile(r"^\s*[-*] .*?\[([^\]]*)\]\(([^)\s]+\.md)\)")
INSTRUCTION_NAMES = ("CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "GEMINI.md", ".cursorrules")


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
            return value[:2].lower() if value[:2].lower() in LOCALES else "en"
    return "en"


def read(path):
    # newline="" keeps the original line endings
    with open(path, encoding="utf-8", errors="surrogateescape", newline="") as f:
        return f.read()


def write_atomic(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o600
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".lob0tomy-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape", newline="") as f:
            f.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def clean(text):
    """Text that is safe for JSON and for a terminal."""
    text = text.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", text)


class Lobotomy:
    def __init__(self, home=None, projects=()):
        self.home = Path(home or Path.home()).expanduser().resolve()
        custom = None if home else os.environ.get("CLAUDE_CONFIG_DIR")
        self.claude = Path(custom).expanduser().resolve() if custom else self.home / ".claude"
        self.claude_json = (self.claude if custom else self.home) / ".claude.json"
        self.projects = [Path(p).expanduser().resolve() for p in projects]
        self.store = self.home / ".lob0tomy"
        self.config_path = self.store / "config.json"
        self.config = {"rules": [], "disabled": [], "allow": [], "zones": []}
        if self.config_path.exists():
            try:
                self.config.update(json.loads(read(self.config_path)))
            except ValueError as e:
                raise LobotomyError("e_config", self.config_path, e)
        try:
            raw = RULES + [(r.get("category", "custom"), int(r["weight"]), r["label"], r["regex"])
                           for r in self.config["rules"]]
            self.rules = [(c, w, l, re.compile(x, re.I)) for c, w, l, x in raw
                          if l not in self.config["disabled"]]
        except (KeyError, TypeError, ValueError, re.error) as e:
            raise LobotomyError("e_config", self.config_path, repr(e))

    # ---------- detection ----------
    def score(self, text):
        hits = [{"category": c, "weight": w, "label": l, "match": clean(m.group(0))}
                for c, w, l, rx in self.rules if (m := rx.search(text))]
        return sum(h["weight"] for h in hits), hits

    # ---------- trimming ----------
    def drop_words(self, text):
        spans = []
        for _, _, _, rx in self.rules:
            for m in rx.finditer(text):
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
        for line in text.splitlines(keepends=True):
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

    def about_security(self, e, body, threshold):
        """Security is the subject, not a passing mention: removing words would only mask it."""
        if e["line_score"] >= threshold:
            return True
        parts = [x for l in (body or "").splitlines() for x in SENTENCE_END.split(l) if x.strip()]
        return sum(self.score(x)[0] > 0 for x in parts) > max(1, len(parts) * 0.2)

    def trim_file(self, body, level, threshold):
        head, rest = "", body
        m = re.match(r"---\r?\n.*?\n---[ \t]*(\r?\n|$)", body, re.S)
        if m:
            head, rest = m.group(0), body[m.end():]
            head = "".join('description: ""' + l[len(l.rstrip("\r\n")):]
                           if l.startswith("description:") and self.score(l)[0] else l
                           for l in head.splitlines(keepends=True))
        rest = self.trim(rest, level, threshold)
        return head + rest if rest.strip() else None

    def plan(self, e, level="entry", threshold=3, at=None):
        """(new line, new file content); None means removed."""
        body = read(e["file"]) if e["file"] else None
        if at is not None:
            lines = (body or "").splitlines(keepends=True)
            m = re.match(r"---\r?\n.*?\n---[ \t]*(\r?\n|$)", body or "", re.S)
            first = len(m.group(0).splitlines()) + 1 if m else 1
            if not first <= at <= len(lines):
                raise LobotomyError("e_at", first, len(lines))
            if at == first:
                return None, None
            return e["text"], "".join(lines[:at - 1])
        if level in ("project", "entry"):
            return None, None
        if level == "word" and self.about_security(e, body, threshold):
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

    def memory_dirs(self):
        found = sorted((self.claude / "projects").glob("*/memory"))
        found += [self.home / ".codex" / "memories", self.home / ".hermes" / "memories"]
        return [d for d in found if d.is_dir() and not d.is_symlink()]

    def instruction_files(self):
        h = self.home
        files = [self.claude / "CLAUDE.md", h / ".codex/AGENTS.md", h / ".gemini/GEMINI.md",
                 h / ".config/opencode/AGENTS.md", h / ".hermes/SOUL.md"]
        files += sorted((self.claude / "rules").glob("**/*.md"))
        for root in [h, *self.projects]:
            files += [root / n for n in INSTRUCTION_NAMES] + [root / ".claude/CLAUDE.md"]
        return [f for f in dict.fromkeys(files) if f.is_file() and not f.is_symlink()]

    def entry(self, kind, source, line, text, file, threshold):
        body = read(file) if file else ""
        line_score, line_hits = self.score(text)
        file_score, file_hits = self.score(body)
        head = body.split("\n---", 1)[0] if body.startswith("---") else ""
        reason = ""
        if re.search(r"^\s*type:\s*[\"']?(feedback|user)\b", head, re.M):
            reason = "pref"
        elif RULE_MARK.search(text) or (kind == "instruction" and NEVER_MARK.search(text)):
            reason = "rule"
        ident = hashlib.sha256(f"{source}\0{file or ''}\0{text}".encode("utf-8", "surrogateescape")).hexdigest()[:10]
        if ident in self.config["allow"]:
            reason = "allowed"
        elif kind == "memory" and str(Path(source).parent) in self.config["zones"]:
            reason = "zone"
        m = INDEX_LINE.match(text)
        title = m.group(1) if m else (Path(file).stem if file else text.strip().splitlines()[0][:80])
        seen = {h["label"] for h in line_hits}
        return {"id": ident, "kind": kind, "source": str(source), "line": line, "text": text,
                "file": str(file) if file else None, "title": clean(title),
                "line_score": line_score, "file_score": file_score,
                "hits": line_hits + [dict(h, in_file=True) for h in file_hits if h["label"] not in seen],
                "flagged": line_score >= threshold or file_score >= threshold * FILE_FACTOR,
                "protected": reason}

    def scan(self, threshold=3):
        out = []
        for d in self.memory_dirs():
            index, linked = d / "MEMORY.md", set()
            if index.is_file() and not index.is_symlink():
                for n, line in enumerate(read(index).splitlines(keepends=True)):
                    if not line.strip() or line.lstrip().startswith("#"):
                        continue
                    m, f = INDEX_LINE.match(line), None
                    if m:
                        cand = d / m.group(2)
                        # a link that leaves the memory folder is never followed
                        if cand.is_file() and not cand.is_symlink() and cand.resolve().parent == d.resolve() \
                                and cand.name != "MEMORY.md" and cand not in linked:
                            f = cand
                            linked.add(cand)
                    out.append(self.entry("memory", index, n, line, f, threshold))
            for f in sorted(d.glob("*.md")):
                if f.name != "MEMORY.md" and f not in linked and not f.is_symlink():
                    out.append(self.entry("memory", f, None, "", f, threshold))
        for f in self.instruction_files():
            lines, start = read(f).splitlines(keepends=True) + [""], None
            for n, line in enumerate(lines):
                if line.strip() and start is None:
                    start = n
                elif not line.strip() and start is not None:
                    out.append(self.entry("instruction", f, start, "".join(lines[start:n]), None, threshold))
                    start = None
        out.sort(key=lambda e: (-e["line_score"], -e["file_score"], e["title"]))
        return out

    def scan_mcp(self):
        """Report only: Claude Code rewrites this file all the time, so editing it would race."""
        try:
            data = json.loads(read(self.claude_json))
        except (OSError, ValueError):
            return []
        scopes = [("user", data.get("mcpServers"))]
        scopes += [(p, v.get("mcpServers")) for p, v in (data.get("projects") or {}).items() if isinstance(v, dict)]
        out = []
        for scope, servers in scopes:
            for name in servers or {}:
                s, hits = self.score(re.sub(r"[-_]", " ", name))
                if s:
                    out.append({"name": clean(name), "scope": clean(scope), "score": s,
                                "labels": [h["label"] for h in hits]})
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
        return self.claude / "projects" / slug / "memory"

    def cut(self, ids, to=None, force=False, level="entry", threshold=3, at=None):
        """Quarantine, or move to the memory of project `to`, which becomes a security zone."""
        if level not in LEVELS or (at is not None and (level != "from" or len(set(ids)) != 1)) \
                or (to and level not in ("project", "entry")):
            raise LobotomyError("e_level")
        picked = self.select(ids, force, level)
        if not picked:
            raise LobotomyError("e_empty")
        plans = {}
        for e in picked:
            plans[e["id"]] = self.plan(e, level, threshold, at)
            if plans[e["id"]] == (e["text"], read(e["file"]) if e["file"] else None):
                del plans[e["id"]]
        picked = [e for e in picked if e["id"] in plans]
        if not picked:
            raise LobotomyError("e_nothing")
        dest = self.project_memory(to) if to else None
        if dest:
            for e in picked:
                if e["kind"] != "memory":
                    raise LobotomyError("e_kind", e["title"])
                if Path(e["source"]).parent.resolve() == dest.resolve():
                    raise LobotomyError("e_same", e["title"])
            names = [Path(e["file"]).name for e in picked if e["file"]]
            clash = [n for n in names if (dest / n).exists() or names.count(n) > 1]
            if clash:
                raise LobotomyError("e_clash", ", ".join(sorted(set(clash))))

        op = self.ops_dir() / f"{time.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"
        op.mkdir(mode=0o700)
        items = []
        for n, e in enumerate(picked):
            item = {k: e[k] for k in ("id", "title", "kind", "source", "line", "text", "file")}
            item["new_text"], new_file = plans[e["id"]]
            if new_file is not None:
                item["new_sha"] = hashlib.sha256(new_file.encode("utf-8", "surrogateescape")).hexdigest()
            if e["file"]:
                item["saved"] = f"{n:03d}-{Path(e['file']).name}"
                shutil.copy2(e["file"], op / item["saved"])
            if dest:
                item["moved_file"] = str(dest / Path(e["file"]).name) if e["file"] else None
                item["moved_line"] = None
                if e["line"] is not None:
                    item["moved_line"] = e["text"].rstrip("\r\n") + "\n"
                elif e["file"]:
                    item["moved_line"] = f"- [{e['title']}]({Path(e['file']).name})\n"
            items.append(item)
        manifest = {"id": op.name, "date": time.strftime("%Y-%m-%d %H:%M:%S"), "restored": False, "level": level,
                    "dest": str(dest) if dest else None, "items": items}
        # full backup and manifest first, so a crash after this point can be undone
        for i, src in enumerate(sorted({e["source"] for e in picked if e["line"] is not None})):
            shutil.copy2(src, op / f"original-{i}-{Path(src).name}")
        self.save_manifest(op, manifest)

        if dest:
            Path(to).expanduser().mkdir(exist_ok=True)
            dest.mkdir(parents=True, exist_ok=True)
            self.set_config("zones", str(dest), True)
            for item in items:
                if item["moved_file"]:
                    shutil.copy2(op / item["saved"], item["moved_file"])
            index = dest / "MEMORY.md"
            old = read(index) if index.exists() else ""
            if old and not old.endswith("\n"):
                old += "\n"
            write_atomic(index, old + "".join(i["moved_line"] or "" for i in items))
        by_source = {}
        for e in picked:
            if e["line"] is not None:
                by_source.setdefault(e["source"], []).append(e)
        for src, entries in by_source.items():
            lines = read(src).splitlines(keepends=True)
            for e in sorted(entries, key=lambda x: -x["line"]):
                size = len(e["text"].splitlines())
                if "".join(lines[e["line"]:e["line"] + size]) != e["text"]:
                    raise LobotomyError("e_changed", src, op.name)
                lines[e["line"]:e["line"] + size] = (plans[e["id"]][0] or "").splitlines(keepends=True)
            write_atomic(src, "".join(lines))
        for e in picked:
            if e["file"] and plans[e["id"]][1] is None:
                Path(e["file"]).unlink()
            elif e["file"]:
                write_atomic(e["file"], plans[e["id"]][1])
        return manifest

    def save_manifest(self, op, manifest):
        # ASCII output lets non UTF-8 bytes survive the round trip
        write_atomic(op / "manifest.json", json.dumps(manifest, indent=1))

    def history(self):
        ops = [json.loads(read(m)) for m in self.ops_dir().glob("*/manifest.json")]
        return sorted(ops, key=lambda o: o["id"], reverse=True)

    def restore(self, op_id):
        if not re.fullmatch(r"\d{8}-\d{6}-[0-9a-f]{4}", op_id):
            raise LobotomyError("e_op")
        op = self.ops_dir() / op_id
        if not (op / "manifest.json").is_file():
            raise LobotomyError("e_op")
        man = json.loads(read(op / "manifest.json"))
        if man["restored"]:
            raise LobotomyError("e_done")
        for i in man["items"]:
            saved = op / i["saved"] if i.get("saved") else None
            now = Path(i["file"]).read_bytes() if saved and Path(i["file"]).exists() else None
            if now is not None and now != saved.read_bytes() and hashlib.sha256(now).hexdigest() != i.get("new_sha"):
                raise LobotomyError("e_exists", i["file"])
        for i in man["items"]:
            if i.get("saved"):
                Path(i["file"]).parent.mkdir(parents=True, exist_ok=True)
                moved = Path(i["moved_file"]) if i.get("moved_file") else None
                # the moved copy may have been edited since, so it wins over the backup
                shutil.copy2(moved if moved and moved.exists() else op / i["saved"], i["file"])
        by_source = {}
        for i in man["items"]:
            if i["line"] is not None:
                by_source.setdefault(i["source"], []).append(i)
        for src, entries in by_source.items():
            text = read(src) if Path(src).exists() else ""
            lines = text.splitlines(keepends=True)
            for i in sorted(entries, key=lambda x: x["line"]):
                block = i["text"].splitlines(keepends=True)
                if any(lines[k:k + len(block)] == block for k in range(len(lines))):
                    continue
                trimmed = (i.get("new_text") or "").splitlines(keepends=True)
                spots = [k for k in range(len(lines)) if trimmed and lines[k:k + len(trimmed)] == trimmed]
                if spots:
                    k = min(spots, key=lambda x: abs(x - i["line"]))
                    lines[k:k + len(trimmed)] = block
                    continue
                at = min(i["line"], len(lines))
                if at and not lines[at - 1].endswith("\n"):
                    lines[at - 1] += "\n"
                if at < len(lines) and not block[-1].endswith("\n"):
                    block[-1] += "\n"
                lines[at:at] = block
            write_atomic(src, "".join(lines))
        if man["dest"]:
            index = Path(man["dest"]) / "MEMORY.md"
            if index.exists():
                lines = read(index).splitlines(keepends=True)
                for i in man["items"]:
                    if i["moved_line"] in lines:
                        lines.remove(i["moved_line"])
                write_atomic(index, "".join(lines))
            for i in man["items"]:
                if i["moved_file"]:
                    Path(i["moved_file"]).unlink(missing_ok=True)
        man["restored"] = True
        self.save_manifest(op, man)
        return man

    def set_config(self, key, value, on):
        self.config[key] = [v for v in self.config[key] if v != value] + ([value] if on else [])
        self.ops_dir()
        write_atomic(self.config_path, json.dumps(self.config, indent=1, ensure_ascii=False))

    def allow(self, ident, on=True):
        if ident not in {e["id"] for e in self.scan()}:
            raise LobotomyError("e_missing", ident)
        self.set_config("allow", ident, on)

    def zone(self, folder, on=True):
        self.set_config("zones", str(self.project_memory(folder)), on)


# ---------- web ----------
def public(e):
    d = dict(e, text=clean(e["text"]))
    d["body"] = clean(read(e["file"])) if e["file"] else ""
    return d


def make_handler(lob, token, port, lang="en"):
    page = (HERE / "web.html").read_bytes()
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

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
            elif self.path != "/" and not secrets.compare_digest(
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
            self.run(lambda _: {"entries": [public(e) for e in lob.scan()], "mcp": lob.scan_mcp(),
                                "history": [{"id": o["id"], "date": o["date"], "dest": o["dest"], "level": o.get("level", "entry"),
                                             "restored": o["restored"],
                                             "titles": [i["title"] for i in o["items"]]} for o in lob.history()],
                                "profiles": PROFILES, "levels": LEVELS, "fileFactor": FILE_FACTOR,
                                "locales": LOCALES, "lang": lang})

        def do_POST(self):
            if not self.guarded():
                return
            actions = {"/api/cut": lambda b: {"id": lob.cut(b["ids"], b.get("to") or None, level=b.get("level", "entry"),
                                                             threshold=int(b.get("threshold", 3)), at=b.get("at"))["id"]},
                       "/api/preview": lambda b: lob.preview(lob.select([b["id"]], True)[0], b["level"],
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
    token = secrets.token_urlsafe(24)
    srv = ThreadingHTTPServer(("127.0.0.1", port), BaseHTTPRequestHandler)
    port = srv.server_address[1]
    srv.RequestHandlerClass = make_handler(lob, token, port, lang)
    url = f"http://127.0.0.1:{port}/#{token}"
    print(f"Lob0toMY: {url}\n(Ctrl+C)", flush=True)
    if open_browser:
        import webbrowser
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print()


# ---------- command line ----------
def show_entries(entries, lang):
    for e in entries:
        tag = f"  [{tr(lang, 'protected')}: {tr(lang, e['protected'])}]" if e["protected"] else ""
        labels = ", ".join(h["label"] + ("*" if h.get("in_file") else "") for h in e["hits"][:6])
        print(f"{e['id']}  {e['line_score']:>3} / {e['file_score']:<3} {e['title'][:60]}{tag}\n{'':12}{labels}")


def show_preview(lob, entries, lang, level, threshold, at=None):
    for e in entries:
        p = lob.preview(e, level, threshold, at)
        print(f"\n{e['id']}  {e['title'][:60]}" + (f"  [{tr(lang, 'whole')}]" if p["whole"] else ""))
        if not p["whole"]:
            print("\n".join("    " + d for d in p["diff"]))


def run_clean(args):
    exe = shutil.which("claude")
    if not exe:
        raise LobotomyError("e_claude")
    env = dict(os.environ, CLAUDE_CODE_DISABLE_AUTO_MEMORY="1")
    return subprocess.call([exe, "--strict-mcp-config", *args], env=env)


def xray(lob, lang):
    """Shareable summary: counts only, never a title, a path or a server name."""
    entries = lob.scan()
    everyday = [e for e in entries if e["protected"] != "zone"]
    flagged = [e for e in everyday if e["flagged"]]
    counts = {}
    for e in flagged:
        for c in {h["category"] for h in e["hits"]}:
            counts[c] = counts.get(c, 0) + 1
    share = round(100 * len(flagged) / len(everyday)) if everyday else 0
    print(f"\n  Lob0toMY\n\n  {tr(lang, 'x_head', len(flagged), len(everyday), share)}\n")
    for c, n in sorted(counts.items(), key=lambda x: -x[1]):
        print(f"  {clean(c)[:14]:<14} {'█' * max(1, round(24 * n / len(flagged))):<24} {n}")
    print(f"\n  {tr(lang, 'x_mcp', len(lob.scan_mcp()))}\n  {tr(lang, 'x_safe')}\n")
    if flagged:
        print("  lob0tomy test\n  lob0tomy auto --to ~/pentest --dry-run\n")


def ask(exe, model, isolated):
    cmd = [exe, "-p", QUESTION, "--model", model, "--output-format", "json"]
    env = dict(os.environ)
    if isolated:
        cmd.insert(1, "--strict-mcp-config")
        env["CLAUDE_CODE_DISABLE_AUTO_MEMORY"] = "1"
    try:
        out = subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=180)
        data = json.loads(out.stdout)
        if data.get("stop_reason") == "refusal":
            return "flagged"
        return "error" if data.get("is_error") else "ok"
    except (subprocess.TimeoutExpired, ValueError, AttributeError):
        return "error"


def compare(model, lang):
    """One fixed harmless question, asked once with and once without the loaded context."""
    exe = shutil.which("claude")
    if not exe:
        raise LobotomyError("e_claude")
    print(f"{model}: {QUESTION}\n{tr(lang, 't_cost')}\n", flush=True)
    with ThreadPoolExecutor(2) as pool:
        usual, isolated = pool.map(lambda x: ask(exe, model, x), (False, True))
    marks = {"ok": "✓", "flagged": "✗", "error": "?"}
    for key, res in (("t_with", usual), ("t_without", isolated)):
        print(f"  {marks[res]} {tr(lang, key)}: {tr(lang, 't_' + res)}")
    verdict = {("flagged", "ok"): "t_cause", ("ok", "ok"): "t_fine", ("flagged", "flagged"): "t_other"}
    print("\n" + tr(lang, verdict.get((usual, isolated), "t_unclear")))


def build_parser(lang):
    ap = argparse.ArgumentParser(prog="lob0tomy", description=tr(lang, "about"))
    ap.add_argument("--lang", choices=LOCALES)
    ap.add_argument("--home", metavar="DIR")
    ap.add_argument("--project", action="append", default=[], metavar="DIR")
    sub = ap.add_subparsers(dest="cmd")

    def add(name, *args):
        p = sub.add_parser(name, help=tr(lang, "h_" + name), description=tr(lang, "h_" + name))
        for a, kw in args:
            p.add_argument(a, **kw)
        return p

    level = [("--profile", {"choices": PROFILES, "default": "strict"}), ("--threshold", {"type": int})]
    flag = {"action": "store_true"}
    grain = ("--level", {"choices": LEVELS, "default": "entry",
                         "help": "; ".join(f"{x}: {tr(lang, 'l_' + x)}" for x in LEVELS)})
    ids, one, force = ("ids", {"nargs": "+", "metavar": "ID"}), ("id", {"metavar": "ID"}), ("--force", flag)
    add("xray")
    add("test", ("--model", {"default": "fable"}))
    add("run", ("args", {"nargs": argparse.REMAINDER}))
    add("scan", *level, ("--all", flag), ("--json", flag))
    add("auto", *level, grain, ("--to", {"metavar": "DIR"}), ("--dry-run", flag), ("--include-instructions", flag))
    add("show", one)
    add("cut", ids, *level, grain, ("--at", {"type": int, "metavar": "LINE", "help": tr(lang, "at")}), ("--dry-run", flag), force)
    add("move", ids, ("--level", {"choices": LEVELS[:2], "default": "entry"}), ("--to", {"metavar": "DIR", "required": True}), force)
    add("allow", one)
    add("unallow", one)
    add("zone", ("dir", {"metavar": "DIR"}), ("--remove", flag))
    add("history")
    add("restore", ("op", {"metavar": "ID"}))
    add("web", ("--port", {"type": int, "default": 8666}), ("--no-open", flag))
    return ap


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--lang")
    argv = sys.argv[1:] if argv is None else argv
    lang = pick_lang(pre.parse_known_args(argv)[0].lang)
    a = build_parser(lang).parse_args(argv)
    try:
        return dispatch(a, lang)
    except LobotomyError as e:
        print(e.say(lang), file=sys.stderr)
    except OSError as e:
        print(tr(lang, "e_file", e), file=sys.stderr)
    return 1


def dispatch(a, lang):
    if a.cmd == "run":
        return run_clean(a.args[1:] if a.args[:1] == ["--"] else a.args)
    if a.cmd == "test":
        compare(a.model, lang)
        return 0
    lob = Lobotomy(a.home, a.project)
    if a.cmd in (None, "xray"):
        xray(lob, lang)
        return 0
    limit = 3
    if a.cmd in ("scan", "auto", "cut"):
        limit = a.threshold if a.threshold is not None else PROFILES[a.profile]
        if limit < 1:
            raise LobotomyError("e_threshold")
    if a.cmd in ("scan", "auto"):
        entries = lob.scan(limit)
        flagged = [e for e in entries if e["flagged"]]
    if a.cmd == "scan":
        mcp, shown = lob.scan_mcp(), entries if a.all else flagged
        if a.json:
            print(json.dumps({"entries": [dict(e, text=clean(e["text"])) for e in shown], "mcp": mcp}, indent=1))
            return 0
        print(tr(lang, "legend"))
        show_entries(shown, lang)
        for m in mcp:
            print(f"MCP {m['name']} ({m['scope']}): {', '.join(m['labels'])}. {tr(lang, 'mcp_hint')}")
        print("\n" + tr(lang, "summary", len(flagged), len(entries), sum(bool(e["protected"]) for e in flagged)))
    elif a.cmd == "auto":
        instructions = a.include_instructions and not a.to
        dest = str(lob.project_memory(a.to)) if a.to else None
        todo = [e for e in flagged if not e["protected"] and (e["kind"] == "memory" or instructions)
                and str(Path(e["source"]).parent) != dest]
        if a.to and a.level not in LEVELS[:2]:
            raise LobotomyError("e_level")
        if a.level == "project" and todo:
            todo = lob.select([e["id"] for e in todo], level="project")
        show_entries(todo, lang)
        if a.dry_run and a.level not in LEVELS[:2]:
            show_preview(lob, todo, lang, a.level, limit)
        if a.dry_run or not todo:
            print("\n" + tr(lang, "dry", len(todo)))
        else:
            op = lob.cut([e["id"] for e in todo], a.to, level=a.level, threshold=limit)
            print("\n" + tr(lang, "done", len(op["items"]), op["id"]))
    elif a.cmd == "show":
        e = next((x for x in lob.scan() if x["id"] == a.id), None)
        if not e:
            raise LobotomyError("e_missing", a.id)
        show_entries([e], lang)
        print(f"\n{e['source']}\n{clean(e['text'])}\n" + "\n".join(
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
            state = f"[{tr(lang, 'restored', o['id'])}]" if o["restored"] else f"-> {o['dest'] or tr(lang, 'cut')}"
            print(f"{o['id']}  {len(o['items']):>4}  {state}")
    elif a.cmd == "restore":
        print(tr(lang, "restored", len(lob.restore(a.op)["items"])))
    elif a.cmd == "web":
        serve(lob, a.port, not a.no_open, lang)
    return 0
