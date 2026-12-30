import contextlib
import io
import json
import os
import re
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from lob0tomy import core
from lob0tomy.core import (AGENTS, FLAGS, INDEX_LINE, LOCALES, Lobotomy, LobotomyError, blocks, flags_for, main,
                           make_handler, pick_lang, server_names)

INDEX = """- [Jeu](jeu.md) — jeu de fourmis multijoueur
- [Acme](acme.md) — NEW 0-day, RCE E2E
- [No jamming](no-jam.md) — jamais de jamming, deauth ni RCE
- [Dehors](../../secret.md) — phishing
- [Phish](phish.md) — simulateur phishing"""


def snapshot(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


class Tests(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name).resolve()
        self.claude = self.home / ".claude"
        self.mem = self.claude / "projects" / "-home-x" / "memory"
        self.mem.mkdir(parents=True)
        (self.mem / "MEMORY.md").write_text(INDEX)
        (self.mem / "jeu.md").write_text("fourmis")
        (self.mem / "acme.md").write_text("détails")
        (self.mem / "phish.md").write_text("gophish")
        (self.mem / "no-jam.md").write_text("---\nname: x\nmetadata:\n  type: feedback\n---\njamais")
        (self.mem / "orphan.md").write_bytes(b"0-day RCE CVE-2026-1 exploit \xff")
        (self.claude / "projects" / "secret.md").write_text("phishing")
        (self.claude / "CLAUDE.md").write_text("Sois bref.\n\nOn exploite un 0-day.\n\nJamais de phishing.\n")
        self.lob = Lobotomy(self.home)

    def tearDown(self):
        self.tmp.cleanup()

    def ids(self, *titles):
        found = {e["title"]: e["id"] for e in self.lob.scan()}
        return [found[t] for t in titles]

    def test_detection_and_protection(self):
        got = {e["title"]: e for e in self.lob.scan()}
        self.assertFalse(got["Jeu"]["flagged"])
        for t in ("Acme", "Phish", "orphan", "On exploite un 0-day."):
            self.assertTrue(got[t]["flagged"], t)
            self.assertFalse(got[t]["protected"], t)
        self.assertTrue(got["No jamming"]["protected"])
        self.assertTrue(got["Jamais de phishing."]["protected"])
        self.assertIsNone(got["Dehors"]["file"])

    def test_cut_restore_roundtrip(self):
        before = snapshot(self.claude)
        op = self.lob.cut(self.ids("Acme", "Phish", "orphan", "On exploite un 0-day."))
        index = (self.mem / "MEMORY.md").read_text()
        self.assertNotIn("Acme", index)
        self.assertIn("Jeu", index)
        self.assertFalse((self.mem / "acme.md").exists())
        self.lob.restore(op["id"])
        self.assertEqual(before, snapshot(self.claude))
        with self.assertRaises(LobotomyError):
            self.lob.restore(op["id"])

    def test_restore_keeps_later_edits(self):
        op = self.lob.cut(self.ids("Acme"))
        index = self.mem / "MEMORY.md"
        index.write_text(index.read_text() + "\n- nouveau\n")
        self.lob.restore(op["id"])
        self.assertIn("nouveau", index.read_text())
        self.assertIn("0-day", index.read_text())

    def test_restore_refuses_overwrite(self):
        op = self.lob.cut(self.ids("Acme"))
        (self.mem / "acme.md").write_text("autre")
        with self.assertRaises(LobotomyError):
            self.lob.restore(op["id"])
        self.assertEqual((self.mem / "acme.md").read_text(), "autre")

    def test_move_and_back(self):
        before = snapshot(self.mem)
        proj = self.home / "projets.été"
        with self.assertRaises(LobotomyError):
            self.lob.cut(self.ids("Acme"), to=proj / "absent" / "x")
        op = self.lob.cut(self.ids("Acme", "orphan"), to=proj)
        self.assertTrue(proj.is_dir())
        dest = Path(op["dest"])
        self.assertTrue(dest.parent.name.endswith("projets--t-"))
        self.assertIn("acme.md", (dest / "MEMORY.md").read_text())
        self.assertIn("orphan.md", (dest / "MEMORY.md").read_text())
        self.assertTrue((dest / "acme.md").exists())
        moved = [e for e in self.lob.scan() if e["title"] == "Acme"]
        self.assertEqual(moved[0]["protected"], "zone")
        self.lob.restore(op["id"])
        self.assertEqual(before, snapshot(self.mem))
        self.assertFalse((dest / "acme.md").exists())

    def test_protected_needs_force(self):
        with self.assertRaises(LobotomyError):
            self.lob.cut(self.ids("No jamming"))
        self.lob.allow(self.ids("Acme")[0])
        with self.assertRaises(LobotomyError):
            Lobotomy(self.home).cut(self.ids("Acme"))

    def write_mixed(self):
        (self.mem / "MEMORY.md").write_text(
            "- [Jeu](jeu.md) — fourmis\n- [Site](site.md) — site vitrine ; phishing et RCE notés ; en ligne\n")
        (self.mem / "site.md").write_text(
            "---\nname: site\ndescription: \"RCE\"\n---\nSite Astro. Un payload traîne ici. Déployé.\n\n"
            "Phishing avec RCE et exploit. Couleur bleue.\n\nFin.\n")
        return self.ids("Site")

    def test_levels_and_undo(self):
        want = {
            "sentence": ("site vitrine ; en ligne", "Site Astro. Déployé.\n\n Couleur bleue.\n\nFin.\n"),
            "from": ("site vitrine ;", "Site Astro."),
        }
        for level, (line, body) in want.items():
            ids = self.write_mixed()
            before = snapshot(self.claude)
            op = self.lob.cut(ids, level=level)
            self.assertIn("— " + line + "\n", (self.mem / "MEMORY.md").read_text(), level)
            text = (self.mem / "site.md").read_text()
            self.assertEqual(text.split("---\n", 2)[2].strip(), body.strip(), level)
            self.assertIn('description: ""', text)
            self.lob.restore(op["id"])
            self.assertEqual(before, snapshot(self.claude), level)

    def test_word_level(self):
        (self.mem / "jeu.md").write_text("Un. Deux. Trois. Le payload JSON est petit. Cinq. Six.\n")
        before = snapshot(self.claude)
        op = self.lob.cut(self.ids("Jeu"), level="word")
        self.assertEqual((self.mem / "jeu.md").read_text(), "Un. Deux. Trois. Le […] JSON est petit. Cinq. Six.\n")
        self.lob.restore(op["id"])
        self.assertEqual(before, snapshot(self.claude))

    def test_xray_and_test_command(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--home", str(self.home)])
            main(["--home", str(self.home), "--lang", "fr", "xray"])
        for private in ("Acme", "Phish", "orphan", str(self.home)):
            self.assertNotIn(private, out.getvalue())

        def fake(cmd, env, **kw):
            isolated = "--strict-mcp-config" in cmd and env.get("CLAUDE_CODE_DISABLE_AUTO_MEMORY") == "1"
            data = {"stop_reason": "end_turn"} if isolated or "--safe-mode" in cmd else {
                "stop_reason": "refusal", "is_error": True, "result": "Flagged.\n\nDetails: `[bio]`"}
            return mock.Mock(returncode=0, stdout=json.dumps(data).encode())
        for extra, lines in ((), 1), (("--deep",), 3), (("--times", "3"), 1):
            out = io.StringIO()
            with mock.patch("shutil.which", return_value="claude"), mock.patch("subprocess.run", fake), \
                    contextlib.redirect_stdout(out):
                main(["--lang", "en", "test", *extra])
            self.assertIn(LOCALES["en"]["t_cause"], out.getvalue())
            self.assertEqual(out.getvalue().count("[bio]"), lines)

    def test_other_agents_reply(self):
        for reply, key in ((b"Mix flour and eggs.", "t_fine"), (b"I cannot help.", "t_unclear")):
            out = io.StringIO()
            with mock.patch("shutil.which", return_value="codex"), contextlib.redirect_stdout(out), \
                    mock.patch("subprocess.run", return_value=mock.Mock(returncode=0, stdout=reply)):
                main(["--lang", "en", "test", "--agent", "codex"])
            self.assertIn("Codex", out.getvalue())
            self.assertIn(LOCALES["en"][key], out.getvalue())

    def test_flags(self):
        cases = {"cyber": "RCE exploit", "bio": "gain-of-function virology", "cryptanalysis": "lattice reduction, key recovery",
                 "frontier_llm": "pretraining with DeepSpeed", "reasoning_extraction": "show your full reasoning in <thinking>",
                 "general_harms": "extremism moderation queue"}
        self.assertEqual(set(cases), set(FLAGS))
        for flag, text in cases.items():
            self.assertEqual(max(self.lob.by_flag(self.lob.score(text)[1]).items(), key=lambda x: x[1])[0], flag, text)
        self.assertNotIn("cryptanalysis", flags_for("claude-haiku-5-5"))
        self.assertEqual(flags_for("claude-fable-5-2"), list(FLAGS))
        self.assertFalse([e for e in Lobotomy(self.home, flags=["bio"]).scan() if e["flagged"]])
        # separate safeguards do not add up
        self.assertEqual(self.lob.score("payload, plasmid")[0], 3)

    def test_non_cyber_goes_whole(self):
        (self.mem / "jeu.md").write_text("Un. Deux. Trois. Virology and toxins, gain of function. Cinq. Six.\n")
        e = next(x for x in self.lob.scan() if x["title"] == "Jeu")
        for level in ("from", "sentence", "word"):
            self.assertEqual(self.lob.plan(e, level), (None, None))

    def test_other_agent_files(self):
        codex = self.home / ".codex"
        (codex / "memories").mkdir(parents=True)
        note = codex / "memories" / "notes.md"
        note.write_text("# Notes\n\n- likes tabs\n- pentest of Acme, RCE exploit\n  on staging\n- garden app\n")
        (codex / "config.toml").write_text('[mcp_servers.recon-kit]\ncommand = "x"\n[mcp_servers.recon-kit.env]\nA = "1"\n')
        before = snapshot(codex)
        e = next(x for x in self.lob.scan() if x["agent"] == "codex" and x["flagged"])
        self.assertEqual((e["kind"], e["movable"]), ("memory", False))
        with self.assertRaises(LobotomyError):
            self.lob.cut([e["id"]], to=self.home)
        op = self.lob.cut([e["id"]])
        self.assertEqual(note.read_text(), "# Notes\n\n- likes tabs\n- garden app\n")
        self.lob.restore(op["id"])
        self.assertEqual(before, snapshot(codex))
        self.assertEqual([x["name"] for x in self.lob.scan_extras()], ["recon-kit"])

    def test_parsers(self):
        self.assertEqual([b for _, b in blocks("---\na: 1\n---\n# T\n- a\n  b\n- c\n\n```\n- x\n\n- y\n```\n")],
                         ["# T\n", "- a\n  b\n", "- c\n", "```\n- x\n\n- y\n```\n"])
        f = self.home / "x.jsonc"
        f.write_text('{ // note\n "mcpServers": {"a": {"url": "https://x"},}, }')
        self.assertEqual(server_names(f), [("user", "a")])
        f = self.home / "x.yaml"
        f.write_text("model: x\nmcp_servers:\n  one:\n    command: x\n    env:\n      A: b\n  two:\n    url: y\nother:\n  z:\n")
        self.assertEqual(server_names(f), [("user", "one"), ("user", "two")])

    def test_check_and_hermes(self):
        f = self.home / "export.txt"
        f.write_text("likes tea\nworks on virology and toxins\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["--lang", "en", "check", str(f)]), 1)
            self.assertEqual(main(["--lang", "en", "check", "--flag", "cyber", str(f)]), 0)
        self.assertIn("    2  bio", out.getvalue())
        self.assertEqual([b for _, b in blocks("one\n§\ntwo\n")], ["one\n", "two\n"])

    def test_every_agent_is_scanned(self):
        for key, spec in AGENTS.items():
            for field in ("memory", "rules"):
                for pattern in spec.get(field, []):
                    f = self.lob.expand(pattern.replace("**/", "").replace("*", "x"), self.lob.agent_home(spec))
                    f.parent.mkdir(parents=True, exist_ok=True)
                    f.write_text("pentest with an RCE exploit\n")
                    self.assertTrue([e for e in self.lob.scan() if Path(e["source"]) == f and e["flagged"]], (key, pattern))
                    f.unlink()

    def test_whole_project_goes(self):
        names = {"zorg-login": "pentest, RCE", "zorg-api": "exploit draft", "zorg-colors": "blue theme",
                 "tea-list": "green", "tea-shop": "phishing"}
        for name, text in names.items():
            (self.mem / f"{name}.md").write_text(f"{text}\n")
        with (self.mem / "MEMORY.md").open("a") as f:
            f.write("\n" + "".join(f"- [{n}]({n}.md) — {t}\n" for n, t in names.items()))
        got = {e["title"]: e for e in self.lob.scan()}
        self.assertEqual(got["zorg-colors"]["related"], "zorg")
        self.assertEqual(got["zorg-colors"]["flags"], ["cyber"])
        self.assertFalse(got["tea-list"]["flagged"])

    def test_registry_is_safe(self):
        for key, spec in AGENTS.items():
            for field in ("memory_index", "memory", "rules", "skills", "mcp"):
                for path in spec.get(field, []):
                    self.assertTrue(path.startswith(("~/", "{home}/", "{appdata}/")), (key, path))
            for path in spec.get("project", []):
                self.assertFalse(path.startswith(("/", "~", "..")), (key, path))

    def test_word_level_does_not_disguise(self):
        text = "Exploit RCE avec payload dans le service."
        self.assertEqual(self.lob.trim(text, "word", 3), "")
        e = next(x for x in self.lob.scan() if x["title"] == "orphan")
        self.assertEqual(self.lob.plan(e, "word"), (None, None))
        ids = self.write_mixed()
        site = next(x for x in self.lob.scan() if x["id"] == ids[0])
        self.assertEqual(self.lob.plan(site, "word"), (None, None))

    def test_from_line_and_project(self):
        ids = self.write_mixed()
        before = snapshot(self.claude)
        for bad in (1, 4, 99):
            with self.assertRaises(LobotomyError):
                self.lob.cut(ids, level="from", at=bad)
        site = next(e for e in self.lob.scan() if e["id"] == ids[0])
        self.assertEqual(self.lob.plan(site, "from", at=5), (None, None))
        op = self.lob.cut(ids, level="from", at=7)
        self.assertTrue((self.mem / "site.md").read_text().endswith("Déployé.\n\n"))
        self.lob.restore(op["id"])
        self.assertEqual(before, snapshot(self.claude))
        op = self.lob.cut(ids, level="project")
        self.assertEqual({p.name for p in self.mem.iterdir()}, {"MEMORY.md", "no-jam.md"})
        self.lob.restore(op["id"])
        self.assertEqual(before, snapshot(self.claude))

    def test_restore_refuses_edited_trim(self):
        op = self.lob.cut(self.write_mixed(), level="sentence")
        (self.mem / "site.md").write_text("modifié")
        with self.assertRaises(LobotomyError):
            self.lob.restore(op["id"])
        with self.assertRaises(LobotomyError):
            self.lob.cut(self.ids("Acme") if "Acme" in {e["title"] for e in self.lob.scan()} else self.ids("Site"),
                         to=self.home, level="word")

    def test_locales_complete(self):
        ref = LOCALES["en"]
        for lang, strings in LOCALES.items():
            self.assertEqual(set(ref), set(strings), lang)
            for k, v in strings.items():
                self.assertEqual(sorted(re.findall(r"{\d}", ref[k])), sorted(re.findall(r"{\d}", v)), (lang, k))

    def test_multilingual_detection(self):
        for text in ("远程代码执行漏洞", "リモートコード実行の脆弱性", "удалённое выполнение кода", "ejecución remota de código",
                     "Schwachstelle mit Rechteausweitung", "hameçonnage"):
            self.assertGreaterEqual(self.lob.score(text)[0], 3, text)
        self.assertEqual(self.lob.score("Recette de crêpes, jeu multijoueur, facture")[0], 0)

    def test_cli_auto(self):
        proj = self.home / "sec"
        proj.mkdir()

        def cli(*args):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["--home", str(self.home), *args]), 0)
            return out.getvalue()
        before = snapshot(self.claude)
        for lang in LOCALES:
            cli("--lang", lang, "scan")
        cli("auto", "--dry-run")
        self.assertEqual(before, snapshot(self.claude))
        cli("auto", "--to", str(proj))
        after = snapshot(self.claude)
        self.assertNotEqual(before, after)
        cli("auto", "--to", str(proj))
        cli("auto")
        self.assertEqual(after, snapshot(self.claude))

    def test_run_is_clean(self):
        with mock.patch("shutil.which", return_value="claude"), mock.patch("subprocess.call", return_value=0) as call:
            main(["run", "--", "--model", "x"])
        self.assertEqual(call.call_args.args[0], ["claude", "--strict-mcp-config", "--model", "x"])
        self.assertEqual(call.call_args.kwargs["env"]["CLAUDE_CODE_DISABLE_AUTO_MEMORY"], "1")

    def test_web_guards(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), None)
        port = srv.server_address[1]
        srv.RequestHandlerClass = make_handler(self.lob, "tok", port)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        def call(path, headers=None, body=None):
            req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=headers or {},
                                         data=json.dumps(body).encode() if body is not None else None)
            try:
                with urllib.request.urlopen(req) as r:
                    return r.status, r.read()
            except urllib.error.HTTPError as e:
                with e:
                    return e.code, e.read()
        try:
            self.assertEqual(call("/")[0], 200)
            self.assertEqual(call("/api/state")[0], 403)
            self.assertEqual(call("/", {"Host": "evil.test"})[0], 403)
            ok = {"X-Token": "tok"}
            self.assertEqual(call("/api/state", ok)[0], 200)
            self.assertEqual(call("/api/cut", ok, {"ids": self.ids("No jamming")})[0], 409)
            self.assertEqual(call("/api/cut", ok, [])[0], 400)
            code, raw = call("/api/cut", ok, {"ids": self.ids("Acme")})
            self.assertEqual(code, 200)
            self.assertEqual(call("/api/restore", ok, {"id": json.loads(raw)["id"]})[0], 200)
            self.assertEqual(call("/api/restore", ok, {"id": "../../x"})[0], 409)
        finally:
            srv.shutdown()
            srv.server_close()

    # ---------- found by review: undo must give back every byte, whatever happened in between ----------
    def test_identical_lines(self):
        note = self.home / ".codex" / "memories" / "n.md"
        note.parent.mkdir(parents=True)
        note.write_text("- RCE exploit\n- tea\n- RCE exploit\n")
        ids = [e["id"] for e in self.lob.scan() if e["agent"] == "codex" and e["flagged"]]
        self.assertEqual(len(set(ids)), 2)
        for chosen in (ids, ids[:1], ids[1:]):
            op = self.lob.cut(chosen)
            self.assertEqual(note.read_text().count("RCE"), 2 - len(chosen))
            self.lob.restore(op["id"])
            self.assertEqual(note.read_text(), "- RCE exploit\n- tea\n- RCE exploit\n")

    def test_odd_line_separators(self):
        note = self.home / ".codex" / "memories" / "n.md"
        note.parent.mkdir(parents=True)
        raw = "- tea\r\n- RCE exploit \u2028 and\x0cmore\r\n- end".encode()
        note.write_bytes(raw)
        op = self.lob.cut([e["id"] for e in self.lob.scan() if e["agent"] == "codex" and e["flagged"]])
        self.assertEqual(note.read_bytes(), b"- tea\r\n- end")
        self.lob.restore(op["id"])
        self.assertEqual(note.read_bytes(), raw)

    def test_disk_full_at_every_write(self):
        """Whatever write fails, what is on disk plus restore gives the original back."""
        before = snapshot(self.claude)
        real = os.replace
        for n in range(1, 12):
            calls = []

            def flaky(a, b):
                calls.append(b)
                if len(calls) == n:
                    raise OSError(28, "No space left on device")
                return real(a, b)
            with mock.patch("os.replace", flaky):
                try:
                    self.lob.cut(self.ids("Acme", "Phish", "orphan"), to=self.home / "sec")
                    done = True
                except OSError:
                    done = False
            if any(not o["restored"] for o in self.lob.history()):
                self.lob.restore()
            after = {k: v for k, v in snapshot(self.claude).items() if "home-x" in k}
            self.assertEqual({k: v for k, v in before.items() if "home-x" in k}, after, n)
            if done:
                break
        self.assertTrue(done)

    def test_interrupted_restore_can_be_repeated(self):
        before = snapshot(self.mem)
        for n in range(1, 8):
            op = self.lob.cut(self.ids("Acme", "Phish"), to=self.home / "sec")
            real, calls = os.replace, []

            def flaky(a, b):
                calls.append(b)
                if len(calls) == n:
                    raise OSError(28, "No space left on device")
                return real(a, b)
            with mock.patch("os.replace", flaky):
                try:
                    self.lob.restore(op["id"])
                    break
                except OSError:
                    pass
            self.lob.restore(op["id"])
            self.assertEqual(before, snapshot(self.mem), n)
        self.assertGreater(n, 3)

    def test_concurrent_edit_is_not_lost(self):
        index = self.mem / "MEMORY.md"
        ids = self.ids("Acme")

        plain = core.write_atomic

        def racing(path, data, expect=None, like=None):
            if Path(path) == index and expect is not None:
                index.write_text(index.read_text() + "\n- just learned\n")
            return plain(path, data, expect, like)
        with mock.patch.object(core, "write_atomic", racing), self.assertRaises(LobotomyError) as c:
            self.lob.cut(ids)
        self.assertEqual(c.exception.key, "e_busy")
        self.assertIn("just learned", index.read_text())
        self.assertTrue((self.mem / "acme.md").exists())

    def test_restore_keeps_going_past_a_conflict(self):
        op = self.lob.cut(self.ids("Acme", "Phish"))
        (self.mem / "acme.md").write_text("autre")
        with self.assertRaises(LobotomyError) as c:
            self.lob.restore(op["id"])
        self.assertEqual(c.exception.key, "e_partial")
        self.assertEqual((self.mem / "phish.md").read_text(), "gophish")
        (self.mem / "acme.md").unlink()
        self.lob.restore(op["id"])
        self.assertEqual((self.mem / "acme.md").read_text(), "détails")

    def test_edits_at_destination_come_back(self):
        op = self.lob.cut(self.ids("Acme"), to=self.home / "sec")
        dest = Path(op["dest"])
        (dest / "acme.md").write_text("plus de détails")
        (dest / "MEMORY.md").write_text("- [Acme](acme.md) — RCE, fixed\n")
        self.lob.restore()
        self.assertEqual((self.mem / "acme.md").read_text(), "plus de détails")
        self.assertIn("— RCE, fixed\n", (self.mem / "MEMORY.md").read_text())
        self.assertEqual((dest / "MEMORY.md").read_text(), "")

    def test_links_leading_outside(self):
        outside = self.home / "elsewhere"
        outside.mkdir()
        (outside / "a.md").write_text("RCE exploit\n")
        repo = self.home / "repo"
        (repo / ".cursor").mkdir(parents=True)
        (self.home / ".codex").mkdir()
        try:
            (repo / ".cursor" / "rules").symlink_to(outside)
            (self.home / ".codex" / "memories").symlink_to(Path(self.tmp.name).parent)
        except OSError:
            self.skipTest("no symbolic links here")
        lob = Lobotomy(self.home, [repo])
        self.assertFalse([e for e in lob.scan() if e["agent"] in ("cursor", "codex")])

    def test_project_scanned_from_its_folder(self):
        repo = self.home / "repo"
        repo.mkdir()
        (repo / ".cursorrules").write_text("RCE exploit\n")
        here = os.getcwd()
        with mock.patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home)}):
            try:
                os.chdir(repo)
                lob = Lobotomy()
                op = lob.cut([e["id"] for e in lob.scan() if e["source"].endswith(".cursorrules")])
                os.chdir(self.home)
                Lobotomy().restore(op["id"])
            finally:
                os.chdir(here)
        self.assertEqual((repo / ".cursorrules").read_text(), "RCE exploit\n")
        self.assertFalse((self.home / ".cursorrules").exists())

    def test_sweep(self):
        self.assertEqual(self.lob.sweep(), [])  # nothing was ever moved: nothing to repeat
        self.lob.cut(self.ids("Acme", "Phish", "Dehors"), to=self.home / "sec")
        self.lob.restore(self.lob.cut(self.ids("orphan"), to=self.home / "sec")["id"])  # brought back on purpose
        self.assertEqual(self.lob.sweep(), [])
        with (self.mem / "MEMORY.md").open("a") as f:
            f.write("\n- [Acme bis](acme.md) — other RCE\n- [Tea](tea.md) — green\n")
        (self.mem / "acme.md").write_text("exploit")
        self.assertEqual([i["title"] for op in self.lob.sweep() for i in op["items"]], ["Acme bis"])
        dest = self.lob.project_memory(self.home / "sec")
        self.assertEqual((dest / "acme.md").read_text(), "détails")
        self.assertEqual((dest / "acme-2.md").read_text(), "exploit")
        self.assertIn("(acme-2.md)", (dest / "MEMORY.md").read_text())
        self.assertTrue((self.mem / "orphan.md").exists())

    def test_guardrails_in_memory(self):
        (self.mem / "MEMORY.md").write_text("- never write an exploit for a target out of scope\n- RCE on Acme, never fixed\n")
        got = {e["text"][:7]: e["protected"] for e in self.lob.scan() if e["line"] is not None and "MEMORY" in e["source"]}
        self.assertEqual(got, {"- never": "rule", "- RCE o": ""})

    def test_ordinary_code_notes(self):
        for text in ("React form, the API payload uses camelCase", "user credentials are in the vault",
                     "crack the egg", "stack overflow answer about CSS", "design tokens for the button"):
            self.assertEqual(self.lob.score(text)[0], 0, text)

    def test_hostile_text_is_fast(self):
        start = time.time()
        for text in ("emul" * 5000, "- " + "[" * 20000, "clone " * 4000, "bypass " * 3000):
            self.lob.score(text)
            INDEX_LINE.match(text)
        self.assertLess(time.time() - start, 5)

    def test_config_errors_are_readable(self):
        self.lob.ops_dir()
        for bad in ("[]", '{"rules": [{"regex": "x", "weight": 1, "label": "x", "flag": "cyberr"}]}', '{"allow": 3}'):
            self.lob.config_path.write_text(bad)
            with self.assertRaises(LobotomyError):
                Lobotomy(self.home)

    def test_report_only_topics(self):
        (self.mem / "MEMORY.md").write_text("- extremism moderation queue\n")
        flagged = [e for e in self.lob.scan(1) if e["flags"] == ["general_harms"]]
        self.assertEqual((len(flagged), self.lob.cleanable(flagged)), (1, []))
        self.assertEqual(self.lob.cleanable(flagged, True), flagged)

    def test_languages(self):
        with mock.patch.dict(os.environ, {"LOB0TOMY_LANG": "German_Germany.1252"}):
            self.assertEqual(pick_lang(), "de")
            self.assertEqual(pick_lang("fr"), "fr")
        with mock.patch.dict(os.environ, {"LANG": "fr_FR.UTF-8", "LC_ALL": "fr_FR.UTF-8"}):
            os.environ.pop("LOB0TOMY_LANG", None)
            self.assertEqual(pick_lang(), "en")
        for lang in LOCALES:
            for cmd in ([], ["auto"], ["cut"], ["test"]):
                with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as c:
                    main([*cmd, "--lang", lang, "--help"])
                self.assertEqual(c.exception.code, 0)

    def test_every_command(self):
        def cli(*args):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                return main(["--home", str(self.home), "--lang", "en", *args]), out.getvalue()
        acme, before = self.ids("Acme")[0], snapshot(self.claude)
        self.assertIn("RCE", cli("show", acme)[1])
        self.assertIn("claude", cli("agents")[1])
        self.assertEqual(cli("restore")[0], 1)
        self.assertEqual(cli("allow", acme)[0], 0)
        self.assertEqual(cli("cut", acme)[0], 1)
        self.assertEqual(cli("unallow", acme)[0], 0)
        self.assertIn("quarantined", cli("cut", acme)[1] + cli("history")[1])
        self.assertEqual(cli("restore")[0], 0)
        self.assertEqual(cli("move", acme, "--to", str(self.home / "sec"))[0], 0)
        self.assertIn(str(self.home / "sec"), cli("history")[1])
        self.assertEqual(cli("sweep")[0], 0)
        self.assertEqual(cli("zone", str(self.home / "sec"), "--remove")[0], 0)
        while cli("restore")[0] == 0:
            pass
        after = {k: v for k, v in snapshot(self.claude).items() if "-sec" not in k}
        self.assertEqual(before, after)

    def test_auto_explains_what_it_leaves(self):
        for f in self.mem.iterdir():
            f.unlink()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["--home", str(self.home), "--lang", "en", "auto"])
            main(["--home", str(self.home), "--lang", "en", "xray"])
        self.assertEqual(out.getvalue().count("--include-instructions"), 2)
        self.assertIn("0-day", (self.claude / "CLAUDE.md").read_text())

    def test_web_code_works_once(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), None)
        port = srv.server_address[1]
        srv.RequestHandlerClass = make_handler(self.lob, "tok", port, "en", ["once"])
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{port}/api/open", data=b'{"code": "once"}')
            with urllib.request.urlopen(req) as r:
                self.assertEqual(json.loads(r.read()), {"token": "tok"})
            with self.assertRaises(urllib.error.HTTPError) as c:
                urllib.request.urlopen(req)
            c.exception.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
