#!/usr/bin/env python3
"""
catav 0.2 — HUD shell for a small, honest antivirus.

Heuristic + SHA-256 + optional YARA. NOT a replacement for Defender.
600x400, centered, blue-on-blue, black buttons. Tkinter only.

Signatures are a local SQLite table. PULL FROM MALWAREBAZAAR fills it
from the public recent-CSV feed, no API key needed.

Hashing: full file up to 256 MB so hashes match published values.
Above that the file is not hashed and is marked unverified rather
than silently mismatching.

Optional deps: `pefile` (entropy), `yara-python` (rules in ./rules).
"""
import os
import io
import csv
import uuid
import queue
import sqlite3
import contextlib
import shutil
import hashlib
import threading
import pathlib
import urllib.request
import tkinter as tk
from tkinter import font as tkfont, messagebox

VERSION = "0.2"
TITLE = f"catav {VERSION}"

W, H = 600, 400
BG, TEXT, DIM, FAINT, BTN, HI = "#061424", "#4da3ff", "#2a6ea8", "#1c4f80", "#000000", "#8fc7ff"

BASE = pathlib.Path.home() / ".catav"
QUAR = BASE / "quarantine"
DB = BASE / "catav.sqlite"
RULES = pathlib.Path(__file__).resolve().parent / "rules"

EXEC_EXT = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
            ".msi", ".com", ".pif", ".jar", ".lnk"}
DOC_EXT = {".pdf", ".doc", ".docx", ".jpg", ".jpeg", ".png", ".txt",
           ".zip", ".rar", ".mp3", ".xls", ".xlsx"}
SUSPICIOUS_SEGS = {"temp", "tmp", "downloads", ".cache"}
SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".venv", "venv"}
SCAN_CAP = 60_000
MAX_DEPTH = 12
FULL_HASH_LIMIT = 256_000_000
MB_FEED = "https://bazaar.abuse.ch/export/csv/recent/"
HEX = set("0123456789abcdef")

SHIELD_PTS = [(90, 74), (132, 90), (132, 128), (90, 168), (48, 128), (48, 90)]

try:
    import pefile
except Exception:
    pefile = None

try:
    import yara
except Exception:
    yara = None

_compiled_rules = None
_rules_tried = False


# ------------------------------------------------------------------ storage
@contextlib.contextmanager
def db():
    """Open, commit (or roll back) and always close the connection."""
    BASE.mkdir(parents=True, exist_ok=True)
    QUAR.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB, timeout=10)
    try:
        with con:
            con.execute("CREATE TABLE IF NOT EXISTS sigs(sha256 TEXT PRIMARY KEY, name TEXT)")
            con.execute("CREATE TABLE IF NOT EXISTS quar("
                        "id TEXT, orig TEXT, qpath TEXT, sha TEXT, reason TEXT,"
                        "ts TEXT DEFAULT CURRENT_TIMESTAMP)")
            con.execute("CREATE TABLE IF NOT EXISTS ignored(path TEXT, size INTEGER,"
                        "ts TEXT DEFAULT CURRENT_TIMESTAMP)")
            yield con
    finally:
        con.close()


def scalar(sql, default=0):
    try:
        with db() as con:
            r = con.execute(sql).fetchone()
            return r[0] if r else default
    except (sqlite3.Error, OSError):
        return default


def sig_count():
    return scalar("SELECT COUNT(*) FROM sigs")


def quar_count():
    return scalar("SELECT COUNT(*) FROM quar")


def load_ignores():
    try:
        with db() as con:
            return {(p, s) for p, s in con.execute("SELECT path, size FROM ignored")}
    except (sqlite3.Error, OSError):
        return set()


# --------------------------------------------------------------- detection
def sha256_of(path, limit=None):
    h = hashlib.sha256()
    read = 0
    try:
        with open(path, "rb") as f:
            while limit is None or read < limit:
                n = 1 << 20 if limit is None else min(1 << 20, limit - read)
                b = f.read(n)
                if not b:
                    break
                h.update(b)
                read += len(b)
    except OSError:
        return None
    return h.hexdigest()


def entropy(data):
    import math
    if not data:
        return 0.0
    counts = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def get_rules():
    global _compiled_rules, _rules_tried
    if yara is None or _rules_tried:
        return _compiled_rules
    _rules_tried = True
    if not RULES.is_dir():
        return None
    files = {}
    for i, p in enumerate(sorted(RULES.glob("*.yar"))):
        files[f"r{i}"] = str(p)
    if not files:
        return None
    try:
        _compiled_rules = yara.compile(filepaths=files)
    except Exception:
        _compiled_rules = None
    return _compiled_rules


def inspect(path, size, sigs, heuristics=True):
    """Return (reason, score) or None. Score 1-3."""
    p = pathlib.Path(path)
    name = p.name.lower()
    segs = {s.lower() for s in p.parts}
    ext = p.suffix.lower()

    if ext not in EXEC_EXT:
        return None

    # full hash under the limit so values match published hashes
    if sigs and size <= FULL_HASH_LIMIT:
        h = sha256_of(path)
        if h and h in sigs:
            return f"signature: {sigs[h]}", 3
    rules = get_rules()
    if rules is not None:
        try:
            for m in rules.match(path, timeout=30):
                return f"yara: {m.rule}", 3
        except Exception:
            pass

    if not heuristics:
        return None

    dots = name.split(".")
    if len(dots) > 2 and f".{dots[-1]}" in EXEC_EXT and f".{dots[-2]}" in DOC_EXT:
        return f"double extension (.{dots[-2]}.{dots[-1]})", 3
    if name.startswith(".") and ext in EXEC_EXT:
        return "hidden executable", 2
    if segs & SUSPICIOUS_SEGS and ext in (".exe", ".scr", ".js", ".vbs"):
        return "executable in a temp/download location", 1
    if pefile:
        pe = None
        try:
            pe = pefile.PE(path, fast_load=True)
            for s in pe.sections[:8]:
                if entropy(s.get_data(length=4096)) > 7.3:
                    return "packed/encrypted PE section", 2
        except Exception:
            pass
        finally:
            # release the mapping, or Windows refuses to quarantine the file
            if pe is not None:
                try:
                    pe.close()
                except Exception:
                    pass
    if size > FULL_HASH_LIMIT:
        return "large file, signature unverified", 1
    return None


def scan_targets(deep):
    home = pathlib.Path.home()
    if deep:
        roots = [home]
    else:
        roots = [home / n for n in ("Downloads", "Desktop", "Documents")]
        if os.name == "nt":
            t = os.environ.get("TEMP")
            if t:
                roots.append(pathlib.Path(t))
        else:
            roots.append(home / ".cache")
    return [r for r in roots if r.is_dir()]


def fetch_bazaar(limit=4000):
    """Pull recent SHA-256s from the public MalwareBazaar CSV feed."""
    headers = {"User-Agent": f"catav/{VERSION}"}
    key = os.environ.get("ABUSECH_AUTH_KEY")
    if key:
        headers["Auth-Key"] = key
    req = urllib.request.Request(MB_FEED, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        raw = r.read().decode("utf-8-sig", "replace")
    body = [ln for ln in io.StringIO(raw) if ln.strip() and not ln.startswith("#")]
    rows, seen = [], set()
    try:
        # the feed is '"a", "b", ...' so the space after each comma must be skipped
        for f in csv.reader(body, skipinitialspace=True):
            if len(f) < 9:
                continue
            sha = f[1].strip().strip('"').lower()
            if len(sha) != 64 or not all(c in HEX for c in sha) or sha in seen:
                continue
            sig = f[8].strip()
            if sig.lower() in ("", "n/a", "null"):
                sig = ""
            name = sig or f[5].strip() or "unknown"
            seen.add(sha)
            rows.append((sha, name))
            if len(rows) >= limit:
                break
    except csv.Error:
        pass
    return rows


# --------------------------------------------------------------------- app
class App:
    def __init__(self, root):
        self.root = root
        self.q = queue.Queue()
        self.busy = False
        self.findings = []
        self.scanned = 0
        self.threats = 0
        self.heuristics = True
        self.n_sigs = 0
        self.n_quar = 0
        self.results_win = None
        self.scan_failed = False

        root.title(TITLE)
        root.configure(bg=BG)
        root.resizable(False, False)

        root.update_idletasks()
        x = max(0, (root.winfo_screenwidth() - W) // 2)
        y = max(0, (root.winfo_screenheight() - H) // 2)
        root.geometry(f"{W}x{H}+{x}+{y}")

        self.mono = self._font(9)
        self.mono_s = self._font(8)
        self.head = self._font(15, "bold")
        self.big = self._font(20, "bold")
        self.hero = self._font(11, "bold")

        self.c = tk.Canvas(root, width=W, height=H, bg=BG, highlightthickness=0)
        self.c.place(x=0, y=0)
        self._chrome()
        self._tiles()
        self._bar()
        self.set_shield(100)
        self._recount()
        self._refresh()
        self.root.after(60, self._poll)

    def _font(self, size, weight="normal"):
        fams = set(tkfont.families(self.root))
        fam = next((f for f in ("Consolas", "DejaVu Sans Mono", "Liberation Mono")
                    if f in fams), "TkFixedFont")
        return (fam, size, weight)

    def _top(self, title, w=520, h=300):
        t = tk.Toplevel(self.root)
        t.title(title)
        t.configure(bg=BG)
        t.resizable(False, False)
        x = max(0, self.root.winfo_x() + (W - w) // 2)
        y = max(0, self.root.winfo_y() + (H - h) // 2)
        t.geometry(f"{w}x{h}+{x}+{y}")
        return t

    # ---------------------------------------------------------------- chrome
    def _chrome(self):
        c = self.c
        c.create_text(18, 16, anchor="nw", text=TITLE.upper(), fill=TEXT, font=self.head)
        c.create_text(18, 38, anchor="nw",
                      text="HEURISTIC + HASH · NOT A REPLACEMENT FOR DEFENDER",
                      fill=DIM, font=self.mono_s)
        c.create_line(18, 58, W - 18, 58, fill=FAINT)

        c.create_polygon(*[v for pt in SHIELD_PTS for v in pt],
                         outline=FAINT, fill="", width=6)
        self.fill = c.create_polygon(*[v for pt in SHIELD_PTS for v in pt],
                                     fill=TEXT, outline="")
        c.create_polygon(*[v for pt in SHIELD_PTS for v in pt],
                         outline=TEXT, fill="", width=6)
        self.score_t = c.create_text(90, 116, text="100", fill=BG, font=self.big)
        c.create_text(90, 138, text="SHIELD", fill=DIM, font=self.mono_s)

        self.v_scanned = self._stat(210, 82, "SCANNED", "0")
        self.v_sigs = self._stat(210, 130, "SIGNATURES", "0")
        self.v_threats = self._stat(340, 82, "THREATS", "0")
        self.v_quar = self._stat(340, 130, "QUARANTINE", "0")

    def _stat(self, x, y, label, value):
        self.c.create_text(x, y, anchor="nw", text=label, fill=DIM, font=self.mono_s)
        return self.c.create_text(x, y + 13, anchor="nw", text=value, fill=TEXT, font=self.big)

    def _tiles(self):
        mods = [("DEEP SCAN", lambda: self.scan(True)),
                ("QUARANTINE", self.win_quar),
                ("SIGNATURES", self.win_sigs),
                ("LOG", self.win_log),
                ("HEURISTICS: ON", self.toggle_heur),
                ("RESTORE ALL", self.restore_all)]
        for i, (label, cmd) in enumerate(mods):
            x, y = 60 + (i % 3) * 162, 180 + (i // 3) * 56
            b = tk.Button(self.root, text=label, command=cmd, bg=BTN, fg=TEXT,
                          activebackground=BTN, activeforeground=HI, relief="flat",
                          bd=0, highlightthickness=1, highlightbackground=FAINT,
                          font=self.mono, cursor="hand2")
            b.place(x=x, y=y, width=150, height=44)
            if i == 4:
                self.bt_heur = b

    def _bar(self):
        self.btn = tk.Button(self.root, text="SCAN", command=lambda: self.scan(False),
                             bg=BTN, fg=TEXT, activebackground=BTN, activeforeground=HI,
                             relief="flat", bd=0, highlightthickness=1,
                             highlightbackground=TEXT, font=self.hero, cursor="hand2")
        self.btn.place(x=60, y=292, width=480, height=44)
        self.prog = self.c.create_rectangle(60, 340, 60, 343, fill=TEXT, outline="")
        self.status = self.c.create_text(60, 350, anchor="nw",
                                         text="ready · quick scan: profile dirs",
                                         fill=DIM, font=self.mono_s)
        self.c.create_text(60, 374, anchor="nw",
                           text="QUARANTINE: ~/.catav/quarantine · ON-DEMAND ONLY",
                           fill=FAINT, font=self.mono_s)

    def say(self, m):
        self.c.itemconfigure(self.status, text=m)

    def _recount(self):
        self.n_sigs = sig_count()
        self.n_quar = quar_count()

    def _refresh(self):
        self.c.itemconfigure(self.v_sigs, text=str(self.n_sigs))
        self.c.itemconfigure(self.v_quar, text=str(self.n_quar))
        self.c.itemconfigure(self.v_threats, text=str(self.threats))
        self.c.itemconfigure(self.v_scanned, text=str(self.scanned))

    def set_shield(self, s):
        s = max(0, min(100, s))
        t = s / 100.0
        bottom = 168
        pts = [(x, bottom - (bottom - y) * t) for x, y in SHIELD_PTS]
        self.c.coords(self.fill, *[v for pt in pts for v in pt])
        self.c.itemconfigure(self.score_t, text=str(s), fill=BG if s > 55 else TEXT)

    def toggle_heur(self):
        self.heuristics = not self.heuristics
        self.bt_heur.configure(text=f"HEURISTICS: {'ON' if self.heuristics else 'OFF'}")
        self.say(f"heuristics {'enabled' if self.heuristics else 'disabled'}")

    # ------------------------------------------------------------------ scan
    def scan(self, deep):
        if self.busy:
            return
        self.busy = True
        self.scan_failed = False
        if self.results_win is not None and self.results_win.winfo_exists():
            self.results_win.destroy()
        self.findings, self.scanned, self.threats = [], 0, 0
        self.btn.configure(state="disabled", text="SCANNING…")
        self.say("loading signatures…")
        threading.Thread(target=self._work, args=(deep,), daemon=True).start()

    def _work(self, deep):
        n = 0
        try:
            try:
                with db() as con:
                    sigs = dict(con.execute("SELECT sha256, name FROM sigs"))
            except (sqlite3.Error, OSError):
                sigs = {}
            ignored = load_ignores()
            own = os.path.normcase(os.path.abspath(BASE))
            roots = scan_targets(deep)
            self.q.put(("say", f"scanning {len(roots)} root(s)…"))
            capped = False
            for r in roots:
                if capped:
                    break
                for dp, dn, fn in os.walk(r):
                    if capped:
                        break
                    if dp[len(str(r)):].count(os.sep) >= MAX_DEPTH:
                        dn[:] = []
                        continue
                    dn[:] = [d for d in dn if d not in SKIP_DIRS and
                             os.path.normcase(os.path.abspath(os.path.join(dp, d))) != own][:60]
                    for f in fn:
                        fp = os.path.join(dp, f)
                        try:
                            size = os.path.getsize(fp)
                        except OSError:
                            continue
                        if size > 2_000_000_000 or (fp, size) in ignored:
                            continue
                        n += 1
                        try:
                            hit = inspect(fp, size, sigs, self.heuristics)
                        except Exception:
                            hit = None
                        if hit:
                            self.q.put(("hit", fp, hit[0], hit[1], size))
                        if n % 25 == 0:
                            self.q.put(("prog", n))
                        if n >= SCAN_CAP:
                            capped = True
                            break
        except Exception as exc:
            self.q.put(("fail", f"scan aborted: {exc}"))
        finally:
            self.q.put(("done", n))

    # ------------------------------------------------------------------ poll
    def _poll(self):
        try:
            while True:
                msg = self.q.get_nowait()
                k = msg[0]
                if k == "hit":
                    self.findings.append(msg[1:])
                    self.threats += 1
                    self.say(f"threat: {msg[2]}")
                elif k == "prog":
                    self.scanned = msg[1]
                    self.c.coords(self.prog, 60, 340,
                                  60 + min(480, msg[1] * 480 // SCAN_CAP), 343)
                elif k == "say":
                    self.say(msg[1])
                elif k == "fail":
                    self.scan_failed = True
                    self.say(msg[1])
                elif k == "recount":
                    self._recount()
                elif k == "done":
                    self._done(msg[1])
        except queue.Empty:
            pass
        try:
            self._refresh()
            self.root.after(80, self._poll)
        except tk.TclError:
            pass

    def _done(self, n):
        self.busy = False
        self.scanned = n
        self.btn.configure(state="normal", text="SCAN")
        self.c.coords(self.prog, 60, 340, 60, 343)
        self.set_shield(max(0, 100 - self.threats * 12))
        if not self.scan_failed:
            self.say(f"{n} files · {len(self.findings)} finding(s)")
        self._refresh()
        if self.findings:
            self.win_results()
        elif self.scan_failed:
            messagebox.showwarning(TITLE, "Scan did not finish.\n\nSee the status line.")
        else:
            messagebox.showinfo(TITLE, "Nothing found.\n\nHeuristics only — "
                                       "this is not a clean bill of health.")

    # --------------------------------------------------------------- results
    def win_results(self):
        if self.results_win is not None and self.results_win.winfo_exists():
            self.results_win.destroy()
        t = self.results_win = self._top("Findings")

        lb = tk.Listbox(t, bg=BG, fg=TEXT, selectbackground=FAINT,
                        selectforeground=HI, relief="flat", font=self.mono,
                        activestyle="none")
        lb.pack(fill="both", expand=True, padx=8, pady=8)
        items = list(self.findings)
        for path, reason, score, size in items:
            lb.insert("end", f"[{score}] {reason}  ·  {path}")

        def drop(i):
            item = items.pop(i)
            lb.delete(i)
            if item in self.findings:
                self.findings.remove(item)

        def quar():
            for i in sorted(lb.curselection(), reverse=True):
                path, reason, _, _ = items[i]
                if self.quarantine(path, reason):
                    drop(i)
            self._rescore()

        def ignore():
            sel = lb.curselection()
            if not sel:
                return
            try:
                with db() as con:
                    for i in sel:
                        path, _, _, size = items[i]
                        con.execute("INSERT INTO ignored(path,size) VALUES(?,?)", (path, size))
            except (sqlite3.Error, OSError) as exc:
                messagebox.showerror(TITLE, str(exc))
                return
            for i in sorted(sel, reverse=True):
                drop(i)
            self._rescore()
            self.say(f"ignored {len(sel)} path(s)")

        row = tk.Frame(t, bg=BG)
        row.pack(fill="x", padx=8, pady=(0, 8))
        for label, cmd in (("QUARANTINE SELECTED", quar), ("IGNORE SELECTED", ignore)):
            tk.Button(row, text=label, command=cmd, bg=BTN, fg=TEXT,
                      activebackground=BTN, activeforeground=HI, relief="flat",
                      highlightthickness=1, highlightbackground=TEXT,
                      font=self.mono, cursor="hand2").pack(side="left", padx=(0, 6))

    def _rescore(self):
        self.threats = len(self.findings)
        self.set_shield(max(0, 100 - self.threats * 12))
        self._refresh()

    def quarantine(self, path, reason):
        try:
            sha = sha256_of(path) or ""
            qid = uuid.uuid4().hex
            qp = QUAR / f"{qid}.quar"
            # record first, then move: a failed move rolls the record back,
            # so a file can never sit in quarantine with no way to restore it
            with db() as con:
                con.execute("INSERT INTO quar(id,orig,qpath,sha,reason) VALUES(?,?,?,?,?)",
                            (qid, path, str(qp), sha, reason))
            try:
                shutil.move(path, qp)
            except OSError:
                with db() as con:
                    con.execute("DELETE FROM quar WHERE id=?", (qid,))
                raise
            self._recount()
            self.say(f"quarantined → {qid[:8]}")
            return True
        except (OSError, sqlite3.Error) as exc:
            messagebox.showerror(TITLE, f"Could not quarantine:\n{exc}")
            return False

    # ------------------------------------------------------------- windows
    def win_quar(self):
        t = self._top("Quarantine")
        lb = tk.Listbox(t, bg=BG, fg=TEXT, selectbackground=FAINT, relief="flat",
                        font=self.mono, activestyle="none")
        lb.pack(fill="both", expand=True, padx=8, pady=8)
        rows = []
        try:
            with db() as con:
                rows = con.execute("SELECT id,orig,reason FROM quar ORDER BY ts DESC").fetchall()
        except sqlite3.Error:
            pass
        for qid, orig, reason in rows:
            lb.insert("end", f"{qid[:8]}  {reason}  ·  {orig}")

        def restore():
            for i in sorted(lb.curselection(), reverse=True):
                qid, orig, _ = rows[i]
                if self._restore(qid, orig):
                    lb.delete(i)
                    rows.pop(i)

        def purge():
            sel = lb.curselection()
            if not sel:
                return
            if not messagebox.askyesno("Delete", f"Permanently delete {len(sel)} file(s)?"):
                return
            for i in sorted(sel, reverse=True):
                if self._purge(rows[i][0]):
                    lb.delete(i)
                    rows.pop(i)

        row = tk.Frame(t, bg=BG)
        row.pack(fill="x", padx=8, pady=(0, 8))
        for label, cmd in (("RESTORE SELECTED", restore), ("DELETE PERMANENTLY", purge)):
            tk.Button(row, text=label, command=cmd, bg=BTN, fg=TEXT,
                      activebackground=BTN, activeforeground=HI, relief="flat",
                      highlightthickness=1, highlightbackground=TEXT,
                      font=self.mono, cursor="hand2").pack(side="left", padx=(0, 6))

    def _restore(self, qid, orig, quiet=False):
        ok = False
        try:
            with db() as con:
                r = con.execute("SELECT qpath FROM quar WHERE id=?", (qid,)).fetchone()
            if not r:
                return True
            if not os.path.exists(r[0]):
                with db() as con:
                    con.execute("DELETE FROM quar WHERE id=?", (qid,))
                raise OSError(f"quarantined copy is missing; record removed\n{r[0]}")
            dest = pathlib.Path(orig)
            dest.parent.mkdir(parents=True, exist_ok=True)
            base, k = dest, 0
            while dest.exists():
                k += 1
                tag = "restored" if k == 1 else f"restored{k}"
                dest = base.with_name(f"{base.stem}.{tag}{base.suffix}")
            shutil.move(r[0], dest)
            with db() as con:
                con.execute("DELETE FROM quar WHERE id=?", (qid,))
            self.say(f"restored → {dest.name}")
            ok = True
        except (OSError, sqlite3.Error) as exc:
            if not quiet:
                messagebox.showerror(TITLE, f"Could not restore:\n{exc}")
        self._recount()
        self._refresh()
        return ok

    def _purge(self, qid):
        ok = False
        try:
            with db() as con:
                r = con.execute("SELECT qpath FROM quar WHERE id=?", (qid,)).fetchone()
            if r:
                pathlib.Path(r[0]).unlink(missing_ok=True)
            with db() as con:
                con.execute("DELETE FROM quar WHERE id=?", (qid,))
            self.say("deleted permanently")
            ok = True
        except (OSError, sqlite3.Error) as exc:
            messagebox.showerror(TITLE, f"Could not delete:\n{exc}")
        self._recount()
        self._refresh()
        return ok

    def restore_all(self):
        if not messagebox.askyesno("Restore all", "Put every quarantined file back?"):
            return
        try:
            with db() as con:
                rows = con.execute("SELECT id,orig FROM quar").fetchall()
        except (sqlite3.Error, OSError):
            return
        done = sum(1 for qid, orig in rows if self._restore(qid, orig, quiet=True))
        self.say(f"restored {done} file(s)")
        if done < len(rows):
            messagebox.showerror(TITLE, f"{len(rows) - done} file(s) could not be restored.")

    def win_sigs(self):
        t = self._top("Signatures")
        tk.Label(t, text="One per line:  <sha256> <name>", bg=BG, fg=DIM,
                 font=self.mono_s).pack(anchor="w", padx=8, pady=(8, 2))
        box = tk.Text(t, height=10, bg=BG, fg=TEXT, insertbackground=TEXT,
                      relief="flat", font=self.mono)
        box.pack(fill="both", expand=True, padx=8)

        def add():
            n = 0
            try:
                with db() as con:
                    for line in box.get("1.0", "end").splitlines():
                        parts = line.split(None, 1)
                        if len(parts) != 2:
                            continue
                        sha = parts[0].lower()
                        if len(sha) == 64 and all(c in HEX for c in sha):
                            cur = con.execute("INSERT OR IGNORE INTO sigs VALUES(?,?)",
                                              (sha, parts[1].strip()))
                            n += cur.rowcount
            except (sqlite3.Error, OSError) as exc:
                messagebox.showerror(TITLE, str(exc))
                return
            box.delete("1.0", "end")
            self.say(f"added {n} signature(s)")
            self._recount()
            self._refresh()

        def pull():
            self.say("pulling MalwareBazaar feed…")

            def work():
                try:
                    rows = fetch_bazaar()
                except Exception as exc:
                    self.q.put(("say", f"feed failed: {exc}"))
                    return
                if not rows:
                    self.q.put(("say", "feed returned no usable rows"))
                    return
                try:
                    with db() as con:
                        before = con.total_changes
                        con.executemany("INSERT OR IGNORE INTO sigs VALUES(?,?)", rows)
                        new = con.total_changes - before
                except (sqlite3.Error, OSError) as exc:
                    self.q.put(("say", f"insert failed: {exc}"))
                    return
                # Tk is not thread-safe: hand the recount to the UI thread
                self.q.put(("say", f"pulled {len(rows)} signatures ({new} new)"))
                self.q.put(("recount",))

            threading.Thread(target=work, daemon=True).start()

        row = tk.Frame(t, bg=BG)
        row.pack(pady=8)
        for label, cmd in (("ADD", add), ("PULL FROM MALWAREBAZAAR", pull)):
            tk.Button(row, text=label, command=cmd, bg=BTN, fg=TEXT,
                      activebackground=BTN, activeforeground=HI, relief="flat",
                      highlightthickness=1, highlightbackground=TEXT,
                      font=self.mono, cursor="hand2").pack(side="left", padx=(0, 6))

    def win_log(self):
        t = self._top("Log")
        box = tk.Text(t, bg=BG, fg=TEXT, relief="flat", font=self.mono, wrap="none")
        box.pack(fill="both", expand=True, padx=8, pady=8)
        try:
            with db() as con:
                rows = con.execute("SELECT ts,reason,orig FROM quar ORDER BY ts DESC").fetchall()
            box.insert("end", "\n".join(f"{ts}  {r}  {o}" for ts, r, o in rows) or "Empty.")
        except (sqlite3.Error, OSError) as exc:
            box.insert("end", f"Log error: {exc}")


def main():
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()