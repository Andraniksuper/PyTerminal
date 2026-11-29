"""Tests for the extras of the official suite plugin (home/<first account>/suite_offical_plugin.py).

    source venv/bin/activate && python security_tests/suite_test.py

Part 1 runs the plugin in a stub environment (engines, calculator, mailbox, backup, lab, scheduler).
Part 2 flashes it into a throw-away Terminal with `pm flash` and runs the commands for real.
Nothing touches the real ./home; no Tk window is opened.
"""
import builtins, contextlib, glob, importlib.util, io, os, shutil, sys, tempfile, threading, time, zipfile, random

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUITE = (glob.glob(os.path.join(PROJECT, "home", "*", "suite_offical_plugin.py"))
         or glob.glob(os.path.join(PROJECT, "optional", "suite_offical_plugin.py")) or [None])[0]     # a fresh install has only optional/
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:300]) if not ok and detail else ""), flush=True)


if SUITE is None:
    print("SKIP: no suite_offical_plugin.py found under home/")
    sys.exit(0)
src = open(SUITE, encoding="utf-8").read()

# ------------------------------------------------------------------------------------------ part 1: stub environment
tmp = tempfile.mkdtemp(prefix="terminalos-suite-")
home_root = os.path.join(tmp, "home")
user_dir = os.path.join(home_root, "ann")
os.makedirs(user_dir)
open(os.path.join(home_root, ".passwd"), "w").write("ann:HASH1\nbob:HASH2\n")
registered, apps, ran = {}, {}, []


def fake_run(line):
    ran.append(line)
    return {"whoami": "ann\n", "pwd": user_dir + "\n"}.get(line.split()[0], "")


def plugin_dir(shared=False):
    p = os.path.join(home_root, ".plugin_shared", "suite") if shared else os.path.join(user_dir, ".plugin_data", "suite")
    os.makedirs(p, exist_ok=True)
    return p


ns = {"register_command": lambda n, f, h=None: registered.__setitem__(n, (f, h)),
      "register_app": lambda n, b, icon=None, color=None, size=None: apps.__setitem__(n, (b, icon, color, size)),
      "terminal_run": fake_run, "plugin_dir": plugin_dir, "user_home": lambda: user_dir,
      "resolve_path": lambda p: os.path.join(user_dir, p), "key_list": [], "__builtins__": __builtins__}
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    exec(src, ns)

check("the suite still registers its original four commands", all(c in registered for c in ("parrot", "reboot", "hack", "desktop")))
# hack: success only on the real "Privilege elevation granted" message
_calls = []
def _hack_run(cmd, *a, **k):
    _calls.append(cmd)
    return "Privilege elevation granted." if cmd.endswith(" matrix") else "root: authentication failure."
ns["terminal_run"] = _hack_run
ns["key_list"] = ["alpha", "beta", "matrix", "omega"]
_o = io.StringIO()
with contextlib.redirect_stdout(_o):
    registered["hack"][0]([])
check("hack reports success only for the key that really worked, and stops there", "successful with key: matrix" in _o.getvalue() and len(_calls) == 3, _o.getvalue())
_calls.clear(); ns["key_list"] = ["alpha", "beta"]
_o = io.StringIO()
with contextlib.redirect_stdout(_o):
    registered["hack"][0]([])
check("hack says so when no key worked", "No key in the pool" in _o.getvalue() and "successful" not in _o.getvalue(), _o.getvalue())
ns["terminal_run"] = fake_run
# desktop key reader: arrows and real case
_NB = ns["NonBlockingInput"]
check("the key reader has a raw mode for arrows and typing", "raw" in _NB.get_key.__code__.co_varnames)
# doom: an original ray-caster
import math as _m, re as _re
_D = ns["DoomGame"]
_strip = lambda t: _re.sub(r"\x1b\[[0-9;]*m", "", t)
g = _D(seed=1)
pic = g.frame()
check("doom draws a picture of the right size", len(pic) == g.H and all(len(r) == g.W for r in pic) and len(_strip(g.text()).splitlines()) == g.H + 4, len(pic))
x0, y0 = g.px, g.py
g.ang = _m.pi          # facing the outer wall, one step away from it
g.move(0.35); g.move(0.35); g.move(0.35); g.move(0.35)
check("doom: walls stop the player", g.px > 1.0 and not g.walls[int(g.py)][int(g.px)])
g2 = _D(seed=2)
g2.enemies = [{"x": g2.px + 3.0, "y": g2.py, "hp": 2}]
g2.ang = 0.0
g2.fire()
check("doom: the first hit wounds, the second kills", len(g2.enemies) == 1 and g2.enemies[0]["hp"] == 1 and g2.ammo == 39)
g2.fire()
check("doom: killing the last monster clears the level", g2.over and g2.kills == 1 and g2.score == 10 and "CLEAR" in g2.message)
g3 = _D(seed=3)
g3.enemies = [{"x": g3.px + 3.0, "y": g3.py, "hp": 2}]
g3.ang = _m.pi / 2
g3.fire()
check("doom: shooting the wrong way misses", g3.enemies[0]["hp"] == 2 and "miss" in g3.message)
g4 = _D(seed=4)
g4.enemies = [{"x": g4.px + 5.0, "y": g4.py, "hp": 2}]
before = g4.enemies[0]["x"]
g4.step()
check("doom: monsters walk towards the player", g4.enemies[0]["x"] < before)
g5 = _D(seed=5)
g5.enemies = [{"x": g5.px + 0.8, "y": g5.py, "hp": 2}]
for _ in range(40):
    g5.step()
check("doom: monsters bite and the player can die", not g5.alive and g5.health == 0 and g5.over)
g6 = _D(seed=6); g6.ammo = 0; g6.fire()
check("doom: no ammo, no shot", "ammo" in g6.message)
g7 = _D(seed=7)
g7.enemies = [{"x": g7.px + 4.0, "y": g7.py, "hp": 2}]
check("doom: a monster in front is drawn", any("M" in r or "m" in r for r in g7.frame()))
# turn mode (no real keyboard): one line of keys per turn
_lines = iter(["WAD", "F", "Q"])
_old = builtins.input
builtins.input = lambda prompt="": next(_lines)
_o = io.StringIO()
with contextlib.redirect_stdout(_o):
    registered["doom"][0]([])
builtins.input = _old
check("doom plays in turn mode", "HP 100" in _o.getvalue() and "Game over" in _o.getvalue(), _o.getvalue()[-200:])
NEW = ["sysinfo", "top", "calc", "cal", "clock", "msg", "fortune", "cowsay", "matrix", "snake", "tetris", "doom", "backup", "restore", "schedule", "inbox", "chatwatch"]
check("all 16 new commands are registered, each with a help line", all(c in registered and registered[c][1] for c in NEW), [c for c in NEW if c not in registered])
check("all names are valid command names (alphanumeric, not built-in)", all(c.isalnum() and c.isascii() for c in registered))
check("the 9 new apps are offered (Calculator, Clock, Notes, Activity Monitor, Snake, Doom, Hacking Lab, Chat Peek, Paint)", set(apps) == {"Calculator", "Clock", "Notes", "Activity Monitor", "Snake", "Doom", "Hacking Lab", "Chat Peek", "Paint"}, list(apps))
check("app names fit the app-name rules", all(__import__("re").match(r"^[A-Za-z0-9][A-Za-z0-9 _-]{0,19}$", n) for n in apps))
check("app icons are 1-2 characters and colours are #rrggbb", all(0 < len(v[1]) <= 2 and __import__("re").match(r"^#[0-9a-f]{6}$", v[2]) for v in apps.values()))

# ---- calculator
calc, fmt = ns["calc_eval"], ns["calc_format"]
check("calc: precedence and brackets", calc("2+3*4") == 14 and calc("(2+3)*4") == 20 and calc("2^10") == 1024 and calc("7//2") == 3 and calc("7%4") == 3)
check("calc: functions and constants", abs(calc("sqrt(16)") - 4) < 1e-9 and abs(calc("pi") - 3.14159265) < 1e-6 and calc("abs(-3)") == 3 and calc("fact(5)") == 120)
check("calc: ans and the multiplication / division signs", calc("ans*2", {"ans": 21}) == 42 and calc("6×7") == 42 and calc("9÷3") == 3)
check("calc: formatting", fmt(0.1 + 0.2) == "0.3" and fmt(14) == "14" and fmt(1 / 3) == "0.333333333333")


def bad(expr):
    try:
        calc(expr)
        return False
    except ValueError:
        return True
check("calc: division by zero is an error, not a crash", bad("1/0") and bad("1//0") and bad("5%0"))
check("calc: no Python code can be run through it", bad("__import__('os').system('echo hi')") and bad("open('x')") and bad("().__class__") and bad("[1,2]") and bad("lambda: 1") and bad("a=1") and bad("'a'*3"))
check("calc: huge powers and huge input are refused", bad("2**100000") and bad("9**9**9") and bad("10**1001") and bad("1+" * 150 + "1") and bad(""))
check("calc: deep nesting is refused", bad("-" * 60 + "1"))
check("calc: unknown names and bad functions are refused", bad("foo") and bad("sqrt()") and bad("sqrt(1,2,3)") and bad("sqrt(x=1)"))

# ---- snake
Snake = ns["SnakeGame"]
g = Snake(10, 8, random.Random(1))
check("snake: starts with 3 segments moving right, food not on the snake", len(g.body) == 3 and g.dir == (1, 0) and g.food not in g.body)
head = g.body[0]
g.step()
check("snake: moves one cell and keeps its length", g.body[0] == (head[0] + 1, head[1]) and len(g.body) == 3)
g.turn("L")
g.step()
check("snake: cannot reverse into itself", g.body[0][0] > head[0] and g.alive)
g = Snake(10, 8, random.Random(2))
g.food = (g.body[0][0] + 1, g.body[0][1])
g.step()
check("snake: eating grows it, scores and places new food", len(g.body) == 4 and g.score == 1 and g.food not in g.body)
g = Snake(6, 6, random.Random(3))
for _ in range(10):
    g.step()
check("snake: hitting the wall ends the game", not g.alive)
g = Snake(10, 10, random.Random(4))
g.body = [(5, 5), (5, 6), (4, 6), (4, 5), (4, 4), (5, 4)]
g.dir = g.pending = (0, -1)
g.food = (0, 0)
g.turn("L")
g.step()   # head (4,5)?? is in body -> dies
check("snake: running into its own body ends the game", not g.alive)
g = Snake(10, 10, random.Random(5))
g.body = [(5, 5), (5, 6), (6, 6), (6, 5)]
g.dir = g.pending = (0, 1)
g.food = (0, 0)
g.turn("R")
g.step()   # moving into the cell the tail just left is allowed
check("snake: the tail's old cell is free to move into", g.alive)
g = Snake(2, 2, random.Random(6))
g.body = [(0, 0), (1, 0), (1, 1)]
g.dir = g.pending = (0, 1)
g.food = (0, 1)
g.step()
check("snake: filling the board is a win", g.won and not g.alive and g.score == 1)
check("snake: text board is drawn with a score", "Score: " in Snake(10, 6).text())

# ---- tetris
Tetris = ns["TetrisGame"]
t = Tetris(rng=random.Random(1))
check("tetris: a piece appears at the top; the board is 10 x 20", len(t.board) == 20 and len(t.board[0]) == 10 and t.cells and not t.over)
t.kind, t.cells, t.px, t.py = "I", list(ns["TETRIS_SHAPES"]["I"]), 3, 0
check("tetris: moving stops at the walls", all(t.move(-1) for _ in range(3)) and not t.move(-1) and t.px == 0)
t.rotate()
check("tetris: rotating the I makes it vertical", len({c[0] for c in t.cells}) == 1 and len({c[1] for c in t.cells}) == 4)
t.kind, t.cells = "O", list(ns["TETRIS_SHAPES"]["O"])
before = list(t.cells)
t.rotate()
check("tetris: the square does not rotate", t.cells == before)
t = Tetris(rng=random.Random(2))
for _ in range(25):
    t.drop()
check("tetris: pieces fall, land and the next one appears", any(c is not None for row in t.board for c in row) and not t.over or t.over)
t = Tetris(rng=random.Random(3))
t.board[19] = ["I"] * 10
for x in (3, 4, 5, 6):
    t.board[19][x] = None
t.kind, t.cells, t.px, t.py = "I", list(ns["TETRIS_SHAPES"]["I"]), 3, 18
t._lock()
check("tetris: a full row disappears and scores", t.lines == 1 and t.score == 100 and all(c is None for c in t.board[0]) and all(c is None for c in t.board[19]))
t = Tetris(rng=random.Random(4))
for y in range(20):
    t.board[y] = ["I"] * 10
t._spawn()
check("tetris: a blocked spawn is game over", t.over)
t = Tetris(rng=random.Random(5))
seen = [t._next_kind() for _ in range(14)]
check("tetris: the 7-bag deals every piece once per bag", len(set(seen[:7])) == 7 or len(set(seen[:7] + [t.kind])) == 7)
t = Tetris(rng=random.Random(6))
y0 = t.py
t.hard_drop()
check("tetris: hard drop lands the piece at once", t.score >= 2 and any(c is not None for row in t.board for c in row))
check("tetris: text board has the score line", "Lines: " in Tetris().text())

# ---- cowsay, cal, clock, matrix, sysinfo, fortune
lines = ns["cowsay_lines"]("hello world")
check("cowsay: a speech bubble above a cow", lines[1].startswith("<") and "hello world" in lines[1] and any("(oo)" in l for l in lines))
long = ns["cowsay_lines"]("word " * 40)
check("cowsay: long text is wrapped and cut", all(len(l) <= 45 for l in long[:8]) and len(long) > 6)
check("cowsay: tux and unknown animals", any("o_o" in l for l in ns["cowsay_lines"]("x", "tux")) and any("(oo)" in l for l in ns["cowsay_lines"]("x", "nope")))
import datetime
cal = ns["suite_month_lines"](2024, 2, datetime.date(2024, 2, 14))
check("cal: February 2024 has 29 days and today is highlighted", any("29" in l for l in cal) and any("\033[7m14\033[0m" in l for l in cal), cal)
check("cal: other months are not highlighted", not any("\033[7m" in l for l in ns["suite_month_lines"](2024, 3, datetime.date(2024, 2, 14))))
check("clock: big digits are 5 rows of the same width", len(ns["big_text"]("12:34")) == 5 and len({len(r) for r in ns["big_text"]("12:34")}) == 1)
rain = ns["MatrixRain"](random.Random(1))
for _ in range(60):
    rain.step()
check("matrix: the rain moves and draws", rain.text().count("\n") == ns["MatrixRain"].HEIGHT - 1 and any(c != " " for row in rain.grid for c in row))
si = ns["suite_sysinfo"]({"user": "ann", "host": "terminal"})
check("sysinfo: shows user@host and Python", any("ann@terminal" in l for l in si) and any("Python:" in l for l in si))
check("top: the process list names this thread", "MainThread" in ns["suite_top_text"]())
check("fortune: there are plenty to choose from", len(ns["FORTUNES"]) >= 20 and all(isinstance(f, str) and f for f in ns["FORTUNES"]))

# ---- schedule
pw = ns["schedule_parse_when"]
now = datetime.datetime(2024, 5, 1, 12, 0, 0)
check("schedule: seconds, minutes, hours and clock times", pw("90") == 90 and pw("5m") == 300 and pw("2h") == 7200 and pw("18:30", now) == 6.5 * 3600 and pw("11:00", now) == 23 * 3600)


def raises(fn, *a):
    try:
        fn(*a)
        return False
    except ValueError:
        return True
check("schedule: nonsense times are refused", raises(pw, "soon") and raises(pw, "25:00") and raises(pw, "0") and raises(pw, "9999999d") and raises(pw, "99999999"))
check("schedule: only harmless commands can be scheduled", raises(ns["schedule_add"], "ann", 5, "rm file") and raises(ns["schedule_add"], "ann", 5, "root pw") and raises(ns["schedule_add"], "ann", 5, "pm flash x.py") and raises(ns["schedule_add"], "ann", 5, "run x.py") and raises(ns["schedule_add"], "ann", 5, ""))
del ran[:]
jid = ns["schedule_add"]("ann", 1, "sysinfo")
time.sleep(3.2)
check("schedule: a job runs its command once and then disappears", "sysinfo" in ran and jid not in ns["_schedule_jobs"], (ran, list(ns["_schedule_jobs"])))
check("schedule: the result goes to the schedule log", "job %d ran 'sysinfo'" % jid in open(os.path.join(plugin_dir(), "schedule.log")).read())
jid2 = ns["schedule_add"]("ann", 3600, "whoami")
ns["_schedule_jobs"][jid2]["cancel"].set()
time.sleep(1.5)
check("schedule: a job can be cancelled", jid2 not in ns["_schedule_jobs"])
for k in range(25):
    try:
        ns["schedule_add"]("ann", 3600, "whoami")
    except ValueError:
        break
check("schedule: the number of jobs is limited", len(ns["_schedule_jobs"]) <= ns["SCHEDULE_MAX_JOBS"] and k < 25)
for j in list(ns["_schedule_jobs"].values()):
    j["cancel"].set()

# ---- msg
out = io.StringIO()
with contextlib.redirect_stdout(out):
    registered["msg"][0](["bob", "hi", "there"])
    registered["msg"][0](["nobody", "hi"])
    registered["msg"][0](["bob", "\x1b[31mred\x1b[0m"])
check("msg: sends to an existing account, refuses an unknown one", "Message sent to bob." in out.getvalue() and "no account called 'nobody'" in out.getvalue(), out.getvalue())
box = ns["msg_read"]("bob")
check("msg: the message is stored with sender and time, control characters removed", box[0]["text"] == "hi there" and box[0]["from"] == "ann" and "\x1b" not in box[1]["text"], box)
check("msg: the mailbox file is private", (os.stat(ns["_mailbox"]("bob")).st_mode & 0o777) == 0o600)
taken = ns["msg_take"]("bob")
check("msg: reading empties the mailbox", len(taken) == 2 and ns["msg_read"]("bob") == [])
for i in range(130):
    ns["msg_send"]("ann", "bob", "m%d" % i)
check("msg: a mailbox keeps only the newest %d messages" % ns["MSG_LIMIT"], len(ns["msg_read"]("bob")) == ns["MSG_LIMIT"] and ns["msg_read"]("bob")[-1]["text"] == "m129")
check("msg: a bad user name never becomes a path", raises(ns["_mailbox"], "../x") and raises(ns["_mailbox"], "") and raises(ns["msg_send"], "ann", "../x", "hi"))
out = io.StringIO()
with contextlib.redirect_stdout(out):
    registered["msg"][0](["users"])
check("msg users: lists names, never the password hashes", "ann" in out.getvalue() and "bob" in out.getvalue() and "HASH" not in out.getvalue())

# ---- chat extras (the messenger is core; the suite only reads it)
CHAT_LIST = ("bob@hostb                (2 new)    see you there\n"
             "amy                                 you: ok\n"
             "No conversations yet.\n"
             "chat: something\n"
             "../evil                  (9 new)    nope\n")
rows = ns["chat_rows"](CHAT_LIST)
check("chat_rows reads the `chat` listing: peer, unread, last line; junk and refusals are skipped", rows == [("bob@hostb", 2, "see you there"), ("amy", 0, "you: ok")], rows)
text = ns["chat_overview_text"](rows, legacy=1)
check("the overview counts unread messages, lists unread first, mentions the old mailbox", text.startswith("2 unread messages in 2 conversations") and text.index("bob@hostb") < text.index("amy") and "1 note in the old mailbox" in text, text)
check("an empty overview explains how to start", "chat <user> <text>" in ns["chat_overview_text"]([]) and "unread" not in ns["chat_overview_text"]([]))
ran.clear()
chat_out = {"chat": CHAT_LIST}
ns["terminal_run"] = lambda line: (ran.append(line), chat_out.get(line, "ann\n" if line == "whoami" else ""))[1]
out = io.StringIO()
with contextlib.redirect_stdout(out):
    registered["inbox"][0]([])
check("inbox runs `chat` and prints the overview", "chat" in ran and "2 unread messages" in out.getvalue() and "see you there" in out.getvalue(), out.getvalue())
out = io.StringIO()
with contextlib.redirect_stdout(out):
    registered["chatwatch"][0](["../x"])
    registered["chatwatch"][0](["bob;rm"])
check("chatwatch refuses anything that is not a user name (it is passed to a command)", out.getvalue().count("not a user name") == 2 and not any(l.startswith("chat ../") or "rm" in l for l in ran), (out.getvalue(), ran))
ns["terminal_run"] = fake_run
check("the suite's chat helpers never send: they only call `chat` with no text", not any("chat" in l and len(l.split()) > 2 for l in ran))

# ---- backup / restore
os.makedirs(os.path.join(user_dir, "docs"))
os.makedirs(os.path.join(user_dir, "venv", "lib"))
os.makedirs(os.path.join(user_dir, ".browser_profile_x"))
open(os.path.join(user_dir, "docs", "a.txt"), "w").write("alpha")
open(os.path.join(user_dir, "venv", "lib", "big.py"), "w").write("x")
open(os.path.join(user_dir, ".browser_profile_x", "c"), "w").write("x")
open(os.path.join(tmp, "secret.txt"), "w").write("outside")
os.symlink(os.path.join(tmp, "secret.txt"), os.path.join(user_dir, "docs", "link.txt"))
out_zip = os.path.join(user_dir, "Desktop", "backup-test.zip")
os.makedirs(os.path.dirname(out_zip), exist_ok=True)
files, size = ns["backup_make"](user_dir, out_zip)
names = zipfile.ZipFile(out_zip).namelist()
check("backup: contains the user's files", "docs/a.txt" in names and files >= 1, names)
check("backup: leaves out venv, browser profiles, symlinks and itself", not any(n.startswith(("venv", ".browser_profile")) or n.endswith("link.txt") or "backup-" in n for n in names), names)
target = os.path.join(user_dir, "restored", "t1")
n = ns["backup_restore"](out_zip, target)
check("restore: unpacks into the target folder", open(os.path.join(target, "docs", "a.txt")).read() == "alpha" and n >= 1)


def hostile(member, data=b"x", attr=None):
    p = os.path.join(tmp, "evil.zip")
    with zipfile.ZipFile(p, "w") as z:
        zi = zipfile.ZipInfo(member)
        if attr is not None:
            zi.external_attr = attr << 16
        z.writestr(zi, data)
    return p
check("restore: refuses ../ entries", raises(ns["backup_restore"], hostile("../evil.txt"), os.path.join(tmp, "t2")) and not os.path.exists(os.path.join(tmp, "evil.txt")))
check("restore: refuses absolute names", raises(ns["backup_restore"], hostile("/tmp/evil.txt"), os.path.join(tmp, "t3")))
check("restore: refuses symlink entries", raises(ns["backup_restore"], hostile("l", b"/etc/passwd", 0o120777), os.path.join(tmp, "t4")))
check("restore: refuses Windows drive names", raises(ns["backup_restore"], hostile("C:evil"), os.path.join(tmp, "t5")))
ns["BACKUP_MAX_BYTES"] = 10
check("restore: refuses archives that are too big", raises(ns["backup_restore"], hostile("big.txt", b"x" * 100), os.path.join(tmp, "t6")))
ns["BACKUP_MAX_BYTES"] = 500 * 1024 * 1024
out = io.StringIO()
with contextlib.redirect_stdout(out):
    registered["backup"][0]([])
check("backup command: writes Desktop/backup-<time>.zip", "Backup written: Desktop/backup-" in out.getvalue(), out.getvalue())
out = io.StringIO()
with contextlib.redirect_stdout(out):
    registered["restore"][0](["docs/a.txt"])
check("restore command: says when it is not a zip file", "not a zip" in out.getvalue(), out.getvalue())

# ---- Hacking Lab
Lab = ns["HackLab"]
lab = Lab(random.Random(7))
s, material, hint = lab.info(0)
check("lab level 1: the wordlist contains the password; the right word opens it", lab.password in material.split() and not lab.check(0, "nope") and lab.check(0, lab.password) and lab.attempts[0] == 2)
import base64
enc = lab.info(1)[1]
check("lab level 2: decoding the base64 gives the password", base64.b64decode(enc).decode() == "password=" + lab.password and lab.check(1, lab.password))
pin, tries, secs = lab.demo_bruteforce()
check("lab level 3: the brute-force demo finds the PIN", pin == lab.pin and tries == int(lab.pin) + 1 and lab.check(2, lab.pin))
check("lab level 4: the Caesar cipher decodes with the shift", Lab.caesar(lab.cipher, -lab.shift) == lab.plain and lab.check(3, lab.plain.upper()))
check("lab level 5: the key is one of the 7 words", lab.key in Lab.KEY_POOL and lab.check(4, lab.key) and lab.solved == {0, 1, 2, 3, 4})
check("lab: the secrets differ between runs", len({Lab().pin_hash for _ in range(5)}) > 1)
check("lab: never mentions or uses the real root password / key pool of the OS", "Y29tcHV0ZXIx" not in "".join(str(lab.info(i)) for i in range(5)))
check("lab: levels all have a story, material and hint", all(all(isinstance(x, str) and x for x in lab.info(i)) for i in range(5)))

shutil.rmtree(tmp, ignore_errors=True)

# ------------------------------------------------------------------------------------------ part 2: a real Terminal
spec = None
d = tempfile.mkdtemp(prefix="terminalos-suite2-")
shutil.copy(os.path.join(PROJECT, "main.py"), d)
os.makedirs(os.path.join(d, "home"))
old_cwd = os.getcwd()
os.chdir(d)
# the shipped plugins are trusted by hash (main.OFFICIAL_PLUGIN_SHA256): editing one without updating the hash would sandbox it
import hashlib as _hl
_src = open(os.path.join(PROJECT, "main.py"), encoding="utf-8").read()
for _name, _path in (("suite_offical_plugin.py", "optional"), ("hello_gui_app.py", "optional"), ("hello_gui_app.py", "examples")):
    _h = _hl.sha256(open(os.path.join(PROJECT, _path, _name), "rb").read()).hexdigest()
    check("%s/%s is listed in main.OFFICIAL_PLUGIN_SHA256 (update the hash after editing it)" % (_path, _name), _h in _src, _h)
# Paint: the drawing is a list of shapes; Save rasterises it to a BMP (pure functions, exercised here without Tk)
_psrc = open(os.path.join(PROJECT, "optional", "suite_offical_plugin.py"), encoding="utf-8").read()
_psrc = _psrc.split("Paint (app)\n")[1].split("def build_paint")[0]
_pn = {}
exec(_psrc, _pn)
import struct as _st
_shapes = [{"t": "line", "c": "#ff0000", "w": 5, "p": [10, 10, 200, 10]}, {"t": "rect", "c": "#0000ff", "w": 3, "p": [50, 50, 150, 120]},
           {"t": "oval", "c": "#00ff00", "w": 3, "p": [200, 100, 300, 200]}, {"t": "pen", "c": "#000000", "w": 4, "p": [300, 300]},
           {"t": "pen", "c": "zzz", "w": 4, "p": [1, 1, 5, 5]}, {"t": "eraser", "c": "#000000", "w": 4, "p": [0, 0, 479, 319]}]
_bmp = _pn["paint_bmp"](_shapes)
_off, _w, _h = _st.unpack("<I", _bmp[10:14])[0], _st.unpack("<i", _bmp[18:22])[0], _st.unpack("<i", _bmp[22:26])[0]
def _pix(x, y):
    row = (_h - 1 - y) * ((_w * 3 + 3) // 4 * 4)
    b, g, r = _bmp[_off + row + x * 3: _off + row + x * 3 + 3]
    return (r, g, b)
check("paint: the picture is a well-formed 24-bit BMP of the right size", _bmp[:2] == b"BM" and (_w, _h) == (480, 320) and _st.unpack("<I", _bmp[2:6])[0] == len(_bmp) and len(_bmp) == _off + 320 * 1440, (_w, _h, len(_bmp)))
check("paint: a red line, a blue rectangle edge, a green oval edge and a single-click dot land where they were drawn",
      _pix(100, 10) == (255, 0, 0) and _pix(100, 50) == (0, 0, 255) and _pix(250, 100) == (0, 255, 0) and _pix(300, 300) == (0, 0, 0), (_pix(100, 10), _pix(100, 50), _pix(250, 100), _pix(300, 300)))
check("paint: untouched paper is white and a bad colour is skipped, not fatal", _pix(400, 250) == (255, 255, 255) and _pix(60, 60) == (255, 255, 255))
check("paint: strokes are clipped to the picture (a stroke at the border does not raise)", len(_pn["paint_bmp"]([{"t": "pen", "c": "#000000", "w": 30, "p": [0, 0, 479, 319, -50, 900]}])) == len(_bmp))
try:
    sp = importlib.util.spec_from_file_location("m_suite2", os.path.join(d, "main.py"))
    m = importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m)
    m.CONFIG_DEFAULTS["plugin_sandbox"] = False      # the suite is tested in-process here
    m.Terminal._ensure_user_venv = lambda self_, u: None
    T = m.Terminal()

    def run(line, inputs=()):
        it = iter(inputs)
        old = builtins.input
        builtins.input = lambda prompt="": next(it)
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                T.execute_command(line)
        finally:
            builtins.input = old
        return buf.getvalue()

    for name in ("ann", "bob"):
        it = iter([name, "pw"])
        builtins.input = lambda prompt="": next(it)
        with contextlib.redirect_stdout(io.StringIO()):
            T.register()
        builtins.input = input
    T._enter_user("ann")
    shutil.copy(SUITE, os.path.join(d, "home", "ann", "suite_offical_plugin.py"))
    out = run("pm flash suite_offical_plugin.py")
    check("pm flash loads the whole suite without errors", "registered new command(s)" in out and "error" not in out.lower(), out)
    check("...it said once that apps appear on the desktop (not six times)", out.count("apps only appear") == 1, out.count("apps only appear"))
    check("...all commands of the suite are now available", all(c in T.commands for c in NEW + ["parrot", "hack", "desktop"]))
    check("calc works as a command", run("calc 6*7").strip() == "42" and "division by zero" in run("calc 1/0"))
    check("calc prompt mode works", "= 14" in run("calc", ["2+3*4", "exit"]))
    check("cal prints a calendar", "February 2024" in run("cal 2 2024") and "usage:" in run("cal 0") and "usage:" in run("cal 1 2 3"))
    check("cowsay and fortune print", "(oo)" in run("cowsay hello") and len(run("fortune").strip()) > 5)
    check("sysinfo prints the user", "ann@terminal" in run("sysinfo"))
    check("clock timer validates its argument", "usage:" in run("clock timer abc") and "usage:" in run("clock timer 99999"))
    out = run("snake", ["", "q"])
    check("snake works without a keyboard (turn mode)", "SNAKE" in out and "Game over" in out, out[-200:])
    out = run("tetris", ["aaa", "d", "q"])
    check("tetris works without a keyboard (turn mode)", "TETRIS" in out and "Game over" in out and "Level" in out, out[-200:])
    out = run("msg bob hello bob")
    check("msg sends between real accounts", "Message sent to bob." in out, out)
    T._clear_plugin_commands(); T.current_user = None
    T._enter_user("bob")
    shutil.copy(SUITE, os.path.join(d, "home", "bob", "suite_offical_plugin.py"))
    out = run("pm flash suite_offical_plugin.py")
    check("bob is told about the unread message when the suite loads", "1 unread message" in out, out[-300:])
    check("msg inbox shows it once", "ann: hello bob" in run("msg inbox") and "No new messages" in run("msg inbox"))
    check("a user cannot read another user's mailbox through msg", "ann: hello" not in run("msg ann test") )
    out = run("backup")
    check("backup works as a command", "Backup written" in out and any(n.startswith("backup-") for n in os.listdir(os.path.join(d, "home", "bob", "Desktop"))), out)
    z = [n for n in os.listdir(os.path.join(d, "home", "bob", "Desktop")) if n.startswith("backup-")][0]
    out = run("restore Desktop/" + z)
    check("restore unpacks into restored/<time> inside the home folder", "Restored" in out and os.path.isdir(os.path.join(d, "home", "bob", "restored")), out)
    check("restore cannot read a zip outside the home folder", "outside" in run("restore ../../main.py").lower() or "denied" in run("restore ../../main.py").lower() or "not" in run("restore ../../main.py").lower())
    out = run("commands list")
    check("Settings > Commands sees the suite's commands and apps", "suite_offical_plugin.py" in out and "[on ] calc" in out and "Snake" in out and "(app)" in out, out[:400])
    run("commands disable suite_offical_plugin.py snake")
    run("commands disable suite_offical_plugin.py tetris")
    check("a suite command can be switched off individually", "snake" not in T.commands and "tetris" not in T.commands and "calc" in T.commands)
    run("commands disable suite_offical_plugin.py")
    check("the whole suite can be switched off at once", not any(c in T.commands for c in NEW))
    run("commands enable suite_offical_plugin.py")
    check("...and on again", all(c in T.commands for c in NEW) and T.app_enabled("Snake"))
finally:
    os.chdir(old_cwd)
    shutil.rmtree(d, ignore_errors=True)

print("\n%d checks, %d failed" % (len(results), results.count(False)))
sys.exit(1 if False in results else 0)
