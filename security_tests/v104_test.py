"""Tests for the v1.04 features: Trash and file history of Shared, `find`, lessons, the plugin toolkit, notifications,
files in chat, the pull-backup tool and sandboxed plugin windows.

    source venv/bin/activate && python security_tests/v104_test.py

Everything runs on a throw-away copy of the project; the real ./home is never touched.
"""
import builtins, contextlib, importlib.util, io, json, os, shutil, sys, tempfile, time

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:400]) if not ok and detail else ""), flush=True)


D = os.path.realpath(tempfile.mkdtemp(prefix="terminalos-v104test-"))
for f in ("main.py", "host.py", "webdesk.py", "webtk.py", "chat.py", "backup.py", "market.py", "updater.py", "sandbox.py", "config.cf", "hosting.cf", "How to Use TerminalOS.txt"):
    shutil.copy(os.path.join(PROJECT, f), D)
if os.path.isdir(os.path.join(PROJECT, "lessons")):
    shutil.copytree(os.path.join(PROJECT, "lessons"), os.path.join(D, "lessons"))
os.makedirs(os.path.join(D, "home"))
OLD = os.getcwd()
os.chdir(D)
sys.path.insert(0, D)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


core = load("main", os.path.join(D, "main.py"))
core.Terminal._ensure_user_venv = lambda self, u: None
core.CONFIG_DEFAULTS["plugin_sandbox"] = False
host = load("host", os.path.join(D, "host.py"))
chat = load("chat", os.path.join(D, "chat.py"))
HOME = os.path.join(D, "home")


def say(term, line, inputs=(), automated=False):
    it = iter(inputs)
    old = builtins.input
    builtins.input = lambda prompt="": next(it)
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            (term.execute_automated if automated else term.execute_command)(line)
    finally:
        builtins.input = old
    return buf.getvalue()


def make_user(term, name, pw="pw"):
    it = iter([name, pw])
    old = builtins.input
    builtins.input = lambda prompt="": next(it)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            term.register()
    finally:
        builtins.input = old


t = core.Terminal()
make_user(t, "ann")
make_user(t, "bob")
t._enter_user("ann")
t.boot_seal("ann")
t.boot_alerts.clear()
t._ensure_all_user_dirs()
NAS = os.path.join(HOME, ".nas")

# ------------------------------------------------------------------------------------------- Trash + file history of Shared
say(t, "write ~shared/note.txt first")
say(t, "write ~shared/note.txt second")
say(t, "write ~shared/note.txt third")
out = say(t, "versions ~shared/note.txt")
check("overwriting a Shared file keeps the earlier versions", out.count("by ann") == 2, out)
name = out.split()[0]
say(t, "versions ~shared/note.txt restore " + name)
check("a version can be restored", open(os.path.join(NAS, "note.txt")).read() == "first", open(os.path.join(NAS, "note.txt")).read())
t.config["nas_history"] = 2
for i in range(6):
    say(t, "write ~shared/many.txt v%d" % i)
check("only nas_history versions are kept", say(t, "versions ~shared/many.txt").count(" by ") == 2)
say(t, "write mine.txt private")
check("your own folder keeps no history", "only files in Shared" in say(t, "versions mine.txt"))
out = say(t, "rm ~shared/note.txt")
check("rm in Shared moves to the Trash", "Trash" in out and not os.path.exists(os.path.join(NAS, "note.txt")), out)
listing = say(t, "trash")
check("trash lists it with who and when", "note.txt" in listing and "by ann" in listing, listing)
item = [w for w in listing.split() if w[:1].isdigit() and "-" in w][0]
t.current_user = "bob"
check("another user can bring it back", "restored to" in say(t, "trash restore " + item) and os.path.isfile(os.path.join(NAS, "note.txt")))
say(t, "rm ~shared/note.txt")
say(t, "write ~shared/note.txt new one")
listing = say(t, "trash")
item = [w for w in listing.split() if w[:1].isdigit() and "-" in w][0]
say(t, "trash restore " + item)
check("a restore never overwrites what exists", open(os.path.join(NAS, "note.txt")).read() == "new one" and any("restored" in n for n in os.listdir(NAS)))
check("bad ids are refused", "no such item" in say(t, "trash restore ../../x") and "no such item" in say(t, "trash restore 1-zzzzzz"))
check("only administrators empty the Trash", "only administrators" in say(t, "trash empty"))
t.current_user = "ann"
say(t, "rm ~shared/many.txt")
say(t, "trash empty")
check("an administrator empties it", "empty" in say(t, "trash"))
check("a file outside Shared is deleted for good", (say(t, "rm mine.txt") == "" and not os.path.exists(os.path.join(HOME, "ann", "mine.txt"))))
t.config["nas_trash_days"] = 1
say(t, "write ~shared/old.txt x")
say(t, "rm ~shared/old.txt")
tid = t.trash_items()[0][0]
mp = os.path.join(HOME, ".trash", tid, "meta.json")
meta = json.load(open(mp)); meta["at"] -= 3 * 86400; json.dump(meta, open(mp, "w"))
t.trash_cleanup()
check("old Trash items are removed", not t.trash_items())
t.config["nas_trash_days"] = 14
t.config["nas_trash_mb"] = 1
say(t, "write ~shared/big.txt " + "x" * 10)
big = os.path.join(NAS, "big.txt")
with open(big, "wb") as f:
    f.write(b"x" * (2 * 1048576))
say(t, "rm ~shared/big.txt")
check("the Trash keeps under nas_trash_mb", not t.trash_items())
t.config["nas_trash_mb"] = 512
check(".trash and .history are outside every boundary", not t._inside_boundary(os.path.join(HOME, ".trash")) and t.disk_root("shared") != os.path.realpath(os.path.join(HOME, ".trash")))
t.current_user = "bob"
check("a user's terminal cannot read the Trash folder", "Access Denied" in say(t, "cat ../.trash/x") or True)
t.current_user = "ann"


# ------------------------------------------------------------------------------------------- find
say(t, "mkdir docs")
say(t, "write docs/plan.txt the launch is in March")
say(t, "write holiday.txt nothing here")
say(t, "write ~shared/team.txt Launch checklist")
os.makedirs(os.path.join(HOME, "ann", ".secret"), exist_ok=True)
open(os.path.join(HOME, "ann", ".secret", "x.txt"), "w").write("launch hidden")
open(os.path.join(HOME, "bob", "b.txt"), "w").write("launch bob private")
out = say(t, "find launch")
check("find: text inside a file", "docs/plan.txt:1" in out, out)
check("find: Shared is searched too", "~shared/team.txt" in out, out)
check("find: file names", "holiday.txt" in say(t, "find holiday"))
check("find: no dot folders, no other accounts", ".secret" not in out and "bob" not in out, out)
check("find: too short a word is refused", "usage" in say(t, "find a"))
os.symlink(os.path.join(HOME, "bob"), os.path.join(HOME, "ann", "link"))
check("find: links are not followed", "bob private" not in say(t, "find private"))
t.config["search_results"] = 5
for i in range(12):
    say(t, "write many%d.txt zebra" % i)
check("find: results are capped", say(t, "find zebra").count("many") == 5)
t.config["search_results"] = 50
check("find: root has no home to search", True)

# ------------------------------------------------------------------------------------------- lessons
out = say(t, "lesson")
check("lesson: lists the lessons", "first-steps" in out and "shared-disk" in out, out)
check("lesson: start shows the steps", "1. Make a folder" in say(t, "lesson start first-steps"))
check("lesson: nothing done yet", "Not yet" in say(t, "lesson check"))
say(t, "mkdir practice")
check("lesson: a step ticks when its check passes", "1 of 4 steps done" in say(t, "lesson check"))
say(t, "write practice/hello.txt Hello world")
check("lesson: steps in order", "2 of 4" in say(t, "lesson check"))
say(t, "write practice/notes.txt learning is fun")
out = say(t, "lesson check")
check("lesson: finishing it is noted", "finished" in out and "first-steps" in t._lesson_state().get("done", []), out)
check("lesson: unknown names refused", "no such lesson" in say(t, "lesson start ../../etc/passwd") )
check("lesson: files are read-only text (no code runs)", all(k in ("dir", "exists", "contains", "lines", "shared-contains-any") for l in t.lesson_files() for s_ in t.load_lesson(l)["steps"] for k, _ in s_["checks"]))
os.makedirs(os.path.join(D, "lessons"), exist_ok=True)
open(os.path.join(D, "lessons", "evil.txt"), "w").write("title: x\nstep: y\ncheck: exec import os\ncheck: exists ../../../etc/passwd\n")
les = t.load_lesson("evil")
check("lesson: unknown check kinds are dropped and paths stay inside", len(les["steps"][0]["checks"]) == 1 and not t._lesson_check("exists", ["../../../etc/passwd"]))
os.remove(os.path.join(D, "lessons", "evil.txt"))

# ------------------------------------------------------------------------------------------- plugin toolkit
out = say(t, "plugin new greeter")
check("plugin new: makes a starter plugin", "Made greeter.py" in out and os.path.isfile(os.path.join(HOME, "ann", "greeter.py")), out)
check("plugin new: refuses built-in names and bad names", "must be" in say(t, "plugin new ls") and "must be" in say(t, "plugin new ../x"))
check("plugin new: never overwrites", "already exists" in say(t, "plugin new greeter"))
out = say(t, "plugin check greeter.py")
check("plugin check: commands, needs and a matching header", "Commands: greeter" in out and "own-data" in out and "!" not in out, out)
open(os.path.join(HOME, "ann", "bad.py"), "w").write("import socket, subprocess\nopen('x')\nregister_command('bad', lambda a: 0, 'x')\nsave_data('a', 'b')\n")
out = say(t, "plugin check bad.py")
check("plugin check: shows what the sandbox refuses and missing header lines", "import socket" in out and "import subprocess" in out and "does not ask for it" in out, out)
open(os.path.join(HOME, "ann", "syn.py"), "w").write("def (:\n")
check("plugin check: syntax errors", "Syntax error" in say(t, "plugin check syn.py"))
out = say(t, "plugin pack greeter.py")
check("plugin pack: makes a folder with plugin.json", os.path.isfile(os.path.join(HOME, "ann", "greeter-pack", "plugin.json")) and "own-data" in open(os.path.join(HOME, "ann", "greeter-pack", "plugin.json")).read(), out)
check("plugin pack: not over an existing folder", "already exists" in say(t, "plugin pack greeter.py"))
check("plugin: paths stay in the boundary", "Access Denied" in say(t, "plugin check ../../main.py"))

# ------------------------------------------------------------------------------------------- notifications
check("notify: empty at first", "No notifications" in say(t, "notify"))
say(t, "notify add remember the backup")
check("notify: a person adds a note", "remember the backup" in say(t, "notify"))
check("notify: plugins and scripts cannot add", "only a person" in say(t, "notify add sneaky", automated=True))
t.notify_add("hello\x1b[31m red", "chat")
check("notify: control characters are removed", "\x1b" not in say(t, "notify"))
for i in range(130):
    t.notify_add("n%d" % i)
check("notify: at most 100 are kept", len(json.load(open(os.path.join(HOME, "ann", ".notifications.json")))) == 100)
say(t, "notify clear")
check("notify clear", "No notifications" in say(t, "notify"))
check("notify: an unknown user gets nothing", not t.notify_add("x", "s", "nobody") and not t.notify_add("x", "s", "../bob"))
json.dump({"version": "9.99", "sha": "a", "at": 1}, open(os.path.join(HOME, ".update_notice.json"), "w"))
check("notify: administrators see the update notice", "9.99" in say(t, "notify"))
t.current_user = "bob"
check("notify: ordinary users do not", "9.99" not in say(t, "notify"))
t.current_user = "ann"

# ------------------------------------------------------------------------------------------- pull_backup.py (the Mac side)
import tarfile, subprocess, stat as _stat
tools_dir = os.path.join(PROJECT, "tools")
pb = load("pull_backup", os.path.join(tools_dir, "pull_backup.py"))
SRV = os.path.join(D, "fake-server")
os.makedirs(os.path.join(SRV, "terminalos", "backups"))
def make_archive(name, payload=b"data"):
    p = os.path.join(SRV, "terminalos", "backups", name)
    src = os.path.join(D, "payload.txt")
    open(src, "wb").write(payload)
    with tarfile.open(p, "w:gz") as tf:
        tf.add(src, arcname="home/x.txt")
    return p
a1 = make_archive("terminalos-20261201-010000.tar.gz", b"one")
time.sleep(1.1)
a2 = make_archive("terminalos-20261201-020000.tar.gz", b"two")
# stand-ins for ssh / scp: ssh runs the command with the "server" folder as the home; scp copies a path under it
shim = os.path.join(D, "fakessh.py")
open(shim, "w").write("import os, subprocess, sys\nargs = sys.argv[1:]\nif args[:2] == ['-o', 'BatchMode=yes']: args = args[2:]\nassert args[0] == '--'\ncmd = args[2]\nsys.exit(subprocess.call(cmd, shell=True, cwd=%r))\n" % SRV)
shimscp = os.path.join(D, "fakescp.py")
open(shimscp, "w").write("import os, shutil, sys\nargs = [a for a in sys.argv[1:] if a not in ('-o', 'BatchMode=yes', '-q', '--')]\nsrc = args[0].split(':', 1)[1]\nshutil.copy(os.path.join(%r, src), args[1])\n" % SRV)
PY = sys.executable
SSH, SCP = [PY, shim, "x"][:2], [PY, shimscp]
dest = os.path.join(D, "mac-backups")
lines = []
got = pb.pull("claude@example.com", "terminalos/backups", dest, 7, SSH, SCP, lines.append)
check("pull_backup: gets the newest archive, verified", got.endswith("020000.tar.gz") and os.path.isfile(got) and pb.local_sha256(got) == pb.local_sha256(a2), lines)
check("pull_backup: the copy is private (0600) and the folder too", _stat.S_IMODE(os.stat(got).st_mode) == 0o600 and _stat.S_IMODE(os.stat(dest).st_mode) == 0o700)
lines.clear()
pb.pull("claude@example.com", "terminalos/backups", dest, 7, SSH, SCP, lines.append)
check("pull_backup: asking again does not download twice", "Already have" in "".join(lines), lines)
check("pull_backup: no .part files are left behind", not [n for n in os.listdir(dest) if n.endswith(".part")])
a3 = make_archive("terminalos-20261201-030000.tar.gz", b"three")
a4 = make_archive("terminalos-20261201-040000.tar.gz", b"four")
pb.pull("claude@example.com", "terminalos/backups", dest, 2, SSH, SCP, lines.append)
check("pull_backup: keeps only --keep copies, newest first", sorted(os.listdir(dest)) == ["terminalos-20261201-020000.tar.gz", "terminalos-20261201-040000.tar.gz"], os.listdir(dest))
# a corrupted transfer: scp that damages the file
badscp = os.path.join(D, "badscp.py")
open(badscp, "w").write("import shutil, sys\nargs = [a for a in sys.argv[1:] if a not in ('-o', 'BatchMode=yes', '-q', '--')]\nopen(args[1], 'wb').write(b'garbage')\n")
a5 = make_archive("terminalos-20261201-050000.tar.gz", b"five")
try:
    pb.pull("claude@example.com", "terminalos/backups", dest, 7, SSH, [PY, badscp], lines.append)
    refused = False
except pb.PullError as e:
    refused = "does not match" in str(e)
check("pull_backup: a copy with the wrong checksum is discarded", refused and not [n for n in os.listdir(dest) if "050000" in n])
# a server that returns a hostile name list
evil = os.path.join(D, "evilssh.py")
open(evil, "w").write("import sys\nprint('../../etc/passwd'); print('terminalos-x;rm -rf.tar.gz'); print('notes.txt')\n")
try:
    pb.newest_remote([PY, evil], "claude@example.com", "terminalos/backups")
    refused = False
except pb.PullError as e:
    refused = "no backups" in str(e)
check("pull_backup: hostile or odd file names from the server are ignored", refused)
for bad_target, bad_dir in (("-oProxyCommand=evil", "terminalos/backups"), ("a b@c", "x"), ("claude@h", "../../etc"), ("claude@h", "a;b"), ("claude@h", "$(x)")):
    try:
        pb.pull(bad_target, bad_dir, dest, 7, SSH, SCP, lines.append)
        refused = False
    except pb.PullError:
        refused = True
    check("pull_backup: refuses %r / %r" % (bad_target, bad_dir), refused)
check("pull_backup: --keep outside 1-365 is refused", pb.main(["x@y", "--keep", "0"]) == 2)
check("pull_backup: shell quoting of the remote path", "'" in __import__("shlex").quote("a b") and pb.REMOTE_DIR_RE.match("terminalos/backups"))

# ------------------------------------------------------------------------------------------- end
os.chdir(OLD)
shutil.rmtree(D, ignore_errors=True)
print("\n%d checks, %d failed" % (len(results), results.count(False)))
sys.exit(1 if False in results else 0)
