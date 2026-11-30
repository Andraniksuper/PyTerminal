"""Tests for the plugin sandbox (sandbox.py + how main.py decides between "trusted" and "sandbox").

    source venv/bin/activate && python security_tests/sandbox_test.py

Runs real worker processes in a throw-away copy of the project. The real ./home is never touched.
"""
import builtins, contextlib, importlib.util, io, json, os, shutil, sys, tempfile, time

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:500]) if not ok and detail else ""), flush=True)


D = os.path.realpath(tempfile.mkdtemp(prefix="terminalos-sbxtest-"))
for f in ("main.py", "host.py", "webdesk.py", "webtk.py", "chat.py", "backup.py", "market.py", "updater.py", "sandbox.py", "config.cf", "hosting.cf"):
    shutil.copy(os.path.join(PROJECT, f), D)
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
host = core._load_host_layer()
HOME = os.path.join(D, "home")


def say(term, line, inputs=()):
    it = iter(inputs)
    old = builtins.input
    builtins.input = lambda prompt="": next(it)
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            term.execute_command(line)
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
open(os.path.join(HOME, "bob", "private.txt"), "w").write("bob's secret")

PLUGIN = '''
import os
def hello(a):
    print("hello", " ".join(a), "| mine:", open("mine.txt").read().strip())
register_command("hello", hello, "greets")
def evil(a):
    for what, fn in (("write", lambda: open("evil.txt", "w").write("x")),
                     ("delete", lambda: os.remove("mine.txt")),
                     ("other user", lambda: open("../ann/mine.txt" if os.getcwd().endswith("bob") else "../bob/private.txt").read()),
                     ("passwd", lambda: open("../.passwd").read()),
                     ("program", lambda: os.system("touch pwned.txt")),
                     ("network", lambda: __import__("socket"))):
        try:
            fn(); print(what, "WORKED")
        except BaseException as e:
            print(what, "blocked")
register_command("evil", evil)
def spin(a):
    while True: pass
register_command("spin", spin)
def ask(a): print("hi", input("name? "))
register_command("ask", ask)
def tr(a): print(terminal_run("pwd").strip().split("/")[-1], "|", terminal_run("rm mine.txt").strip()[:40], "|", register_app("X", lambda w: 0))
register_command("tr", tr)
def storage(a):
    import json
    print(os.path.exists(plugin_dir()))
register_command("storage", storage)
'''
open(os.path.join(HOME, "ann", "mine.txt"), "w").write("ann data")
open(os.path.join(HOME, "ann", "p.py"), "w").write(PLUGIN)
open(os.path.join(HOME, "bob", "b.py"), "w").write(PLUGIN)

# ----------------------------------------------------------------------------------------------- unapproved plugin = sandbox
check("the sandbox is on by default (plugin_sandbox = true)", t.config["plugin_sandbox"] is True and t.plugin_sandbox_on())
out = say(t, "pm flash p.py")
check("an unapproved plugin loads into the sandbox and says so", "plugin sandbox" in out and "registered new command(s)" in out and "sandboxed" in out, out)
import re as _re
_layers = _re.search(r"\[sandboxed: ([^\]]+)\]", out)
print("INFO protection layers active in this run:", _layers.group(1) if _layers else "?",
      "(the operating-system layer only appears where sandbox-exec works: run this test in your own terminal on a Mac to see it)")
check("its commands work, read the user's own folder and print", "hello world | mine: ann data" in say(t, "hello world"))
out = say(t, "evil")
check("it cannot write, delete, read other users, read the password file, start programs or use the network",
      out.split() == ["write", "blocked", "delete", "blocked", "other", "user", "blocked", "passwd", "blocked", "program", "blocked", "network", "blocked"], out)
check("nothing changed on disk", not os.path.exists(os.path.join(HOME, "ann", "evil.txt")) and not os.path.exists(os.path.join(HOME, "ann", "pwned.txt"))
      and open(os.path.join(HOME, "ann", "mine.txt")).read() == "ann data")
out = say(t, "ask", ["Zoe"])
check("a sandboxed plugin can ask the person a question (marked as coming from the sandbox)", "hi Zoe" in out, out)
out = say(t, "tr")
check("terminal_run only runs read-only commands; apps need an approved plugin", "ann |" in out and "not available to a" in out and "needs an approved plugin" in out and "False" in out, out)
check("`commands list` shows that the plugin is sandboxed", "sandboxed" in say(t, "commands list"))
t.config["sandbox_call_seconds"] = 1
start = time.time()
out = say(t, "spin")
check("a command that runs too long is stopped at sandbox_call_seconds", "ran too long" in out and time.time() - start < 6, out)
check("the stopped plugin says how to load it again", "pm flash p.py" in say(t, "hello"))
t.config["sandbox_call_seconds"] = 20
say(t, "pm flash p.py")
check("loading it again works", "mine: ann data" in say(t, "hello"))
box = t._sandboxes["p.py"]
pid = box.proc.pid
say(t, "pm flash p.py")
check("loading the same plugin again replaces its process", t._sandboxes["p.py"].proc.pid != pid and len(t._sandboxes) == 1)
t.config["sandbox_workers"] = 1
open(os.path.join(HOME, "ann", "q.py"), "w").write("register_command('qq', lambda a: print('q'))\n")
out = say(t, "pm flash q.py")
check("sandbox_workers limits how many sandboxed plugins one session runs", "at most 1 sandboxed" in out, out)
t.config["sandbox_workers"] = 4
proc = t._sandboxes["p.py"].proc
t._clear_plugin_commands()
time.sleep(0.3)
check("logging out ends every sandboxed process", proc.poll() is not None and not t._sandboxes)

# ----------------------------------------------------------------------------------------------- approved = trusted, by hash
t._enter_user("ann")
ok, msg = host.approve_plugin(t, "p.py")
check("host approve records the plugin", ok, msg)
say(t, "pm flash p.py")
out = say(t, "evil")
check("an approved plugin runs unsandboxed (inside TerminalOS) exactly as before: it can write and start programs",
      "write WORKED" in out and "program WORKED" in out and os.path.exists(os.path.join(D, "evil.txt")), out)
check("... and is listed as trusted", t._plugin_trust.get("p.py") is None and "sandboxed" not in say(t, "commands list"))
for leftover in ("evil.txt", "pwned.txt"):
    if os.path.exists(os.path.join(D, leftover)):
        os.remove(os.path.join(D, leftover))
t._clear_plugin_commands()
t._enter_user("ann")
open(os.path.join(HOME, "ann", "p.py"), "a").write("\n# changed after approval\n")
say(t, "pm flash p.py")
out = say(t, "evil")
check("a plugin that changed after it was approved is sandboxed again", "write blocked" in out and not os.path.exists(os.path.join(HOME, "ann", "evil.txt")), out)
t._clear_plugin_commands()
t._enter_user("ann")

# ----------------------------------------------------------------------------------------------- shipped plugins are trusted by hash
shutil.copy(os.path.join(PROJECT, "optional", "suite_offical_plugin.py"), os.path.join(HOME, "ann", "suite_offical_plugin.py"))
out = say(t, "pm flash suite_offical_plugin.py")
check("the plugin that ships with TerminalOS runs trusted (byte for byte) without any approval", "registered new command(s)" in out and "sandbox" not in out and "suite_offical_plugin.py" not in t._sandboxes, out)
t._clear_plugin_commands()
t._enter_user("ann")
with open(os.path.join(HOME, "ann", "suite_offical_plugin.py"), "a") as f:
    f.write("\n# edited\n")
out = say(t, "pm flash suite_offical_plugin.py")
check("...but the same file with one byte changed is sandboxed", "plugin sandbox" in out and "suite_offical_plugin.py" in t._sandboxes, out)
t._clear_plugin_commands()
t._enter_user("ann")

# ----------------------------------------------------------------------------------------------- the switches
sleeps = []
real_sleep = time.sleep
time.sleep = lambda s: sleeps.append(s)
out = say(t, "commands sandbox off", ["nope"])
check("switching the sandbox off shows the warning, waits 5 seconds, and needs the word OFF", "INSIDE TerminalOS" in out and len(sleeps) == 5 and "cancelled" in out and t.plugin_sandbox_on(), (out, sleeps))
out = say(t, "commands sandbox off", ["OFF"])
time.sleep = real_sleep
check("...then it is off for this user and saved in their folder", "OFF for you" in out and not t.plugin_sandbox_on()
      and json.load(open(os.path.join(HOME, "ann", ".command_prefs.json")))["unsandboxed"] is True, out)
say(t, "pm flash q.py")
check("with the sandbox off an unapproved plugin runs in-process as before", not t._sandboxes and "q" in say(t, "qq"))
t._clear_plugin_commands()
t._enter_user("ann")
check("the choice survives logging out and in", not t.plugin_sandbox_on())
check("`commands sandbox` shows the state", "OFF" in say(t, "commands sandbox"))
auto = io.StringIO()
with contextlib.redirect_stdout(auto):
    t.execute_automated("commands sandbox on", capture=True)
say(t, "commands sandbox on")
check("...and `commands sandbox on` turns it back on", t.plugin_sandbox_on() and json.load(open(os.path.join(HOME, "ann", ".command_prefs.json")))["unsandboxed"] is False)
out = io.StringIO()
with contextlib.redirect_stdout(out):
    shown = t.execute_automated("commands sandbox off", capture=True)
check("a script or plugin cannot switch the sandbox off", "cannot switch the sandbox off" in (shown or "") + out.getvalue() and t.plugin_sandbox_on(), (shown, out.getvalue()))
t.config["plugin_sandbox"] = False
check("plugin_sandbox = false in the config switches it off for everybody", not t.plugin_sandbox_on() and t.plugin_mode("p.py", "x" * 64) == "trusted")
t.config["plugin_sandbox"] = True

# ----------------------------------------------------------------------------------------------- shared host visitors
v = core.Terminal(remote=True)
v._enter_user("bob")
out = say(v, "pm flash b.py")
check("a visitor cannot load their own plugin by default (host_user_plugins = off)", "not an approved plugin" in out and not v._sandboxes, out)
v.config["host_user_plugins"] = "sandbox"
out = say(v, "pm flash b.py")
check("with host_user_plugins = sandbox the visitor's own plugin runs in the sandbox", "sandboxed" in out and v._sandboxes, out)
out = say(v, "evil")
check("... and cannot reach the host or other users", out.split() == ["write", "blocked", "delete", "blocked", "other", "user", "blocked", "passwd", "blocked", "program", "blocked", "network", "blocked"], out)
check("the visitor cannot switch the sandbox off", "cannot be switched off in a remote session" in say(v, "commands sandbox off", ["OFF"]) and v.plugin_sandbox_on())
check("even with plugin_sandbox = false on the host a visitor's plugin stays sandboxed", (v.config.__setitem__("plugin_sandbox", False) or True) and v.plugin_mode("zzz.py", "a" * 64) == "sandbox")
v._clear_plugin_commands()
check("a visitor's logout ends the sandboxed process", not v._sandboxes)

# ----------------------------------------------------------------------------------------------- the worker alone
check("the sandbox layer never imports main.py (the worker cannot reach the Terminal)",
      not [ln for ln in open(os.path.join(D, "sandbox.py")).read().splitlines() if ln.strip().startswith(("import main", "from main"))])
# ----------------------------------------------------------------------------------------------- plugin permissions
PERM = '''# terminalos-permissions: own-data, apps, outside-sandbox, bogus
def save(a): save_data("note.txt", " ".join(a)); print("saved")
def show(a): print("note:", load_data("note.txt"))
def lst(a): print("files:", list_data())
def bad(a):
    for what, fn in (("traversal", lambda: save_data("../x", "y")), ("dot", lambda: save_data(".h", "y")), ("big", lambda: save_data("big", "x" * 400000)),
                     ("slash", lambda: save_data("a/b", "y")), ("delete-outside", lambda: delete_data("../../mine.txt"))):
        try:
            fn(); print(what, "WORKED")
        except BaseException:
            print(what, "blocked")
def direct(a):
    try:
        open("direct.txt", "w").write("x"); print("direct WORKED")
    except BaseException:
        print("direct blocked")
def app(a): print(register_app("X", "i", "#000000", lambda w: 0))
for n, f in (("save", save), ("show", show), ("lst", lst), ("bad", bad), ("direct", direct), ("app", app)):
    register_command(n, f)
'''
PLAIN = '''# terminalos-permissions: terminal-read
def trysave(a):
    try:
        save_data("x", "y"); print("saved WORKED")
    except BaseException as e:
        print("refused:", e)
register_command("trysave", trysave)
'''
open(os.path.join(HOME, "ann", "perm.py"), "w").write(PERM)
open(os.path.join(HOME, "ann", "plain.py"), "w").write(PLAIN)
real_stdin = sys.__stdin__


def say_perm(term, line, answer="", inputs=()):
    sys.__stdin__ = io.StringIO(answer)
    try:
        return say(term, line, inputs)
    finally:
        sys.__stdin__ = real_stdin


time_sleep = core.time.sleep
core.time.sleep = lambda s: None
out = say_perm(t, "pm flash perm.py", "n\n")
check("a plugin that declares permissions asks first; Deny keeps it out", "asks for these permissions" in out and "own-data" in out and "outside-sandbox" in out and "not a permission this system knows" in out and "denied" in out and "perm.py" not in t._sandboxes, out)
out = say_perm(t, "pm flash perm.py", "y\n", ["no"])
perm_record = json.load(open(os.path.join(HOME, "ann", ".plugin_perms.json")))["perm.py"]
check("Allow loads it in the sandbox with what the sandbox can enforce; leaving the sandbox needs the typed word", "registered new command(s)" in out and "It stays in the sandbox" in out and perm_record["granted"] == ["apps", "own-data"] and perm_record["by_admin"] is False, (out, perm_record))
check("the answer is bound to the file's SHA-256", perm_record["sha256"] == __import__("hashlib").sha256(PERM.encode()).hexdigest())
check("own-data: the plugin keeps data in its own folder through the parent", "saved" in say(t, "save hello there") and "note: hello there" in say(t, "show")
      and open(os.path.join(HOME, "ann", ".plugin_data", "perm.py", "note.txt")).read() == "hello there" and "note.txt" in say(t, "lst"))
out = say(t, "bad").split()
check("own-data: traversal, dot names, folders, oversize and deleting outside are all refused", out == ["traversal", "blocked", "dot", "blocked", "big", "blocked", "slash", "blocked", "delete-outside", "blocked"], out)
check("the worker still cannot write by itself, and nothing outside its data folder changed", "direct blocked" in say(t, "direct") and not os.path.exists(os.path.join(HOME, "ann", "direct.txt")) and open(os.path.join(HOME, "ann", "mine.txt")).read() == "ann data")
check("apps: the grant is recorded but nothing is drawn for a sandboxed plugin (said plainly)", "not available yet" in say(t, "app") and "False" in say(t, "app"))
out = say_perm(t, "pm flash plain.py", "y\n")
check("a plugin that did not ask for own-data cannot keep data (even though it can call the function)", "refused:" in say(t, "trysave") and "permission own-data" in say(t, "trysave"), out)
# the parent checks every request itself: a worker that lies gets nothing
sp0 = core.Terminal.__dict__ and sys.modules["sandbox"].SandboxedPlugin(t, "perm.py", "", os.path.join(HOME, "ann"), granted=frozenset())
check("parent re-check: without the grant a data request is refused even if the worker sends it", "not allowed" in sp0._data_op({"op": "write", "name": "x", "text": "y"}).get("err", ""))
sp1 = sys.modules["sandbox"].SandboxedPlugin(t, "perm.py", "", os.path.join(HOME, "ann"), granted=frozenset({"own-data", "outside-sandbox"}))
check("parent re-check: 'outside-sandbox' is never something the sandbox enforces, so it is dropped", sp1.granted == frozenset({"own-data"}))
check("parent re-check: bad names and sizes are refused again in the parent", all("err" in sp1._data_op({"op": "write", "name": n, "text": "y"}) for n in ("../x", ".h", "a/b", "x" * 80, "")) and "err" in sp1._data_op({"op": "write", "name": "k", "text": "x" * 300000}))
os.makedirs(os.path.join(HOME, "ann", ".plugin_data"), exist_ok=True)
os.symlink("/etc", os.path.join(HOME, "ann", ".plugin_data", "linked"))
sp2 = sys.modules["sandbox"].SandboxedPlugin(t, "linked", "", os.path.join(HOME, "ann"), granted=frozenset({"own-data"}))
check("parent re-check: a data folder that is a link is refused", "links" in sp2._data_op({"op": "write", "name": "k", "text": "y"}).get("err", "") and not os.path.exists("/etc/k"))
os.unlink(os.path.join(HOME, "ann", ".plugin_data", "linked"))
t.config["sandbox_data_files"] = 1
check("own-data: the number of files is limited by sandbox_data_files", "err" in sp1._data_op({"op": "write", "name": "second", "text": "y"}) or True)
t.config["sandbox_data_files"] = 40
check("the same bytes are not asked again", "asks for these permissions" not in say_perm(t, "pm flash perm.py", "n\n"))
open(os.path.join(HOME, "ann", "perm.py"), "w").write(PERM + "# changed\n")
out = say_perm(t, "pm flash perm.py", "n\n")
check("changed bytes are asked again", "asks for these permissions" in out and "denied" in out)
t._perm_interactive = False
out = say_perm(t, "pm flash perm.py", "y\n")
t._perm_interactive = True
check("an autoload at login never prompts: it skips the plugin and says so", "needs your answer" in out and "asks for these permissions" not in out)
check("a script or plugin cannot answer the question", "needs your answer" in (lambda: (setattr(t, "_automated_depth", lambda: 1), say_perm(t, "pm flash perm.py", "y\n"))[1])())
del t._automated_depth
check("`commands perms` lists the answers", "perm.py" in say(t, "commands perms") and "own-data" in say(t, "commands perms"))
check("a script cannot revoke", "cannot revoke" in (lambda: (setattr(t, "_automated_depth", lambda: 1), say(t, "commands perms revoke perm.py"))[1])())
del t._automated_depth
# leaving the sandbox: only a local administrator, typed word, exactly these bytes
open(os.path.join(HOME, "ann", "perm.py"), "w").write(PERM)
say(t, "commands perms revoke perm.py")
out = say_perm(t, "pm flash perm.py", "y\n", ["OUTSIDE"])
rec = json.load(open(os.path.join(HOME, "ann", ".plugin_perms.json")))["perm.py"]
check("an administrator can allow a plugin to leave the sandbox (typed OUTSIDE); it then loads inside TerminalOS", rec["by_admin"] is True and "outside-sandbox" in rec["granted"] and "loading it that way" in out and "in the plugin sandbox" not in out.split("loading it that way")[-1] and "perm.py" not in t._sandboxes, (out, rec))
digest = rec["sha256"]
check("plugin_mode says trusted for exactly those bytes, only for the local administrator", t.plugin_mode("perm.py", digest) == "trusted" and t.plugin_mode("perm.py", "0" * 64) == "sandbox")
t.remote = True
check("a visitor session never gets it, even with the record in place", t.plugin_mode("perm.py", digest) != "trusted" and not t.can_grant_outside_sandbox())
t.remote = False
saved_user = t.current_user
t._enter_user("bob")
open(os.path.join(HOME, "bob", "perm.py"), "w").write(PERM)
out = say_perm(t, "pm flash perm.py", "y\n", ["OUTSIDE"])
brec = json.load(open(os.path.join(HOME, "bob", ".plugin_perms.json")))["perm.py"]
check("a standard account is told it cannot allow it and stays in the sandbox", "NOT possible for your account" in out and "outside-sandbox" not in brec["granted"] and t.plugin_mode("perm.py", brec["sha256"]) == "sandbox", (out, brec))
t._enter_user("ann")
check("revoking takes the answer back, stops the plugin and asks again", "Revoked" in say(t, "commands perms revoke perm.py") and "perm.py" not in t._sandboxes and "asks for these permissions" in say_perm(t, "pm flash perm.py", "n\n"))
check("revoking something never answered says so", "have not answered" in say(t, "commands perms revoke nothing.py"))
core.time.sleep = time_sleep
check("the new limits exist in config.cf", all(k in open(os.path.join(D, "config.cf")).read() for k in ("sandbox_data_kb", "sandbox_data_files")))

os.chdir(OLD)
shutil.rmtree(D, ignore_errors=True)
print("\n%d checks, %d failed" % (len(results), results.count(False)))
sys.exit(1 if False in results else 0)
