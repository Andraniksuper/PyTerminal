"""Tests for 'choose which plugin commands you want' (main.py, no GUI needed).

    source venv/bin/activate && python security_tests/commands_test.py

Runs on a throw-away copy of main.py in a temp folder; the real ./home is never touched.
"""
import builtins, contextlib, importlib.util, io, json, os, shutil, sys, tempfile

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:300]) if not ok and detail else ""), flush=True)


class Env:
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="terminalos-cmdtest-")
        shutil.copy(os.path.join(PROJECT, "main.py"), self.dir)
        os.makedirs(os.path.join(self.dir, "home"))
        self.old_cwd = os.getcwd()
        os.chdir(self.dir)
        spec = importlib.util.spec_from_file_location("m_" + os.path.basename(self.dir).replace("-", "_"), os.path.join(self.dir, "main.py"))
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        self.m.CONFIG_DEFAULTS["plugin_sandbox"] = False      # these tests flash plugins in-process (sandbox_test.py covers the sandbox)
        self.m.Terminal._ensure_user_venv = lambda self_, u: None
        self.t = self.m.Terminal()

    def close(self):
        os.chdir(self.old_cwd)
        shutil.rmtree(self.dir, ignore_errors=True)

    def home(self, *p):
        return os.path.join(self.dir, "home", *p)

    def run(self, line, inputs=()):
        it = iter(inputs)
        old = builtins.input
        builtins.input = lambda prompt="": next(it)
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                self.t.execute_command(line)
        finally:
            builtins.input = old
        return buf.getvalue()

    def user(self, name, pw="pw"):
        it = iter([name, pw])
        old = builtins.input
        builtins.input = lambda prompt="": next(it)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                self.t.register()
        finally:
            builtins.input = old
        self.t._enter_user(name)

    def write(self, user, name, text):
        with open(self.home(user, name), "w") as f:
            f.write(text)


PLUGIN_A = '''
register_command("hello", lambda a: print("HELLO from A"), "say hello")
register_command("bye", lambda a: print("BYE from A"), "say bye")
register_command("same", lambda a: print("SAME from A"), "clash A")
'''
PLUGIN_B = '''
register_command("tool", lambda a: print("TOOL from B"), "a tool")
register_command("same", lambda a: print("SAME from B"), "clash B")
'''

e = Env()
try:
    e.user("ann")
    e.write("ann", "a.py", PLUGIN_A)
    e.write("ann", "b.py", PLUGIN_B)
    out = e.run("pm flash a.py") + e.run("pm flash b.py")
    check("both plugins load and register their commands", "hello" in e.t.commands and "tool" in e.t.commands, out)
    check("the last plugin wins a name clash", "SAME from B" in e.run("same"))
    rows = e.t.plugin_command_table()
    check("the table lists every command with its plugin file", {(r["source"], r["name"]) for r in rows} >= {("a.py", "hello"), ("a.py", "bye"), ("a.py", "same"), ("b.py", "tool"), ("b.py", "same")}, rows)
    check("the table knows which clashing command is active", [r["active"] for r in rows if r["name"] == "same"].count(True) == 1)

    check("switching one command off works", e.t.set_command_enabled("a.py", "hello", False) is True and "hello" not in e.t.commands)
    check("...it is 'command not found' and gone from help", "command not found" in e.run("hello") and "hello" not in e.run("help").split())
    check("...the other commands of that plugin stay", "BYE from A" in e.run("bye"))
    check("...the choice is saved in the user's own folder (private file)", json.load(open(e.home("ann", ".command_prefs.json")))["off_commands"] == {"a.py": ["hello"]} and (os.stat(e.home("ann", ".command_prefs.json")).st_mode & 0o777) == 0o600)
    check("switching it on again restores the command", e.t.set_command_enabled("a.py", "hello", True) and "HELLO from A" in e.run("hello"))
    check("the prefs file is empty-clean again (no stale entries)", json.load(open(e.home("ann", ".command_prefs.json")))["off_commands"] == {})

    e.t.set_command_enabled("b.py", "same", False)
    check("when the winning command of a clash is off, the other plugin's one takes over", "SAME from A" in e.run("same"))
    e.t.set_command_enabled("b.py", "same", True)

    check("a whole plugin can be switched off", e.t.set_plugin_enabled("b.py", False) and "tool" not in e.t.commands and "hello" in e.t.commands)
    check("...its clashing name falls back to the other plugin", "SAME from A" in e.run("same"))
    e.t.set_plugin_enabled("b.py", True)
    check("...and on again", "TOOL from B" in e.run("tool"))

    # a choice also applies to a plugin loaded LATER (and after a new login)
    e.t.set_command_enabled("a.py", "bye", False)
    e.t._clear_plugin_commands(); e.t.current_user = None
    e.t._enter_user("ann")
    check("after logout and login nothing is loaded yet", "hello" not in e.t.commands)
    e.run("pm flash a.py")
    check("the saved choice is applied when the plugin is flashed again", "bye" not in e.t.commands and "hello" in e.t.commands)

    # the text command
    out = e.run("commands list")
    check("`commands list` shows plugin, command, state", "a.py" in out and "[off] bye" in out and "[on ] hello" in out, out)
    check("`commands disable <plugin> <command>`", "Done." in e.run("commands disable a.py hello") and "hello" not in e.t.commands)
    check("`commands enable <plugin>` switches the plugin's commands on", "Done." in e.run("commands enable a.py") and "hello" in e.t.commands)
    check("`commands disable <plugin>` (all of it)", "Done." in e.run("commands disable a.py") and "hello" not in e.t.commands and "bye" not in e.t.commands)
    check("`commands reset` puts everything back", "again" in e.run("commands reset") and "hello" in e.t.commands and "bye" in e.t.commands)
    check("an unknown plugin or command is reported", "no loaded plugin" in e.run("commands disable nope.py") and "no loaded command" in e.run("commands disable a.py zzz"))
    check("built-in commands cannot be switched off this way", "no loaded command" in e.run("commands disable a.py ls") and "ls" in e.t.commands)
    check("bad usage prints help", "usage:" in e.run("commands enable"))

    # damaged prefs
    e.t.reset_command_prefs()
    with open(e.home("ann", ".command_prefs.json"), "w") as f:
        f.write('{"off_plugins": [5, "x"*100000, "ok.py"], "off_commands": "nope", "off_apps": null}'.replace('"x"*100000', '"' + "x" * 200 + '"'))
    prefs = e.t.load_command_prefs("ann")
    check("a damaged / hostile prefs file is cleaned on load", prefs["off_plugins"] == ["ok.py"] and prefs["off_commands"] == {} and prefs["off_apps"] == [], prefs)
    with open(e.home("ann", ".command_prefs.json"), "w") as f:
        f.write("not json at all")
    check("unreadable prefs mean everything is on", e.t.load_command_prefs("ann")["off_plugins"] == [])
    e.t.reset_command_prefs()

    # apps
    changed = []
    e.t.on_apps_changed = lambda: changed.append(1)
    e.write("ann", "c.py", 'register_app("Hello", lambda win: None)\nregister_command("cc", lambda a: print("CC"), "cc")')
    e.run("pm flash c.py")
    check("plugin apps are listed with their plugin file", any(r["kind"] == "app" and r["name"] == "Hello" and r["source"] == "c.py" for r in e.t.plugin_command_table()))
    check("an app can be hidden (the Launcher is refreshed)", e.t.set_command_enabled("c.py", "Hello", False) and not e.t.app_enabled("Hello") and changed)
    check("hiding the app keeps it registered (it can come back)", "Hello" in e.t.gui_apps)
    e.t.set_command_enabled("c.py", "Hello", True)
    check("...and showing it again", e.t.app_enabled("Hello"))

    # users are separate
    e.user("bob")
    e.write("bob", "a.py", PLUGIN_A)
    e.run("pm flash a.py")
    check("another user starts with everything on", "hello" in e.t.commands and e.t.app_enabled("Hello"))
    e.t.set_command_enabled("a.py", "hello", False)
    check("a choice is saved in that user's folder only", "hello" in json.load(open(e.home("bob", ".command_prefs.json")))["off_commands"]["a.py"] and not json.load(open(e.home("ann", ".command_prefs.json")))["off_commands"])
    e.t._clear_plugin_commands(); e.t.current_user = None
    check("nothing can be changed while logged out", e.t.set_command_enabled("a.py", "hello", True) is False and e.t.set_plugin_enabled("a.py", False) is False)
    e.t._enter_user("ann")
    e.run("pm flash a.py")
    check("logging in as ann: her own choices apply, not bob's", "hello" in e.t.commands)
finally:
    e.close()

# ---- plugin permissions: `commands perms` (sandbox_test.py covers asking, granting and enforcing)
e = Env()
try:
    e.user("ann")
    check("commands perms: empty at first, with a hint", "not answered any" in e.run("commands perms"))
    check("commands perms: the usage line names perms", "perms [revoke <plugin.py>]" in e.run("commands nonsense"))
    json.dump({"p.py": {"sha256": "a" * 64, "declared": ["own-data"], "granted": ["own-data"], "by_admin": False}}, open(e.home("ann", ".plugin_perms.json"), "w"))
    out = e.run("commands perms")
    check("commands perms: lists what was allowed and what was asked", "p.py" in out and "allowed: own-data" in out and "asked: own-data" in out, out)
    check("commands perms revoke: only for answers that exist", "have not answered" in e.run("commands perms revoke other.py") and "Revoked" in e.run("commands perms revoke p.py") and "not answered any" in e.run("commands perms"))
    json.dump({"p.py": {"sha256": "short", "declared": ["x"] * 50, "granted": ["bogus", "own-data"], "by_admin": True}, "bad": 5}, open(e.home("ann", ".plugin_perms.json"), "w"))
    check("a damaged or hostile answer file is cleaned on reading (unknown permissions dropped, junk ignored)", e.t._load_plugin_perms()["p.py"]["granted"] == ["own-data"] and "bad" not in e.t._load_plugin_perms() and len(e.t._load_plugin_perms()["p.py"]["declared"]) <= 8)
    open(e.home("ann", ".plugin_perms.json"), "w").write("not json")
    check("an unreadable answer file means 'nothing answered'", e.t._load_plugin_perms() == {})
finally:
    e.close()

print("\n%d checks, %d failed" % (len(results), results.count(False)))
sys.exit(1 if False in results else 0)
