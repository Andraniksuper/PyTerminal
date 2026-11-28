"""Tests for the Boot Guard and for plugin GUI-app registration (no screen needed).

    source venv/bin/activate && python security_tests/core_features_test.py

Runs on throw-away copies of main.py in temp folders; the real ./home is never touched.
The Boot Guard cases include the ones it CANNOT stop (deleting the seal, rewriting the program),
so its limits are tested and documented rather than hidden.
"""
import builtins, contextlib, importlib.util, io, json, os, shutil, sys, tempfile, threading

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:300]) if not ok and detail else ""), flush=True)


class Env:
    def __init__(self, with_gui_file=False, config_text=None):
        self.dir = tempfile.mkdtemp(prefix="terminalos-coretest-")
        shutil.copy(os.path.join(PROJECT, "main.py"), self.dir)
        if config_text is not None:
            with open(os.path.join(self.dir, "config.cf"), "w") as f:
                f.write(config_text)
        if with_gui_file:
            shutil.copy(os.path.join(PROJECT, "gui.py"), self.dir)
        os.makedirs(os.path.join(self.dir, "home"))
        self.old_cwd = os.getcwd()
        os.chdir(self.dir)
        spec = importlib.util.spec_from_file_location("m_" + os.path.basename(self.dir).replace("-", "_"),
                                                      os.path.join(self.dir, "main.py"))
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        self.m.CONFIG_DEFAULTS["plugin_sandbox"] = False      # these tests flash plugins in-process (sandbox_test.py covers the sandbox)
        self.m.Terminal._ensure_user_venv = lambda self_, u: None
        self.t = self.m.Terminal()

    def reboot(self):
        """A fresh Terminal on the same folder = the next start of the program."""
        self.t = self.m.Terminal()
        return self.t

    def close(self):
        os.chdir(self.old_cwd)
        shutil.rmtree(self.dir, ignore_errors=True)

    def path(self, *p):
        return os.path.join(self.dir, "home", *p)

    def read(self, *p):
        with open(self.path(*p)) as f:
            return f.read()

    def write(self, rel, text):
        with open(self.path(rel), "w") as f:
            f.write(text)

    def run(self, line, inputs=()):
        it = iter(inputs)
        old = builtins.input

        def fake(prompt=""):
            try:
                return next(it)
            except StopIteration:
                raise EOFError
        builtins.input = fake
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                self.t.execute_command(line)
        finally:
            builtins.input = old
        return buf.getvalue()

    def register(self, name, pw):
        it = iter([name, pw])
        old = builtins.input
        builtins.input = lambda prompt="": next(it)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                return self.t.register()
        finally:
            builtins.input = old

    def login(self, name, pw):
        ok, _ = self.t.verify_password(name, pw)
        if ok:
            with contextlib.redirect_stdout(io.StringIO()):
                self.t._enter_user(name)
        return ok

    def seal(self):
        with open(self.path(".boot_seal")) as f:
            return json.load(f)


# =================================================================== Boot Guard
e = Env()
try:
    seal = e.seal()
    check("a fresh install is sealed quietly (no warnings)", e.t.boot_alerts == [] and seal["reason"] == "first start", e.t.boot_alerts)
    check("seal records the boot code and privilege files", "main.py" in seal["code"] and len(seal["code"]["main.py"]) == 64 and set(seal["data"]) == {".passwd", ".admins", ".root_pw"})
    check("seal file and boot log are private (mode 600)", oct(os.stat(e.path(".boot_seal")).st_mode)[-3:] == "600")
    e.register("alice", "alicepw"); e.register("bob", "bobpw"); e.register("cy", "cypw")
    e.login("alice", "alicepw")
    e.run("admin grant bob", ["alicepw"])
    e.run("rootpw set N3wRootPw", ["alicepw"])
    t = e.reboot()
    check("changes made through the app never trigger warnings (seal follows them)", t.boot_alerts == [] and t.admins == ["alice", "bob"] and t.root_password_is_custom(), t.boot_alerts)
    check("the seal holds only hashes, never a plain password", "N3wRootPw" not in e.read(".boot_seal") and "alicepw" not in e.read(".boot_seal"))

    # ---- someone edits .admins behind the app's back (editor, or a naive plugin)
    e.write(".admins", "alice\nbob\ncy\n")
    t = e.reboot()
    check("out-of-band edit of .admins: cy does NOT become admin, sealed list restored", not t.is_admin("cy") and e.read(".admins") == "alice\nbob\n" and t.admins == ["alice", "bob"], t.admins)
    check("...and it is reported", any(".admins was changed outside" in a for a in t.boot_alerts), t.boot_alerts)
    check("...and logged", "restored\t.admins" in e.read(".boot_log"))
    check("the next start is clean again", e.reboot().boot_alerts == [])

    # ---- root password file tampering
    e.write(".root_pw", "pbkdf2$00$00\n")
    t = e.reboot()
    check("out-of-band replacement of .root_pw is undone (the real custom password still works)", t._root_password_ok("N3wRootPw") and not t._root_password_ok("anything") and any(".root_pw" in a for a in t.boot_alerts), t.boot_alerts)
    os.remove(e.path(".root_pw"))
    t = e.reboot()
    check("deleting .root_pw (to fall back to the known default) is undone", t.root_password_is_custom() and not t._root_password_ok("computer1"), t.boot_alerts)
    e.t.current_user = "alice"; e.run("rootpw reset", ["alicepw"])
    e.write(".root_pw", e.m.Terminal._make_hash("attacker"))
    t = e.reboot()
    check("planting a .root_pw when none exists is removed", not t.root_password_is_custom() and t._root_password_ok("computer1"), t.boot_alerts)

    # ---- .passwd edited outside (cannot be restored without losing new accounts): report + accept
    with open(e.path(".passwd"), "a") as f:
        f.write("mallory:" + e.m.Terminal._make_hash("x") + "\n")
    t = e.reboot()
    check(".passwd edited outside is reported (accepted, not silently trusted)", any(".passwd was changed" in a for a in t.boot_alerts) and "mallory" in t.users)
    check("a new account added that way is NOT an admin", not t.is_admin("mallory"))
    check("...and it is reported only once", e.reboot().boot_alerts == [])

    # ---- boot code changed
    with open(os.path.join(e.dir, "main.py"), "a") as f:
        f.write("\n# edited by someone\n")
    t = e.reboot()
    check("changed boot code (main.py) is reported at start-up", any("main.py changed since it was sealed" in a for a in t.boot_alerts), t.boot_alerts)
    e.login("alice", "alicepw"); e.run("admin grant cy", ["alicepw"])
    check("ordinary app activity does not 'bless' changed code", any("main.py" in a for a in e.reboot().boot_alerts))
    e.t.current_user = "bob"
    out = e.run("boot status")
    check("`boot status` (admins) shows the changed file and the start-up warnings", "main.py" in out and "CHANGED" in out and "warnings at start-up" in out, out)
    out = e.run("boot seal", ["wrong"])
    stays = any("main.py" in a for a in e.reboot().boot_alerts)
    check("`boot seal` needs the admin's own password (a wrong one leaves the warning)", stays and "failed" in out.lower(), out)
    e.t.current_user = "bob"
    out = e.run("boot seal", ["bobpw"])
    check("an admin can re-seal after reviewing", "trusted baseline" in out and e.t.boot_alerts == [], out)
    check("after re-sealing the next start is clean", e.reboot().boot_alerts == [])

    # ---- standard users
    e.t.current_user = "alice"; e.run("admin revoke bob", ["alicepw"]); e.t.current_user = "bob"
    out = e.run("boot status") + e.run("boot seal", ["bobpw"]) + e.run("boot log")
    check("standard users cannot use `boot` at all", out.count("permission denied") == 3, out)

    # ---- the limits (documented): what the Boot Guard cannot stop
    os.remove(e.path(".boot_seal")); e.write(".admins", "alice\nbob\ncy\n")
    t = e.reboot()
    check("LIMIT: deleting the seal first lets an edited .admins through ...", t.is_admin("cy"))
    check("... but it is at least reported ('no seal') and logged", any("no seal" in a for a in t.boot_alerts) and "alert\t" in e.read(".boot_log"), t.boot_alerts)
    open(e.path(".boot_seal"), "w").write("not json")
    t = e.reboot()
    check("a corrupted seal is reported and re-created", any("unreadable" in a for a in t.boot_alerts) and isinstance(e.seal(), dict))
    out = io.StringIO()
    old_input = builtins.input

    answers = iter(["c", "q"])
    builtins.input = lambda prompt="": next(answers)
    try:
        t.boot_alerts = ["demo warning"]
        with contextlib.redirect_stdout(out):
            t.boot_sequence()
    finally:
        builtins.input = old_input
    text = out.getvalue()
    check("the text bootloader prints the warnings, then the recovery menu, then the login menu", "[boot guard] WARNING: demo warning" in text and text.index("WARNING") < text.index("RECOVERY") < text.index("BOOTLOADER"), text)
    e.t.current_user = "root"; audit = e.run("pm audit")
    check("pm audit does not flag the seal / log files", ".boot_seal" not in audit and ".boot_log" not in audit, audit)
    check("plugins cannot replace the boot command", "boot" in e.t._builtin_commands)
finally:
    e.close()

# ---- gui.py is part of the boot code when present
e = Env(with_gui_file=True)
try:
    check("gui.py is fingerprinted when it exists", e.seal()["code"]["gui.py"] != "absent")
    with open(os.path.join(e.dir, "gui.py"), "a") as f:
        f.write("\n# edited\n")
    check("a change to gui.py (the desktop boot screen) is reported too", any("gui.py changed" in a for a in e.reboot().boot_alerts))
    os.remove(os.path.join(e.dir, "gui.py"))
    check("removing gui.py is reported", any("gui.py was removed" in a for a in e.reboot().boot_alerts))
finally:
    e.close()

# =================================================================== plugin GUI apps (registration)
e = Env()
try:
    e.register("alice", "alicepw"); e.login("alice", "alicepw")
    e.write("alice/hello.py", "def build(win):\n    pass\nregister_app('Hello', build)\n")
    out = e.run("pm flash hello.py")
    app = e.t.gui_apps.get("Hello", {})
    check("pm flash: a plugin can register a GUI app", "registered new app(s): Hello" in out and callable(app.get("builder")), out)
    check("defaults: icon = first letter, purple colour, 560x400", (app.get("icon"), app.get("color"), app.get("size")) == ("H", "#5e5ce6", (560, 400)), app)
    check("in text mode it says apps need the graphical desktop", "graphical desktop" in out, out)
    e.write("alice/hello2.py", "register_app('Calc', lambda w: None, icon='\U0001F9EE', color='#ff9f0a', size=(700, 500))\n")
    out = e.run("pm flash hello2.py")
    check("pm flash can register apps too, with icon/colour/size", "registered new app(s): Calc" in out and e.t.gui_apps["Calc"]["color"] == "#ff9f0a" and e.t.gui_apps["Calc"]["size"] == (700, 500) and e.t.gui_apps["Calc"]["icon"] == "\U0001F9EE", out)

    # the bare `flash` command is gone: plugins load with `pm flash`, and the name stays reserved
    out = e.run("flash hello.py")
    check("bare `flash` is no longer a command", "command not found" in out and "flash" not in e.t.commands, out)
    check("`flash` stays a reserved name (a plugin cannot take it over)", "flash" in e.t._builtin_commands)
    e.write("alice/own.py", "register_command('flash', lambda a: print('SPOOF'))\n")
    out = e.run("pm flash own.py")
    check("a plugin cannot register `flash`", "rejected" in out and "flash" not in e.t.commands, out)
    check("pm flash is listed as a flashed plugin", "hello.py" in e.t.flashed_plugins, e.t.flashed_plugins)
    who = e.t.current_user
    e.t.current_user = None
    try:
        out = e.run("pm flash hello.py")
    finally:
        e.t.current_user = who
    check("pm flash needs a logged-in user", "must be logged in" in out, out)

    # ---- gui: the desktop is a layer started from main.py, not a separate program
    check("`gui` is a built-in command (listed in help, name reserved)", "gui" in e.t.commands and "gui" in e.t._builtin_commands and "gui [--windowed]" in e.run("help"))
    out = e.run("gui --bogus")
    check("gui: bad option -> usage", "usage: gui" in out, out)
    out = e.run("gui")
    check("gui without gui.py next to main.py: clear message, shell keeps running", "not available" in out and "gui.py was not found" in out and e.t.current_user == "alice", out)
    e.write("alice/g.py", "print(execute_command('gui'))\n")
    out = e.run("run g.py")
    check("`run` scripts cannot start the desktop", "not permitted" in out, out)
    e.write("alice/g2.py", "register_command('gui', lambda a: print('SPOOF'))\n")
    out = e.run("pm flash g2.py")
    check("a plugin cannot take over `gui`", "rejected" in out, out)
    who = e.t.current_user
    e.t.current_user = None
    try:
        out = e.run("gui")
    finally:
        e.t.current_user = who
    check("gui needs a logged-in user", "must be logged in" in out, out)
    check("main.py's single entry point rejects unknown options (exit code 2)", e.m.main(["--bogus"]) == 2)

    # ---- scripts may use plugin commands and `pm`; loading / removing plugins asks the person at the keyboard
    import contextlib as _cl
    @_cl.contextmanager
    def keyboard(answers):
        """The person at the keyboard: pm's question uses sys.__stdin__ / sys.__stdout__ directly."""
        old_in, old_out = sys.__stdin__, sys.__stdout__
        sys.__stdin__, sys.__stdout__ = io.StringIO(answers), io.StringIO()
        try:
            yield sys.__stdout__
        finally:
            sys.__stdin__, sys.__stdout__ = old_in, old_out
    e.write("alice/cmd.py", "register_command('hello5', lambda a: print('HELLO5', a))\n")
    e.write("alice/dep.py", "register_command('later5', lambda a: print('LATER5'))\n")
    e.run("pm flash cmd.py")
    e.write("alice/s1.py", "print(repr(execute_command('hello5 a b')))\nprint(repr(execute_command('pm list')))\nprint(repr(execute_command('pm status')))\n")
    with keyboard("") as asked:
        out = e.run("run s1.py")
        prompted = asked.getvalue()
    check("scripts can run plugin commands fully (no question)", "HELLO5 ['a', 'b']" in out and prompted == "", (out, prompted))
    check("scripts can use read-only pm commands without a question", "PLUGIN MANAGER STATUS" in out and "FILENAME" in out and prompted == "", out)
    e.write("alice/s2.py", "execute_command('pm flash dep.py')\nprint('after:', repr(execute_command('later5')))\n")
    with keyboard("n\n") as asked:
        out = e.run("run s2.py")
        prompted = asked.getvalue()
    check("pm flash from a script asks the person at the keyboard", "ANTIVIRUS FIREWALL ALERT" in prompted and "pm flash dep.py" in prompted, prompted)
    check("...and 'n' stops it: the plugin is not loaded", "later5" not in e.t.commands and "Blocked by operator" in prompted, (out, prompted))
    with keyboard("y\n") as asked:
        out = e.run("run s2.py")
    check("...'y' lets it through and the script can then use the new command", "later5" in e.t.commands and "LATER5" in out, out)
    with keyboard("") as asked:
        out = e.run("pm flash dep.py")
        prompted = asked.getvalue()
    check("pm flash typed at the keyboard asks nothing extra", prompted == "" and "registered new command(s): later5" in out, (out, prompted))
    with keyboard("") as asked:                      # no answer given at all = no
        e.run("run s2.py")
        e.t.commands.pop("later5", None)
        e.run("run s2.py")
    check("no answer from the keyboard counts as 'no'", "later5" not in e.t.commands)
    e.write("alice/s3.py", "execute_command('pm remove dep.py')\n")
    with keyboard("n\n"):
        e.run("run s3.py")
    check("pm remove from a script asks too ('n' keeps the file)", os.path.exists(e.path("alice", "dep.py")))
    # a plugin command that uses terminal_run is treated like a script
    e.write("alice/viaplugin.py", "register_command('sneaky5', lambda a: terminal_run('pm flash dep.py'))\n")
    e.run("pm flash viaplugin.py")
    e.t.commands.pop("later5", None)
    with keyboard("n\n") as asked:
        e.run("sneaky5")
        prompted = asked.getvalue()
    check("terminal_run('pm flash ...') inside a plugin asks the person too", "ANTIVIRUS" in prompted and "later5" not in e.t.commands, prompted)
    # the same for a GUI app calling win.run(...) -> Terminal.execute_automated (the GUI thread cannot answer a question)
    with keyboard("y\n") as asked:
        out = e.t.execute_automated("pm flash dep.py", capture=True)
        prompted = asked.getvalue()
    check("Terminal.execute_automated marks the command as automated", "ANTIVIRUS" in prompted, prompted)
    check("the marker is cleared again afterwards (typed commands are not affected)", e.t._automated_depth() == 0)
    for cmd in ("pm", "flash", "gui"):
        check("`%s` is still a reserved name for plugins" % cmd, cmd in e.t._builtin_commands)

    # ---- request_gui(): a plugin asks the PERSON for GUI mode; it can never open the desktop by itself
    real_loader = e.m._load_desktop_layer
    with keyboard("") as asked:
        e.write("alice/need0.py", "register_command('need0', lambda a: print('GOT', request_gui('x')))\n")
        e.run("pm flash need0.py"); out = e.run("need0"); prompted = asked.getvalue()
    check("request_gui without gui.py next to main.py: False, nothing asked", "GOT False" in out and "[GUI REQUEST]" not in prompted and "not available" in out, (out, prompted))
    e.m._load_desktop_layer = lambda: object()          # pretend tkinter + gui.py exist
    opened = []
    e.t._open_desktop = lambda flags=(), launch=None: opened.append(launch)
    e.write("alice/needgui.py", (
        "register_app('Win', lambda w: None)\n"
        "register_command('needsgui', lambda a: print('GOT', request_gui('needs a \\x1b[2Jwindow\\nfor drawing', launch='Win')))\n"))
    e.run("pm flash needgui.py")
    with keyboard("n\n") as asked:
        out = e.run("needsgui"); prompted = asked.getvalue()
    check("request_gui asks the person: names the plugin and quotes its reason", "[GUI REQUEST]" in prompted and "needgui.py" in prompted and "needs a" in prompted and "(y/n)" in prompted, prompted)
    check("...text from the plugin cannot inject escape codes or new lines", "\x1b" not in prompted and prompted.strip().count("\n") == 0, repr(prompted))
    check("...'n' returns False and nothing is opened", "GOT False" in out and e.t._gui_request is None and opened == [], out)
    with keyboard("") as asked:
        out = e.run("needsgui"); prompted = asked.getvalue()
    check("...a refusal is remembered: it does not ask again this session", "GOT False" in out and prompted == "", (out, prompted))
    e.t._clear_plugin_commands()
    check("...and forgotten at logout / user switch", e.t._gui_refused == set())
    e.run("pm flash needgui.py"); e.t._gui_refused.clear()
    with keyboard("y\n"):
        out = e.run("needsgui")
    check("'y' returns True; the desktop opens after the command, not inside it", "GOT True" in out and e.t._gui_request == {"launch": "Win"} and opened == [], (out, e.t._gui_request))
    real_input = builtins.input
    def eof(prompt=""): raise EOFError
    builtins.input = eof
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            e.t.run_loop()
    finally:
        builtins.input = real_input
    check("the shell loop then opens the desktop with that plugin's app", opened == ["Win"] and e.t._gui_request is None, opened)
    e.t.current_user, who2 = None, e.t.current_user
    with keyboard("") as asked:
        ok = e.t._make_request_gui("x")("why")
        prompted = asked.getvalue()
    e.t.current_user = who2
    check("nobody logged in: False, nothing asked", ok is False and prompted == "")
    e.t.desktop_active = True
    launched = []
    e.t.on_launch_app = launched.append
    with keyboard("") as asked:
        ok = e.t._make_request_gui("x")("why", launch="Win")
        prompted = asked.getvalue()
    e.t.desktop_active = False; e.t.on_launch_app = None
    check("already on the desktop: True, no question, the app is launched", ok is True and prompted == "" and launched == ["Win"], (ok, prompted, launched))
    res = []
    with keyboard("y\n") as asked:
        th = threading.Thread(target=lambda: res.append(e.t._make_request_gui("bg")("why")))
        th.start(); th.join()
        prompted = asked.getvalue()
    check("from a background thread it is refused without asking", res == [False] and "[GUI REQUEST]" not in prompted and e.t._gui_request is None, (res, prompted))
    e.write("alice/rs.py", "print('RUN GOT', request_gui('script wants a window'))\n")
    with keyboard("n\n") as asked:
        out = e.run("run rs.py"); prompted = asked.getvalue()
    check("`run` scripts can request GUI mode too (and are asked)", "RUN GOT False" in out and "rs.py" in prompted, (out, prompted))
    e.m._load_desktop_layer = real_loader
    del e.t._open_desktop
    e.run("pm flash hello.py"); e.run("pm flash hello2.py")      # the logout test above cleared the apps the next checks use

    reg = e.t._make_register_app("t", [])
    for bad in ("Settings", "terminal", "BROWSER", "Files", "textedit", "", "   ", "x" * 21, "bad/name", "../x", "-start", None, 5):
        n_before = len(e.t.gui_apps)
        check("rejected app name %r" % (bad,), reg(bad, lambda w: None) is False and len(e.t.gui_apps) == n_before)
    check("an app whose name differs only by case is rejected", reg("hello", lambda w: None) is False)
    check("a non-callable builder is rejected", reg("NoBuilder", "not callable") is False and "NoBuilder" not in e.t.gui_apps)
    reg("Odd", lambda w: None, icon="toolong", color="red", size=(1, 99999))
    check("bad icon / colour / size fall back to safe defaults", (e.t.gui_apps["Odd"]["icon"], e.t.gui_apps["Odd"]["color"], e.t.gui_apps["Odd"]["size"]) == ("O", "#5e5ce6", (560, 400)), e.t.gui_apps["Odd"])
    reg("Hello", lambda w: None, color="#112233")
    check("registering the same name again replaces the app", e.t.gui_apps["Hello"]["color"] == "#112233")
    for i in range(14):
        reg("App%d" % i, lambda w: None)
    check("at most %d plugin apps" % e.m.MAX_PLUGIN_APPS, len(e.t.gui_apps) == e.m.MAX_PLUGIN_APPS and "App13" not in e.t.gui_apps, len(e.t.gui_apps))

    calls = []
    e.t.on_apps_changed = lambda: calls.append(1)
    e.t.gui_apps.clear()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        e.t._make_register_app("t", [])("Hook", lambda w: None)
    check("hook is called on registration, with no text-mode note", calls == [1] and "graphical" not in out.getvalue(), (calls, out.getvalue()))
    calls.clear(); e.t._clear_plugin_commands()
    check("logging out removes all plugin apps and tells the desktop", e.t.gui_apps == {} and calls == [1])
    check("'app' commands cannot be shadowed (register_app is not a command)", "register_app" not in e.t.commands)
finally:
    e.close()


# =================================================================== config.cf (administrators change it, a re-seal makes it count)
import time as _time
CFG = "login_max_failures = 2   # two wrong passwords\nlogin_lock_seconds = 60\nmax_plugin_apps = 2\nfullscreen = false\nnonsense = 1\nwallpaper_max_mb = 999\ndefault_theme = light\n"
e = Env(config_text=CFG)
try:
    check("a config.cf present at the first start is trusted and applied", e.t.config["login_max_failures"] == 2 and e.t.config["max_plugin_apps"] == 2 and e.t.config["fullscreen"] is False and e.t.config["default_theme"] == "light" and e.t.config_trusted and e.t.boot_alerts == [], (e.t.config, e.t.boot_alerts))
    check("bad lines are reported and ignored (unknown key, out of range), the rest still applies", any("nonsense" in p for p in e.t.config_problems) and any("wallpaper_max_mb" in p for p in e.t.config_problems) and e.t.config["wallpaper_max_mb"] == 50, e.t.config_problems)
    check("config.cf is fingerprinted in the seal like the code", "config.cf" in e.seal()["code"] and e.seal()["code"]["config.cf"] != "absent")
    e.register("alice", "alicepw"); e.register("bob", "bobpw")
    for _ in range(2):
        e.t.verify_password("bob", "wrong")
    ok, msg = e.t.verify_password("bob", "bobpw")
    check("login_max_failures / login_lock_seconds come from config.cf (locked after 2 wrong passwords)", ok is False and "ocked" in msg or "try again" in msg.lower(), msg)
    e.login("alice", "alicepw")
    e.write("alice/a1.py", "register_app('A1', lambda w: None)\nregister_app('A2', lambda w: None)\nregister_app('A3', lambda w: None)\n")
    out = e.run("pm flash a1.py")
    check("max_plugin_apps comes from config.cf", "at most 2 plugin apps" in out and set(e.t.gui_apps) == {"A1", "A2"}, out)
    # an edit behind the app's back is NOT used until an administrator re-seals
    with open(e.path("..", "config.cf"), "w") as f:
        f.write("login_max_failures = 50\n")
    t2 = e.reboot()
    check("an edited, unsealed config.cf is ignored: the built-in defaults apply", t2.config["login_max_failures"] == 5 and not t2.config_trusted and t2.config["max_plugin_apps"] == 12, t2.config)
    check("...and Boot Guard reports it (config.cf changed + 'not sealed')", any("config.cf" in a and "changed" in a for a in t2.boot_alerts) and any("not sealed" in a for a in t2.boot_alerts), t2.boot_alerts)
    rows = dict(t2.boot_status()[0])
    check("boot status lists config.cf as CHANGED", rows.get("config.cf") == "CHANGED", rows)
    e.login("alice", "alicepw")
    out = e.run("config list")
    check("config list (admin) says which settings are ignored because they are not sealed", "not sealed" in out and "login_max_failures" in out, out)
    out = e.run("boot seal", inputs=["alicepw"])
    check("boot seal makes the edited config.cf count at once", e.t.config["login_max_failures"] == 50 and e.t.config_trusted and e.t.config["max_plugin_apps"] == 12 and e.t.boot_alerts == [], (out, e.t.config))
    t3 = e.reboot()
    check("...and it stays in force after a restart", t3.config["login_max_failures"] == 50 and t3.config_trusted and t3.boot_alerts == [], (t3.config, t3.boot_alerts))
    # config set / get
    e.login("alice", "alicepw")
    out = e.run("config set login_lock_seconds 10", inputs=["alicepw"])
    check("config set (admin, own password) writes the value into config.cf", "saved to config.cf" in out and "login_lock_seconds = 10" in open(e.path("..", "config.cf")).read(), out)
    check("...but it does not apply until the seal is renewed", e.t.config["login_lock_seconds"] == 60 or e.t.config["login_lock_seconds"] == 30, e.t.config["login_lock_seconds"])
    check("...and the file is now CHANGED for Boot Guard", dict(e.t.boot_status()[0]).get("config.cf") == "CHANGED")
    t4 = e.reboot()
    check("a restart before sealing still ignores it", not t4.config_trusted and t4.config["login_lock_seconds"] == 30)
    e.login("alice", "alicepw"); e.run("boot seal", inputs=["alicepw"])
    check("after boot seal the new value is in force", e.t.config["login_lock_seconds"] == 10 and e.t.config_trusted)
    check("config get", e.run("config get login_lock_seconds").strip() == "10")
    for bad in ("config set login_max_failures 0", "config set login_max_failures abc", "config set default_theme blue", "config set nope 1", "config set fullscreen maybe"):
        before = open(e.path("..", "config.cf")).read()
        out = e.run(bad, inputs=["alicepw"])
        check("rejected: %s" % bad, "config:" in out and "saved" not in out and open(e.path("..", "config.cf")).read() == before, out)
    # standard users, scripts
    e.run("logout"); e.login("bob", "bobpw")
    before = open(e.path("..", "config.cf")).read()
    out = e.run("config set max_plugin_apps 16", inputs=["bobpw"])
    check("a standard user cannot change or list the settings", "permission denied" in out and "permission denied" in e.run("config list") and open(e.path("..", "config.cf")).read() == before, out)
    ok, msg = e.t.set_config_values({"max_plugin_apps": "16"})
    check("...the action itself refuses too (not just the command)", ok is False and "permission denied" in msg and open(e.path("..", "config.cf")).read() == before, msg)
    e.run("logout"); e.login("alice", "alicepw")
    e.write("alice/cs.py", "execute_command('config set max_plugin_apps 16')\n")
    out = e.run("run cs.py")
    check("a script cannot change the config silently (the password question goes to the person)", "EOFError" in out and "max_plugin_apps = 16" not in open(e.path("..", "config.cf")).read(), out)
    check("the root password / RAM key pool / in-process exec are NOT configurable", not any(k in e.m.CONFIG_SPEC for k in ("root_password", "key_pool", "exec", "sandbox")))
finally:
    e.close()

e = Env()
try:
    check("no config.cf at all: defaults, no alerts", e.t.config == e.m.CONFIG_DEFAULTS and e.t.boot_alerts == [] and e.t.config_trusted)
    e.register("alice", "alicepw")
    out = e.t.set_config_values({"default_theme": "light"})
    check("set_config_values refuses without a logged-in administrator", out[0] is False)
    e.login("alice", "alicepw")
    ok, msg = e.t.set_config_values({"default_theme": "light", "login_max_failures": "7"})
    text = open(e.path("..", "config.cf")).read()
    check("set_config_values creates config.cf when it does not exist (header + the keys)", ok and "default_theme = light" in text and "login_max_failures = 7" in text and text.startswith("# TerminalOS settings"), text)
    check("config_with keeps comments and replaces duplicates", e.m.config_with("a = 1  # note\nx = 2\nx = 3\n", "x", 9).count("x = 9") == 1 and "# x = 3" in e.m.config_with("x = 2\nx = 3\n", "x", 9) and "# note" in e.m.config_with("a = 1  # note\n", "b", 2))
finally:
    e.close()

# =================================================================== every user gets a wallpapers folder
e = Env()
try:
    e.register("alice", "alicepw")
    check("a new account gets <home>/wallpapers with a README", os.path.isdir(e.path("alice", "wallpapers")) and "Settings > Appearance" in open(e.path("alice", "wallpapers", "README.txt")).read())
    e.register("bob", "bobpw")
    shutil.rmtree(e.path("alice", "wallpapers")); shutil.rmtree(e.path("bob", "wallpapers"))
    e.reboot()
    check("EVERY existing user gets the folder back at the next start", os.path.isdir(e.path("alice", "wallpapers")) and os.path.isdir(e.path("bob", "wallpapers")))
    open(e.path("bob", "wallpapers", "mine.png"), "w").write("x")
    shutil.rmtree(e.path("alice", "wallpapers"))
    e.login("alice", "alicepw")
    check("login creates it too, and never touches another user's pictures", os.path.isdir(e.path("alice", "wallpapers")) and os.path.exists(e.path("bob", "wallpapers", "mine.png")))
    e.t._become_root()
    check("root gets a wallpapers folder as well", os.path.isdir(e.path("root", "wallpapers")))
finally:
    e.close()

# =================================================================== no more waiting for the venv at login; failing commands do not kill the shell
e = Env()
try:
    e.register("alice", "alicepw")
    calls = []
    def slow_venv(username):
        _time.sleep(0.6); calls.append(username)
    e.t._ensure_user_venv = slow_venv
    t0 = _time.time()
    with contextlib.redirect_stdout(io.StringIO()):
        e.t._enter_user("alice")
    took = _time.time() - t0
    check("login no longer waits for the user's venv (it is built in the background)", took < 0.4 and calls == [], took)
    _time.sleep(0.9)
    check("...and the background build does run", calls == ["alice"], calls)
    d = tempfile.mkdtemp(prefix="venvcheck-")
    check("a venv without pip counts as unfinished (rebuilt), one with pip as ready", not e.m.Terminal._venv_ready(d) and (os.makedirs(os.path.join(d, "bin")) or open(os.path.join(d, "bin", "pip"), "w").close() or True) and e.m.Terminal._venv_ready(d))
    shutil.rmtree(d, ignore_errors=True)
    e.write("alice/boom.py", "register_command('boom', lambda a: 1/0)\nregister_command('okcmd', lambda a: print('STILL ALIVE'))\n")
    e.run("pm flash boom.py")
    out = e.run("boom")
    check("a plugin command that raises prints an error instead of ending the shell", "boom: command failed: ZeroDivisionError" in out, out)
    seq = iter(["boom", "okcmd"])
    def feed(prompt=""):
        try:
            return next(seq)
        except StopIteration:
            raise EOFError
    old = builtins.input; builtins.input = feed
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            e.t.run_loop()
    finally:
        builtins.input = old
    check("the shell loop keeps going after the failing command", "command failed" in buf.getvalue() and "STILL ALIVE" in buf.getvalue(), buf.getvalue())
    def eofcmd(a): raise EOFError
    e.t.commands["eofx"] = eofcmd
    try:
        e.t.execute_command("eofx"); eof_passes = False
    except EOFError:
        eof_passes = True
    check("EOFError (end of input) still ends the loop: it is not swallowed", eof_passes)
finally:
    e.close()

# ===================================================================== Desktop folder
print("\n-- Desktop folder --", flush=True)
e = Env()
try:
    e.m.Terminal._ensure_user_venv = lambda self_, u: None
    t = e.t
    with contextlib.redirect_stdout(io.StringIO()):
        for n in ("alice", "bob"):
            it = iter([n, "pw"]); old = builtins.input; builtins.input = lambda p="": next(it)
            try:
                t.register()
            finally:
                builtins.input = old
    check("every new account gets a Desktop folder (and wallpapers)", all(os.path.isdir(e.path(n, "Desktop")) and os.path.isdir(e.path(n, "wallpapers")) for n in ("alice", "bob")))
    shutil.rmtree(e.path("bob", "Desktop"))
    e2 = e.reboot()
    check("existing accounts get it at the next start (all users, not only the one logging in)", os.path.isdir(e.path("bob", "Desktop")) and os.path.isdir(e.path("alice", "Desktop")))
    e2.current_user = "alice"; e2.cwd = e2._user_home("alice")
    out = e.run("touch Desktop/note.txt") + e.run("write Desktop/hello.txt hi there") + e.run("ls Desktop")
    check("commands can create files on the Desktop (touch / write / ls)", "note.txt" in out and "hello.txt" in out and os.path.exists(e.path("alice", "Desktop", "note.txt")), out)
    check("a user's Desktop is out of reach of other users", "Access Denied" in e.run("ls ../bob/Desktop") or "outside" in e.run("cat ../bob/Desktop/x"))
finally:
    e.close()

# ===================================================================== browsers: text mode vs desktop
print("\n-- text browser (localhost:8080 only) and web browser (any site) --", flush=True)
e = Env()
try:
    T = e.m.Terminal
    check("text mode: localhost:8080 and 127.0.0.1:8080 are the only live addresses",
          T._local_url("localhost:8080") == "http://localhost:8080" and T._local_url("127.0.0.1:8080/x") == "http://127.0.0.1:8080/x"
          and T._local_url("http://localhost:8080/a?b=1") is not None)
    check("text mode: any other port, no port, 0.0.0.0, other hosts are refused",
          all(T._local_url(a) is None for a in ("localhost", "localhost:80", "localhost:8081", "127.0.0.1:3000", "0.0.0.0:8080",
                                                "example.com", "example.com:8080", "localhost:8080@evil.example", "127.0.0.1:1@localhost:8080",
                                                "file:///etc/passwd", "ftp://localhost:8080/", "localhost:99999", "localhost:8080 x")))
    r, err = e.t._fetch_local_page_ex("example.com")
    check("text mode: a web address is refused with a pointer to the desktop Browser", r is None and "localhost:8080" in err and "desktop Browser" in err, err)
    check("web: any http/https site is accepted; a bare name gets https://",
          T._web_url("example.com") == "https://example.com" and T._web_url("http://example.com/a?b=c#d") == "http://example.com/a?b=c#d"
          and T._web_url("https://sub.example.co.uk:8443/p") is not None and T._web_url("example.com/path") == "https://example.com/path")
    check("web: localhost / IP addresses work too, over http by default",
          T._web_url("localhost:3000") == "http://localhost:3000" and T._web_url("127.0.0.1:9") == "http://127.0.0.1:9"
          and T._web_url("192.168.1.1") == "http://192.168.1.1" and T._web_url("[::1]:8000") == "http://[::1]:8000")
    check("web: only http(s): file:, ftp:, javascript:, data:, mailto: are refused",
          all(T._web_url(a) is None for a in ("file:///etc/passwd", "ftp://example.com/x", "javascript:alert(1)", "data:text/html,hi",
                                              "mailto:a@b.cc", "ssh://example.com", "view-source:https://example.com")))
    check("web: user:pass@ tricks, spaces, backslashes, control characters, bad ports, plain words are refused",
          all(T._web_url(a) is None for a in ("http://user:pw@example.com", "good.com@evil.com", "example.com evil.com", "http://example.com\\@evil.com",
                                              "example.com\x1b[2J", "example.com:99999", "http://", "", "   ", "home", "news", "x" * 2100)))
    check("web: non-strings are refused", T._web_url(None) is None and T._web_url(5) is None)
    check("private hosts (a public page may not pull stylesheets from them)",
          all(T._is_private_host(h) for h in ("localhost", "127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.9", "169.254.1.1", "[::1]", "printer.local", "x.internal", "0.0.0.0"))
          and not any(T._is_private_host(h) for h in ("example.com", "8.8.8.8", "", None)))
    r, err = e.t._fetch_web_resource("file:///etc/passwd", "css")
    check("stylesheet fetch uses the same address rules (file: refused)", r is None and "not a valid web address" in err, err)

    import http.server
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            p = self.path
            if p == "/":
                body = "<html><head><title>Wiki  Home</title></head><body><p>Grüße from the test site</p><a href='/two'>two</a></body></html>".encode("latin-1")
                self.send_response(200); self.send_header("Content-Type", "text/html; charset=latin-1"); self.end_headers(); self.wfile.write(body)
            elif p == "/bin":
                self.send_response(200); self.send_header("Content-Type", "image/png"); self.end_headers(); self.wfile.write(b"\x89PNG\r\n")
            elif p == "/to-file":
                self.send_response(302); self.send_header("Location", "file:///etc/hosts"); self.end_headers()
            elif p == "/to-two":
                self.send_response(302); self.send_header("Location", "/two"); self.end_headers()
            elif p == "/two":
                self.send_response(200); self.send_header("Content-Type", "text/plain"); self.end_headers(); self.wfile.write(b"second")
            else:
                self.send_response(404); self.end_headers()
        def log_message(self, *a): pass
    try:
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    except OSError as ex:
        srv, port = None, None
        print("SKIP live fetch checks: cannot bind a local port here (%s)" % ex, flush=True)
    if srv:
        a = "127.0.0.1:%d" % port
        r, err = e.t._fetch_web_page_ex(a)
        check("web fetch: title, text in the page's own charset, links and the final URL", r and r[0] == "Wiki Home" and "Grüße from the test site" in r[1]
              and r[2] == [("two", "/two")] and r[3] == 200 and r[4] == "http://%s" % a, (r, err))
        r, err = e.t._fetch_web_page_ex(a + "/to-two")
        check("web fetch: a normal redirect is followed and the final URL is reported", r and r[1] == "second" and r[4].endswith("/two"), (r, err))
        r, err = e.t._fetch_web_page_ex(a + "/to-file")
        check("web fetch: a redirect to file: is blocked", r is None and "redirect" in err, err)
        r, err = e.t._fetch_web_page_ex(a + "/bin")
        check("web fetch: a non-text page (image) is refused politely", r is None and "not text" in err, err)
        r, err = e.t._fetch_web_page_ex(a + "/nothing")
        check("web fetch: HTTP errors are reported", r is None and "HTTP 404" in err, err)
        r, err = e.t._fetch_local_page_ex(a)
        check("text mode still refuses that port while it is not 8080", r is None and "not a permitted" in err, err)
        e.m.TEXT_BROWSER_PORT = port
        r, err = e.t._fetch_local_page_ex(a)
        check("text mode fetches the allowed port (test server on it)", r is not None and len(r) == 4 and "test site" in r[1], (r, err))
        r, err = e.t._fetch_local_page_ex(a + "/to-file")
        check("text mode: redirects away from the allowed address are blocked", r is None and "redirect" in err, err)
        srv.shutdown()
    st = e.run("help") if e.t.current_user else ""
    check("surf help text names the new rule", "localhost:8080" in e.m.MOCK_PAGES["about"]["body"][4] or any("localhost:8080" in l for l in e.m.MOCK_PAGES["about"]["body"]))
finally:
    e.close()

fails = results.count(False)
print("\n%d checks, %d failed" % (len(results), fails), flush=True)
sys.exit(1 if fails else 0)
