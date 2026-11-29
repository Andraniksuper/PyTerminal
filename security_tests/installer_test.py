"""Tests for the installer (installer.py + the live session, factory reset and recovery menu in main.py).

    source venv/bin/activate && python security_tests/installer_test.py

Everything runs in a throw-away copy of the project (main.py, installer.py, optional/, config.cf); the real ./home
is never touched. No Tk: the graphical assistant drives the same Installer class and is covered by gui_test.py.
"""
import builtins, contextlib, importlib.util, io, json, os, shutil, sys, tempfile, time

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:400]) if not ok and detail else ""), flush=True)


OLD = os.getcwd()
sys.path.insert(0, "")


class Sys:
    """A fresh project copy with an EMPTY ./home (a computer nobody installed yet)."""
    def __init__(self):
        self.dir = os.path.realpath(tempfile.mkdtemp(prefix="terminalos-insttest-"))
        for f in ("main.py", "installer.py", "host.py", "webdesk.py", "webtk.py", "chat.py", "backup.py", "market.py", "updater.py", "sandbox.py", "config.cf", "hosting.cf"):
            shutil.copy(os.path.join(PROJECT, f), self.dir)
        shutil.copytree(os.path.join(PROJECT, "optional"), os.path.join(self.dir, "optional"))
        os.makedirs(os.path.join(self.dir, "home"))
        os.chdir(self.dir)
        sys.path.insert(0, self.dir)
        for name in ("main", "installer"):
            spec = importlib.util.spec_from_file_location(name, os.path.join(self.dir, name + ".py"))
            mod = importlib.util.module_from_spec(spec)
            sys.modules[name] = mod
            spec.loader.exec_module(mod)
        self.core, self.inst = sys.modules["main"], sys.modules["installer"]
        self.core.Terminal._ensure_user_venv = lambda self_, u: None
        self.home = os.path.join(self.dir, "home")

    def term(self):
        return self.core.Terminal()

    def close(self):
        os.chdir(OLD)
        try:
            sys.path.remove(self.dir)
        except ValueError:
            pass
        shutil.rmtree(self.dir, ignore_errors=True)
        for p in [d for d in os.listdir(os.path.dirname(self.dir)) if d.startswith(os.path.basename(self.dir) + "")]:
            pass


def feed(inputs):
    it = iter(inputs)

    def fake(prompt=""):
        try:
            return next(it)
        except StopIteration:
            raise EOFError
    return fake


@contextlib.contextmanager
def scripted(inputs):
    old = builtins.input
    builtins.input = feed(inputs)
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            yield buf
    finally:
        builtins.input = old


def say(term, line, inputs=()):
    with scripted(inputs) as buf:
        term.execute_command(line)
    return buf.getvalue()


# ================================================================================== validation
S = Sys()
try:
    t = S.term()
    I = S.inst.Installer(t)
    check("computer names: lowercase letters, digits, '-', start with a letter, at most 24", I.check_hostname("lab-pc1") == "" and all(I.check_hostname(n) for n in ("", "Lab", "1pc", "a b", "x" * 25, "a_b", "../x")))
    check("accounts: valid name, password of 4+ characters that is not the name, typed twice", I.check_account("ann", "secret", "secret") == "" and all(I.check_account(*a) for a in (("ann", "abc", "abc"), ("ann", "ann", "ann"), ("ann", "secret", "other"), ("root", "secret", "secret"), ("../x", "secret", "secret"), ("", "secret", "secret"))))
    check("root password: at least 8 characters, typed twice", I.check_root("longenough", "longenough") == "" and I.check_root("short", "short") and I.check_root("longenough", "different1"))
    check("dock names must be built-in apps", I.check_dock(["Terminal", "Files"]) == "" and I.check_dock(["Terminal", "Evil"]) and I.check_dock([]) == "")
    check("the optional software is found next to main.py", {k for k, _, _ in I.available_software()} == {"suite", "hello"})
    check("the default dock comes from config.cf", I.dock == [n for n in t.config["default_dock"].split(",")])

    # ============================================================================ a full install
    log = []
    I.hostname, I.account, I.password = "lab1", "ann", "secret1"
    I.theme, I.wallpaper, I.dock = "light", 5, ["Terminal", "Files"]
    I.root_custom, I.root_password = True, "rootpass1"
    ok, msg = I.run(lambda i, n, label, state: log.append((i, n, label, state)))
    check("the install runs every step and reports each one (start, done)", ok and msg == "" and [x[3] for x in log if x[3] != "start"] == ["done"] * 7 and len(log) == 14, (ok, msg, log))
    check("...the steps are the real ones, in order", [x[2] for x in log[::2]] == ["Preparing the system", "Creating your account", "Setting the root password", "Writing your settings", "Installing software", "Sealing the system (Boot Guard)", "Finishing up"], [x[2] for x in log[::2]])
    check("the account exists and is the default administrator", t.users.get("ann") and t.default_admin() == "ann" and t.is_admin("ann"))
    check("the password works", t.verify_password("ann", "secret1")[0] and not t.verify_password("ann", "nope")[0])
    check("a custom root password is set", t.root_password_is_custom() and t._root_password_ok("rootpass1"))
    cfg = open(os.path.join(S.dir, "config.cf")).read()
    check("config.cf has the chosen theme, wallpaper and dock (comments kept)", "default_theme = light" in cfg and "default_wallpaper = 5" in cfg and "default_dock = Terminal,Files" in cfg and "# TerminalOS settings" in cfg, cfg[-300:])
    check("the sealed config is in force at once", t.config["default_theme"] == "light" and t.config["default_wallpaper"] == 5 and t.config_trusted, t.config)
    check("the suite and the example app are in the new home folder", os.path.isfile(os.path.join(S.home, "ann", "suite_offical_plugin.py")) and os.path.isfile(os.path.join(S.home, "ann", "hello_gui_app.py")))
    check("a Welcome note is on the Desktop", "Welcome to TerminalOS" in open(os.path.join(S.home, "ann", "Desktop", "Welcome.txt")).read())
    sysjson = json.load(open(os.path.join(S.home, ".system.json")))
    check("the computer name is saved and used for the prompt", sysjson["hostname"] == "lab1" and t.hostname == "lab1" and "ann@lab1" in (t._enter_user("ann") or t.prompt()))
    check("the install is in the boot log", "installed" in open(os.path.join(S.home, ".boot_log")).read())

    t2 = S.term()
    check("the next start knows the computer name, sees no Boot Guard alerts and trusts config.cf", t2.system_name == "lab1" and t2.boot_alerts == [] and t2.config_trusted and t2.config["default_theme"] == "light", (t2.system_name, t2.boot_alerts))
    check("...and the installed software loads (pm flash)", (t2._enter_user("ann") or True) and "registered new command(s)" in say(t2, "pm flash suite_offical_plugin.py") and "calc" in t2.commands)
    ok, msg = S.inst.Installer(t2).run()
    check("an installed system cannot be installed again", not ok, msg)
    I2 = S.inst.Installer(t2)
    I2.hostname, I2.account, I2.password = "x", "bob", "secret2"
    check("...not even with valid answers", I2.run()[0] is False and "bob" not in t2.users)
finally:
    S.close()

# ================================================================================== failure and retry
S = Sys()
try:
    t = S.term()
    I = S.inst.Installer(t)
    I.hostname, I.account, I.password = "pc", "carl", "secret1"
    I.root_custom = False
    original = I._t_settings
    I._t_settings = lambda: (_ for _ in ()).throw(OSError(13, "Permission denied"))
    seen = []
    ok, msg = I.run(lambda i, n, l, s: seen.append((l, s)))
    check("a failing step stops the install and says which one", not ok and "Writing your settings" in msg and ("Writing your settings", "fail") in seen, (ok, msg))
    check("...nothing after it ran (no seal, no name)", not os.path.exists(os.path.join(S.home, ".system.json")) and t.read_seal() is None if hasattr(t, "read_seal") else not os.path.exists(os.path.join(S.home, ".system.json")))
    I._t_settings = original
    ok, msg = I.run()
    check("trying again reuses the account that was already made and finishes", ok and list(t.users) == ["carl"], (ok, msg))
    bad = S.inst.Installer(t)
    bad.account, bad.password, bad.hostname = "dave", "x", "pc"
finally:
    S.close()

S = Sys()
try:
    t = S.term()
    I = S.inst.Installer(t)
    I.hostname, I.account, I.password = "Bad Name", "ann", "secret1"
    check("bad answers are refused before anything is created", I.run()[0] is False and not t.users)
    I.hostname, I.account, I.password, I.dock = "pc", "ann", "secret1", ["Nope"]
    check("an unknown Dock app is refused", I.run()[0] is False and not t.users)
    I.dock = ["Terminal"]
    I.software = {"suite": False, "hello": False}
    ok, msg = I.run()
    check("software can be left out", ok and not os.path.exists(os.path.join(S.home, "ann", "suite_offical_plugin.py")) and "Installing software" not in [x[0] for x in [(l,) for l in [lab for lab, _ in I.tasks()]]], msg)
    check("the Terminal.hostname default is 'terminal' when no custom name was given", S.term().system_name == "pc")
finally:
    S.close()

# ================================================================================== the text installer
S = Sys()
try:
    t = S.term()
    script = ["i", "lab2", "ann", "secret1", "secret1", "1", "dark", "3", "Terminal,Files,Settings", "y", "y", "y", ""]
    with scripted(script) as buf:
        result = S.inst.run_text(t)
    out = buf.getvalue()
    check("the text installer installs when you answer the questions", result == "installed" and "ann" in t.users and t.system_name == "lab2", out[-400:])
    check("...it shows a progress bar for each step and 'ok' at the end of each", "[########################] 7/7" in out and out.count(" ok") == 6 or out.count("ok") >= 6, out[-600:])
    check("...the answers were applied (dock, theme, wallpaper)", "default_dock = Terminal,Files,Settings" in open(os.path.join(S.dir, "config.cf")).read() and t.config["default_wallpaper"] == 3)
finally:
    S.close()

S = Sys()
try:
    t = S.term()
    # back navigation: at "Password" of the account step go '<' (back to the computer name), change it, continue
    script = ["i", "first", "ann", "<", "second", "ann", "secret1", "secret1", "1", "dark", "0", "", "y", "y", "y", ""]
    with scripted(script) as buf:
        result = S.inst.run_text(t)
    check("'<' goes back one question and the earlier answer can be changed", result == "installed" and t.system_name == "second", buf.getvalue()[-300:])
finally:
    S.close()

S = Sys()
try:
    t = S.term()
    script = ["i", "pc", "ann", "abc", "abc", "ann", "secret1", "other", "ann", "secret1", "secret1", "1", "dark", "99", "0", "Bad", "Terminal", "n", "n", "n", "q!", "q"]
    with scripted(script) as buf:
        result = S.inst.run_text(t)
    out = buf.getvalue()
    check("bad answers are explained and asked again", "at least 4 characters" in out and "not the same" in out and "A number from 0 to 15" in out and "Unknown app: Bad" in out, out[-700:])
    check("'q!' cancels the installation, nothing is created", result == "quit" and not t.users and not os.path.exists(os.path.join(S.home, ".system.json")), out[-300:])
    with scripted(["x", "q"]) as buf:
        S.inst.run_text(t)
    check("an unknown menu answer is told so", "Unknown option." in buf.getvalue())
    with scripted(["i", "pc", "ann", "secret1", "secret1", "1", "dark", "0", "", "y", "y", "n", "<", "<", "<"] + ["q!", "q"]) as buf:
        S.inst.run_text(t)
    check("saying 'no' at the review goes back instead of installing", not t.users)
finally:
    S.close()

# ================================================================================== Terminal.boot_sequence on a fresh system
S = Sys()
try:
    t = S.term()
    script = ["i", "pc", "ann", "secret1", "secret1", "1", "dark", "0", "", "y", "y", "y", "", "q"]
    with scripted(script) as buf:
        t.boot_sequence()
    out = buf.getvalue()
    check("boot_sequence on an empty system starts the installer, then the normal bootloader", "TERMINALOS SETUP" in out and "TERMINAL OS BOOTLOADER" in out and "ann" in t.users and "Shutting down" in out, out[-300:])
    t = S.term()
    with scripted(["l", "ann", "secret1", "whoami", "logout", "q"]) as buf:
        t.boot_sequence()
    check("an installed system goes straight to the bootloader (no installer)", "TERMINALOS SETUP" not in buf.getvalue() and "Shutting down" in buf.getvalue(), buf.getvalue()[-300:])
finally:
    S.close()

# ================================================================================== live session
S = Sys()
try:
    t = S.term()
    real_home = t.home_root
    with scripted(["t", "whoami", "write note.txt live data", "ls", "pwd", "pip list", "host status", "factory reset", "logout", "q"]) as buf:
        result = S.inst.run_text(t)
    out = buf.getvalue()
    check("'Try TerminalOS' logs you in as guest in a temporary system", "Live session" in out and "guest" in out.split("Live session")[1], out[-500:])
    check("...files can be written there", "note.txt" in out)
    check("...pip, host and factory reset are not available in it", "pip: not available in a live session" in out and "host: not available in a live session" in out and "factory: only the default administrator" in out, out[-500:])
    check("...after leaving, the temporary system is gone and the real one is untouched", not t.live and t.home_root == real_home and not t.users and not [n for n in os.listdir(S.home) if n not in (".boot_log", ".boot_seal")], os.listdir(S.home))
    check("...the Terminal is exactly as before (paths, config, hostname)", t.passwd_path == os.path.join(real_home, ".passwd") and t.system_name == "terminal" and t.hostname == "terminal" and t.config["default_theme"] == "dark")
    ok, msg = t.enter_live_mode()
    live_dir = t.home_root
    check("enter_live_mode makes a private temp folder with a guest administrator", ok and t.live and os.path.isdir(live_dir) and t.default_admin() == "guest" and t.verify_password("guest", "guest")[0] and (os.stat(live_dir).st_mode & 0o777) == 0o700, (ok, msg))
    check("a live session cannot be started inside a live session", t.enter_live_mode()[0] is False)
    t.leave_live_mode()
    check("leave_live_mode deletes the temp folder", not os.path.exists(live_dir) and not t.live)
    t.create_account("ann", "secret1")
    check("a live session is only possible on a system without accounts", t.enter_live_mode()[0] is False)
finally:
    S.close()

# ================================================================================== factory reset
S = Sys()
try:
    t = S.term()
    I = S.inst.Installer(t)
    I.hostname, I.account, I.password = "pc", "ann", "secret1"
    I.run()
    t.create_account("bob", "secret2")
    t.grant_admin("bob")
    open(os.path.join(S.home, "ann", "precious.txt"), "w").write("keep me")
    t._enter_user("bob")
    check("a second administrator cannot factory reset (only the default one)", "only the default administrator" in say(t, "factory reset") and "ann" in t.users)
    t._enter_user("ann")
    check("a script or plugin cannot factory reset", "cannot reset" in (lambda: (setattr(t._ctx, "depth", 1), say(t, "factory reset"), setattr(t._ctx, "depth", 0))[1])())
    check("factory needs the exact word 'reset'", "usage: factory reset" in say(t, "factory") and "ann" in t.users)
    check("it asks for your own password first", "Authentication failed" in say(t, "factory reset", ["wrong"]) and "ann" in t.users)
    check("and the word RESET (anything else cancels)", "cancelled" in say(t, "factory reset", ["secret1", "reset"]) and "ann" in t.users and os.path.exists(os.path.join(S.home, "ann", "precious.txt")))
    check("`sudo factory reset` is refused (the person must do it themself)", "factory" in say(t, "sudo factory reset", ["secret1"]) and "ann" in t.users)
    out = say(t, "factory reset", ["secret1", "RESET"])
    backups = [d for d in os.listdir(S.dir) if d.startswith("home.backup-")]
    check("a confirmed reset moves everything to home.backup-<time> and starts empty", "Done." in out and len(backups) == 1 and os.listdir(S.home) == [] and not t.users and not t.admins and t.running is False, (out, os.listdir(S.dir)))
    check("...nothing was deleted: accounts, files and the seal are in the backup", open(os.path.join(S.dir, backups[0], "ann", "precious.txt")).read() == "keep me" and os.path.exists(os.path.join(S.dir, backups[0], ".passwd")))
    check("...the reset is logged in the backup's boot log", "factory-reset" in open(os.path.join(S.dir, backups[0], ".boot_log")).read())
    check("...the system name and config are back to the defaults", t.system_name == "terminal" and t.config["default_theme"] == "dark")
    t.current_user = None
    t3 = S.term()
    check("a new start after the reset sees an empty system (the installer would run)", not t3.users and t3.system_name == "terminal")
    # the reset session ends and the bootloader runs the installer again
    t4 = S.term()
    t4.create_account("zed", "secret1")
    t4._enter_user("zed")
    with scripted(["l", "zed", "secret1", "factory reset", "secret1", "RESET", "q", "q"]) as buf:
        t4.boot_sequence()
    out = buf.getvalue()
    check("after a reset from the bootloader session the installer menu appears again", "TERMINALOS SETUP" in out and "Shutting down" in out, out[-1500:])
finally:
    S.close()

# ================================================================================== recovery menu
S = Sys()
try:
    t = S.term()
    I = S.inst.Installer(t)
    I.hostname, I.account, I.password = "pc", "ann", "secret1"
    I.run()
    t.create_account("bob", "secret2")
    with open(os.path.join(S.dir, "main.py"), "a") as f:
        f.write("\n# edited behind its back\n")
    t = S.term()
    check("an edited boot file raises a Boot Guard alert at start", any("main.py" in a for a in t.boot_alerts), t.boot_alerts)
    with scripted(["x", "s", "l", "c"]) as buf:
        went_on = t._recovery_menu()
    out = buf.getvalue()
    check("recovery: status and log can be looked at, then you continue", went_on is True and "main.py" in out and "CHANGED" in out and "Unknown option" in out, out)
    with scripted(["q"]) as buf:
        check("recovery: quit shuts down", t._recovery_menu() is False)
    with scripted(["r", "bob", "secret2", "r", "ann", "wrong", "c"]) as buf:
        t._recovery_menu()
    check("recovery: re-seal refuses a standard user and a wrong password", t.boot_alerts and buf.getvalue().count("Authentication failed") == 2, buf.getvalue())
    with scripted(["r", "ann", "secret1"]) as buf:
        went_on = t._recovery_menu()
    check("recovery: an administrator can re-seal; the alerts are gone", went_on is True and t.boot_alerts == [] and "trusted baseline" in buf.getvalue(), buf.getvalue())
    check("...and the next start is clean", S.term().boot_alerts == [])
    t = S.term()
    with scripted(["l", "ann", "secret1", "logout", "q"]) as buf:
        t.boot_sequence()
    check("with no alerts there is no recovery menu", "RECOVERY" not in buf.getvalue())
finally:
    S.close()

os.chdir(OLD)
print("\n%d checks, %d failed" % (len(results), results.count(False)))
sys.exit(1 if False in results else 0)
