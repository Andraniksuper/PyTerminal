"""Tests for the administrator system in main.py (no GUI needed).

    source venv/bin/activate && python security_tests/admin_test.py

Everything runs on a throw-away copy of main.py in a temp folder; the real ./home is never touched.
Covers: first account = default admin, migration of old accounts, `root` for admins with their own
password, `admin grant/revoke`, `rootpw set/reset`, re-authentication, and that non-admins and
scripts cannot do any of it.
"""
import builtins, contextlib, importlib.util, io, os, shutil, sys, tempfile

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:300]) if not ok and detail else ""), flush=True)


class Env:
    """A fresh project copy with its own ./home."""
    def __init__(self, passwd_lines=None):
        self.dir = tempfile.mkdtemp(prefix="terminalos-admintest-")
        shutil.copy(os.path.join(PROJECT, "main.py"), self.dir)
        os.makedirs(os.path.join(self.dir, "home"))
        self.old_cwd = os.getcwd()
        os.chdir(self.dir)
        spec = importlib.util.spec_from_file_location("m_" + os.path.basename(self.dir).replace("-", "_"),
                                                      os.path.join(self.dir, "main.py"))
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        self.m.CONFIG_DEFAULTS["plugin_sandbox"] = False      # these tests flash plugins in-process (sandbox_test.py covers the sandbox)
        self.m.Terminal._ensure_user_venv = lambda self_, u: None
        if passwd_lines:
            with open(os.path.join(self.dir, "home", ".passwd"), "w") as f:
                f.write("\n".join(passwd_lines) + "\n")
        self.t = self.m.Terminal()

    def close(self):
        os.chdir(self.old_cwd)
        shutil.rmtree(self.dir, ignore_errors=True)

    def path(self, *p):
        return os.path.join(self.dir, "home", *p)

    def read(self, *p):
        with open(self.path(*p)) as f:
            return f.read()

    def run(self, line, inputs=()):
        """Execute a shell line with scripted input() answers; returns the printed output."""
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
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                return self.t.register()
        finally:
            builtins.input = old
            self.last_out = buf.getvalue()

    def login(self, name, pw):
        ok, _ = self.t.verify_password(name, pw)
        if ok:
            with contextlib.redirect_stdout(io.StringIO()):
                self.t._enter_user(name)
        return ok

    def root_key_pool_elevate(self, pw="computer1"):
        for k in self.m.KEY_POOL:
            self.run(f"root {pw} {k}")
            if self.t.current_user == "root":
                return True
        return False


# ----------------------------------------------------------------- first account
e = Env()
try:
    e.register("alice", "alicepw"); first_out = e.last_out; e.register("bob", "bobpw")
    check("first account created is the default administrator", e.t.admins == ["alice"] and e.t.default_admin() == "alice", e.t.admins)
    check("later accounts are standard users", not e.t.is_admin("bob"))
    check(".admins is stored (default admin on the first line)", e.read(".admins") == "alice\n")
    check("registering tells the first user they are the default administrator", "default administrator" in first_out and "default administrator" not in e.last_out, first_out)
finally:
    e.close()

# ----------------------------------------------------------------- migration of old accounts
legacy = ["1:" + "0" * 64, "anna:" + "1" * 64, "andranik:" + "2" * 64]
e = Env(legacy)
try:
    check("old accounts: the first one in .passwd becomes the default admin", e.t.admins == ["1"], e.t.admins)
    check("migration writes .admins so it stays stable", e.read(".admins") == "1\n")
    e.t.users.pop("1"); e.t._save_users(); e.t._forget_admin("1")
    check("if the default admin is deleted another account takes over (never zero admins)", e.t.admins == ["anna"], e.t.admins)
finally:
    e.close()

# ----------------------------------------------------------------- tampered / invalid .admins
e = Env()
try:
    e.register("alice", "alicepw"); e.register("bob", "bobpw")
    os.remove(e.path(".boot_seal"))          # (with a seal, Boot Guard would simply restore the file: see core_features_test.py)
    open(e.path(".admins"), "w").write("../etc\nghost\nbob\n")
    t2 = e.m.Terminal()
    check("invalid or unknown names in .admins are ignored", t2.admins == ["bob"], t2.admins)
    os.remove(e.path(".boot_seal"))
    open(e.path(".admins"), "w").write("")
    t3 = e.m.Terminal()
    check("empty .admins falls back to the first account", t3.admins == ["alice"], t3.admins)
finally:
    e.close()

# ----------------------------------------------------------------- root for admins
e = Env()
try:
    e.register("alice", "alicepw"); e.register("bob", "bobpw")
    e.login("bob", "bobpw")
    out = e.run("root", ["bobpw"])
    check("a standard user cannot use `root` (even with the right password)", e.t.current_user == "bob" and "permission denied" in out, out)
    out = e.run("admin grant bob", ["bobpw"]) + e.run("admin list") + e.run("rootpw set evil", ["bobpw"])
    check("standard users cannot manage admins or the root password", not e.t.is_admin("bob") and out.count("permission denied") == 3, out)
    e.login("alice", "alicepw")
    out = e.run("root", ["wrongpw"])
    check("admin `root` with a wrong password fails", e.t.current_user == "alice" and "failed" in out.lower(), out)
    out = e.run("root", ["alicepw"])
    check("admin can log in as root with their own password (no RAM key)", e.t.current_user == "root" and e.t.hostname == "computer1" and "administrator" in out, out)
    check("root session is confined to ./home as before", e.t._inside_boundary(e.path("bob")) and not e.t._inside_boundary(e.dir))
    check("`root` as root is a no-op", "already root" in e.run("root"))
finally:
    e.close()

# ----------------------------------------------------------------- grant / revoke
e = Env()
try:
    e.register("alice", "alicepw"); e.register("bob", "bobpw"); e.register("cy", "cypw")
    e.login("alice", "alicepw")
    out = e.run("admin grant bob", ["nope"])
    check("grant asks for the admin's own password (wrong one refused)", not e.t.is_admin("bob"), out)
    out = e.run("admin grant bob", ["alicepw"])
    check("admin can make another user an administrator", e.t.is_admin("bob") and "now an administrator" in out and e.read(".admins") == "alice\nbob\n", out)
    out = e.run("admin grant bob", ["alicepw"])
    check("granting twice is reported, not duplicated", e.t.admins == ["alice", "bob"] and "already" in out, out)
    out = e.run("admin grant nobody", ["alicepw"]) + e.run("admin grant ../x", ["alicepw"])
    check("unknown / invalid user names are rejected", e.t.admins == ["alice", "bob"] and out.count("No such user") == 2, out)
    out = e.run("admin list")
    check("admin list shows default / administrator / standard", "alice" in out and "default administrator" in out and "bob" in out and "cy" in out and "standard" in out, out)
    out = e.run("admin revoke alice", ["alicepw"])
    check("the default administrator can never be revoked", e.t.is_admin("alice") and "default administrator" in out, out)
    out = e.run("admin revoke bob", ["alicepw"])
    check("other admins can be revoked", not e.t.is_admin("bob") and e.read(".admins") == "alice\n", out)
    # a script cannot answer the password prompt
    open(e.path("alice", "s.py"), "w").write("print(execute_command('admin grant cy'))\n")
    out = e.run("run s.py")
    check("a `run` script cannot grant admin (the password prompt goes to the person, not the script)", not e.t.is_admin("cy"), out)
    # bob as admin elevates with his own password
    e.run("admin grant bob", ["alicepw"]); e.login("bob", "bobpw")
    e.run("root", ["bobpw"])
    check("a newly granted admin can log in as root", e.t.current_user == "root")
    # root grants without a password
    out = e.run("admin grant cy")
    check("root can grant admin without a password", e.t.is_admin("cy"), out)
finally:
    e.close()

# ----------------------------------------------------------------- root password
e = Env()
try:
    e.register("alice", "alicepw"); e.register("bob", "bobpw")
    e.login("alice", "alicepw")
    check("root password starts as the built-in default", not e.t.root_password_is_custom() and "built-in" in e.run("rootpw status"))
    out = e.run("rootpw set Sup3rSecret", ["wrong"])
    check("setting the root password needs the admin's own password", not e.t.root_password_is_custom(), out)
    out = e.run("rootpw set", ["alicepw", "N3wRootPw"])
    check("admin can set the root password (prompted, not on the command line)", e.t.root_password_is_custom() and "changed" in out, out)
    check("the root password is stored hashed (not plain), file mode 600",
          "N3wRootPw" not in e.read(".root_pw") and e.read(".root_pw").startswith("pbkdf2$") and oct(os.stat(e.path(".root_pw")).st_mode)[-3:] == "600")
    e.t.current_user = None
    check("old built-in root password + RAM key no longer works", not e.root_key_pool_elevate("computer1") and e.t.current_user is None)
    check("new root password + RAM key works", e.root_key_pool_elevate("N3wRootPw") and e.t.current_user == "root")
    out = e.run("rootpw reset")
    check("root can reset the root password to the default", not e.t.root_password_is_custom() and "reset" in out, out)
    e.t.current_user = None
    check("after the reset the built-in password works again", e.root_key_pool_elevate("computer1"))
    e.t.current_user = "alice"
    out = e.run("rootpw set", ["alicepw", ""])
    check("an empty root password is refused", not e.t.root_password_is_custom() and "empty" in out, out)
    out = e.run("rootpw reset", ["alicepw"])
    check("resetting when already default is reported", "already" in out, out)
    # script cannot change the root password
    open(e.path("alice", "s2.py"), "w").write("print(execute_command('rootpw set hacked'))\n")
    e.run("run s2.py")
    check("a `run` script cannot change the root password", not e.t.root_password_is_custom())
    # admins without custom password: the hack (password+key) keeps working for a standard user
    e.t.current_user = None
    e.login("bob", "bobpw")
    check("the 'hack the root' route (built-in password + key) still works for anyone", e.root_key_pool_elevate("computer1"))
finally:
    e.close()

# ----------------------------------------------------------------- misc / regressions
e = Env()
try:
    e.register("alice", "alicepw"); e.register("bob", "bobpw")
    e.root_key_pool_elevate()
    e.t.set_root_password("abc12345")
    out = e.run("pm audit")
    check("pm audit does not flag .admins / .root_pw", ".admins" not in out and ".root_pw" not in out, out)
    e.run("usermod bob --delete")
    check("deleting an account removes it from the admin list", "bob" not in e.t.users and e.t.admins == ["alice"])
    e.run("usermod alice --delete")
    check("deleting the last account leaves no admins and no users", e.t.users == {} and e.t.admins == [])
    e.t.current_user = None
    e.register("zoe", "zoepw")
    check("the next account created becomes the default admin again", e.t.admins == ["zoe"])
    e.t.current_user = "zoe"
    h_admin = e.run("help")
    e.register("yan", "yanpw"); e.t.current_user = "yan"
    h_std = e.run("help")
    check("help lists admin commands only for admins", "rootpw" in h_admin and "rootpw" not in h_std.split("Usage notes:")[1])
    check("plugins cannot replace admin/rootpw/root", all(n in e.t._builtin_commands for n in ("admin", "rootpw", "root")))
    r, err = e.t._fetch_local_page_ex("example.com")
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        r2 = e.t._fetch_local_page("example.com")
    check("quiet fetch returns the error; surf's fetch prints the same text", r is None and r2 is None and err and err in buf.getvalue(), (err, buf.getvalue()))
    check("only allow-listed local addresses are fetched", e.t._fetch_local_page_ex("127.0.0.1:1@evil.example")[0] is None)
finally:
    e.close()

# ----------------------------------------------------------------- names and passwords
print("\n-- passwd / rename --", flush=True)
e = Env()
try:
    for n, pw in (("alice", "alicepw"), ("bob", "bobpw"), ("carol", "carolpw"), ("dave", "davepw"), ("eve", "evepw")):
        e.register(n, pw)
    e.t.current_user = "alice"
    e.run("admin grant dave", ["alicepw"]); e.run("admin grant eve", ["alicepw"])
    check("setup: alice default admin, dave and eve admins", e.t.admins == ["alice", "dave", "eve"], e.t.admins)

    e.t.current_user = "bob"
    out = e.run("passwd", ["wrongpw", "x", "x"])
    check("passwd: a wrong current password changes nothing", "failed" in out.lower() and e.t.verify_password("bob", "bobpw")[0], out)
    out = e.run("passwd", ["bobpw", "new1", "different"])
    check("passwd: two different new passwords change nothing", "do not match" in out and e.t.verify_password("bob", "bobpw")[0], out)
    out = e.run("passwd", ["bobpw", "", ""])
    check("passwd: an empty password is refused", "cannot be empty" in out and e.t.verify_password("bob", "bobpw")[0], out)
    out = e.run("passwd", ["bobpw", "bobnew", "bobnew"])
    check("passwd: a user changes their own password (current password asked first)", "password changed for 'bob'" in out and e.t.verify_password("bob", "bobnew")[0] and not e.t.verify_password("bob", "bobpw")[0], out)
    check("the new password is hashed, not stored as text", "bobnew" not in e.read(".passwd"))
    out = e.run("passwd carol", ["bobnew", "x", "x"])
    check("a standard user cannot reset someone else's password", "permission denied" in out and e.t.verify_password("carol", "carolpw")[0], out)
    out = e.run("passwd root", ["bobnew"])
    check("passwd root points to rootpw", "rootpw" in out)

    e.t.current_user = "dave"
    out = e.run("passwd carol", ["davepw", "carolnew", "carolnew"])
    check("an administrator resets a standard user's password (asks for the admin's own password)", "password changed for 'carol'" in e.run("passwd carol", ["davepw", "carolnew2", "carolnew2"]) and e.t.verify_password("carol", "carolnew2")[0])
    out = e.run("passwd carol", ["WRONG", "zzz", "zzz"])
    check("...and a wrong admin password stops it", e.t.verify_password("carol", "carolnew2")[0] and not e.t.verify_password("carol", "zzz")[0], out)
    out = e.run("passwd eve", ["davepw", "evehack", "evehack"])
    check("an administrator cannot reset another administrator", "permission denied" in out and e.t.verify_password("eve", "evepw")[0], out)
    out = e.run("passwd alice", ["davepw", "alicehack", "alicehack"])
    check("nobody but the default administrator (or root) changes the default administrator", "permission denied" in out and e.t.verify_password("alice", "alicepw")[0], out)
    e.t.current_user = "alice"
    out = e.run("passwd dave", ["alicepw", "davenew", "davenew"])
    check("the default administrator can reset another administrator", e.t.verify_password("dave", "davenew")[0], out)
    e.t._failed_logins["carol"] = (3, 0.0)
    e.run("passwd carol", ["alicepw", "c3", "c3"])
    check("a reset clears the failed-login counter", "carol" not in e.t._failed_logins)

    # ---- rename
    os.makedirs(e.path("carol", "Desktop"), exist_ok=True)
    open(e.path("carol", "notes.txt"), "w").write("keep me")
    e.t.current_user = "carol"; e.t.cwd = e.t._user_home("carol")
    out = e.run("rename bob", ["c3"])
    check("rename: a name that is already taken is refused", "already taken" in e.run("rename bob", ["c3"]) and "carol" in e.t.users, out)
    check("rename: capital letters are refused in a new name (lowercase only)", "invalid" in e.run("rename BOBBY", ["c3"]) and "carol" in e.t.users)
    check("rename: invalid names and 'root' are refused", all(m in e.run("rename " + n, ["c3"]) for n, m in (("root", "invalid"), ("Root", "invalid"), ("a-b", "invalid"), ("..", "invalid"))))
    os.makedirs(e.path("orphan"))
    check("rename: a name whose folder already exists is refused (no files are merged)", "already exists" in e.run("rename orphan", ["c3"]) and "carol" in e.t.users)
    out = e.run("rename caroline", ["WRONG"])
    check("rename: a wrong password changes nothing", "carol" in e.t.users and os.path.isdir(e.path("carol")), out)
    out = e.run("rename caroline", ["c3"])
    check("a user renames themselves", "'carol' is now 'caroline'" in out and "caroline" in e.t.users and "carol" not in e.t.users and e.t.current_user == "caroline", out)
    check("the home folder and every file moved with the account", os.path.isdir(e.path("caroline", "Desktop")) and open(e.path("caroline", "notes.txt")).read() == "keep me" and not os.path.exists(e.path("carol")))
    check("the session follows: current folder is inside the new home", e.t.cwd == e.t._user_home("caroline"), e.t.cwd)
    check("the password still works under the new name, the old name is gone", e.t.verify_password("caroline", "c3")[0] and not e.t.verify_password("carol", "c3")[0])
    check("account order is kept (default admin stays first)", list(e.t.users)[0] == "alice" and "caroline:" in e.read(".passwd"))

    e.t.current_user = "bob"
    out = e.run("rename dave davey", ["bobnew"])
    check("a standard user cannot rename someone else", "permission denied" in out and "dave" in e.t.users, out)
    e.t.current_user = "dave"
    out = e.run("rename caroline carol2", ["davenew"])
    check("an administrator renames a standard user", "caroline" not in e.t.users and "carol2" in e.t.users and os.path.isdir(e.path("carol2")), out)
    out = e.run("rename eve evelyn", ["davenew"])
    check("an administrator cannot rename another administrator or the default one", "permission denied" in out and "eve" in e.t.users and "permission denied" in e.run("rename alice al", ["davenew"]))
    out = e.run("rename davey", ["davenew"])
    check("an administrator can rename themselves and the admin list follows", "dave" not in e.t.admins and "davey" in e.t.admins and e.read(".admins").split() == ["alice", "davey", "eve"], e.t.admins)
    e.t.current_user = "alice"
    e.run("rename alicia", ["alicepw"])
    check("the default administrator renames themselves: still the default (first line)", e.t.default_admin() == "alicia" and e.read(".admins").split()[0] == "alicia", e.t.admins)
    check("nobody can rename root", "permission denied" in e.run("rename root toor", ["alicepw"]) or "root" not in e.t.users)

    e.t.current_user = None
    t2 = e.m.Terminal()
    check("Boot Guard stays quiet after renames and password changes (the seal was refreshed)", not [a for a in t2.boot_alerts if "passwd" in a.lower() or "admins" in a.lower() or "registry" in a.lower()], t2.boot_alerts)
    check("a fresh start sees the renamed accounts and admins", list(t2.users)[0] == "alicia" and t2.admins[0] == "alicia" and "davey" in t2.users)
    t2.current_user = "root"
    check("root may rename anyone (not root itself) and reset passwords", t2.rename_user("bob", "robert")[0] and t2.set_password("robert", "rr")[0] and t2.verify_password("robert", "rr")[0] and not t2.rename_user("root", "x")[0])
finally:
    e.close()

# ----------------------------------------------------------------- sudo
print("\n-- sudo --", flush=True)
import threading
e = Env()
try:
    for n, pw in (("alice", "alicepw"), ("bob", "bobpw")):
        e.register(n, pw)
    e.t.current_user = "alice"; e.t.cwd = e.t._user_home("alice")
    out = e.run("sysstat")
    check("setup: root-only commands are refused for an administrator who is not root", "permission denied" in out, out)
    out = e.run("sudo sysstat", ["alicepw"])
    check("sudo runs ONE command as root after the administrator's own password", "=== SYSTEM STATUS ===" in out, out)
    check("...and you are yourself again afterwards (nothing stays elevated)", e.t.current_user == "alice" and not e.t._is_root() and "permission denied" in e.run("sysstat"))
    check("the current folder is unchanged", e.t.cwd == e.t._user_home("alice"))
    out = e.run("sudo sysstat", ["WRONG"])
    check("a wrong password stops it: the command does not run", "SYSTEM STATUS" not in out and "failed" in out.lower(), out)
    out = e.run("sudo usermod bob --reset-password newbobpw", ["alicepw"])
    check("sudo can do what only root can (reset a password), with arguments", "password reset for 'bob'" in out and e.t.verify_password("bob", "newbobpw")[0], out)
    try:
        e.run("sudo ls")
        asked = False
    except EOFError:
        asked = True                                   # it asked for the password again and nobody answered
    check("sudo needs the password every time (no cached elevation)", asked)
    seen = {}
    def probe(args):
        other = []
        t = threading.Thread(target=lambda: other.append(e.t.current_user)); t.start(); t.join()
        seen["here"], seen["other_thread"] = e.t.current_user, other[0]
    e.t.commands["probe"] = probe
    e.run("sudo probe", ["alicepw"])
    check("only the thread running the command sees root: another thread (a plugin app) is still alice", seen == {"here": "root", "other_thread": "alice"}, seen)
    check("one-time: right after, even this thread is alice again", e.t.current_user == "alice")
    for cmd in ("sudo sudo ls", "sudo login bob", "sudo logout", "sudo exit", "sudo root", "sudo gui", "sudo edit x", "sudo sandbox"):
        out = e.run(cmd, ["alicepw"])
        check("%s is refused (no identity switching, no editors / REPLs)" % cmd, "cannot be run with sudo" in out and e.t.current_user == "alice", out)
    log = e.read(".boot_log")
    check("sudo is logged (user and command NAME only, never the arguments)", "sudo\talice ran 'sysstat' as root" in log and "newbobpw" not in log and "usermod" in log, log)
    check("a failed sudo is logged too", "sudo-failed" in log)
    e.t.current_user = "bob"
    out = e.run("sudo sysstat", ["newbobpw"])
    check("a standard user cannot use sudo and is not even asked for a password", "not an administrator" in out and "SYSTEM STATUS" not in out and "sudo-denied" in e.read(".boot_log"), out)
    e.t.current_user = None
    check("nobody logged in: refused", "must be logged in" in e.run("sudo ls"))
    e.t.current_user = "alice"
    check("sudo without a command shows the usage", "usage: sudo" in e.run("sudo"))
    check("'sudo' cannot be replaced by a plugin (reserved name) and is in the admin help", "sudo" in e.t._builtin_commands and "sudo <command" in e.run("help"))
    e.t.current_user = "root"
    out = e.run("sudo sysstat")
    check("as root, sudo just runs the command (no password)", "SYSTEM STATUS" in out, out)
    check("root cannot nest identity commands through sudo", "cannot be run with sudo" in e.run("sudo login alice"))
    # ---- a start by the WRONG user (files unreadable) must not rewrite the seal or "restore" privilege files
    import stat as _stat
    t0 = e.t
    seal_before = open(t0.seal_path, "rb").read()
    admins_before = open(t0.admins_path, "rb").read()
    for name in (".admins", ".passwd", ".boot_seal"):
        os.chmod(os.path.join(t0.home_root, name), 0)
    try:
        wrong = e.m.Terminal()
    finally:
        for name in (".admins", ".passwd", ".boot_seal"):
            os.chmod(os.path.join(t0.home_root, name), 0o600)
    check("unreadable privilege files: Boot Guard pauses with a clear message and changes nothing",
          wrong._guard_blocked and any("Cannot read" in a for a in wrong.boot_alerts)
          and open(t0.seal_path, "rb").read() == seal_before and open(t0.admins_path, "rb").read() == admins_before, wrong.boot_alerts)
    check("...and it cannot write a seal either", wrong._seal_all("x") is False)
    # ---- host_max_accounts
    n_now = len(e.t.users)
    e.t.config["host_max_accounts"] = n_now
    ok, msg = e.t.create_account("overflow", "pw")
    check("host_max_accounts: an account beyond the limit is refused (create_account) with the reason", ok is False and "limit of %d accounts" % n_now in msg and "overflow" not in e.t.users, msg)
    _buf = io.StringIO()
    with contextlib.redirect_stdout(_buf):
        _r = e.t.register()
    check("...and the interactive `register` refuses before asking anything", _r is False and "limit of" in _buf.getvalue())
    e.t.config["host_max_accounts"] = n_now + 1
    ok, msg = e.t.create_account("lastone", "pw")
    ok2, _ = e.t.create_account("onetoomany", "pw")
    check("...but accounts up to the limit are fine, then it stops", ok and not ok2 and e.t.accounts_full(), (ok, ok2))
    e.t.config["host_max_accounts"] = 64
    # ---- account names cannot be found out by trying them
    t = e.t
    t.config["login_max_failures"], t.config["login_lock_seconds"] = 3, 60
    known = [t.verify_password("alice", "wrong")[1] for _ in range(3)] + [t.verify_password("alice", "wrong")[1]]
    ghost = [t.verify_password("nosuchuser", "wrong")[1] for _ in range(3)] + [t.verify_password("nosuchuser", "wrong")[1]]
    check("a name that does not exist fails with the same message as a wrong password", known[0] == ghost[0] == "Authentication failed.", (known, ghost))
    check("...and is locked after the same number of tries, with the same message (nothing tells which accounts exist)", known[3] == ghost[3] and "Too many failed attempts" in ghost[3], (known, ghost))
    check("...and the right password is refused while locked", not t.verify_password("alice", "alicepw")[0])
    t._failed_logins.clear()
finally:
    e.close()

fails = results.count(False)
print("\n%d checks, %d failed" % (len(results), fails), flush=True)
sys.exit(1 if fails else 0)
