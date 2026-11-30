"""Tests for the v1.03 features: the shared virtual NAS and the All disk, authenticator codes (totp), `docs`, guest visits,
plugin permissions, `doctor`, `host report`, the delivery log and the update notice.

    source venv/bin/activate && python security_tests/extras_test.py

Everything runs on a throw-away copy of the project; the real ./home is never touched.
"""
import builtins, contextlib, importlib.util, io, json, os, shutil, sys, tempfile, time

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:400]) if not ok and detail else ""), flush=True)


D = os.path.realpath(tempfile.mkdtemp(prefix="terminalos-extrastest-"))
for f in ("main.py", "host.py", "webdesk.py", "webtk.py", "chat.py", "backup.py", "market.py", "updater.py", "sandbox.py", "config.cf", "hosting.cf", "How to Use TerminalOS.txt"):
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
make_user(t, "ann")          # the first account = default administrator
make_user(t, "bob")
t._enter_user("ann")
t.boot_seal("ann")
t.boot_alerts.clear()

# ------------------------------------------------------------------------------------------- the shared NAS and the All disk
NAS = os.path.join(HOME, ".nas")
t._ensure_all_user_dirs()                     # (a Terminal that starts with accounts makes it; an empty ./home stays empty)
check("the shared NAS folder exists and is the same for everybody", os.path.isdir(NAS) and t.disk_root("shared") == os.path.realpath(NAS))
t.current_user = "bob"
check("bob: Shared yes, own home yes, All no", t.disk_root("shared") and t.disk_root("user").endswith("bob") and t.disk_root("all") is None)
check("bob's terminal boundary: own folder and the NAS, nothing else", t._inside_boundary(os.path.join(HOME, "bob", "x")) and t._inside_boundary(os.path.join(NAS, "x"))
      and not t._inside_boundary(os.path.join(HOME, "ann", "x")) and not t._inside_boundary(os.path.join(HOME, ".passwd")) and not t._inside_boundary(HOME))
check("a link in the NAS that points elsewhere is not inside the boundary", (os.symlink("/etc", os.path.join(NAS, "lnk")) or True) and not t._inside_boundary(os.path.join(NAS, "lnk", "hosts")))
os.unlink(os.path.join(NAS, "lnk"))
check("`~shared` reaches the NAS from the terminal", t._resolve("~shared/doc.txt") == os.path.join(os.path.realpath(NAS), "doc.txt") and t._resolve("~shared") == os.path.realpath(NAS))
check("the file manager's disks: bob's 'user' disk does not contain the NAS", not t.disk_allows("user", os.path.join(NAS, "x")) and t.disk_allows("shared", os.path.join(NAS, "x")) and not t.disk_allows("shared", os.path.join(HOME, "bob", "x")))
t.current_user = "ann"
check("ann (administrator): the All disk is every account's folder", t.disk_root("all") == os.path.realpath(HOME) and t.disk_allows("all", os.path.join(HOME, "bob", "f.txt")))
check("...but never dot files or folders (.passwd, .admins, .nas ...) or things that are not accounts", not any(t.disk_allows("all", os.path.join(HOME, n)) for n in (".passwd", ".admins", ".nas", ".root_pw", "notanaccount")) and not t.disk_allows("all", os.path.join(HOME, "bob", ".hidden")))
check("...and the administrator's editor may use another account's file, an ordinary user's may not", t.file_access_ok(os.path.join(HOME, "bob", "f.txt")) and (setattr(t, "current_user", "bob") or not t.file_access_ok(os.path.join(HOME, "ann", "f.txt"))))
t.current_user = "ann"
# limits
t.config["nas_mb"] = 1
t.config["storage_total_mb"] = 0
open(os.path.join(NAS, "big.bin"), "wb").write(b"0" * (900 * 1024))
t.nas_usage(fresh=True)
check("the NAS has its own limit (nas_mb): a write that would pass it is refused with a clear message", "shared disk is full" in (t.storage_problem(os.path.join(NAS, "more.bin"), 200 * 1024) or ""))
check("...and a small write still fits", t.storage_problem(os.path.join(NAS, "small.bin"), 10 * 1024) is None)
check("...shrinking or rewriting is always allowed", t.storage_problem(os.path.join(NAS, "big.bin"), -5) is None and t.storage_problem(os.path.join(NAS, "big.bin"), 0) is None)
t.config["nas_mb"] = 0
check("nas_mb = 0 means no limit", t.storage_problem(os.path.join(NAS, "more.bin"), 50 * 1024 * 1024) is None)
t.config["nas_mb"] = 1024
check("the default limit is 1 GB and the setting is in config.cf", core.CONFIG_SPEC["nas_mb"][1] == 1024 and "nas_mb" in open(os.path.join(D, "config.cf")).read())
t.config["storage_total_mb"] = 1
check("the NAS is not counted in the accounts' total (it has its own limit)", t.storage_usage(None, fresh=True) < 100 * 1024)
t.config["storage_total_mb"] = 0
check("quota shows the Shared disk", "Shared (virtual NAS" in say(t, "quota"))
t.config["storage_user_mb"] = 1
open(os.path.join(HOME, "bob", "own.bin"), "wb").write(b"0" * (900 * 1024))
t.storage_usage("bob", fresh=True)
check("an account's own limit still counts for its own folder, but not for Shared", "storage limit reached" in (t.storage_problem(os.path.join(HOME, "bob", "x.bin"), 200 * 1024) or "") and t.storage_problem(os.path.join(NAS, "x.bin"), 10 * 1024) is None)
t.config["storage_user_mb"] = 0

# ------------------------------------------------------------------------------------------- authenticator codes
check("totp: off by default", not t.totp_enabled("ann") and "off for ann" in say(t, "totp status"))
t.current_user = "bob"
check("totp: a standard user is refused", "administrators only" in say(t, "totp status"))
t.current_user = "ann"
def run_setup(first_code=None):
    """`totp setup` with a code typed at the right prompt: the code of the secret it just printed unless first_code is given."""
    buf = io.StringIO()
    def fake(prompt=""):
        if "6-digit" in prompt:
            if first_code is not None:
                return first_code
            shown = [l for l in buf.getvalue().splitlines() if "key:" in l][0].split("key:")[1].replace(" ", "").strip()
            run_setup.key = shown
            return core.Terminal.totp_code(shown, int(time.time() // 30))
        return "pw"
    old = builtins.input
    builtins.input = fake
    try:
        with contextlib.redirect_stdout(buf):
            t.execute_command("totp setup")
    finally:
        builtins.input = old
    return buf.getvalue()


out = run_setup("000000")
check("totp setup shows the key and refuses a wrong first code", "key:" in out and "otpauth://" in out and "wrong" in out and not t.totp_enabled("ann"), out)
out = run_setup()
key = run_setup.key
check("totp setup with the right code switches it on (file is private, outside every home)", t.totp_enabled("ann") and (os.stat(os.path.join(HOME, ".totp", "ann")).st_mode & 0o777) == 0o600, out)
check("RFC 6238 test vector (secret 12345678901234567890, T=59) gives 94287082's last six digits", core.Terminal.totp_code(__import__("base64").b32encode(b"12345678901234567890").decode(), 1) == "287082")
check("a sensitive action now asks for the code after the password: a wrong code is refused", "Authentication failed" in say(t, "admin grant bob", ["pw", "111111"]) and not t.is_admin("bob"))
CLOCK = [time.time()]
real_time = time.time
time.time = lambda: CLOCK[0]
def code_now():
    return core.Terminal.totp_code(key, int(CLOCK[0] // 30))
CLOCK[0] += 31
ok1 = t.totp_check("ann", code_now())
ok2 = t.totp_check("ann", code_now())
check("a code works once (replay refused)", ok1[0] and not ok2[0], (ok1, ok2))
CLOCK[0] += 31
for _ in range(5):
    t.totp_check("ann", "123456")
check("five wrong codes lock the codes for a while", "Too many" in t.totp_check("ann", code_now())[1])
CLOCK[0] += 301
out = say(t, "admin grant bob", ["pw", code_now()])
check("after the lock time the right code lets the action through", t.is_admin("bob"), out)
CLOCK[0] += 31
say(t, "admin revoke bob", ["pw", code_now()])
check("a script or plugin cannot change it", "cannot change" in say(t, "totp off", automated=True))
CLOCK[0] += 31
out = say(t, "totp off", ["pw", code_now()])
check("totp off needs the password and a code, then it is off", "are off" in out and not t.totp_enabled("ann"), out)
time.time = real_time

# ------------------------------------------------------------------------------------------- docs
check("docs lists the chapters, shows one and searches", "Starting it" in say(t, "docs") and "== " in say(t, "docs 2") and "quota" in say(t, "docs storage quota").lower() and "nothing found" in say(t, "docs zzzqqq"))
check("the Help helpers return paragraphs under headings", core.docs_headings()[0] and core.docs_search("backup", 3) and not core.docs_search("   "))

# ------------------------------------------------------------------------------------------- guests
g = core.Terminal(remote=True)
os.environ["TERMINALOS_PEER"] = "203.0.113.5"
g.config["host_guest"] = False
check("guest visits are off by default", g.start_guest()[0] is False)
g.config["host_guest"] = True
g.config["host_guest_max"] = 2
ok, name = g.start_guest()
check("a guest gets a throw-away account (guestXXXXXX) with a marker", ok and name.startswith("guest") and name in g.users and os.path.isfile(os.path.join(HOME, ".guests", name)), (ok, name))
g._enter_user(name)
check("a guest has only look-around commands", set(g.commands) <= core.GUEST_COMMANDS and "ls" in g.commands and not {"pm", "write", "rm", "mkdir", "chat", "market", "register", "passwd"} & set(g.commands), sorted(g.commands))
ok2, name2 = g.start_guest()
ok3, why3 = g.start_guest()
check("at most host_guest_max guests at once", ok2 and not ok3 and "too many guests" in why3, (ok2, ok3, why3))
folder = os.path.join(HOME, name)
os.makedirs(folder, exist_ok=True)
open(os.path.join(folder, "mine.txt"), "w").write("x")
check("ending the visit deletes the account, its folder and the marker", g.end_guest(name) and name not in g.users and not os.path.exists(folder) and not os.path.exists(os.path.join(HOME, ".guests", name)))
check("a real account can never be removed this way", not g.end_guest("bob") and "bob" in g.users and not g.end_guest("../x"))
os.utime(os.path.join(HOME, ".guests", name2), (time.time() - 99999, time.time() - 99999))
check("the host's sweep removes old guests", name2 in g.sweep_guests(max_age=7200) and name2 not in g.users)
g.config["host_guest"] = False

# ------------------------------------------------------------------------------------------- doctor, report, delivery log, update notice
t.current_user = "ann"
out = "\n".join(host.doctor_lines(t))
check("doctor prints OK / WARN / FAIL lines and a summary, and never prints the hidden chat_hostname", ("[ OK ]" in out or "[WARN]" in out) and "problem(s)" in out)
t.config["chat_hostname"] = "hidden-name.example.org"
t.config["chat_federation"] = True
check("...even with a chat_hostname set", "hidden-name.example.org" not in "\n".join(host.doctor_lines(t)))
t.config["chat_hostname"] = ""
t.config["chat_federation"] = False
check("doctor warns when visitors can register without storage limits", (lambda: (t.config.update({"host_register": True, "storage_user_mb": 0}), "storage limits are not both set" in "\n".join(host.doctor_lines(t)))[1])())
t.config["host_register"] = False
check("the `doctor` command is for administrators only and is blocked in remote sessions", "doctor" in core.REMOTE_BLOCKED and (setattr(t, "current_user", "bob") or "administrators only" in say(t, "doctor")))
t.current_user = "ann"
rep = "\n".join(host.report_lines(t))
check("host report lists every account with space, last activity and role, plus the Shared disk", "ann" in rep and "bob" in rep and "administrator" in rep and "Shared (virtual NAS)" in rep, rep)
chat.log_delivery(t, "other.example.com", "open", "retry", "the host is not reachable")
chat.log_delivery(t, "other.example.com", "open", "sent")
ev = chat.delivery_events(t)
check("the delivery log records host, mode, status and reason (never text)", len(ev) == 2 and ev[0]["status"] == "retry" and set(ev[0]) == {"t", "host", "mode", "status", "why"})
dash = "\n".join(host.dashboard_lines(t))
check("the dashboard summarises deliveries per host", "DELIVERY" in dash and "other.example.com: 1 sent, 1 not" in dash, dash[-400:])
json.dump({"version": "99.0", "sha": "a" * 40, "at": int(time.time())}, open(os.path.join(HOME, core.UPDATE_NOTICE_FILE), "w"))
check("a newer version found by the host shows in the dashboard", "UPDATE   version 99.0" in "\n".join(host.dashboard_lines(t)))
t._update_told = False
out = io.StringIO()
with contextlib.redirect_stdout(out):
    t._update_notice()
check("...and administrators are told once at login", "[update] version 99.0" in out.getvalue())
t.current_user, t._update_told = "bob", False
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    t._update_notice()
check("a standard user is not told", buf.getvalue() == "")
json.dump({"version": "0.1"}, open(os.path.join(HOME, core.UPDATE_NOTICE_FILE), "w"))
check("an older version in the notice is ignored", host._read_update_notice(t) is None)
check("host_update_check_hours is a hosting setting (24 by default)", core.HOSTING_SPEC["host_update_check_hours"][1] == 24 and core.config_file_of("host_update_check_hours") == "hosting.cf")

os.chdir(OLD)
shutil.rmtree(D, ignore_errors=True)
failed = results.count(False)
print("\n%d checks, %d failed" % (len(results), failed))
sys.exit(1 if failed else 0)
