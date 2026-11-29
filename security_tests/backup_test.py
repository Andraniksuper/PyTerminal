"""Tests for backups (backup.py, the `backup` command, host_backup_hours) and the storage limits.

    source venv/bin/activate && python security_tests/backup_test.py

Everything runs on a throw-away copy of the project; the real ./home is never touched.
"""
import builtins, contextlib, importlib.util, io, json, os, shutil, sys, tarfile, tempfile, time

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:400]) if not ok and detail else ""), flush=True)


D = os.path.realpath(tempfile.mkdtemp(prefix="terminalos-backuptest-"))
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
backup = load("backup", os.path.join(D, "backup.py"))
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
make_user(t, "ann")                       # default administrator
make_user(t, "bob")
t._enter_user("ann")
open(os.path.join(HOME, "ann", "a.txt"), "w").write("ann file")
os.makedirs(os.path.join(HOME, "bob", "sub"), exist_ok=True)
open(os.path.join(HOME, "bob", "sub", "b.txt"), "w").write("bob file")
os.makedirs(os.path.join(HOME, "bob", "venv"), exist_ok=True)
open(os.path.join(HOME, "bob", "venv", "big.bin"), "w").write("x" * 1000)
os.symlink("/etc/hosts", os.path.join(HOME, "bob", "link"))

# ------------------------------------------------------------------------------------------------ storage limits
t.config["storage_user_mb"] = 1
t.cwd = os.path.join(HOME, "ann")
out = say(t, "write big.txt " + "y" * 10)
check("a small write fits under the per-account limit", "storage limit" not in out and os.path.exists(os.path.join(HOME, "ann", "big.txt")), out)
with open(os.path.join(HOME, "ann", "fill.bin"), "wb") as f:
    f.write(b"z" * (1024 * 1024 - 50))
t._storage_cache = {}
out = say(t, "write more.txt " + "q" * 400)
check("a write beyond storage_user_mb is refused with a clear message", "storage limit reached" in out and not os.path.exists(os.path.join(HOME, "ann", "more.txt")), out)
check("... but overwriting with something smaller still works", "storage limit" not in say(t, "write big.txt ok"), None)
out = say(t, "quota")
check("`quota` shows use and limit", "ann:" in out and "of 1.00 MB" in out, out)
t.config["storage_user_mb"] = 0
t.config["storage_total_mb"] = 1
t._storage_cache = {}
out = say(t, "write more.txt " + "q" * 400)
check("storage_total_mb limits all of ./home together", "host's storage is full" in out, out)
t.config["storage_total_mb"] = 0
t.config["storage_user_mb"] = 1
base_use = t.storage_usage("bob", fresh=True)
open(os.path.join(HOME, "bob", "venv", "more.bin"), "w").write("v" * 50000)
check("the user's venv does not count against their limit", t.storage_usage("bob", fresh=True) == base_use, (base_use, t.storage_usage("bob", fresh=True)))
outside = os.path.join(D, "outside.bin")
open(outside, "w").write("o" * 70000)
os.symlink(outside, os.path.join(HOME, "bob", "biglink"))
check("symlinks are not followed when counting", t.storage_usage("bob", fresh=True) == base_use)
os.remove(os.path.join(HOME, "bob", "biglink"))
t.config["storage_user_mb"] = 0
os.remove(os.path.join(HOME, "ann", "fill.bin"))
t._storage_cache = {}

# ------------------------------------------------------------------------------------------------ backups
out = say(t, "sysbackup create", ["pw"])
check("`sysbackup create` makes an archive and says so", "Saved terminalos-" in out and "readable by you only" in out, out)
folder = os.path.join(D, "backups")
names = sorted(os.listdir(folder))
check("the folder is private (0700) and the archive is private (0600)",
      oct(os.stat(folder).st_mode)[-3:] == "700" and oct(os.stat(os.path.join(folder, names[0])).st_mode)[-3:] == "600", names)
with tarfile.open(os.path.join(folder, names[0])) as tar:
    listed = tar.getnames()
check("it holds files, the account files and a manifest, but no venv, no symlink, no lock file",
      "home/ann/a.txt" in listed and "home/bob/sub/b.txt" in listed and "home/.passwd" in listed and "backup.json" in listed
      and not any("venv" in n or n.endswith("/link") or n.endswith(".lock") for n in listed), listed)
out = say(t, "sysbackup create", ["wrong"])
check("creating a backup asks for the password again", "Saved" not in out, out)
out = say(t, "sysbackup create --no-secrets")
with tarfile.open(os.path.join(folder, backup.list_backups(t)[0][0])) as tar:
    nosecret = tar.getnames()
check("--no-secrets leaves the password files out (and needs no password)", "Saved" in out and "home/.passwd" not in nosecret and "home/ann/a.txt" in nosecret, (out, nosecret))
out = say(t, "sysbackup list")
check("`sysbackup list` shows them", out.count("terminalos-") == 2, out)
out = say(t, "sysbackup info " + names[0])
check("`sysbackup info` reads the manifest", "password files included" in out and "files" in out, out)
t.config["backup_keep"] = 2
for _ in range(3):
    time.sleep(1.05)
    say(t, "sysbackup create --no-secrets")
check("backup_keep deletes the oldest backups", len(backup.list_backups(t)) == 2, backup.list_backups(t))
say(t, "sysbackup create", ["pw"])
full = [n for n, _s, _m in backup.list_backups(t)][0]

# the command is for administrators at the keyboard only
check("backup is blocked for visitors of a shared host", "sysbackup" in core.REMOTE_BLOCKED)
t2 = core.Terminal()
t2.current_user = "bob"
check("a standard user may not use backup", "administrators only" in say(t2, "sysbackup list"))
auto = io.StringIO()
with contextlib.redirect_stdout(auto):
    seen = t.execute_automated("sysbackup list", capture=True)
check("a script / plugin cannot make or restore a backup", "cannot make or restore" in (seen or "") + auto.getvalue(), (seen, auto.getvalue()))

# ------------------------------------------------------------------------------------------------ restore
open(os.path.join(HOME, "ann", "a.txt"), "w").write("CHANGED")
os.remove(os.path.join(HOME, "bob", "sub", "b.txt"))
os.makedirs(os.path.join(HOME, "carl"))
t3 = core.Terminal()
t3.current_user = "bob"
out = say(t3, "sysbackup restore " + full, ["pw", "RESTORE"])
check("a standard user cannot restore a backup", "administrators only" in out or "only the default administrator" in out, out)
out = say(t, "sysbackup restore ../../etc/passwd", ["pw", "RESTORE"])
check("a path instead of a backup name is refused", "not a path" in out or "give the file name" in out, out)
out = say(t, "sysbackup restore " + full, ["wrong", "RESTORE"])
check("restore asks for the password", "Restored" not in out and open(os.path.join(HOME, "ann", "a.txt")).read() == "CHANGED", out)
out = say(t, "sysbackup restore " + full, ["pw", "nope"])
check("restore needs the typed word RESTORE", "cancelled" in out and open(os.path.join(HOME, "ann", "a.txt")).read() == "CHANGED", out)
out = say(t, "sysbackup restore " + full, ["pw", "RESTORE"])
check("restore puts the data back, keeps the old data aside, and logs out",
      "Restored." in out and open(os.path.join(HOME, "ann", "a.txt")).read() == "ann file"
      and open(os.path.join(HOME, "bob", "sub", "b.txt")).read() == "bob file"
      and not os.path.exists(os.path.join(HOME, "carl"))
      and any(n.startswith("home.before-restore-") and os.path.isfile(os.path.join(D, n, "ann", "a.txt")) for n in os.listdir(D))
      and t.current_user is None and not t.running, out)
check("the accounts are loaded again after a restore", "ann" in t.users and "bob" in t.users and t.is_admin("ann"))
check("the old data kept aside holds the post-backup changes",
      any(open(os.path.join(D, n, "ann", "a.txt")).read() == "CHANGED" for n in os.listdir(D) if n.startswith("home.before-restore-")))

# ------------------------------------------------------------------------------------------------ a hostile archive
def evil(name, make):
    path = os.path.join(folder, name)
    with tarfile.open(path, "w:gz") as tar:
        make(tar)
    os.chmod(path, 0o600)
    return name

def manifest(tar):
    data = json.dumps({"version": 1, "secrets": True}).encode()
    info = tarfile.TarInfo("backup.json"); info.size = len(data)
    tar.addfile(info, io.BytesIO(data))

def add(tar, name, data=b"x", kind=tarfile.REGTYPE, link=""):
    info = tarfile.TarInfo(name); info.size = len(data) if kind == tarfile.REGTYPE else 0
    info.type = kind; info.linkname = link
    tar.addfile(info, io.BytesIO(data) if kind == tarfile.REGTYPE else None)

canary = os.path.join(D, "CANARY")
cases = {
    "terminalos-20300101-000001.tar.gz": lambda tar: (manifest(tar), add(tar, "../CANARY")),
    "terminalos-20300101-000002.tar.gz": lambda tar: (manifest(tar), add(tar, "/tmp/CANARY2")),
    "terminalos-20300101-000003.tar.gz": lambda tar: (manifest(tar), add(tar, "home/x", kind=tarfile.SYMTYPE, link="/etc")),
    "terminalos-20300101-000004.tar.gz": lambda tar: (manifest(tar), add(tar, "home/../../CANARY")),
    "terminalos-20300101-000005.tar.gz": lambda tar: add(tar, "home/ann/a.txt"),                 # no manifest
    "terminalos-20300101-000006.tar.gz": lambda tar: (manifest(tar), add(tar, "home/h", kind=tarfile.LNKTYPE, link="home/ann/a.txt")),
    "terminalos-20300101-000007.tar.gz": lambda tar: (manifest(tar), add(tar, "etc/passwd")),
}
before = sorted(os.listdir(D))
t4 = core.Terminal()
t4._load_users()
ann_hash_before = open(os.path.join(HOME, ".passwd")).read()
t4.current_user = "ann"
ok_all = True
for name, make in cases.items():
    evil(name, make)
    ok, msg = backup.restore(t4, name)
    if ok:
        ok_all = False
        print("   restored a hostile archive:", name)
check("archives with ../ names, absolute names, links, a missing manifest or foreign folders are refused before anything is touched", ok_all)
check("... and nothing was created or changed", not os.path.exists(canary) and not os.path.exists("/tmp/CANARY2")
      and open(os.path.join(HOME, ".passwd")).read() == ann_hash_before and sorted(os.listdir(D)) == sorted(before + []) , (sorted(os.listdir(D)), before))
bad = os.path.join(folder, "terminalos-20300101-000009.tar.gz")
open(bad, "wb").write(b"not a tar file")
check("a damaged file is refused", backup.restore(t4, os.path.basename(bad))[0] is False)

# a no-secrets archive keeps this system's password files
say(t, "sysbackup create --no-secrets")            # t is logged out after the restore: do it through the layer
t4.current_user = "ann"
nos = [n for n, _s, _m in backup.list_backups(t4) if n.startswith("terminalos-2")][0]
path, files, total = backup.create(t4, secrets=False)
pw_before = open(os.path.join(HOME, ".passwd")).read()
open(os.path.join(HOME, "ann", "a.txt"), "w").write("later")
ok, msg = backup.restore(t4, os.path.basename(path))
check("a --no-secrets restore keeps the running system's account files", ok and open(os.path.join(HOME, ".passwd")).read() == pw_before
      and open(os.path.join(HOME, "ann", "a.txt")).read() == "ann file", msg)
# a visitor connected to a live host stops a restore
open(os.path.join(HOME, core.HOST_SESSIONS_FILE), "w").write(json.dumps({"pid": os.getpid(), "sessions": [{"id": 1, "user": "bob"}]}))
ok, msg = backup.restore(t4, os.path.basename(path))
check("a restore is refused while visitors are connected to a running host", not ok and "stop it first" in msg, msg)
os.remove(os.path.join(HOME, core.HOST_SESSIONS_FILE))

os.chdir(OLD)
shutil.rmtree(D, ignore_errors=True)
print("\n%d checks, %d failed" % (len(results), results.count(False)))
sys.exit(1 if False in results else 0)
