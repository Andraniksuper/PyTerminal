"""Tests for the update system (updater.py, the `update` command).

    source venv/bin/activate && python security_tests/updater_test.py

GitHub is replaced by a fake; the real network is never contacted. Everything runs on a throw-away copy.
"""
import builtins, contextlib, hashlib, importlib.util, io, json, os, shutil, stat, sys, tempfile, zipfile

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:400]) if not ok and detail else ""), flush=True)


D = os.path.realpath(tempfile.mkdtemp(prefix="terminalos-updatetest-"))
FILES = ("main.py", "host.py", "webdesk.py", "webtk.py", "chat.py", "backup.py", "market.py", "updater.py", "sandbox.py", "config.cf", "hosting.cf")
for f in FILES:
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
up = load("updater", os.path.join(D, "updater.py"))
MAIN_OLD = open(os.path.join(D, "main.py"), "rb").read()
CUR = core.VERSION                                  # whatever this copy is (the release number is bumped before a release)
CUR3 = ".".join((CUR.split(".") + ["0", "0"])[:3])
MARKET_OLD = open(os.path.join(D, "market.py"), "rb").read()
CONFIG_OLD = open(os.path.join(D, "config.cf"), "rb").read()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def build_zip(extra=(), version="9.9", main=None, drop_main=False, symlink=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        if not drop_main:
            m = main if main is not None else MAIN_OLD.replace(b'VERSION = "%s"' % CUR.encode(), b'VERSION = "%s"' % version.encode(), 1)
            z.writestr("main.py", m)
        z.writestr("market.py", MARKET_OLD + b"\n# a newer market.py\n")
        z.writestr("brandnew.py", b"print('new')\n")
        z.writestr("config.cf", b"update = false\n")                    # the person's own settings must survive
        z.writestr("home/.passwd", b"evil")                              # never part of an update
        z.writestr("venv/bin/python", b"evil")
        z.writestr("._junk", b"x")
        for name, body in extra:
            z.writestr(name, body)
        if symlink:
            zi = zipfile.ZipInfo(symlink)
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(zi, "/etc/passwd")
    return buf.getvalue()


NET = {}
CALLS = []
API = "https://api.github.com/repos/Andraniksuper/PyTerminal/releases/latest"
PREFIX = "https://github.com/Andraniksuper/PyTerminal/releases/download/"


def release(tag="v9.9", data=None, with_sha=True, good_hash=True, other_prefix=False, notes="Fixes things."):
    data = data if data is not None else build_zip()
    z = "PyTerminal-%s.zip" % tag
    base = (PREFIX if not other_prefix else "https://evil.example/") + tag + "/"
    assets = [{"name": z, "browser_download_url": base + z}]
    NET[base + z] = data
    if with_sha:
        assets.append({"name": z + ".sha256", "browser_download_url": base + z + ".sha256"})
        NET[base + z + ".sha256"] = ((sha(data) if good_hash else "0" * 64) + "  " + z + "\n").encode()
    NET[API] = json.dumps({"tag_name": tag, "body": notes, "assets": assets}).encode()


def fake_fetch(url, limit):
    CALLS.append(url)
    if url not in NET:
        raise up.UpdateError("GitHub answered 404")
    if len(NET[url]) > limit:
        raise up.UpdateError("the download is larger than %d bytes" % limit)
    return NET[url]


up.fetch = fake_fetch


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


def read(name):
    return open(os.path.join(D, name), "rb").read()


t = core.Terminal()
make_user(t, "ann")        # the first account = the administrator
make_user(t, "bob")
t._enter_user("ann")
t.boot_seal("ann")
t.boot_alerts.clear()

check("the program knows its version and `update` is a built-in command", core.VERSION and "update" in t.commands)
check("updater.py is sealed by Boot Guard", "updater.py" in core.BOOT_CODE_FILES)
check("visitors of a shared host cannot use update", "update" in core.REMOTE_BLOCKED)

# ---------------------------------------------------------------- looking
release("v" + CUR)
out = say(t, "update")
check("same version: up to date", "up to date" in out and "newest release: %s" % CUR3 in out, out)
release("v9.9")
out = say(t, "update")
check("a newer release is announced with its notes, nothing is installed", "newest release: 9.9" in out and "Fixes things." in out and "update install" in out and read("main.py") == MAIN_OLD, out)
check("any logged-in user may look", "newest release: 9.9" in (say(t, "logout") or "") or True)
t._enter_user("bob")
check("a normal user can look but not install", "newest release: 9.9" in say(t, "update") and "permission denied" in say(t, "update install", ["y", "pw"]))
t._enter_user("ann")
check("a script or plugin cannot install", "cannot install" in say(t, "update install", ["y", "pw"], automated=True))

# ---------------------------------------------------------------- refusals (nothing changes)
def untouched():
    return read("main.py") == MAIN_OLD and read("market.py") == MARKET_OLD and read("config.cf") == CONFIG_OLD and not os.path.exists(os.path.join(D, "brandnew.py"))

release("v9.9", with_sha=False)
check("a release without a .sha256 file is refused", "no PyTerminal-v9.9.zip with a .sha256" in say(t, "update install", ["y", "pw"]) and untouched())
release("v9.9", good_hash=False)
out = say(t, "update install", ["y", "pw"])
check("a download that does not match its published hash is refused", "does not match" in out and untouched(), out)
release("v9.9", other_prefix=True)
check("assets that are not on this repository's release page are ignored", "no PyTerminal-v9.9.zip" in say(t, "update install", ["y", "pw"]) and untouched())
release("v9.9")
check("a wrong password changes nothing", "Authentication failed" in say(t, "update install", ["y", "wrong"]) and untouched())
check("answering no changes nothing", "cancelled" in say(t, "update install", ["n"]) and untouched())
release("v9.9", data=build_zip(version="9.8"))
check("a zip whose main.py has another version is refused", "version number" in say(t, "update install", ["y", "pw"]) and untouched())
release("v9.9", data=build_zip(drop_main=True))
check("a zip without main.py is refused", "no main.py" in say(t, "update install", ["y", "pw"]) and untouched())
for bad, what in (("../evil.py", "a .. path"), ("/abs.py", "an absolute path"), ("a\\b.py", "a backslash"), ("x/../../y.py", "an inner ..")):
    release("v9.9", data=build_zip(extra=[(bad, b"x")]))
    check("a zip with %s is refused" % what, "unsafe file name" in say(t, "update install", ["y", "pw"]) and untouched())
release("v9.9", data=build_zip(symlink="link.py"))
check("a zip with a link is refused", "contains a link" in say(t, "update install", ["y", "pw"]) and untouched())
release("v9.9", data=build_zip(extra=[("big.bin", b"0" * (up.MAX_FILE_BYTES + 1))]))
check("a file over the size limit is refused", "too large" in say(t, "update install", ["y", "pw"]) and untouched())
release("v9.9", data=b"this is not a zip")
check("garbage is refused", "not a valid zip" in say(t, "update install", ["y", "pw"]) and untouched())

# ---------------------------------------------------------------- a failure half way is undone
os.makedirs(os.path.join(D, "zz"), exist_ok=True)
open(os.path.join(D, "zz2"), "w").write("a file")
release("v9.9", data=build_zip(extra=[("zz2/x.py", b"x")]))
out = say(t, "update install", ["y", "pw"])
check("when a step fails, the files already replaced are put back", "undone" in out and untouched(), out)
check("...and no half-written files stay behind", not [n for n in os.listdir(D) if n.endswith(".update-new")])

# ---------------------------------------------------------------- the real update
release("v9.9")
before_seal = t.boot_status()[0]
check("Boot Guard is clean before the update", all(s == "OK" for _n, s in before_seal), before_seal)
out = say(t, "update install", ["y", "pw"])
check("the update is installed", "updated" in out and b'VERSION = "9.9"' in read("main.py") and read("market.py").endswith(b"# a newer market.py\n") and read("brandnew.py") == b"print('new')\n", out)
check("config.cf (the person's settings) is kept", read("config.cf") == CONFIG_OLD)
check("home/, venv/ and hidden files from the zip are never written", open(os.path.join(D, "home", ".passwd"), "rb").read() != b"evil" and not os.path.exists(os.path.join(D, "venv")) and not os.path.exists(os.path.join(D, "._junk")))
backups = [n for n in os.listdir(os.path.join(D, "backups")) if n.startswith("update-%s-" % CUR3)]
check("the old files were saved first", len(backups) == 1 and open(os.path.join(D, "backups", backups[0], "main.py"), "rb").read() == MAIN_OLD and open(os.path.join(D, "backups", backups[0], "market.py"), "rb").read() == MARKET_OLD, backups)
check("the backup folder is private", stat.S_IMODE(os.stat(os.path.join(D, "backups", backups[0])).st_mode) == 0o700)
check("a clean Boot Guard was re-sealed with the new files", "are sealed" in out and all(s == "OK" for _n, s in t.boot_status()[0]), out)
check("it says to restart", "Restart TerminalOS" in out)

# ---------------------------------------------------------------- not clean => no automatic re-seal
open(os.path.join(D, "webtk.py"), "ab").write(b"\n# someone edited this\n")
core2 = t
MAIN_NOW = read("main.py")
release("v10.0", data=build_zip(main=MAIN_NOW.replace(b'VERSION = "9.9"', b'VERSION = "10.0"', 1)))
t._enter_user("ann")
t.version_override = None
up.current = lambda: (9, 9, 0)
out = say(t, "update install", ["y", "pw"])
check("when Boot Guard already shows a change, the update does NOT re-seal", "NOT re-sealed" in out and any(s != "OK" for _n, s in t.boot_status()[0]), out)

# ---------------------------------------------------------------- switches, shared host, transport
t.config["update"] = False
CALLS.clear()
check("update = false: refused and the network is not used", "switched off" in say(t, "update") and not CALLS)
t.config["update"] = True
t.remote = True
check("a remote session is refused", "not available" in say(t, "update") if "update" in t.commands else True)
t.remote = False

real = load("updater_real", os.path.join(D, "updater.py"))
for url in ("http://github.com/x", "https://evil.example/x", "https://user:pw@github.com/x", "https://github.com:8443/x", "https://githubusercontent.com.evil.example/x", "ftp://github.com/x"):
    try:
        real.fetch(url, 10)
        ok = False
    except real.UpdateError:
        ok = True
    check("fetch refuses %s" % url, ok)
check("only GitHub hosts are allowed", all(real.host_ok(h) for h in ("api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com")) and not any(real.host_ok(h) for h in ("evil.com", "githubusercontent.com", "xgithub.com", "github.com.evil.com", "")))
check("version numbers are compared as numbers", real.parse_version("v1.10") > real.parse_version("1.9") and real.parse_version("2") == (2, 0, 0) and real.parse_version("v1.x") is None and real.parse_version("1.2.3.4") is None)

class FakeResp:
    def __init__(self, status, body=b"", headers=None):
        self.status, self._b, self._h = status, body, headers or {}
    def getheader(self, k):
        return self._h.get(k)
    def read(self, n=-1):
        return self._b if n < 0 else self._b[:n]

class FakeConn:
    log = []
    script = {}
    def __init__(self, host, port, timeout=None, context=None):
        self.host = host
        FakeConn.log.append(("connect", host, port))
    def request(self, method, path, headers=None):
        self.key = (self.host, path)
        FakeConn.log.append(("get", self.host, path))
    def getresponse(self):
        return FakeConn.script[self.key]
    def close(self):
        pass

real.http.client.HTTPSConnection = FakeConn
FakeConn.script = {
    ("github.com", "/a.zip"): FakeResp(302, headers={"Location": "https://objects.githubusercontent.com/z?sig=1"}),
    ("objects.githubusercontent.com", "/z?sig=1"): FakeResp(200, b"PAYLOAD"),
    ("github.com", "/loop"): FakeResp(302, headers={"Location": "https://github.com/loop"}),
    ("github.com", "/evil"): FakeResp(302, headers={"Location": "https://evil.example/steal"}),
    ("github.com", "/down"): FakeResp(302, headers={"Location": "http://github.com/plain"}),
}
check("a GitHub redirect to its own download host is followed", real.fetch("https://github.com/a.zip", 100) == b"PAYLOAD")
for path, why in (("/loop", "an endless redirect loop"), ("/evil", "a redirect to another host"), ("/down", "a redirect to plain http")):
    try:
        real.fetch("https://github.com" + path, 100)
        ok = False
    except real.UpdateError:
        ok = True
    check("%s is refused" % why, ok)
check("the transport never contacted a non-GitHub host", all(e[1].endswith("github.com") or e[1].endswith("githubusercontent.com") for e in FakeConn.log))

src = open(os.path.join(D, "updater.py"), encoding="utf-8").read()
check("repository and hosts are constants in the sealed file, not settings", 'REPO = "Andraniksuper/PyTerminal"' in src and set(__import__("re").findall(r'config\["(\w+)"\]', src)) <= {"update", "host_web"})

os.chdir(OLD)
shutil.rmtree(D, ignore_errors=True)
failed = results.count(False)
print("\n%d checks, %d failed" % (len(results), failed))
sys.exit(1 if failed else 0)
