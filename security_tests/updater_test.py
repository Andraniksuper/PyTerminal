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
CUR3 = CUR                                          # versions are shown the way they are written (1.02)
MARKET_OLD = open(os.path.join(D, "market.py"), "rb").read()
CONFIG_OLD = open(os.path.join(D, "config.cf"), "rb").read()


def sha(b):
    return hashlib.sha256(b).hexdigest()


# a throw-away RSA key stands in for the project's (its public half is swapped into the loaded updater)
import random
def _prime(bits):
    rnd = random.SystemRandom()
    while True:
        c = rnd.getrandbits(bits) | (1 << (bits - 1)) | 1
        if all(pow(a, c - 1, c) == 1 for a in (2, 3, 5, 7, 11, 13)):
            if all(pow(a, c - 1, c) == 1 for a in (17, 19, 23, 29, 31, 37)):
                return c
P1, P2 = _prime(1024), _prime(1024)
while P1 == P2:
    P2 = _prime(1024)
KEY_N, KEY_E = P1 * P2, 65537
KEY_D = pow(KEY_E, -1, (P1 - 1) * (P2 - 1))
OTHER_N = _prime(1024) * _prime(1024)


def rsa_sign(text, n=KEY_N, d=KEY_D):
    k = (n.bit_length() + 7) // 8
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    em = b"\x00\x01" + b"\xff" * (k - len(up.SHA256_PREFIX) - len(digest) - 3) + b"\x00" + up.SHA256_PREFIX + digest
    return pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big").hex()


up.UPDATE_KEY_N, up.UPDATE_KEY_E = KEY_N, KEY_E


def gitsha(b):
    return hashlib.sha1(b"blob %d\x00" % len(b) + b).hexdigest()


def repo_files(extra=(), version="9.9", main=None, drop_main=False):
    m = main if main is not None else MAIN_OLD.replace(b'VERSION = "%s"' % CUR.encode(), b'VERSION = "%s"' % version.encode(), 1)
    files = {}
    if not drop_main:
        files["main.py"] = m
    files["market.py"] = MARKET_OLD + b"\n# a newer market.py\n"
    files["brandnew.py"] = b"print('new')\n"
    files["config.cf"] = b"update = false\n"                       # the person's own settings must survive
    files["home/.passwd"] = b"evil"                                  # never part of an update
    files["venv/bin/python"] = b"evil"
    files["._junk"] = b"x"
    for name, body in extra:
        files[name] = body
    return files


NET = {}
CALLS = []
API = "https://api.github.com/repos/Andraniksuper/PyTerminal/"
RAW = "https://raw.githubusercontent.com/Andraniksuper/PyTerminal/"
SHA1 = "a1" * 20
SHA0 = "b2" * 20


def publish(files=None, sha=SHA1, modes=None, tamper=None, symlink=None, truncated=False, sign=True, changelog="## 9.9 - today\n- Fixes things.\n\n## 1.0 - old\n- ancient\n",
            commits=("Fix the thing", "Add the other thing"), old=None, raw_main=None, top=None):
    """Make the fake GitHub serve one commit: its API answers, raw files, the file tree and the archive."""
    files = files if files is not None else repo_files()
    modes = modes or {}
    buf = io.BytesIO()
    prefix = (top or "PyTerminal-%s" % sha[:7]) + "/"
    tree = []
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(prefix, b"")
        for name, body in files.items():
            if tamper and name in tamper:
                z.writestr(prefix + name, tamper[name])              # the zip carries other bytes than the commit has
            else:
                z.writestr(prefix + name, body)
            tree.append({"path": name, "type": "blob", "mode": modes.get(name, "100644"), "sha": gitsha(body)})
        if symlink:
            zi = zipfile.ZipInfo(prefix + symlink)
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(zi, "/etc/passwd")
            tree.append({"path": symlink, "type": "blob", "mode": "120000", "sha": gitsha(b"/etc/passwd")})
    mtree = {t["path"]: (t["sha"], t["mode"], "blob") for t in tree}
    text = up.manifest_text(mtree)
    if sign == "bad":
        sigtext = rsa_sign(text + "x")
    elif sign == "other":
        sigtext = "%x" % pow(int(rsa_sign(text), 16), 3, OTHER_N)
    else:
        sigtext = rsa_sign(text)
    sigbytes = (json.dumps({"v": 1, "sig": sigtext}) + "\n").encode()
    if sign is not False:
        NET[RAW + sha + "/UPDATE.sig"] = sigbytes
    else:
        NET.pop(RAW + sha + "/UPDATE.sig", None)
    tree.append({"path": "UPDATE.sig", "type": "blob", "mode": "100644", "sha": gitsha(sigbytes)})
    with zipfile.ZipFile(buf, "a") as z:
        z.writestr(prefix + "UPDATE.sig", sigbytes)
    NET[API + "commits/main"] = json.dumps({"sha": sha, "commit": {"message": "Newest commit\n\nbody"}}).encode()
    NET[RAW + sha + "/main.py"] = raw_main if raw_main is not None else files.get("main.py", b"")
    if changelog is None:
        NET.pop(RAW + sha + "/CHANGELOG.md", None)
    else:
        NET[RAW + sha + "/CHANGELOG.md"] = changelog.encode()
    NET[API + "git/trees/%s?recursive=1" % sha] = json.dumps({"sha": sha, "tree": tree, "truncated": truncated}).encode()
    NET["https://github.com/Andraniksuper/PyTerminal/archive/%s.zip" % sha] = buf.getvalue()
    listing = [{"commit": {"message": m + "\n\nmore"}} for m in commits]
    NET[API + "commits?sha=%s&per_page=8" % sha] = json.dumps(listing).encode()
    if old:
        NET[API + "compare/%s...%s" % (old, sha)] = json.dumps({"commits": list(reversed(listing))}).encode()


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
def untouched():
    return read("main.py") == MAIN_OLD and read("market.py") == MARKET_OLD and read("config.cf") == CONFIG_OLD and not os.path.exists(os.path.join(D, "brandnew.py")) \
        and not os.path.exists(os.path.join(D, ".update_state.json"))


publish(repo_files(version=CUR), changelog="## %s - now\n- same\n" % CUR)
out = say(t, "update")
check("same version, no recorded commit: up to date", "up to date" in out and "newest source on GitHub: %s" % CUR3 in out, out)
publish()
out = say(t, "update")
check("a newer version is announced with what's new (changelog + commits), nothing is installed",
      "newest source on GitHub: 9.9" in out and "What's new:" in out and "Fixes things." in out and "ancient" not in out and "- Fix the thing" in out and "update install" in out and untouched(), out)
t._enter_user("bob")
check("a normal user can look but not install", "What's new" in say(t, "update") and "permission denied" in say(t, "update install", ["y", "pw"]))
t._enter_user("ann")
check("a script or plugin cannot install", "cannot install" in say(t, "update install", ["y", "pw"], automated=True))
publish(changelog=None)
out = say(t, "update")
check("without a CHANGELOG.md the commit messages are still shown", "- Fix the thing" in out and "What's new:" in out, out)
publish(changelog=None, commits=())
check("with nothing to show it says so", "gave no description" in say(t, "update"))
publish(repo_files(version="0.5"), changelog="")
check("an older version on GitHub is not offered", "up to date" in say(t, "update") and untouched())

# ---------------------------------------------------------------- refusals (nothing changes)
publish()
check("a wrong password changes nothing", "Authentication failed" in say(t, "update install", ["y", "wrong"]) and untouched())
check("answering no changes nothing", "cancelled" in say(t, "update install", ["n"]) and untouched())
publish(tamper={"main.py": repo_files()["main.py"] + b"\n# evil\n"})
out = say(t, "update install", ["y", "pw"])
check("a file that differs from what Git recorded for the commit is refused", "does not match what GitHub recorded" in out and untouched(), out)
publish(truncated=True)
check("an unusable (truncated) file list is refused", "file list was not usable" in say(t, "update install", ["y", "pw"]) and untouched())
publish(sign=False)
check("an update without the project's signature is refused", "not signed by the project's key" in say(t, "update install", ["y", "pw"]) and untouched())
publish(sign="bad")
check("a signature over other files (the commit was changed after signing) is refused", "not signed by the project's key" in say(t, "update install", ["y", "pw"]) and untouched())
publish(sign="other")
check("a signature made with another key is refused", "not signed by the project's key" in say(t, "update install", ["y", "pw"]) and untouched())
check("rsa_verify accepts only the right text and key", up.rsa_verify("abc", rsa_sign("abc")) and not up.rsa_verify("abd", rsa_sign("abc")) and not up.rsa_verify("abc", "zz") and not up.rsa_verify("abc", "0") and not up.rsa_verify("abc", rsa_sign("abc"), n=OTHER_N))
publish(repo_files(version="9.8"), raw_main=repo_files(version="9.9")["main.py"])
check("a zip whose main.py has another version than announced is refused", "version number" in say(t, "update install", ["y", "pw"]) and untouched())
publish(repo_files(drop_main=True), raw_main=repo_files()["main.py"])
check("a zip without main.py is refused", "no main.py" in say(t, "update install", ["y", "pw"]) and untouched())
for bad, what in (("../evil.py", "a .. path"), ("/abs.py", "an absolute path"), ("a\\b.py", "a backslash"), ("x/../../y.py", "an inner ..")):
    publish(repo_files(extra=[(bad, b"x")]))
    check("a zip with %s is refused" % what, "unsafe file name" in say(t, "update install", ["y", "pw"]) and untouched())
publish(symlink="link.py")
check("a zip with a link is refused", "contains a link" in say(t, "update install", ["y", "pw"]) and untouched())
publish(repo_files(extra=[("big.bin", b"0" * (up.MAX_FILE_BYTES + 1))]))
check("a file over the size limit is refused", "too large" in say(t, "update install", ["y", "pw"]) and untouched())
publish(repo_files(extra=[("exec.py", b"x")]), modes={"exec.py": "120000"})
check("a file that is a link in Git is refused", "not a plain file of that commit" in say(t, "update install", ["y", "pw"]) and untouched())
publish(top="")
NET["https://github.com/Andraniksuper/PyTerminal/archive/%s.zip" % SHA1] = b"this is not a zip"
check("garbage is refused", "not a valid zip" in say(t, "update install", ["y", "pw"]) and untouched())
publish()
z = zipfile.ZipFile(io.BytesIO(NET["https://github.com/Andraniksuper/PyTerminal/archive/%s.zip" % SHA1]))
flat = io.BytesIO()
with zipfile.ZipFile(flat, "w") as zz:
    for n in z.namelist():
        if not n.endswith("/"):
            zz.writestr(n.split("/", 1)[1], z.read(n))
NET["https://github.com/Andraniksuper/PyTerminal/archive/%s.zip" % SHA1] = flat.getvalue()
check("an archive without GitHub's single top folder is refused", "single top folder" in say(t, "update install", ["y", "pw"]) and untouched())

# ---------------------------------------------------------------- a failure half way is undone
os.makedirs(os.path.join(D, "zz"), exist_ok=True)
open(os.path.join(D, "zz2"), "w").write("a file")
publish(repo_files(extra=[("zz2/x.py", b"x")]))
out = say(t, "update install", ["y", "pw"])
check("when a step fails, the files already replaced are put back", "undone" in out and untouched(), out)
check("...and no half-written files stay behind", not [n for n in os.listdir(D) if n.endswith(".update-new")])

# ---------------------------------------------------------------- the real update
publish()
before_seal = t.boot_status()[0]
check("Boot Guard is clean before the update", all(s == "OK" for _n, s in before_seal), before_seal)
out = say(t, "update install", ["y", "pw"])
check("the update is shown first, then installed", out.index("What's new:") < out.index("downloading") and "updated" in out and b'VERSION = "9.9"' in read("main.py") and read("market.py").endswith(b"# a newer market.py\n") and read("brandnew.py") == b"print('new')\n", out)
check("config.cf (the person's settings) is kept", read("config.cf") == CONFIG_OLD)
check("home/, venv/ and hidden files from the zip are never written", open(os.path.join(D, "home", ".passwd"), "rb").read() != b"evil" and not os.path.exists(os.path.join(D, "venv")) and not os.path.exists(os.path.join(D, "._junk")))
backups = [n for n in os.listdir(os.path.join(D, "backups")) if n.startswith("update-%s-" % CUR3)]
check("the old files were saved first", len(backups) == 1 and open(os.path.join(D, "backups", backups[0], "main.py"), "rb").read() == MAIN_OLD and open(os.path.join(D, "backups", backups[0], "market.py"), "rb").read() == MARKET_OLD, backups)
check("the backup folder is private", stat.S_IMODE(os.stat(os.path.join(D, "backups", backups[0])).st_mode) == 0o700)
check("a clean Boot Guard was re-sealed with the new files", "are sealed" in out and all(s == "OK" for _n, s in t.boot_status()[0]), out)
check("it says to restart", "Restart TerminalOS" in out)
check("the installed commit is recorded", json.load(open(os.path.join(D, ".update_state.json")))["commit"] == SHA1)

# ---------------------------------------------------------------- same version, newer commit: offered with the commits since
up.current = lambda: (9, 9, 0)
publish(sha=SHA0, files=repo_files(version="9.9"), old=SHA1, commits=("Third fix", "Second fix"), changelog="## 9.9 - today\n- Fixes things.\n")
out = say(t, "update")
check("the same version with a newer commit is offered, with the commits since the last update", "commit %s" % SHA0[:7] in out and "since your last update" in out and "- Second fix" in out and "up to date" not in out, out)
publish(sha=SHA1, files=repo_files(version="9.9"), changelog="")
check("the commit that is already installed is up to date", "up to date" in say(t, "update"))

# ---------------------------------------------------------------- not clean => no automatic re-seal
open(os.path.join(D, "webtk.py"), "ab").write(b"\n# someone edited this\n")
MAIN_NOW = read("main.py")
publish(sha=SHA0, files=repo_files(main=MAIN_NOW.replace(b'VERSION = "9.9"', b'VERSION = "10.0"', 1)), changelog="## 10.0 - later\n- more\n")
t._enter_user("ann")
out = say(t, "update install", ["y", "pw"])
check("when Boot Guard already shows a change, the update does NOT re-seal", "NOT re-sealed" in out and any(s != "OK" for _n, s in t.boot_status()[0]), out)

# ---------------------------------------------------------------- rollback
listing = say(t, "update backups")
check("`update backups` lists the saved backups", listing.count("update-") >= 2, listing)
MAIN_10 = read("main.py")
t._enter_user("bob")
check("a normal user cannot roll back", "permission denied" in say(t, "update rollback", ["y", "pw"]) and read("main.py") == MAIN_10)
t._enter_user("ann")
check("a script or plugin cannot roll back", "cannot roll back" in say(t, "update rollback", ["y", "pw"], automated=True) and read("main.py") == MAIN_10)
check("a wrong password changes nothing", "Authentication failed" in say(t, "update rollback", ["y", "wrong"]) and read("main.py") == MAIN_10)
check("answering no changes nothing", "cancelled" in say(t, "update rollback", ["n"]) and read("main.py") == MAIN_10)
check("an unknown or odd backup name is refused", all("no such backup" in say(t, "update rollback " + n, ["y", "pw"]) for n in ("nothing", "../x", "update-1-20200101-000000")) and read("main.py") == MAIN_10)
out = say(t, "update rollback", ["y", "pw"])
check("rollback restores the files the last update replaced", "rolled back" in out and b'VERSION = "9.9"' in read("main.py") and read("main.py") != MAIN_10, out)
rb = [n for n in os.listdir(os.path.join(D, "backups")) if n.startswith("rollback-")]
check("...saves what it replaced first (so a rollback can be undone)", len(rb) == 1 and open(os.path.join(D, "backups", rb[0], "main.py"), "rb").read() == MAIN_10, rb)
check("...forgets the recorded commit and keeps config.cf", not os.path.exists(os.path.join(D, ".update_state.json")) and read("config.cf") == CONFIG_OLD)
mf = json.load(open(os.path.join(D, "backups", [n for n in os.listdir(os.path.join(D, "backups")) if n.startswith("update-")][0], "backup-manifest.json")))
check("every update backup records which files were replaced and which were new", isinstance(mf.get("replaced"), list) and isinstance(mf.get("added"), list) and "from" in mf, mf)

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
check("only GitHub hosts are allowed", all(real.host_ok(h) for h in ("api.github.com", "github.com", "codeload.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com")) and not any(real.host_ok(h) for h in ("evil.com", "githubusercontent.com", "xgithub.com", "github.com.evil.com", "")))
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
