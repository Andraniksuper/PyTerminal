"""Tests for the Marketplace (market.py, the `market` command, the Official trust rule in Terminal.plugin_mode).

    source venv/bin/activate && python security_tests/market_test.py

The network is replaced by a fake library; the real GitHub is never contacted. Everything runs on a throw-away copy.
"""
import builtins, contextlib, hashlib, importlib.util, io, json, os, shutil, sys, tempfile

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:400]) if not ok and detail else ""), flush=True)


D = os.path.realpath(tempfile.mkdtemp(prefix="terminalos-markettest-"))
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
market = load("market", os.path.join(D, "market.py"))
HOME = os.path.join(D, "home")

SRC_OFFICIAL = b"register_command('offhello', lambda a: print('official says hi'), 'say hi')\n"
SRC_COMMUNITY = b"register_command('comhello', lambda a: print('community says hi'), 'say hi')\n"
SRC_ASKSB = b"register_command('sbhello', lambda a: print('asked for the sandbox'), 'say hi')\n"
LIB = {}          # path -> bytes   (the fake repository)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def entry(name, src, official=False, sandbox=False, version="1.0.0", file=None):
    return {"version": version, "author": "Someone", "description": "does " + name, "file": file or name + ".py", "commands": [name],
            "apps": [], "sha256": sha(src), "official": official, "sandbox": sandbox}


def publish():
    LIB["index.json"] = json.dumps({
        "off-tool": entry("off-tool", SRC_OFFICIAL, official=True),
        "com-tool": entry("com-tool", SRC_COMMUNITY),
        "sb-tool": entry("sb-tool", SRC_ASKSB, official=True, sandbox=True),
    }).encode()
    LIB["plugins/off-tool/off-tool.py"] = SRC_OFFICIAL
    LIB["plugins/com-tool/com-tool.py"] = SRC_COMMUNITY
    LIB["plugins/sb-tool/sb-tool.py"] = SRC_ASKSB


CALLS = []


def fake_fetch(path, limit):
    CALLS.append(path)
    if path not in LIB:
        raise market.MarketError("the library answered 404")
    if len(LIB[path]) > limit:
        raise market.MarketError("the library sent more than %d bytes" % limit)
    return LIB[path]


publish()
market.fetch_bytes = fake_fetch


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
ANN = os.path.join(HOME, "ann")

# ---------------------------------------------------------------- listing
out = say(t, "market")
check("market lists the library", "off-tool" in out and "com-tool" in out, out)
check("Official plugins carry a star and the word Official", "★ off-tool (Official)" in out and "com-tool (Official)" not in out, out)
check("official plugins come first", out.index("off-tool") < out.index("com-tool"), out)
check("market info shows the SHA-256 and what Official means", sha(SRC_OFFICIAL) in say(t, "market info off-tool") and "INSIDE TerminalOS" in say(t, "market info off-tool"))
check("a community plugin is described as sandboxed", "sandbox" in say(t, "market info com-tool"))
check("market list <text> filters", "com-tool" not in say(t, "market list off") and "off-tool" in say(t, "market list off"))
check("the marketplace is a built-in command and a built-in desktop app", "market" in t.commands and "Marketplace" in core.DESKTOP_APPS)
check("a plugin cannot take the name Marketplace", "marketplace" in core.BUILTIN_APP_NAMES)

# ---------------------------------------------------------------- install
out = say(t, "market install off-tool", ["n"])
check("declining installs nothing", not os.path.exists(os.path.join(ANN, "off-tool.py")) and not os.path.exists(os.path.join(ANN, ".market.json")), out)
out = say(t, "market install off-tool", ["y"])
check("install saves the file", open(os.path.join(ANN, "off-tool.py"), "rb").read() == SRC_OFFICIAL, out)
rec = json.load(open(os.path.join(ANN, ".market.json")))
check("the record holds name, hash and Official", rec["off-tool.py"]["sha256"] == sha(SRC_OFFICIAL) and rec["off-tool.py"]["official"] is True, rec)
check("the record file is private (0600)", (os.stat(os.path.join(ANN, ".market.json")).st_mode & 0o777) == 0o600)
check("`market installed` lists it", "off-tool" in say(t, "market installed"))
check("install without a name shows the usage", "usage" in say(t, "market install"))
check("an unknown plugin is refused", "no plugin named" in say(t, "market install nothing", ["y"]))

# ---------------------------------------------------------------- the trust rule
digest = sha(SRC_OFFICIAL)
check("an installed Official plugin runs trusted (no sandbox)", t.plugin_mode("off-tool.py", digest) == "trusted")
check("the same bytes under another name are not trusted", t.plugin_mode("other.py", digest) == "sandbox")
out = say(t, "pm flash off-tool.py")
check("pm flash loads it inside TerminalOS", "offhello" in t.commands and "official says hi" in say(t, "offhello"), out)
open(os.path.join(ANN, "off-tool.py"), "ab").write(b"# changed\n")
check("a changed file is no longer trusted", t.plugin_mode("off-tool.py", sha(SRC_OFFICIAL + b"# changed\n")) == "sandbox")
open(os.path.join(ANN, "off-tool.py"), "wb").write(SRC_OFFICIAL)
check("restoring the exact bytes trusts it again", t.plugin_mode("off-tool.py", digest) == "trusted")

say(t, "market install com-tool", ["y"])
check("a community plugin installs but runs in the sandbox", t.plugin_mode("com-tool.py", sha(SRC_COMMUNITY)) == "sandbox")
say(t, "market install sb-tool", ["y"])
check("an Official plugin that asks for the sandbox gets it", t.plugin_mode("sb-tool.py", sha(SRC_ASKSB)) == "sandbox")

# a plain copy of an official file in another account is not trusted: the record belongs to the user who installed it
t._enter_user("bob")
shutil.copy(os.path.join(ANN, "off-tool.py"), os.path.join(HOME, "bob", "off-tool.py"))
check("another account's copy has no record, so it is sandboxed", t.plugin_mode("off-tool.py", digest) == "sandbox")
check("a user's own forged-looking name does not help", t.plugin_mode("suite_offical_plugin.py", digest) == "sandbox")
t._enter_user("ann")

# the library claiming Official is not enough without the install record: a hand-made file in the folder
open(os.path.join(ANN, "mine.py"), "wb").write(SRC_OFFICIAL)
check("a file that was not installed from the library is not trusted", t.plugin_mode("mine.py", digest) == "sandbox")

# ---------------------------------------------------------------- refusals
out = say(t, "market install com-tool", ["y"], automated=True)
check("scripts, plugins and apps cannot install", "cannot install" in out, out)
before = os.listdir(ANN)
check("automated remove is refused too", "cannot remove" in say(t, "market remove com-tool", automated=True))
check("nothing changed after the refusals", sorted(os.listdir(ANN)) == sorted(before))

open(os.path.join(ANN, "own.py"), "wb").write(b"print('mine')\n")
LIB["index.json"] = json.dumps({"own": entry("own", b"x", file="own.py")}).encode()
LIB["plugins/own/own.py"] = b"x"
out = say(t, "market install own", ["y"])
check("a file of your own is never overwritten", open(os.path.join(ANN, "own.py"), "rb").read() == b"print('mine')\n" and "already exists" in out, out)
publish()

# hash mismatch (a swapped download)
LIB["plugins/com-tool/com-tool.py"] = SRC_COMMUNITY + b"# evil\n"
say(t, "market remove com-tool")
out = say(t, "market install com-tool", ["y"])
check("a download that does not match the SHA-256 is not saved", not os.path.exists(os.path.join(ANN, "com-tool.py")) and "does not match" in out, out)
publish()

# size limit
t.config["market_max_kb"] = 50
LIB["plugins/off-tool/off-tool.py"] = b"x" * 60000
out = say(t, "market install off-tool", ["y"])
check("an oversize download is refused", "more than" in out, out)
t.config["market_max_kb"] = 500
publish()

# hostile index entries
bad = {"../evil": entry("x", b"1"), "good": entry("good", b"1"), "bad-sha": entry("bad-sha", b"1"), "bad-file": entry("bad-file", b"1"),
       "bad-version": entry("bad-version", b"1"), "pad": entry("pad", b"1")}
bad["bad-sha"]["sha256"] = "zz"
bad["bad-file"]["file"] = "../../x.py"
bad["bad-version"]["version"] = "1.0"
bad["pad"]["description"] = "ok\x1b[31m red ‮ rtl"
bad["pad"]["commands"] = ["fine", "has space", 5, "x" * 99]
LIB["index.json"] = json.dumps(bad).encode()
idx = market.load_index(t)
check("entries with bad names, hashes, files or versions are dropped", sorted(idx) == ["good", "pad"], sorted(idx))
check("text from the library is cleaned of escape codes and bidi marks", "\x1b" not in idx["pad"]["description"] and "‮" not in idx["pad"]["description"], idx["pad"]["description"])
check("command names are checked", idx["pad"]["commands"] == ["fine"], idx["pad"]["commands"])
LIB["index.json"] = b"not json"
check("a broken index is reported, not crashed on", "not valid" in say(t, "market list"))
LIB["index.json"] = json.dumps(["x"]).encode()
check("an index that is not an object is refused", "not valid" in say(t, "market list"))
publish()

# ---------------------------------------------------------------- update and remove
check("nothing to update when the hashes match", "up to date" in say(t, "market update"))
V2 = SRC_OFFICIAL + b"# v2\n"
idx2 = json.loads(LIB["index.json"].decode())
idx2["off-tool"] = entry("off-tool", V2, official=True, version="2.0.0")
LIB["index.json"] = json.dumps(idx2).encode()
LIB["plugins/off-tool/off-tool.py"] = V2
out = say(t, "market update", ["y"])
check("update installs the new version after asking", open(os.path.join(ANN, "off-tool.py"), "rb").read() == V2 and "2.0.0" in out, out)
check("the record follows the new bytes", t.plugin_mode("off-tool.py", sha(V2)) == "trusted" and t.plugin_mode("off-tool.py", sha(SRC_OFFICIAL)) == "sandbox")
out = say(t, "market remove off-tool")
check("remove deletes the file and the record", not os.path.exists(os.path.join(ANN, "off-tool.py")) and "off-tool.py" not in json.load(open(os.path.join(ANN, ".market.json"))), out)
check("after removal the hash is no longer trusted", t.plugin_mode("off-tool.py", sha(V2)) == "sandbox")
check("remove refuses what you did not install", "did not install" in say(t, "market remove mine"))
check("own.py survived", os.path.exists(os.path.join(ANN, "own.py")) and os.path.exists(os.path.join(ANN, "mine.py")))

# ---------------------------------------------------------------- switches and remote sessions
publish()
t.config["market"] = False
CALLS.clear()
check("market = false: refused and the network is not used", "switched off" in say(t, "market list") and not CALLS)
t.config["market"] = True
say(t, "market install off-tool", ["y"])
t.remote = True
check("visitors may use the marketplace", "market" not in core.REMOTE_BLOCKED)
t.config["host_user_plugins"] = "off"
market._cache["v"] = None
check("visitors' plugins are refused or sandboxed unless host_user_plugins allows them", t.plugin_mode("off-tool.py", sha(SRC_OFFICIAL)) == "refused")
check("...and a visitor cannot install then", "does not let visitors" in say(t, "market install off-tool", ["y"]))
t.config["host_user_plugins"] = "sandbox"
market._cache["v"] = None
check("a visitor's installed Official plugin runs unsandboxed (live library agrees)", t.plugin_mode("off-tool.py", sha(SRC_OFFICIAL)) == "trusted")
check("a visitor's installed community plugin stays sandboxed", t.plugin_mode("nope.py", sha(SRC_COMMUNITY)) == "sandbox")
open(os.path.join(ANN, "off-tool.py"), "ab").write(b"# changed\n")
check("changed bytes in a visitor's folder: sandbox", t.plugin_mode("off-tool.py", sha(SRC_OFFICIAL + b"# changed\n")) == "sandbox")
open(os.path.join(ANN, "off-tool.py"), "wb").write(SRC_OFFICIAL)
rec = json.load(open(os.path.join(ANN, ".market.json")))
rec["forged.py"] = dict(rec["off-tool.py"], sha256=sha(SRC_COMMUNITY))
open(os.path.join(ANN, ".market.json"), "w").write(json.dumps(rec))
open(os.path.join(ANN, "forged.py"), "wb").write(SRC_COMMUNITY)
market._cache["v"] = None
check("a forged Official record written by the visitor is not believed", t.plugin_mode("forged.py", sha(SRC_COMMUNITY)) == "sandbox")
CALLS.clear()
t.plugin_mode("off-tool.py", sha(SRC_OFFICIAL)); t.plugin_mode("off-tool.py", sha(SRC_OFFICIAL))
check("the live list is checked at most once a minute", len(CALLS) <= 1, CALLS)
t.remote = False

# ---------------------------------------------------------------- the transport
class FakeResp:
    def __init__(self, status, body):
        self.status, self._b = status, body

    def read(self, n=-1):
        return self._b[:n] if n >= 0 else self._b


def conn_with(status, body=b"{}", boom=None):
    seen = {}

    class C:
        def __init__(self, host, port, timeout=None, context=None):
            seen.update(host=host, port=port, ctx=context)

        def request(self, method, path, headers=None):
            seen.update(path=path, method=method)
            if boom:
                raise boom

        def getresponse(self):
            return FakeResp(status, body)

        def close(self):
            pass
    return C, seen


real = load("market_real", os.path.join(D, "market.py"))
for status in (301, 302, 404, 500):
    C, seen = conn_with(status)
    real.http.client.HTTPSConnection = C
    try:
        real.fetch_bytes("index.json", 1000)
        ok = False
    except real.MarketError:
        ok = True
    check("a %d answer (redirects are never followed) is an error" % status, ok)
C, seen = conn_with(200, b"x" * 2000)
real.http.client.HTTPSConnection = C
try:
    real.fetch_bytes("index.json", 1000)
    ok = False
except real.MarketError:
    ok = True
check("an answer bigger than the limit is refused", ok)
C, seen = conn_with(200, b"abc")
real.http.client.HTTPSConnection = C
check("the request goes to the fixed host, port 443 and the fixed repository", real.fetch_bytes("index.json", 1000) == b"abc" and seen["host"] == "raw.githubusercontent.com" and seen["port"] == 443 and seen["path"] == "/Andraniksuper/PyTerminal-plugins/main/index.json" and seen["method"] == "GET", seen)
check("the certificate is checked (default SSL context)", seen["ctx"].verify_mode.name == "CERT_REQUIRED" and seen["ctx"].check_hostname)
C, seen = conn_with(200, boom=OSError(101, "unreachable"))
real.http.client.HTTPSConnection = C
try:
    real.fetch_bytes("index.json", 10)
    ok = False
except real.MarketError as e:
    ok = "cannot reach" in str(e)
check("a network error is a clear message", ok)

# ---------------------------------------------------------------- the repository side (tools of plugins-repo)
repo = os.path.join(PROJECT, "plugins-repo")
if os.path.isdir(os.path.join(repo, "tools")):
    sys.path.insert(0, os.path.join(repo, "tools"))
    import build_index, common
    names = common.read_official(repo)
    idx = build_index.build(repo)
    check("the repository's OFFICIAL file marks plugins in index.json", all(idx[n]["official"] for n in names if n in idx) and all(not e["official"] for n, e in idx.items() if n not in names))
    check("the repository's index.json has the fields the Marketplace reads", all(market._entry(n, e) for n, e in idx.items()))
else:
    print("(plugins-repo not present: repository checks skipped)")

# ---------------------------------------------------------------- the code never hard-codes another place
src = open(os.path.join(D, "market.py"), encoding="utf-8").read()
check("host and repository are constants of the sealed file", 'HOST = "raw.githubusercontent.com"' in src and 'REPO = "Andraniksuper/PyTerminal-plugins"' in src)
check("market.py is sealed by Boot Guard", "market.py" in core.BOOT_CODE_FILES)

os.chdir(OLD)
shutil.rmtree(D, ignore_errors=True)
print("\n%d checks, %d failed" % (len(results), results.count(False)))
sys.exit(1 if False in results else 0)
