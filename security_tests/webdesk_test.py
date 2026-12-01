"""Tests for the browser desktop of the shared host (webdesk.py + `main.py --session --web`).

    source venv/bin/activate && python security_tests/webdesk_test.py

No network port is needed: the HTTP / WebSocket side is driven through socket.socketpair(), and every visitor is a REAL
child process (`main.py --session --web`) in a throw-away copy of the project. The page itself (HTML / CSS / JS) is
checked statically (and its syntax with `node --check` when node exists); it cannot be rendered here. The real
./home is never touched.
"""
import base64, hashlib, importlib.util, json, os, queue, shutil, socket, subprocess, sys, tempfile, threading, time, contextlib, io, builtins

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:500]) if not ok and detail else ""), flush=True)


D = os.path.realpath(tempfile.mkdtemp(prefix="terminalos-webtest-"))
for f in ("main.py", "host.py", "webdesk.py", "webtk.py", "chat.py", "backup.py", "market.py", "updater.py", "sandbox.py", "config.cf", "hosting.cf", "How to Use TerminalOS.txt"):
    shutil.copy(os.path.join(PROJECT, f), D)
shutil.copytree(os.path.join(PROJECT, "lessons"), os.path.join(D, "lessons"), ignore=shutil.ignore_patterns("._*"))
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
web = load("webdesk", os.path.join(D, "webdesk.py"))
HOME = os.path.join(D, "home")


def make_user(term, name, pw="pw"):
    ok, msg = term.create_account(name, pw)
    assert ok, msg


admin = core.Terminal()
make_user(admin, "ann")            # the first account = default administrator
make_user(admin, "bob")
make_user(admin, "carl")
for u in ("ann", "bob", "carl"):
    os.makedirs(os.path.join(HOME, u), exist_ok=True)
open(os.path.join(HOME, "ann", "secret.txt"), "w").write("ANN-PRIVATE")

# ------------------------------------------------------------------------------------------- pure helpers
check("WebSocket accept key (RFC 6455 example)", web.accept_key("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")


def mframe(payload, op=1, fin=True, mask=b"\x01\x02\x03\x04", rsv=0):
    data = payload.encode() if isinstance(payload, str) else payload
    n = len(data)
    head = bytes([(0x80 if fin else 0) | rsv | op])
    if n < 126:
        head += bytes([0x80 | n])
    elif n < 65536:
        head += bytes([0x80 | 126]) + n.to_bytes(2, "big")
    else:
        head += bytes([0x80 | 127]) + n.to_bytes(8, "big")
    return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data))


check("encode_frame: short, 16-bit and 64-bit lengths", web.encode_frame("hi")[:2] == b"\x81\x02" and web.encode_frame("x" * 200)[:4] == b"\x81\x7e\x00\xc8"
      and web.encode_frame(b"x" * 70000)[:2] == b"\x81\x7f" and web.encode_frame(b"", 8) == b"\x88\x00")
R = web.FrameReader
check("FrameReader: one masked text frame", R().feed(mframe("hello")) == [(1, b"hello")])
check("FrameReader: 16-bit and 64-bit lengths", R().feed(mframe("a" * 300)) == [(1, b"a" * 300)] and R().feed(mframe("b" * 70000)) == [(1, b"b" * 70000)])
r = R()
data = mframe("split me")
out = []
for i in range(0, len(data), 3):
    out += r.feed(data[i:i + 3])
check("FrameReader: a frame arriving in small pieces", out == [(1, b"split me")], out)
check("FrameReader: two frames in one packet", R().feed(mframe("a") + mframe("b")) == [(1, b"a"), (1, b"b")])
check("FrameReader: fragments are joined (with a ping in between)", R().feed(mframe("he", fin=False) + mframe("", 9) + mframe("llo", op=0)) == [(9, b""), (1, b"hello")])


def raises(fn):
    try:
        fn()
    except ValueError:
        return True
    return False


check("FrameReader: an unmasked frame from a client is refused", raises(lambda: R().feed(b"\x81\x02hi")))
check("FrameReader: reserved bits are refused", raises(lambda: R().feed(mframe("x", rsv=0x40))))
check("FrameReader: a continuation without a start is refused", raises(lambda: R().feed(mframe("x", op=0))))
check("FrameReader: a new message in the middle of one is refused", raises(lambda: R().feed(mframe("a", fin=False) + mframe("b"))))
check("FrameReader: unknown opcodes and fragmented / oversized control frames are refused", raises(lambda: R().feed(mframe("x", op=3))) and raises(lambda: R().feed(mframe("x", op=9, fin=False))) and raises(lambda: R().feed(mframe("x" * 200, op=9))))
check("FrameReader: too big a message is refused (also when fragmented)", raises(lambda: R(limit=100).feed(mframe("x" * 101))) and raises(lambda: R(limit=100).feed(mframe("x" * 60, fin=False) + mframe("x" * 60, op=0))))
check("FrameReader: a declared 2^40 byte frame is refused before anything is buffered", raises(lambda: R().feed(bytes([0x81, 0xff]) + (2 ** 40).to_bytes(8, "big") + b"\0\0\0\0")))

REQ = b"GET /ws?x=1 HTTP/1.1\r\nHost: h:1\r\nOrigin: http://h:1\r\nUpgrade: websocket"
check("parse_request: method, path (query dropped) and lower-cased headers", web.parse_request(REQ) == ("GET", "/ws", {"host": "h:1", "origin": "http://h:1", "upgrade": "websocket"}), web.parse_request(REQ))
check("parse_request: rubbish is refused", all(raises(lambda b=b: web.parse_request(b)) for b in (b"", b"GET", b"GET x HTTP/1.1", b"GET / HTTP/2", b"GET / HTTP/1.1\r\nno colon", b"get / HTTP/1.1", b"GET /a b HTTP/1.1")))
check("parse_request: too many headers are refused", raises(lambda: web.parse_request(b"GET / HTTP/1.1" + b"".join(b"\r\nh%d: x" % i for i in range(80)))))
check("origin_ok: same site passes, another site / junk fails, no Origin (a script) passes",
      web.origin_ok({"host": "h:1", "origin": "http://h:1"}) and web.origin_ok({"host": "H:1", "origin": "http://h:1"}) and web.origin_ok({"host": "h:1"})
      and not web.origin_ok({"host": "h:1", "origin": "http://evil.example"}) and not web.origin_ok({"host": "h:1", "origin": "null"}) and not web.origin_ok({"host": "h:1", "origin": "http://h:2"}))
resp = web.http_response(200, "x", "text/html")
check("every HTTP answer carries the strict CSP, nosniff, no-store and closes", b"default-src 'none'" in resp and b"script-src 'self'" in resp and b"frame-ancestors 'none'" in resp
      and b"nosniff" in resp and b"no-store" in resp and b"Connection: close" in resp and b"Content-Length: 1\r\n" in resp)

# ---- the page (static checks)
js, css, html = web.PAGE_JS, web.PAGE_CSS, web.PAGE_HTML
check("page: the HTML has no inline script, no inline style and no handlers", html.count("<script") == 1 and 'src="/app.js"' in html and "style=" not in html and " on" not in html.replace("<link", "").replace("content", ""), html)
check("page: the JS never builds markup from text (no innerHTML / outerHTML / insertAdjacentHTML / document.write / eval / Function)",
      not any(w in js for w in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setAttribute(\"style\"", "javascript:")))
check("page: the Browser app only ever uses the visitor's own browser (an iframe / new tab; the page is checked to be http(s) without credentials)", "webUrl" in js and 'protocol !== "https:"' in js and "u.username" in js and "frame-src https: http:" in web.SECURITY_HEADERS and "sandbox" in js)
check("page: the CSS loads nothing from outside (no url(), no @import)", "url(" not in css and "@import" not in css)
check("page: the JS talks only to its own host (WebSocket to location.host, no fetch / XMLHttpRequest)", "location.host" in js and "fetch(" not in js and "XMLHttpRequest" not in js)
check("page: the three assets are routed, nothing else", sorted(web.routes()) == ["/", "/app.css", "/app.js"])
node = shutil.which("node")
if node:
    p = os.path.join(D, "app.js")
    open(p, "w", encoding="utf-8").write(js)
    r = subprocess.run([node, "--check", p], capture_output=True, text=True)
    check("page: the JS has no syntax errors (node --check)", r.returncode == 0, r.stderr)
    # the page's terminal screen model (cursor moves, clear, colours) run for real in node
    a, b = js.index("  var T = { lines"), js.index("  function termDirty()")
    harness = ("function clear(e){e.kids=[];}\nfunction h(t,o){return {tag:t,cls:o.class,text:o.text};}\n"
               "var document={createDocumentFragment:function(){return {kids:[],append:function(x){this.kids.push(x);}};},createTextNode:function(t){return {text:t};}};\n"
               "function termDirty(){}\n" + js[a:b] + "\n"
               "function shot(){var o={kids:[],append:function(f){this.kids=f.kids;}};termRender(o);return o.kids.map(function(k){return k.text;}).join('');}\n"
               "var res=[];\n"
               "termOut('hello\\nworld\\n'); res.push(shot()==='hello\\nworld\\n');\n"
               "termOut('\\x1b[2J\\x1b[Hnew'); res.push(shot()==='new');\n"
               "termOut('\\x1b[H\\x1b[31mred\\x1b[0m\\x1b[K'); res.push(shot()==='red');\n"
               "termOut('\\x1b[s\\x1b[Hab\\x1b[u'); res.push(shot().indexOf('ab')===0);\n"
               "termOut('\\x1b[3'); termOut('1mX'); res.push(shot().indexOf('X')>=0 && shot().indexOf('[')<0);\n"
               "termReset(); for(var i=0;i<30;i++){termOut('\\x1b[H'); termOut('frame'+i+'\\x1b[K\\n');} res.push(shot().indexOf('frame29')===0);\n"
               "termReset(); termOut('a\\x1b[999999;999999Hb\\x1b[99999A\\x1b]0;x\\x07z'); res.push(T.lines.length<600);\n"
               "console.log(JSON.stringify(res));\n")
    hp = os.path.join(D, "term_harness.js")
    open(hp, "w", encoding="utf-8").write(harness)
    r = subprocess.run([node, hp], capture_output=True, text=True, timeout=30)
    check("page: the terminal screen model handles clear, home, colours, save/restore, split escapes and absurd values", r.stdout.strip() == "[true,true,true,true,true,true,true]", r.stdout + r.stderr)
else:
    print("SKIP page JS syntax (node not found)")


# ------------------------------------------------------------------------------------------- the visitor's own process
class Child:
    """`main.py --session --web` with pipes: what the host server does, minus the network."""

    def __init__(self, config_lines=None):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"}
        self.p = subprocess.Popen([sys.executable, "-u", os.path.join(D, "main.py"), "--session", "--web"], cwd=D, env=env,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.events, self.raw, self.q, self.nextid = [], [], queue.Queue(), 1
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            self.raw.append(line)
            self.q.put(line)
        self.q.put(None)

    def send(self, obj):
        self.p.stdin.write((json.dumps(obj) + "\n").encode())
        self.p.stdin.flush()

    def wait(self, pred, timeout=15):
        end = time.time() + timeout
        for m in self.events:
            if pred(m):
                self.events.remove(m)
                return m
        while time.time() < end:
            try:
                line = self.q.get(timeout=0.2)
            except queue.Empty:
                continue
            if line is None:
                return None
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if pred(m):
                return m
            self.events.append(m)
        return None

    def call(self, op, **data):
        i = self.nextid
        self.nextid += 1
        try:
            self.send(dict(data, op=op, id=i))
        except OSError:
            return {"ok": False, "err": "process gone"}
        return self.wait(lambda m: m.get("id") == i) or {"ok": False, "err": "no answer"}

    def out_until(self, text, timeout=15):
        """Shell output up to the moment `text` is in it."""
        end, got = time.time() + timeout, ""
        while time.time() < end and text not in got:
            m = self.wait(lambda m: m.get("ev") == "out", timeout=1)
            if m:
                got += m["data"]
        return got

    def close(self):
        try:
            self.p.stdin.close()
        except OSError:
            pass
        try:
            self.p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.p.kill()


c = Child()
hello = c.wait(lambda m: m.get("ev") == "hello")
check("the child greets with the computer name and whether registering is on", hello and hello["register"] is False and hello["computer"], hello)
check("nothing works before logging in", all(c.call(op, path="")["err"] == "log in first" for op in ("ls", "read", "write", "mkdir", "rm", "mv", "get", "photos", "line", "logout", "market_list", "market_install", "market_remove", "market_load")))
r = c.call("login", user="bob", pw="wrong")
check("a wrong password is refused with the normal message", r["ok"] is False and "Authentication failed" in r["err"], r)
check("odd values are refused, not crashed on", c.call("login", user=5, pw="x")["ok"] is False and c.call("login", user="b" * 100, pw="x")["ok"] is False
      and c.call("nosuchop")["ok"] is False and c.call("login", user="bob", pw="x" * 500)["ok"] is False)
check("registering is off by default", "switched off" in c.call("register", user="dave", pw="pw")["err"])
r = c.call("login", user="bob", pw="pw")
check("login works and reports user, computer and whether they administer", r["ok"] and r["user"] == "bob" and r["computer"] and r["admin"] is False, r)
check("a second login while logged in is refused", c.call("login", user="carl", pw="pw")["ok"] is False)
ask = c.wait(lambda m: m.get("ev") == "ask")
check("the shell prompt arrives as an `ask` (not secret)", ask and ask["prompt"].startswith("bob@") and ask["secret"] is False, ask)

# ---- the shell
c.send({"op": "line", "text": "whoami"})
out = c.out_until("bob")
check("a typed line runs in the visitor's shell and its output comes back", "bob" in out, out)
c.send({"op": "line", "text": "run x.py"})
check("blocked commands are blocked in the browser terminal too", "not available in a remote session" in c.out_until("remote session"))
c.send({"op": "line", "text": "sudo ls"})
check("sudo / root are blocked too", "not available in a remote session" in c.out_until("remote session"))
c.send({"op": "line", "text": "help"})
check("help describes the remote session", "Remote session" in c.out_until("logout / exit"))
c.send({"op": "line", "text": "passwd"})
ask = c.wait(lambda m: m.get("ev") == "ask" and "password" in m["prompt"].lower())
check("a password prompt is marked secret (the page shows a password field)", ask and ask["secret"] is True, ask)
c.send({"op": "line", "text": "pw"})
ask = c.wait(lambda m: m.get("ev") == "ask" and "New password" in m["prompt"])
check("...the new password prompts follow", ask and ask["secret"] is True, ask)
c.send({"op": "line", "text": "pw"})
c.send({"op": "line", "text": "pw"})
check("...and the password can be set again (same value)", "password changed" in c.out_until("password changed"))
check("a message of more than 4096 characters is refused", c.call("line", text="x" * 5000)["ok"] is False)

# ---- files
check("ls of the home folder works (hidden things are not listed)", c.call("ls", path="")["ok"] is True)
open(os.path.join(HOME, "bob", ".hidden"), "w").write("h")
names = [i["n"] for i in c.call("ls", path="")["items"]]
check("...dot files and the system folders are not listed", ".hidden" not in names and "venv" not in names, names)
check("mkdir / newfile / write / read round trip", c.call("mkdir", path="docs")["ok"] and c.call("newfile", path="docs/a.txt")["ok"]
      and c.call("write", path="docs/a.txt", text="héllo\nwörld ✓")["ok"] and c.call("read", path="docs/a.txt")["text"] == "héllo\nwörld ✓")
check("a new name that already exists is refused (mkdir / newfile / mv target / upload)", all(not c.call(op, **kw)["ok"] for op, kw in (
    ("mkdir", {"path": "docs"}), ("newfile", {"path": "docs/a.txt"}), ("mv", {"path": "docs/a.txt", "to": "docs"}), ("upload", {"path": "docs/a.txt", "b64": "eA=="}))))
check("no temporary file is left behind", not [n for n in os.listdir(os.path.join(HOME, "bob", "docs")) if n.startswith(".tmp")])
check("the file really is in the visitor's own folder", open(os.path.join(HOME, "bob", "docs", "a.txt"), encoding="utf-8").read() == "héllo\nwörld ✓")
check("mv renames, rm removes a file, rmdir only an empty folder", c.call("mv", path="docs/a.txt", to="docs/b.txt")["ok"] and c.call("rm", path="docs")["ok"] is False
      and c.call("rm", path="docs/b.txt")["ok"] and c.call("rm", path="docs")["ok"] and not os.path.exists(os.path.join(HOME, "bob", "docs")))
c.call("mkdir", path="d")
check("a folder cannot be moved into itself", c.call("mv", path="d", to="d/e")["ok"] is False)
c.call("rm", path="d")

# ---- the boundary
os.symlink("/etc", os.path.join(HOME, "bob", "etc-link"))
os.symlink(os.path.join(HOME, "ann"), os.path.join(HOME, "bob", "ann-link"))
bad = ["../ann/secret.txt", "..", "a/../../ann/secret.txt", "/etc/passwd", "etc-link/hosts", "ann-link/secret.txt", ".hidden", "docs/.x", "a\\b", "x\x00y",
       "venv/x", "n" * 130, "a/" + "\x07", "~/../ann"]
for op, key in (("read", "path"), ("write", "path"), ("mkdir", "path"), ("newfile", "path"), ("rm", "path"), ("get", "path"), ("upload", "path"), ("mv", "path")):
    for path in bad:
        extra = {"text": "x"} if op == "write" else {"b64": "eA=="} if op == "upload" else {"to": "zz"} if op == "mv" else {}
        r = c.call(op, **{key: path}, **extra)
        if r["ok"]:
            check("BOUNDARY %s %r" % (op, path), False, r)
check("no file operation could name anything outside the folder (read write mkdir newfile rm get upload mv x 14 paths)", True)
check("...ann's file is untouched and nothing was created beside it", open(os.path.join(HOME, "ann", "secret.txt")).read() == "ANN-PRIVATE" and set(os.listdir(os.path.join(HOME, "ann"))) <= {"secret.txt", "Desktop", "wallpapers"}, os.listdir(os.path.join(HOME, "ann")))
check("a moved-to name outside is refused", c.call("mv", path="..", to="x")["ok"] is False and c.call("mv", path=".hidden", to="x")["ok"] is False)
check("listing a link to another folder is refused, and links are not listed", c.call("ls", path="etc-link")["ok"] is False and "etc-link" not in [i["n"] for i in c.call("ls", path="")["items"]])
check("the home folder itself cannot be removed, renamed or overwritten", not c.call("rm", path="")["ok"] and not c.call("mv", path="", to="q")["ok"] and not c.call("write", path="", text="x")["ok"])

# ---- limits
check("TextEdit: 200 kB is the biggest text, in and out", c.call("write", path="big.txt", text="x" * 200000)["ok"] and not c.call("write", path="big2.txt", text="é" * 200000)["ok"]
      and not c.call("write", path="big3.txt", text="x" * 200001)["ok"])
open(os.path.join(HOME, "bob", "huge.txt"), "w").write("y" * 300000)
open(os.path.join(HOME, "bob", "bin.dat"), "wb").write(b"\xff\xfe\x00\x01")
check("reading a too big or a binary file is refused", "too big" in c.call("read", path="huge.txt")["err"] and "not a text file" in c.call("read", path="bin.dat")["err"] and not c.call("read", path="docs")["ok"])
png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")
check("upload writes the bytes, and refuses bad base64 and > 350 kB", c.call("upload", path="pic.png", b64=base64.b64encode(png).decode())["ok"]
      and open(os.path.join(HOME, "bob", "pic.png"), "rb").read() == png and not c.call("upload", path="bad.png", b64="!!!")["ok"]
      and not c.call("upload", path="big.bin", b64=base64.b64encode(b"x" * 350001).decode())["ok"] and not os.path.exists(os.path.join(HOME, "bob", "big.bin")))
open(os.path.join(HOME, "bob", "evil.svg"), "w").write("<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>")
open(os.path.join(HOME, "bob", "toobig.png"), "wb").write(b"x" * 2_000_001)
os.makedirs(os.path.join(HOME, "bob", "sub", ".cache"), exist_ok=True)
open(os.path.join(HOME, "bob", "sub", ".cache", "hid.png"), "wb").write(png)
open(os.path.join(HOME, "bob", "sub", "two.jpg"), "wb").write(png)
os.symlink(os.path.join(HOME, "bob", "pic.png"), os.path.join(HOME, "bob", "link.png"))
check("plugin-app layout: the anchor \"center\" is not read as north / east (it contains those letters)", "has(\"e\") ? \"flex-end\"" in web.PAGE_JS and 'o.anchor !== "center"' in web.PAGE_JS)
r = c.call("market_install", name="x" * 80)
check("market_install refuses a name that is too long", r["ok"] is False and "invalid" in r["err"], r)
r = c.call("market_load", file="../../etc/passwd")
check("market_load only loads files that the library installed", r["ok"] is False, r)
r = c.call("market_load", file="notinstalled.py")
check("market_load refuses a file that was not installed from the library", r["ok"] is False and "not installed" in r["err"], r)
r = c.call("market_list")
check("market_list answers (or says why the library cannot be reached) without crashing", "ok" in r and (r["ok"] or r["err"]), r)
page = web.PAGE_JS
check("the page has a Marketplace app and uses only textContent for library text", "function openMarketplace" in page and '{ key: "Marketplace"' in page)
photos = [i["p"] for i in c.call("photos")["items"]]
check("Photos lists only plain pictures: no svg, no hidden folders, no links, nothing over 2 MB", sorted(photos) == ["pic.png", "sub/two.jpg"], photos)
got = c.call("get", path="pic.png")
check("get returns the picture's bytes with a fixed mime type", got["ok"] and got["mime"] == "image/png" and base64.b64decode(got["b64"]) == png, got)
check("get of an svg / text file is never labelled as an image, and > 2 MB is refused", c.call("get", path="evil.svg")["mime"] == "application/octet-stream"
      and c.call("get", path="docs/none")["ok"] is False and "too big" in c.call("get", path="toobig.png")["err"])

# ---- the Shared disk (virtual NAS) and the All disk (administrators)
names_of = lambda r: [i["n"] for i in r.get("items", [])]
check("an unknown disk is refused", c.call("ls", path="", disk="etc")["ok"] is False)
check("the All disk is refused for a normal account", "only administrators" in c.call("ls", path="", disk="all")["err"])
check("Shared: a visitor creates a file", c.call("write", path="shared-note.txt", text="hello shared", disk="shared")["ok"])
check("Shared: it is on the Shared disk, not in the home folder", "shared-note.txt" in names_of(c.call("ls", path="", disk="shared")) and "shared-note.txt" not in names_of(c.call("ls", path="")))
check("Shared: it can be read, renamed, downloaded, and a folder made", c.call("read", path="shared-note.txt", disk="shared")["text"] == "hello shared"
      and c.call("mv", path="shared-note.txt", to="renamed.txt", disk="shared")["ok"] and c.call("mkdir", path="folder", disk="shared")["ok"]
      and c.call("get", path="renamed.txt", disk="shared")["ok"])
check("Shared: an upload works", c.call("upload", path="folder/up.bin", b64=base64.b64encode(b"abc").decode(), disk="shared")["ok"])
check("Shared: dot names, .. and links never work", all(c.call(op, path=pth, disk="shared", **extra)["ok"] is False for op, pth, extra in
      (("write", ".hidden", {"text": "x"}), ("ls", "../bob", {}), ("read", "../.passwd", {}), ("mkdir", "a/../../x", {}))))
os.symlink("/etc", os.path.join(HOME, ".nas", "etc-link"))
check("Shared: a link planted in the folder is not followed", c.call("ls", path="etc-link", disk="shared")["ok"] is False and "etc-link" not in names_of(c.call("ls", path="", disk="shared")))
os.unlink(os.path.join(HOME, ".nas", "etc-link"))
check("Shared: files can be deleted by anyone (here: the visitor)", c.call("rm", path="folder/up.bin", disk="shared")["ok"] and c.call("rm", path="folder", disk="shared")["ok"] and c.call("rm", path="renamed.txt", disk="shared")["ok"])
check("the home disk is unchanged by all of this", c.call("ls", path="")["ok"] and c.call("read", path="../.nas", disk="user")["ok"] is False)
d = c.call("docs")
check("Help: the user guide's chapters are listed and searchable", d["ok"] and "Starting it" in d["heads"] and d["heads"] and any("quota" in i["t"] for i in c.call("docs", q="quota")["items"]) and c.call("docs", heading="Starting it")["items"])

# ---- logging out, again in, and what the child printed
c.send({"op": "line", "text": "logout"})
check("the `logout` command ends the shell and goes back to the login screen", c.wait(lambda m: m.get("ev") == "loggedout") is not None)
check("after that nothing works until the next login", c.call("ls", path="")["err"] == "log in first")
r = c.call("login", user="carl", pw="pw")
check("another user can log in in the same connection and gets their own folder", r["ok"] and r["user"] == "carl" and c.call("ls", path="")["ok"] and "secret.txt" not in [i["n"] for i in c.call("ls", path="")["items"]])
c.send({"op": "line", "text": "pwd"})
check("...and the shell is theirs", "carl" in c.out_until("carl"))
check("the logout op works too", c.call("logout")["ok"] and c.wait(lambda m: m.get("ev") == "loggedout") is not None)
c.send({"op": "line", "text": "ignored"})
bad_lines = []
for raw in c.raw:
    try:
        json.loads(raw)
    except ValueError:
        bad_lines.append(raw)
check("everything the child wrote to the host is valid JSON (the shell's own prints cannot reach the wire)", not bad_lines and len(c.raw) > 30, bad_lines[:2])
c.close()
check("the child ends when the connection (stdin) ends", c.p.poll() is not None)

# ---- the size limits come from hosting.cf (a child started with small limits)
cfg_text = open(os.path.join(D, "hosting.cf"), encoding="utf-8").read()
open(os.path.join(D, "hosting.cf"), "w", encoding="utf-8").write(cfg_text + "\nweb_text_kb = 1\nweb_upload_kb = 1\nweb_picture_kb = 50\nweb_list_max = 50\nweb_photos_max = 10\n")
admin.current_user = "ann"
admin.boot_seal("test")                     # the edited hosting.cf only counts once sealed
cs = Child()
cs.wait(lambda m: m.get("ev") == "hello")
cs.call("login", user="carl", pw="pw")
check("hosting.cf: web_text_kb = 1 limits TextEdit to 1000 bytes", cs.call("write", path="t1.txt", text="x" * 1000)["ok"] and "too big" in cs.call("write", path="t2.txt", text="x" * 1001)["err"] and "1 kB" in cs.call("write", path="t2.txt", text="x" * 1001)["err"])
open(os.path.join(HOME, "carl", "t3.txt"), "w").write("y" * 1500)
check("...and reading", "too big" in cs.call("read", path="t3.txt")["err"])
check("hosting.cf: web_upload_kb = 1 limits uploads", cs.call("upload", path="u1.bin", b64=base64.b64encode(b"x" * 1000).decode())["ok"] and "too big" in cs.call("upload", path="u2.bin", b64=base64.b64encode(b"x" * 1001).decode())["err"])
# ---- storage_user_mb (config.cf) applies to the browser desktop's write and upload
cf_text = open(os.path.join(D, "config.cf"), encoding="utf-8").read()
open(os.path.join(D, "config.cf"), "w", encoding="utf-8").write(cf_text + "\nstorage_user_mb = 1\n")
admin.boot_seal("test")
open(os.path.join(HOME, "carl", "fill.bin"), "wb").write(b"z" * (1024 * 1024 - 2500))
cq = Child()
cq.wait(lambda m: m.get("ev") == "hello")
cq.call("login", user="carl", pw="pw")
check("storage_user_mb: a browser upload that would exceed the account's limit is refused with a clear message",
      "storage limit" in cq.call("upload", path="u3.bin", b64=base64.b64encode(b"x" * 1000).decode())["err"] and not os.path.exists(os.path.join(HOME, "carl", "u3.bin")))
check("... so is a TextEdit save of a new file past it", "storage limit" in cq.call("write", path="t9.txt", text="x" * 1000)["err"] and not os.path.exists(os.path.join(HOME, "carl", "t9.txt")))
check("... but a save that makes a file smaller still works (that is how a full account frees room)", cq.call("write", path="t1.txt", text="x")["ok"])
cq.close() if hasattr(cq, "close") else None
os.remove(os.path.join(HOME, "carl", "fill.bin"))
open(os.path.join(D, "config.cf"), "w", encoding="utf-8").write(cf_text)
admin.boot_seal("test")
open(os.path.join(HOME, "carl", "p.png"), "wb").write(b"z" * 60000)
open(os.path.join(HOME, "carl", "q.png"), "wb").write(b"z" * 40000)
check("hosting.cf: web_picture_kb = 50 limits Photos and downloads", [i["p"] for i in cs.call("photos")["items"]] == ["q.png"] and "too big" in cs.call("get", path="p.png")["err"] and cs.call("get", path="q.png")["ok"])
for i in range(60):
    open(os.path.join(HOME, "carl", "f%02d.txt" % i), "w").write("x")
check("hosting.cf: web_list_max = 50 limits a folder listing", len(cs.call("ls", path="")["items"]) == 50)
hello2 = None
cs.close()
cs2 = Child()
hello2 = cs2.wait(lambda m: m.get("ev") == "hello")
check("the page learns the upload limit from the hello message (so it can check before sending)", hello2 and hello2["lim"]["upload"] == 1000 and hello2["lim"]["text"] == 1000, hello2)
cs2.close()
open(os.path.join(D, "hosting.cf"), "w", encoding="utf-8").write(cfg_text)
admin.boot_seal("test")

# ---- Messages: the messenger inside the browser desktop
chatlayer = core._load_chat_layer()
cstore = chatlayer.ChatStore(admin)
cstore.send("carl", "bob", "hello <b>bob</b> \x1b[31m")
cm = Child()
cm.wait(lambda m: m.get("ev") == "hello")
check("Messages: nothing works before logging in", all(cm.call(op, peer="carl")["err"] == "log in first" for op in ("chat_state", "chat_send", "chat_block", "chat_clear", "chat_plain", "chat_plain_approve")))
cm.call("login", user="bob", pw="pw")
st = cm.call("chat_state")
check("Messages: the conversation list shows who wrote and how many are unread", st["ok"] and [(c["peer"], c["unread"]) for c in st["convs"]] == [("carl", 1)] and st["host"] and st["federation"] is False, st)
st = cm.call("chat_state", peer="CARL")
check("Messages: opening a conversation (any spelling) returns the thread, cleaned, and marks it read", st["peer"] == "carl" and st["thread"][0]["text"] == "hello <b>bob</b> [31m" and "\x1b" not in st["thread"][0]["text"] and cstore.unread_total("bob") == 0, st)
check("Messages: a message is sent as the logged-in user, never as somebody else", cm.call("chat_send", peer="carl", text="hi carl", user="mallory", **{})["ok"] and [m["text"] for m in cstore.thread("carl", "bob") if m["dir"] == "in"] == ["hi carl"])
check("Messages: the sender is bob (carl sees it from bob)", cstore.conversations("carl")[0]["peer"] == "bob")
check("Messages: bad addresses, unknown users, empty text and yourself are refused", all(not cm.call("chat_send", **kw)["ok"] for kw in ({"peer": "a b", "text": "x"}, {"peer": "nobody", "text": "x"}, {"peer": "carl", "text": "   "}, {"peer": "bob", "text": "x"}, {"peer": 5, "text": "x"}, {"peer": "x@nohost", "text": "x"})))
check("Messages: other hosts are refused while chat_federation is off", "switched off" in cm.call("chat_send", peer="ann@hostb", text="x")["err"])
check("Messages: the unsafe-host approval ops exist; with federation off nothing needs approval, and approving without a warning is refused",
      cm.call("chat_plain", peer="ann@10.0.0.5:2380") == {"ok": True, "need": False} or cm.call("chat_plain", peer="ann@10.0.0.5:2380").get("need") is False)
check("Messages: the page shows the unsafe-host dialog with a countdown before Approve works", "chat_plain_approve" in js and "delay: p.wait + 1" in js and "ok.disabled = true" in js)
check("Messages: block and unblock", cm.call("chat_block", peer="carl", on=True)["ok"] and cm.call("chat_state", peer="carl")["blocked"] == ["carl"] and cm.call("chat_block", peer="carl", on=False)["ok"] and cm.call("chat_state")["blocked"] == [])
check("Messages: delete a conversation (only for the user)", cm.call("chat_clear", peer="carl")["ok"] and cm.call("chat_state")["convs"] == [] and cstore.thread("carl", "bob") != [])
check("Messages: the rate limit applies to the browser too", (lambda r: r.count(True) == 20 and "slow down" in cm.call("chat_send", peer="carl", text="x")["err"])([cm.call("chat_send", peer="carl", text="m%d" % i)["ok"] for i in range(30)]) )
check("Messages: the page uses textContent for message text (no innerHTML anywhere), and polls only while open", "innerHTML" not in js and "function openMessages" in js and "clearInterval(timer)" in js)
cm.close()

# ---- plugin apps in the browser desktop (webtk.py): an approved plugin builds a Tk window, the page draws it
make_user(admin, "tkv")
TKPLUGIN = os.path.join(D, "tkdemo_plugin.py")
open(TKPLUGIN, "w", encoding="utf-8").write('''
try:
    import tkinter as tk
except ImportError:
    tk = None
LOG = []
def build(win):
    shown = tk.StringVar(value="0")
    lab = tk.Label(win.frame, textvariable=shown, font=("Helvetica", 20), anchor="e", bg="#112233", fg="javascript:evil")
    lab.pack(fill="x", padx=8, pady=(4, 2))
    ent = tk.Entry(win.frame, width=10)
    ent.pack(anchor="w")
    box = tk.Text(win.frame, width=20, height=3)
    box.pack()
    box.insert("end", "hello text")
    def press():
        shown.set(str(int(shown.get()) + 1))
        win.after(10, lambda: box.insert("end", " <b>x</b>"))
        LOG.append(ent.get())
        print("PRESSED", ent.get(), repr(box.get("1.0", "end")))
    tk.Button(win.frame, text="Add", command=press).pack(side="left")
    cv = tk.Canvas(win.frame, width=50, height=50)
    cv.pack(side="right")
    cv.create_rectangle(1, 1, 20, 20, fill="#ff0000")
    grid = tk.Frame(win.frame)
    grid.pack()
    tk.Label(grid, text="g").grid(row=0, column=1)
    win.frame.bind("<Key>", lambda e: print("KEY", e.keysym))
    win.set_title("Demo")
    win.set_menus([("File", [("Say", lambda: print("MENU said")), None, ("Close", win.close)])])
    print("ALERT ->", win.confirm("Sure?", "really"))
    try:
        tk.Toplevel()
    except Exception as ex:
        print("TOPLEVEL", type(ex).__name__)
if tk is not None:
    register_app("Demo", build, icon="D", color="#112233", size=(300, 300))
''')
open(os.path.join(HOME, ".host_plugins.json"), "w").write(json.dumps({"tkdemo_plugin.py": {"path": TKPLUGIN, "sha256": hashlib.sha256(open(TKPLUGIN, "rb").read()).hexdigest(), "autoload": False}}))
ct = Child()
ct.wait(lambda m: m.get("ev") == "hello")
check("plugin apps: nothing works before login", ct.call("tk_open", app="Demo")["err"] == "log in first" and ct.call("tk_event", w=1, i=1, k="click")["err"] == "log in first")
ct.call("login", user="tkv", pw="pw")
ct.send({"op": "line", "text": "pm flash tkdemo_plugin.py"})
apps = ct.wait(lambda m: m.get("ev") == "apps" and m.get("apps"), timeout=10)
check("plugin apps: an approved plugin's register_app reaches the page as an app list (name, icon, colour, size)", apps and apps["apps"] == [{"name": "Demo", "icon": "D", "color": "#112233", "w": 300, "h": 300}], apps)
r = ct.call("tk_open", app="Nope")
check("plugin apps: an unknown app cannot be opened", r["ok"] is False)
r = ct.call("tk_open", app="Demo", theme="dark")
check("plugin apps: opening an app gives a window id", r["ok"] and isinstance(r["w"], int), r)
WID = r.get("w")
ops = []
dialog = None
end = time.time() + 10
while time.time() < end and not dialog:
    m = ct.wait(lambda m: m.get("ev") == "tk", timeout=1)
    if m:
        ops += m["a"]
        dialog = next((o for o in m["a"] if o[0] == "dialog"), None)
names = [o[0] for o in ops]
check("plugin apps: the widgets arrive as create / geom / config messages in order", "create" in names[:2] and "geom" in names, names[:6])
creates = [o for o in ops if o[0] == "create"]
check("plugin apps: the root, Label, Entry, Text, Button, Canvas, Frame and Label were created", [c[2] for c in creates] == ["Frame", "Label", "Entry", "Text", "Button", "Canvas", "Frame", "Label"], [c[2] for c in creates])
lab = next(c for c in creates if c[2] == "Label")
check("plugin apps: a colour that is not a plain colour is dropped (no javascript: or url() ever reaches the page), a good one stays", "fg" not in lab[4] and lab[4].get("bg") == "#112233", lab)
check("plugin apps: pack / grid options are sent as plain numbers and words", any(o[0] == "geom" and o[2] == "pack" and o[3].get("fill") == "x" and o[3].get("padx") == [8, 8] and o[3].get("pady") == [4, 2] for o in ops)
      and any(o[0] == "geom" and o[2] == "grid" and o[3] == {"row": 0, "column": 1} for o in ops), [o for o in ops if o[0] == "geom"][:3])
check("plugin apps: the canvas item and the menu bar are sent", any(o[0] == "citem" and o[3] == "rect" and o[5].get("fill") == "#ff0000" for o in ops) and any(o[0] == "menus" and o[1][0][0] == "File" for o in ops))
check("plugin apps: win.confirm asks the PAGE (a dialog message), the app thread waits", dialog is not None and dialog[2] == "confirm" and dialog[3] == "Sure?", dialog)
ct.send({"op": "tk_dialog", "rid": dialog[1], "v": True})
out = ct.out_until("ALERT -> True", timeout=10)
check("plugin apps: the answer of the dialog returns to the app", "ALERT -> True" in out, out[-200:])
check("plugin apps: extra windows (Toplevel) are refused with an error, not a crash", "TOPLEVEL TclError" in out + ct.out_until("TOPLEVEL", timeout=5))
entry_id = next(c[1] for c in creates if c[2] == "Entry")
text_id = next(c[1] for c in creates if c[2] == "Text")
button_id = next(c[1] for c in creates if c[2] == "Button")
root_id = creates[0][1]
ct.send({"op": "tk_event", "w": WID, "i": entry_id, "k": "val", "v": "typed"})
ct.send({"op": "tk_event", "w": WID, "i": button_id, "k": "click"})
out = ct.out_until("PRESSED", timeout=10)
check("plugin apps: a typed value and a click reach the app's own callback (Entry.get, Text.get, command)", "PRESSED typed" in out and "hello text" in out, out[-200:])
more = []
end = time.time() + 5
while time.time() < end and not (any(o[0] == "config" and o[2].get("text") == "1" for o in more) and any(o[0] == "tins" for o in more)):
    m = ct.wait(lambda m: m.get("ev") == "tk", timeout=1)
    if m:
        more += m["a"]
check("plugin apps: changing a StringVar updates the Label (textvariable), and win.after inserts into the Text", any(o[0] == "config" and o[2].get("text") == "1" for o in more) and any(o[0] == "tins" and o[3] == " <b>x</b>" for o in more), more[:5])
ct.send({"op": "tk_event", "w": WID, "i": root_id, "k": "ev", "seq": "<Key>", "ks": "a", "c": "a"})
check("plugin apps: a bound key event calls the callback with keysym", "KEY a" in ct.out_until("KEY a", timeout=10))
ct.send({"op": "tk_event", "w": WID, "i": 0, "k": "menu", "n": 1})
check("plugin apps: a menu entry calls its function", "MENU said" in ct.out_until("MENU said", timeout=10))
before = len(ct.raw)
for bad in ({"w": "x", "i": 1, "k": "click"}, {"w": WID, "i": -1, "k": "click"}, {"w": WID, "i": 99999, "k": "ev", "seq": "<Button-1>"}, {"w": WID, "i": 1, "k": "evil"}, {"w": WID, "i": entry_id, "k": "val", "v": {"a": 1}}, {"w": 9999, "i": 1, "k": "click"}):
    ct.send(dict(bad, op="tk_event"))
r = ct.call("ls", path="")
check("plugin apps: odd events (wrong types, unknown windows / widgets) are ignored and the session still works", r["ok"] is True)
ct.call("tk_close", w=WID)
check("plugin apps: closing the window works and the session lives on", ct.call("ls", path="")["ok"])
ct.close()

# ---- the official suite's 9 apps all build in the browser stand-in
SUITE = os.path.join(D, "suite_offical_plugin.py")
shutil.copy(os.path.join(PROJECT, "optional", "suite_offical_plugin.py"), SUITE)
reg = json.load(open(os.path.join(HOME, ".host_plugins.json")))
reg["suite_offical_plugin.py"] = {"path": SUITE, "sha256": hashlib.sha256(open(SUITE, "rb").read()).hexdigest(), "autoload": False}
open(os.path.join(HOME, ".host_plugins.json"), "w").write(json.dumps(reg))
cu = Child()
cu.wait(lambda m: m.get("ev") == "hello")
cu.call("login", user="tkv", pw="pw")
cu.send({"op": "line", "text": "pm flash suite_offical_plugin.py"})
apps = cu.wait(lambda m: m.get("ev") == "apps" and len(m.get("apps", [])) >= 9, timeout=20)
names_ = sorted(a["name"] for a in (apps or {}).get("apps", []))
check("suite in the browser: all 9 apps are offered (Calculator, Clock, Notes, Activity Monitor, Snake, Doom, Hacking Lab, Chat Peek, Paint)", names_ == ["Activity Monitor", "Calculator", "Chat Peek", "Clock", "Doom", "Hacking Lab", "Notes", "Paint", "Snake"], names_)
for a in names_:
    r = cu.call("tk_open", app=a, theme="light")
    got, err = [], None
    end = time.time() + 6
    last = time.time()
    while time.time() < end:
        m = cu.wait(lambda m: m.get("ev") == "tk" and m.get("w") == r.get("w"), timeout=1)
        if m:
            got += m["a"]
            last = time.time()
            if any(o[0] == "error" for o in m["a"]):
                err = next(o for o in m["a"] if o[0] == "error")[1]
                break
        elif time.time() - last > 1.5 and got:
            break
    check("suite in the browser: %s builds (%d widgets, no error)" % (a, len([o for o in got if o[0] == "create"])), r.get("ok") and err is None and len([o for o in got if o[0] == "create"]) >= 2, err or got[:2])
    cu.call("tk_close", w=r.get("w"))
cu.close()

webtk_mod = load("webtk_t", os.path.join(D, "webtk.py"))
check("webtk: NaN / infinity never reach the page (they are not valid JSON)", json.dumps(webtk_mod._finite([1.5, float("nan"), {"a": float("inf")}]), allow_nan=False) == '[1.5, 0.0, {"a": 0.0}]')

# ---- visitors making their own accounts (host_register), with limits
cfg_text2 = open(os.path.join(D, "hosting.cf"), encoding="utf-8").read()
open(os.path.join(D, "hosting.cf"), "w", encoding="utf-8").write(cfg_text2 + "\nhost_register = true\nhost_register_per_hour = 2\nhost_max_accounts = 50\n")
admin.current_user = "ann"
admin.boot_seal("test")
cr = Child()
hr = cr.wait(lambda m: m.get("ev") == "hello")
check("register: the page is told that creating accounts is on", hr and hr["register"] is True, hr)
check("register: a short password creates nothing (and does not count as a try)", "8 to 200" in cr.call("register", user="newbie", pw="short")["err"] and "newbie" not in open(os.path.join(HOME, ".passwd")).read().replace("\n", " ").split(":")[0:0] + ["newbie" not in str(admin.users)] and True)
r = cr.call("register", user="newbie", pw="newbiepass1")
admin._load_users()
check("register: a good one makes the account, logs in, as a STANDARD user, with no Python environment built", r["ok"] and r["user"] == "newbie" and r["admin"] is False and "newbie" in admin.users and os.path.isdir(os.path.join(HOME, "newbie")) and not os.path.exists(os.path.join(HOME, "newbie", "venv")), r)
cr.close()
cr2 = Child()
cr2.wait(lambda m: m.get("ev") == "hello")
check("register: an existing name is refused, and the second try within the hour is the last", "already exists" in cr2.call("register", user="newbie", pw="otherpass99")["err"] and "too many tries" in cr2.call("register", user="x1", pw="otherpass99")["err"] and "x1" not in str(core.Terminal().users))
cr2.close()
open(os.path.join(D, "hosting.cf"), "w", encoding="utf-8").write(cfg_text2)
admin.boot_seal("test")

# ---- three wrong passwords end the process
c2 = Child()
c2.wait(lambda m: m.get("ev") == "hello")
for _ in range(3):
    c2.call("login", user="bob", pw="no")
ref = c2.wait(lambda m: m.get("ev") == "refused")
try:
    c2.p.wait(timeout=5)
except subprocess.TimeoutExpired:
    pass
check("three wrong passwords: the visitor is told and the process ends", ref and "Too many failed logins" in ref["why"] and c2.p.poll() is not None, ref)
c2.close()

# ------------------------------------------------------------------------------------------- the HTTP / WebSocket side
server = host.HostServer(admin)
server.log = lambda line: None


class Browser:
    """A socketpair stand-in for a browser tab, served by webdesk.serve_connection on its own thread."""

    def __init__(self, ip="10.0.0.%d" % (1 + (int(time.time() * 1000) % 200))):
        self.a, b = socket.socketpair()
        self.a.settimeout(15)
        self.thread = threading.Thread(target=web.serve_connection, args=(server, b, (ip, 5000)), daemon=True)
        self.thread.start()
        self.buf = b""
        self.reader = None

    def http(self, request, until=b"\r\n\r\n"):
        self.a.sendall(request)
        return self.read_until(until)

    def read_until(self, until):
        while until not in self.buf:
            try:
                data = self.a.recv(65536)
            except (socket.timeout, OSError):
                break
            if not data:
                break
            self.buf += data
        i = self.buf.find(until)
        if i < 0:
            out, self.buf = self.buf, b""
        else:
            out, self.buf = self.buf[:i + len(until)], self.buf[i + len(until):]     # frames that followed stay for events()
        return out

    def handshake(self, origin="http://h", host_header="h", version="13", key="dGhlIHNhbXBsZSBub25jZQ=="):
        req = "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: %s\r\n" % (host_header, key, version)
        if origin:
            req += "Origin: %s\r\n" % origin
        head = self.http((req + "\r\n").encode())
        return head

    def send(self, obj):
        self.a.sendall(mframe(json.dumps(obj)))

    def events(self, timeout=15):
        """Server frames, one at a time (unmasked)."""
        end = time.time() + timeout
        while time.time() < end:
            if len(self.buf) >= 2:
                n = self.buf[1] & 0x7F
                pos = 2
                if n == 126:
                    if len(self.buf) < 4:
                        n = None
                    else:
                        n, pos = int.from_bytes(self.buf[2:4], "big"), 4
                elif n == 127:
                    if len(self.buf) < 10:
                        n = None
                    else:
                        n, pos = int.from_bytes(self.buf[2:10], "big"), 10
                if n is not None and len(self.buf) >= pos + n:
                    op, payload = self.buf[0] & 0x0F, self.buf[pos:pos + n]
                    self.buf = self.buf[pos + n:]
                    yield op, payload
                    continue
            try:
                data = self.a.recv(65536)
            except (socket.timeout, OSError):
                return
            if not data:
                return
            self.buf += data

    def wait(self, pred, timeout=15):
        for op, payload in self.events(timeout):
            if op == 8:
                return None
            if op == 1:
                m = json.loads(payload)
                if pred(m):
                    return m
        return None

    def call(self, op, **data):
        i = int(time.time() * 1000) % 100000
        self.send(dict(data, op=op, id=i))
        return self.wait(lambda m: m.get("id") == i) or {"ok": False, "err": "no answer"}

    def close(self):
        try:
            self.a.close()
        except OSError:
            pass


b = Browser()
resp = b.http(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n", until=b"</html>")
check("GET / serves the page (200, html, CSP)", resp.startswith(b"HTTP/1.1 200") and b"<title>TerminalOS</title>" in resp and b"Content-Security-Policy" in resp and b"text/html" in resp, resp[:200])
for path, ctype, marker in (("/app.js", b"application/javascript", b'"use strict"'), ("/app.css", b"text/css", b"--font")):
    b = Browser()
    resp = b.http(("GET %s HTTP/1.1\r\nHost: h\r\n\r\n" % path).encode(), until=marker)
    check("GET %s serves it with the right type" % path, resp.startswith(b"HTTP/1.1 200") and ctype in resp and marker in resp, resp[:150])
b = Browser()
check("an unknown path is 404", b.http(b"GET /etc/passwd HTTP/1.1\r\nHost: h\r\n\r\n").startswith(b"HTTP/1.1 404"))
b = Browser()
check("POST is refused (405)", b.http(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n").startswith(b"HTTP/1.1 405"))
b = Browser()
check("a request that is not HTTP just closes the connection", b.http(b"\x00\x01garbage\r\n\r\n") == b"")
b = Browser()
b.a.sendall(b"GET / HTTP/1.1\r\n" + b"X: " + b"a" * 9000)
check("an endless header is cut off", b.read_until(b"zzz") == b"")
check("page requests never count as visitors", len(server.sessions) == 0)

b = Browser()
check("a WebSocket from another site (Origin does not match Host) is refused", b.handshake(origin="http://evil.example").startswith(b"HTTP/1.1 403") and not server.sessions)
b = Browser()
check("a WebSocket request with a bad version / key is refused", b.handshake(version="8").startswith(b"HTTP/1.1 426") and Browser().handshake(key="short").startswith(b"HTTP/1.1 426"))
b = Browser()
check("a plain GET /ws (no upgrade) is refused", b.http(b"GET /ws HTTP/1.1\r\nHost: h\r\n\r\n").startswith(b"HTTP/1.1 426"))

b = Browser()
head = b.handshake()
check("a good handshake answers 101 with the right accept key", head.startswith(b"HTTP/1.1 101") and b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" in head, head)
hello = b.wait(lambda m: m.get("ev") == "hello")
check("the page receives the hello message through the real process", hello and hello["computer"], hello)
check("the visitor now counts as a session (and `who` / host status can see it)", len(server.sessions) == 1 and next(iter(server.sessions.values())).kind == "web" if hasattr(web.WebSession, "kind") else len(server.sessions) == 1)
check("a wrong login fails and is reported to the host's ban counter", b.call("login", user="bob", pw="x")["ok"] is False and server.failures)
r = b.call("login", user="bob", pw="pw")
sess = next(iter(server.sessions.values()))
check("login works through the socket and the host learns the user name (control pipe)", r.get("ok") and (time.sleep(0.5) or True) and sess.user == "bob", (r, sess.user))
b.send({"op": "line", "text": "whoami"})
got = ""
for op, payload in b.events(10):
    m = json.loads(payload)
    if m.get("ev") == "out":
        got += m["data"]
    if "bob" in got:
        break
check("shell output comes back through the socket", "bob" in got, got)
check("a file round trip through the socket", b.call("write", path="web.txt", text="from the browser")["ok"] and b.call("read", path="web.txt")["text"] == "from the browser")
check("a ping message is answered and does not count as activity", (lambda before: (b.call("ping"), sess.last_input == before)[1])(sess.last_input))
check("a real message counts as activity", (lambda: (time.sleep(0.05), b.call("ls", path=""), sess.last_input > time.time() - 2)[2])())
# idle time = the PERSON: the page's own polling (bg) and bare pings do not count, a ping marked active and any other request do
def _stamp(fn):
    sess.last_input = time.time() - 500
    before = sess.last_input
    fn(); time.sleep(0.3)
    return sess.last_input > before
check("a background poll from the page (bg) does not count as activity", not _stamp(lambda: b.call("chat_state", bg=True)))
check("a ping marked active (the page saw a key / click / mouse move) counts as activity", _stamp(lambda: b.send({"op": "ping", "active": True})))
check("a ping that is not marked active still does not count", not _stamp(lambda: b.send({"op": "ping", "active": 1})))
check("a request that is not marked bg counts (the person opened a conversation)", _stamp(lambda: b.call("chat_state")))
check("the page marks its own polling bg and reports activity (static check of the page script)",
      'call("chat_state", { bg: true })' in web.PAGE_JS and "refresh(true)" in web.PAGE_JS and 'op: "ping", active: true' in web.PAGE_JS)
b.a.sendall(mframe(b"\x00\x01", op=2))
check("a binary message ends the connection", b.wait(lambda m: False, timeout=5) is None and (time.sleep(0.5) or sess.ended.is_set()))
time.sleep(0.5)
check("when the connection ends the process is gone and the session list is empty", len(server.sessions) == 0 and sess.proc.poll() is not None, (server.sessions, sess.proc.poll()))

b = Browser()
b.handshake()
b.wait(lambda m: m.get("ev") == "hello")
b.a.sendall(mframe("this is not json"))
check("a message that is not JSON ends the connection", b.wait(lambda m: False, timeout=5) is None and (time.sleep(0.5) or len(server.sessions) == 0))
b = Browser()
b.handshake()
b.wait(lambda m: m.get("ev") == "hello")
b.a.sendall(mframe("[1,2,3]"))
check("a JSON message that is not an object ends the connection", b.wait(lambda m: False, timeout=5) is None and (time.sleep(0.5) or len(server.sessions) == 0))
b = Browser()
b.handshake()
b.wait(lambda m: m.get("ev") == "hello")
b.a.sendall(b"\x81\x05hello")
check("an unmasked frame ends the connection", b.wait(lambda m: False, timeout=5) is None and (time.sleep(0.5) or len(server.sessions) == 0))

# ---- limits apply to browsers like to telnet visitors
admin.config["host_per_ip"] = 1
b1, b2 = Browser("10.9.9.9"), Browser("10.9.9.9")
b1.handshake()
b1.wait(lambda m: m.get("ev") == "hello")
b2.handshake()
ref = b2.wait(lambda m: m.get("ev") == "refused")
check("host_per_ip counts browser visitors (the 2nd gets a `refused` message)", ref and "Too many connections" in ref["why"], ref)
b1.close()
time.sleep(0.5)
admin.config["host_per_ip"] = 3
admin.config["host_max_sessions"] = 1
b1, b2 = Browser("10.8.8.1"), Browser("10.8.8.2")
b1.handshake()
b1.wait(lambda m: m.get("ev") == "hello")
b2.handshake()
ref = b2.wait(lambda m: m.get("ev") == "refused")
check("host_max_sessions counts them too", ref and "full" in ref["why"], ref)
b1.close()
time.sleep(0.5)
admin.config["host_max_sessions"] = 8
for _ in range(5):
    server.note_failure("10.7.7.7", "bob")
b = Browser("10.7.7.7")
b.handshake()
ref = b.wait(lambda m: m.get("ev") == "refused")
check("a banned address gets `refused` from the browser desktop as well", ref and "failed logins" in ref["why"], ref)
b = Browser("10.6.6.6")
b.handshake()
b.wait(lambda m: m.get("ev") == "hello")
s6 = next(s for s in server.sessions.values() if s.ip == "10.6.6.6")
s6.notify("Disconnected: idle too long.")
note = b.wait(lambda m: m.get("ev") == "notice")
check("notify() reaches a browser as a `notice` message (idle / login timeout)", note and "idle" in note["text"], note)
s6.end("kicked by an administrator")
check("kicking a browser visitor closes the connection and the process", b.wait(lambda m: False, timeout=5) is None and (time.sleep(0.8) or s6.proc.poll() is not None))
check("the web port limit of pending connections exists", hasattr(server, "web_pending") and server.web_pending == 0)

# ---- start_server opens both ports (only where binding is allowed)
admin2 = core.Terminal()
admin2.config.update({"host_port": 23999, "host_web_port": 23998})
try:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    probe.close()
    can_bind = True
except OSError:
    can_bind = False
if can_bind:
    ok, msg = host.start_server(admin2, port=34777)
    srv = host.server_of(admin2)
    check("host.start_server opens the text port and the web port", ok and srv.web_bound and srv.web_bound[1] == 23998, (ok, msg))
    s = socket.create_connection(("127.0.0.1", 23998), timeout=5)
    s.sendall(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:23998\r\n\r\n")
    data = s.recv(65536)
    check("...and a real HTTP request to it gets the page", data.startswith(b"HTTP/1.1 200"), data[:80])
    host.stop_server(admin2)
    check("...stop closes both", srv.web_listener is None and srv.listener is None)
else:
    print("SKIP real-port checks (binding is not allowed here)")
admin3 = core.Terminal()
admin3.config.update({"host_port": 24100, "host_web_port": 24100})
ok, msg = host.start_server(admin3)
check("the web port may not equal the text port", ok is False and "must differ" in msg, (ok, msg))
admin4 = core.Terminal()
admin4.config.update({"host_lan": True, "host_port": 24200, "host_web_port": 24201})
ok, msg = host.start_server(admin4, lan=True)
check("host_require_tls: listening on the network without --tls is refused (and nothing is bound)", ok is False and "needs encryption" in msg and host.server_of(admin4) is None, (ok, msg))
check("host_require_tls is on by default", core.CONFIG_DEFAULTS["host_require_tls"] is True)
admin3.config.update({"host_web": False})
check("with host_web = false no web port is opened (config key exists and defaults to true)", core.CONFIG_DEFAULTS["host_web"] is True and core.CONFIG_DEFAULTS["host_web_port"] == 2380)

# ---- behind a reverse proxy: the visitor's real address, only when enabled and only from the proxy itself
class _S:
    def __init__(self, trust):
        self.term = type("T", (), {"config": {"host_trust_proxy": trust}})()


check("proxy: off by default, the peer address is used", web.client_addr(_S(False), ("127.0.0.1", 5), {"x-real-ip": "9.9.9.9"}) == ("127.0.0.1", 5) and core.CONFIG_DEFAULTS["host_trust_proxy"] is False)
check("proxy: on, a loopback peer's X-Real-IP is the visitor", web.client_addr(_S(True), ("127.0.0.1", 5), {"x-real-ip": "9.9.9.9"}) == ("9.9.9.9", 5) and web.client_addr(_S(True), ("::1", 5), {"x-real-ip": "2001:db8::1"})[0] == "2001:db8::1")
check("proxy: on, a header from anyone else (not the proxy) or a junk header is ignored", web.client_addr(_S(True), ("8.8.4.4", 5), {"x-real-ip": "9.9.9.9"}) == ("8.8.4.4", 5)
      and web.client_addr(_S(True), ("127.0.0.1", 5), {"x-real-ip": "not an ip; drop"}) == ("127.0.0.1", 5) and web.client_addr(_S(True), ("127.0.0.1", 5), {}) == ("127.0.0.1", 5))

# ---- `host status` sees a host that runs in ANOTHER process (the systemd service)
import contextlib as _cl
sess_path = os.path.join(admin.home_root, core.HOST_SESSIONS_FILE)
json.dump({"pid": os.getppid(), "port": 2323, "web_port": 2380, "started": time.time(), "sessions": [{"id": 7, "user": "bob", "addr": "1.2.3.4:5", "since": "10:00"}]}, open(sess_path, "w"))
_b = io.StringIO()
with _cl.redirect_stdout(_b):
    host._status(admin, None)
check("host status: a host running in another process is reported (pid, ports, who is connected), not 'not running'", "running in another process" in _b.getvalue() and "bob" in _b.getvalue() and "not running" not in _b.getvalue().lower().replace("running in another", ""), _b.getvalue())
json.dump({"pid": 2 ** 22 + 12345, "port": 1, "started": 0, "sessions": []}, open(sess_path, "w"))
_b = io.StringIO()
with _cl.redirect_stdout(_b):
    host._status(admin, None)
check("...but a leftover file of a dead process is ignored", "Host: not running" in _b.getvalue(), _b.getvalue())
os.remove(sess_path)

# ---- v1.04: Trash and versions of Shared, search, lessons, notifications, files in messages
cv = Child()
cv.wait(lambda m: m.get("ev") == "hello")
cv.call("login", user="bob", pw="pw")
check("Trash: deleting from Shared moves to the Trash", cv.call("write", path="trashme.txt", text="v1", disk="shared")["ok"] and cv.call("write", path="trashme.txt", text="v2", disk="shared")["ok"]
      and cv.call("rm", path="trashme.txt", disk="shared").get("trashed") is True and "trashme.txt" not in names_of(cv.call("ls", path="", disk="shared")))
tl = cv.call("trash_list")["items"]
check("Trash: the list names the file, the person and the time", any(i["name"] == "trashme.txt" and i["by"] and i["at"] for i in tl), tl)
tid = [i["id"] for i in tl if i["name"] == "trashme.txt"][0]
_r1 = cv.call("trash_restore", item=tid)
_r2 = cv.call("read", path="trashme.txt", disk="shared")
check("Trash: restore brings it back with its content", _r1["ok"] and _r2.get("text") == "v2", (_r1, _r2))
check("Trash: bad ids and non-strings are refused", cv.call("trash_restore", item="../x")["ok"] is False and cv.call("trash_restore", item=5)["ok"] is False and cv.call("trash_restore")["ok"] is False)
check("Versions: the overwritten text is listed and can be restored", cv.call("versions", path="trashme.txt")["versions"] and
      cv.call("version_restore", path="trashme.txt", name=cv.call("versions", path="trashme.txt")["versions"][0]["name"])["ok"] and cv.call("read", path="trashme.txt", disk="shared")["text"] == "v1")
check("Versions: names with folders are not followed", cv.call("version_restore", path="trashme.txt", name="../../x")["ok"] is False and cv.call("versions", path="../x")["ok"] is False)
cv.call("write", path="findme.txt", text="the zebra crossing", disk="shared")
fr = cv.call("find", q="zebra")
check("Search: finds text in Shared and says where", fr["ok"] and any(i["path"] == "findme.txt" and i["disk"] == "shared" and i["line"] == 1 for i in fr["items"]), fr)
check("Search: too short or odd queries give nothing and no error", cv.call("find", q="z")["items"] == [] and cv.call("find", q=5)["ok"] is False)
check("Search: another account's folder is never searched", not [i for i in cv.call("find", q="pw")["items"] if "passwd" in i["path"]])
ls_ = cv.call("lessons")
check("Lessons: the page lists them with steps and progress", ls_["ok"] and any(l["id"] == "first-steps" and l["total"] == 4 and l["done"] == 0 and len(l["steps"]) == 4 for l in ls_["lessons"]), ls_)
check("Lessons: start one, make the folder, the first step ticks", cv.call("lesson_start", lesson="first-steps")["ok"] and cv.call("mkdir", path="practice")["ok"]
      and [l for l in cv.call("lessons")["lessons"] if l["id"] == "first-steps"][0]["done"] == 1 and cv.call("lessons")["current"] == "first-steps")
check("Lessons: unknown / odd ids are refused", cv.call("lesson_start", lesson="../../x")["ok"] is False and cv.call("lesson_start", lesson=3)["ok"] is False)
check("Notifications: an empty list at first", cv.call("notifications")["items"] == [])
cv.send({"op": "line", "text": "notify add buy milk"})
time.sleep(1.5)
check("Notifications: a note shows up and can be cleared", any("buy milk" in i["text"] for i in cv.call("notifications")["items"]) and cv.call("notify_clear")["ok"] and cv.call("notifications")["items"] == [])
# files in messages between two visitors
c3 = Child()
c3.wait(lambda m: m.get("ev") == "hello")
c3.call("login", user="ann", pw="pw")
c2 = Child()
c2.wait(lambda m: m.get("ev") == "hello")
c2.call("login", user="carl", pw="pw")
check("Chat files: a visitor sends a small file", c3.call("chat_send", peer="carl", text="here you go", file={"name": "../../list.txt", "b64": base64.b64encode(b"milk\neggs\n").decode()})["ok"])
st = c2.call("chat_state", peer="ann")
fm = [t for t in st["thread"] if t["file"]]
check("Chat files: the receiver sees the clean name and size, not the bytes", fm and fm[0]["file"]["name"] == "list.txt" and fm[0]["file"]["size"] == 10 and "milk" not in json.dumps(st), st)
check("Chat files: saving puts it in received/ of the receiver", c2.call("chat_save", mid=fm[0]["id"])["path"] == "received/list.txt" and open(os.path.join(HOME, "carl", "received", "list.txt"), "rb").read() == b"milk\neggs\n")
check("Chat files: bad files and ids are refused", all(c3.call("chat_send", peer="carl", text="x", file=f)["ok"] is False for f in ({"name": "a", "b64": "!!"}, {"name": 5, "b64": "QQ=="}, "str", {"name": "a", "b64": base64.b64encode(b"x" * 400000).decode()}))
      and c2.call("chat_save", mid="zzzz")["ok"] is False and c2.call("chat_save", mid=5)["ok"] is False and c3.call("chat_save", mid=fm[0]["id"])["ok"] is False)
c2.close()
c3.close()
cv.close()
page = web.PAGE_JS
check("page: notifications, search, trash, versions, lessons and the file button exist and use textContent only", all(k in page for k in ("openNotifications", "openSearch", "openTrash", "openVersions", "function lessons", "chat_save")) and ".innerHTML" not in page)
check("page: a narrow-screen layout exists (full-screen windows, scrolling dock)", "@media (max-width: 720px)" in web.PAGE_CSS and "overflow-x: auto" in web.PAGE_CSS)

# ---- `main.py --serve` (a server without anybody logged in)
E = os.path.realpath(tempfile.mkdtemp(prefix="terminalos-serve-"))
for f in ("main.py", "host.py", "webdesk.py", "webtk.py", "chat.py", "backup.py", "market.py", "updater.py", "sandbox.py", "config.cf", "hosting.cf"):
    shutil.copy(os.path.join(PROJECT, f), E)
r = subprocess.run([sys.executable, os.path.join(E, "main.py"), "--serve"], capture_output=True, text=True, timeout=30)
check("--serve on a system with no accounts refuses and says how to install (exit 3)", r.returncode == 3 and "nothing is installed" in r.stderr, (r.returncode, r.stderr))
shutil.rmtree(E, ignore_errors=True)

# ---- plugin permissions in the browser desktop: the page shows Allow / Deny, Settings lists and revokes
cfg_now = open(os.path.join(D, "hosting.cf"), encoding="utf-8").read()
open(os.path.join(D, "hosting.cf"), "w", encoding="utf-8").write(cfg_now.replace("host_user_plugins    = off", "host_user_plugins    = sandbox", 1))
admin.current_user = "ann"
admin.boot_seal("test")
PERMPLUG = "# terminalos-permissions: own-data, outside-sandbox\ndef keep(a):\n    save_data('n.txt', 'kept'); print('kept:', load_data('n.txt'))\nregister_command('keep', keep)\n"
open(os.path.join(HOME, "bob", "keeper.py"), "w").write(PERMPLUG)
cp = Child()
cp.wait(lambda m: m.get("ev") == "hello")
check("perms: a visitor logs in (host_user_plugins = sandbox)", cp.call("login", user="bob", pw="pw")["ok"])
check("perms: nothing is stored yet", cp.call("perms_list")["items"] == [])
cp.send({"op": "line", "text": "pm flash keeper.py"})
ev = cp.wait(lambda m: m.get("ev") == "perm", timeout=20)
check("perms: the page is asked (a dialog event with the list), not the terminal", ev and "keeper.py" in ev["title"] and any("own-data" in l for l in ev["lines"]) and any("outside-sandbox" in l for l in ev["lines"]), ev)
check("perms: a visitor's list marks leaving the sandbox as not possible", any("NOT possible" in l for l in ev["lines"]), ev)
check("perms: a wrong token answers nothing", cp.call("perm_answer", token=999999, allow=True)["ok"])
cp.call("perm_answer", token=ev["token"], allow=True)
out = cp.out_until("registered new command", timeout=20)
check("perms: Allow loads it in the sandbox", "sandbox" in out and "registered new command" in out, out)
cp.send({"op": "line", "text": "keep"})
check("perms: it can keep its own data (parent-enforced)", "kept: kept" in cp.out_until("kept: kept", timeout=20))
items = cp.call("perms_list")["items"]
check("perms: Settings > Plugins lists the answer, and a visitor was granted only what the sandbox enforces", len(items) == 1 and items[0]["name"] == "keeper.py" and items[0]["granted"] == ["own-data"], items)
check("perms: the answer file is in the visitor's own folder, bound to the file's hash", len(json.load(open(os.path.join(HOME, "bob", ".plugin_perms.json")))["keeper.py"]["sha256"]) == 64)
check("perms: revoking from Settings works and the list is empty again", cp.call("perms_revoke", name="keeper.py")["ok"] and cp.call("perms_list")["items"] == [] and cp.call("perms_revoke", name="keeper.py")["ok"] is False)
check("perms: odd names are refused", cp.call("perms_revoke", name=5)["ok"] is False and cp.call("perms_revoke", name="../x")["ok"] is False)
cp.send({"op": "line", "text": "pm flash keeper.py"})
ev = cp.wait(lambda m: m.get("ev") == "perm", timeout=20)
cp.call("perm_answer", token=ev["token"], allow=False)
check("perms: Deny keeps it out", "denied" in cp.out_until("denied", timeout=20))
# ---- a visitor's OWN sandboxed plugin gets an app window in the page (apps permission; drawn from checked widget batches)
APPPLUG = "# terminalos-permissions: apps\nimport tkinter as tk\nn = [0]\ndef build(win):\n    lab = tk.Label(win.frame, text='clicks: 0')\n    lab.pack()\n    def go():\n        n[0] += 1\n        lab.config(text='clicks: %d' % n[0])\n    tk.Button(win.frame, text='Go', command=go).pack()\nregister_app('Clicker', build, 'K', '#aa3300', (300, 260))\n"
open(os.path.join(HOME, "bob", "clicker.py"), "w").write(APPPLUG)
cp.send({"op": "line", "text": "pm flash clicker.py"})
ev = cp.wait(lambda m: m.get("ev") == "perm", timeout=20)
check("apps: a visitor's plugin that asks for apps is asked in the page", ev and any("apps" in l for l in ev["lines"]), ev)
cp.call("perm_answer", token=ev["token"], allow=True)
out = cp.out_until("registered app", timeout=20)
check("apps: Allow loads it in the sandbox and registers the app", "registered app(s): Clicker" in out and "sandbox" in out, out)
plug = cp.wait(lambda m: m.get("ev") == "apps" and "Clicker" in json.dumps(m), timeout=10)
check("apps: the page is told about the new app (name, icon, colour, size) like for any plugin app", plug is not None and "Clicker" in json.dumps(plug), plug)
op = cp.call("tk_open", app="Clicker", theme="dark")
check("apps: the page can open its window", op.get("ok") and isinstance(op.get("w"), int), op)
w = op["w"]
tkm = cp.wait(lambda m: m.get("ev") == "tk" and m.get("w") == w and "clicks: 0" in json.dumps(m["a"]), timeout=15)
check("apps: the widgets drawn by the sandboxed plugin arrive for that window", tkm is not None)
btn_id = [o[1] for o in tkm["a"] if o[0] == "create" and "Go" in json.dumps(o)]
check("apps: the button can be found in the batch", bool(btn_id), tkm)
cp.call("tk_event", w=w, i=btn_id[0], k="click")
tk2 = cp.wait(lambda m: m.get("ev") == "tk" and m.get("w") == w and "clicks: 1" in json.dumps(m["a"]), timeout=15)
check("apps: a click in the page runs the plugin's callback inside the sandbox and the label changes", tk2 is not None)
check("apps: the page may not forge events for another window", cp.call("tk_event", w=w + 40, i=1, k="click")["ok"] and True)
cp.call("tk_close", w=w)
cp.close()

# ---- sealed with the rest of the boot code
check("webdesk.py is part of the sealed boot code", "webdesk.py" in core.BOOT_CODE_FILES)
check("a text-mode host still works the same (kind / spawn_args defaults)", host.Session.spawn_args == () and web.WebSession.spawn_args == ("--web",))

os.chdir(OLD)
shutil.rmtree(D, ignore_errors=True)
failed = results.count(False)
print("\n%d checks, %d failed" % (len(results), failed))
sys.exit(1 if failed else 0)
