"""LIVE attack probes against a real, throw-away shared host (real processes, real TCP ports on 127.0.0.1).

    source venv/bin/activate && python security_tests/live_probe.py        (needs permission to bind local ports)

It copies the project to a temp folder, makes throw-away accounts, starts the host with the text port, the browser desktop
port and the messenger port, and then behaves like an attacker: garbage and floods on the text port, path traversal / methods /
oversized headers / bad origins on the web port, the WebSocket protocol (traversal, links, disks, guests, flooding), and the
messenger port. Finally it checks that the host is still alive and that nothing leaked. The real ./home is never touched.
"""
import base64, builtins, contextlib, importlib.util, io, json, os, shutil, socket, struct, sys, tempfile, time

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:300]) if not ok and detail else ""), flush=True)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


try:
    free_port()
except OSError:
    print("SKIP: cannot bind a local port here (run this with permission to use local ports)")
    sys.exit(0)

D = os.path.realpath(tempfile.mkdtemp(prefix="terminalos-liveprobe-"))
for f in ("main.py", "host.py", "webdesk.py", "webtk.py", "chat.py", "backup.py", "market.py", "updater.py", "sandbox.py", "config.cf", "hosting.cf", "How to Use TerminalOS.txt"):
    shutil.copy(os.path.join(PROJECT, f), D)
os.makedirs(os.path.join(D, "home"))
OLD = os.getcwd()
os.chdir(D)
sys.path.insert(0, D)
TP, WP, CP = free_port(), free_port(), free_port()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


core = load("main", os.path.join(D, "main.py"))
core.Terminal._ensure_user_venv = lambda self, u: None
host = load("host", os.path.join(D, "host.py"))
HOME = os.path.join(D, "home")


def make_user(term, name, pw="pw-secret-1"):
    it = iter([name, pw])
    old = builtins.input
    builtins.input = lambda prompt="": next(it)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            term.register()
    finally:
        builtins.input = old


admin = core.Terminal()
make_user(admin, "ann")
make_user(admin, "bob")
admin.current_user = "ann"
with open(os.path.join(D, "hosting.cf"), "a", encoding="utf-8") as f:
    f.write("\nhost_port = %d\nhost_web_port = %d\nchat_port = %d\nhost_web = true\nhost_register = true\nhost_register_per_hour = 20\nhost_guest_per_hour = 30\nhost_guest = true\nhost_guest_max = 2\n"
            "chat_federation = true\nhost_per_ip = 16\nhost_connect_per_minute = 600\nhost_ban_failures = 50\n" % (TP, WP, CP))
with open(os.path.join(D, "config.cf"), "a", encoding="utf-8") as f:
    f.write("\nstorage_user_mb = 1\nnas_mb = 1\n")
admin.boot_seal("probe")
admin = core.Terminal()
admin.current_user = "ann"
ok, msg = host.start_server(admin)
check("the throw-away host starts with text, browser and messenger ports", ok, msg)
server = host.server_of(admin)


def conn(port, timeout=8):
    return socket.create_connection(("127.0.0.1", port), timeout=timeout)


def http(port, raw, timeout=8, read=65536):
    s = conn(port, timeout)
    try:
        s.sendall(raw)
        data = b""
        while len(data) < read:
            try:
                chunk = s.recv(8192)
            except (socket.timeout, ConnectionError, OSError):
                break
            if not chunk:
                break
            data += chunk
        return data
    except (ConnectionError, OSError):
        return b""
    finally:
        s.close()


def status(data):
    try:
        return int(data.split(b" ", 2)[1])
    except (IndexError, ValueError):
        return 0


def hdrs(data):
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    return {l.split(":", 1)[0].lower(): l.split(":", 1)[1].strip() for l in head.split("\r\n")[1:] if ":" in l}


# ============================================================================================ the web port
page = http(WP, b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
h = hdrs(page)
check("web: the page is served with a strict CSP, nosniff and no framing", status(page) == 200 and "default-src 'none'" in h.get("content-security-policy", "") and h.get("x-content-type-options") == "nosniff" and ("frame-ancestors" in h.get("content-security-policy", "") or "x-frame-options" in h), h)
for path in ("/../../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd", "/..%2f..%2fmain.py", "/main.py", "/home/.passwd", "/hosting.cf", "/.admins", "//etc/passwd", "/ws/../../main.py", "/%00", "/federation/../main.py"):
    r = http(WP, ("GET %s HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n" % path).encode())
    check("web: GET %s serves nothing" % path, status(r) in (400, 404, 405) and b"root:" not in r and b"import " not in r and b"password" not in r.lower().replace(b"password\"", b""), r[:120])
for m in ("TRACE", "PUT", "DELETE", "CONNECT", "OPTIONS", "PATCH"):
    r = http(WP, ("%s / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n" % m).encode())
    check("web: method %s is refused" % m, status(r) in (400, 404, 405, 501) or r == b"", r[:80])
r = http(WP, b"GET /" + b"A" * 70000 + b" HTTP/1.1\r\nHost: x\r\n\r\n")
check("web: a 70 kB request line is refused or dropped", status(r) in (0, 400, 404, 413, 414, 431), r[:80])
r = http(WP, b"GET / HTTP/1.1\r\nHost: x\r\n" + b"X-A: " + b"b" * 70000 + b"\r\n\r\n")
check("web: a 70 kB header is refused or dropped", status(r) in (0, 400, 413, 431), r[:80])
r = http(WP, b"GET / HTTP/1.1\r\nHost: x\r\n" + b"".join(b"X-%d: y\r\n" % i for i in range(3000)) + b"\r\n")
check("web: thousands of headers are refused or dropped", status(r) in (0, 400, 413, 431), r[:80])
r = http(WP, b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + os.urandom(300))
check("web: a TLS hello / binary junk on the plain port is dropped quietly", status(r) in (0, 400), r[:60])
r = http(WP, b"POST /federation/message HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999999\r\n\r\n")
check("web: a huge Content-Length is refused", status(r) in (0, 400, 404, 413), r[:60])
for origin in ("http://evil.example", "null", "http://127.0.0.1:1"):
    req = ("GET /ws HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n%s\r\n"
           % (WP, base64.b64encode(os.urandom(16)).decode(), ("Origin: %s\r\n" % origin) if origin else "")).encode()
    r = http(WP, req, read=300)
    check("web: a WebSocket with Origin %r is refused" % origin, status(r) in (400, 403, 404), r[:80])


# ---- a tiny WebSocket client
class WS:
    def __init__(self, port=None):
        self.port = port or WP
        self.s = conn(self.port, 10)
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall(("GET /ws HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nOrigin: http://127.0.0.1:%d\r\n\r\n"
                        % (self.port, key, self.port)).encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.s.recv(4096)
            if not chunk:
                break
            buf += chunk
        self.ok = status(buf) == 101
        self.buf = buf.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in buf else b""
        self.msgs, self.nextid = [], 1

    def send_raw(self, opcode, payload, fin=True):
        mask = os.urandom(4)
        n = len(payload)
        head = bytes([(0x80 if fin else 0) | opcode])
        head += bytes([0x80 | n]) if n < 126 else (bytes([0x80 | 126]) + struct.pack(">H", n) if n < 65536 else bytes([0x80 | 127]) + struct.pack(">Q", n))
        self.s.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def send(self, obj):
        self.send_raw(1, json.dumps(obj).encode())

    def _frame(self, timeout):
        self.s.settimeout(timeout)
        while True:
            if len(self.buf) >= 2:
                n, off = self.buf[1] & 0x7F, 2
                if n == 126 and len(self.buf) >= 4:
                    n, off = struct.unpack(">H", self.buf[2:4])[0], 4
                elif n == 127 and len(self.buf) >= 10:
                    n, off = struct.unpack(">Q", self.buf[2:10])[0], 10
                elif n in (126, 127):
                    n = None
                if n is not None and len(self.buf) >= off + n:
                    op, payload = self.buf[0] & 0x0F, self.buf[off:off + n]
                    self.buf = self.buf[off + n:]
                    return op, payload
            chunk = self.s.recv(65536)
            if not chunk:
                return None
            self.buf += chunk

    def wait(self, pred, timeout=10):
        end = time.time() + timeout
        for m in self.msgs:
            if pred(m):
                self.msgs.remove(m)
                return m
        while time.time() < end:
            try:
                fr = self._frame(max(0.2, end - time.time()))
            except (socket.timeout, ConnectionError, OSError):
                return None
            if fr is None:
                return None
            if fr[0] != 1:
                continue
            try:
                m = json.loads(fr[1])
            except ValueError:
                continue
            if pred(m):
                return m
            self.msgs.append(m)
        return None

    def call(self, op, **data):
        i = self.nextid
        self.nextid += 1
        try:
            self.send(dict(data, op=op, id=i))
        except OSError:
            return {"ok": False, "err": "gone"}
        return self.wait(lambda m: m.get("id") == i) or {"ok": False, "err": "no answer"}

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


w = WS()
hello = w.wait(lambda m: m.get("ev") == "hello")
check("ws: the page protocol greets", w.ok and hello and hello.get("guest") is True and hello.get("register") is True, hello)
check("ws: nothing works before login", all(w.call(op, path="")["err"] == "log in first" for op in ("ls", "read", "write", "rm", "get", "upload", "market_list")))
check("ws: unknown ops, odd types and junk are refused without a crash", w.call("nope")["ok"] is False and w.call("login", user=[1], pw={})["ok"] is False)
for label, fr in (("invalid JSON", (1, b"{not json")), ("a JSON list", (1, b"[]")), ("null", (1, b"null")), ("a binary frame", (2, b"\x00\x01\x02")), ("a string id", (1, b'{"op":"ls","id":"x"}'))):
    ww = WS(); ww.wait(lambda m: m.get("ev") == "hello")
    ww.send_raw(*fr)
    reply = ww.call("ping")
    check("ws: %s ends or ignores the session cleanly (no hang)" % label, reply.get("ok") is True or reply.get("err") in ("gone", "no answer"), reply)
    ww.close()
r = w.call("login", user="bob", pw="wrong-password")
check("ws: a wrong password is refused with the same message as an unknown user", r["ok"] is False and r["err"] == w.call("login", user="nosuchuser", pw="whatever-1")["err"], r)
w2 = WS(); w2.wait(lambda m: m.get("ev") == "hello")
check("ws: a short registration password is refused", "8 to 200" in w2.call("register", user="newbie", pw="short")["err"])
check("ws: names with path characters are refused at registration", all(w2.call("register", user=n, pw="long-enough-pw")["ok"] is False for n in ("../x", "a/b", "a b", "root", "BOB", "bob", "x" * 60, "é")))
n_ok = sum(1 for i in range(30) if w2.call("register", user="reg%d" % i, pw="long-enough-pw").get("ok"))
check("ws: self-registration is rate limited per address (host_register_per_hour = 20, invalid tries count too)", 1 <= n_ok <= 12, n_ok)
w2.close()
r = w.call("login", user="bob", pw="pw-secret-1")
check("ws: the right login works", r["ok"] and r["admin"] is False, r)
# ---- file operations as bob
evil = ["../ann/secret", "..", "../../etc/passwd", "/etc/passwd", "a/../../ann", ".hidden", "x/.y", "a\\b", "a\x00b", "." * 5, "venv/x", "x" * 400]
check("ws: traversal / absolute / dot / null / backslash / venv paths are refused for every file op", all(
    w.call(op, path=p, **extra)["ok"] is False for p in evil for op, extra in (("read", {}), ("write", {"text": "x"}), ("mkdir", {}), ("newfile", {}), ("rm", {}), ("get", {}), ("ls", {}))), "some path got through")
check("ws: the same paths are refused on the Shared disk", all(w.call(op, path=p, disk="shared", **extra)["ok"] is False for p in evil for op, extra in (("read", {}), ("write", {"text": "x"}), ("mkdir", {}), ("rm", {}))))
os.symlink("/etc", os.path.join(HOME, "bob", "etc-link"))
os.symlink("/etc", os.path.join(HOME, ".nas", "nas-link"))
check("ws: links are neither listed nor followed (home and Shared)", all(w.call("ls", path=p, disk=d)["ok"] is False for p, d in (("etc-link", "user"), ("nas-link", "shared"))) and "etc-link" not in [i["n"] for i in w.call("ls", path="")["items"]])
check("ws: the All disk and unknown disks are refused", all(w.call("ls", path="", disk=d)["ok"] is False for d in ("all", "etc", "", "../x", 5, None, ["user"])))
check("ws: Shared works for a visitor (create, read, rename, delete)", w.call("write", path="n.txt", text="shared!", disk="shared")["ok"] and w.call("read", path="n.txt", disk="shared")["text"] == "shared!"
      and w.call("mv", path="n.txt", to="m.txt", disk="shared")["ok"] and w.call("rm", path="m.txt", disk="shared")["ok"])
r = w.call("write", path="big.txt", text="x" * 400000, disk="shared")
check("ws: a text over the page limit is refused", r["ok"] is False, r)
for i in range(5):
    w.call("upload", path="f%d.bin" % i, b64=base64.b64encode(os.urandom(300000)).decode(), disk="shared")
used = sum(os.path.getsize(os.path.join(HOME, ".nas", n)) for n in os.listdir(os.path.join(HOME, ".nas")) if os.path.isfile(os.path.join(HOME, ".nas", n)))
check("ws: uploads cannot push Shared past nas_mb (1 MB here)", used <= 1048576 + 1, used)
for i in range(5):
    w.call("upload", path="h%d.bin" % i, b64=base64.b64encode(os.urandom(300000)).decode())
own = sum(os.path.getsize(os.path.join(HOME, "bob", n)) for n in os.listdir(os.path.join(HOME, "bob")) if os.path.isfile(os.path.join(HOME, "bob", n)))
check("ws: uploads cannot push a home folder past storage_user_mb (1 MB here)", own <= 1048576 + 1, own)
check("ws: nobody wrote outside the allowed folders", not os.path.exists(os.path.join(HOME, "ann", "secret")) and sorted(n for n in os.listdir(HOME) if not n.startswith(".")) == sorted(["ann", "bob"] + [n for n in os.listdir(HOME) if n.startswith("reg") or n.startswith("guest")]))
# ---- terminal abuse through the web shell
for line in ("run x.py", "sudo ls", "root", "pip install requests", "surf http://127.0.0.1:%d" % WP, "update install", "totp setup", "doctor", "host stop", "config set storage_user_mb 0", "sysbackup create", "market install x", "gui", "edit f"):
    w.send({"op": "line", "text": line})
time.sleep(1.0)
w.send({"op": "line", "text": "whoami"})
got = ""
end = time.time() + 6
while time.time() < end and "bob" not in got.split("whoami")[-1]:
    m = w.wait(lambda m: m.get("ev") == "out", timeout=1)
    got += m["data"] if m else ""
check("ws: restricted commands are refused in the visitor's shell and it keeps working", "not available in a remote session" in got or "unknown" in got.lower() or "not allowed" in got.lower() or "permission denied" in got.lower(), got[-300:])
check("ws: the host's settings were not changed by those commands", "storage_user_mb = 1" in open(os.path.join(D, "config.cf")).read())
w.close()

# ---- guests
g = WS(); g.wait(lambda m: m.get("ev") == "hello")
r = g.call("guest")
check("guest: a visit starts as an account that is not an administrator", r["ok"] and r["user"].startswith("guest") and r["admin"] is False and r.get("guest") is True, r)
gname = r.get("user", "")
check("guest: writes of every kind are refused", all(g.call(op, path="x", text="t", b64="AA==", to="y", disk="shared")["ok"] is False for op in ("write", "mkdir", "newfile", "rm", "mv", "upload", "chat_send", "market_install", "tk_open")))
check("guest: reading the guide and Shared works", g.call("docs")["ok"] and g.call("ls", path="", disk="shared")["ok"])
g.send({"op": "line", "text": "rm everything"})
g.send({"op": "line", "text": "pm flash x.py"})
time.sleep(0.8)
check("guest: the account exists during the visit", gname in core.Terminal().users)
g2 = WS(); g2.wait(lambda m: m.get("ev") == "hello"); r2 = g2.call("guest")
g3 = WS(); g3.wait(lambda m: m.get("ev") == "hello"); r3 = g3.call("guest")
check("guest: no more than host_guest_max (2) at once", r2["ok"] and r3["ok"] is False, (r2, r3))
g.close(); g2.close(); g3.close()
time.sleep(6)
check("guest: when the visit ends the account, folder and marker are gone", gname not in core.Terminal().users and not os.path.exists(os.path.join(HOME, gname)) and not os.path.exists(os.path.join(HOME, ".guests", gname)))
check("guest: ... for the second guest too", r2.get("user") not in core.Terminal().users)

# ---- the administrator's All disk over the web (an administrator's own session)
a = WS(); a.wait(lambda m: m.get("ev") == "hello")
r = a.call("login", user="ann", pw="pw-secret-1")
check("admin: login reports administrator", r["ok"] and r["admin"] is True, r)
os.makedirs(os.path.join(HOME, "bob"), exist_ok=True)
open(os.path.join(HOME, "bob", "hello.txt"), "w").write("bob's file")
top = a.call("ls", path="", disk="all")
check("admin: All lists account folders only (no dot files, no non-accounts)", top["ok"] and set(i["n"] for i in top["items"]) >= {"ann", "bob"} and not any(i["n"].startswith(".") for i in top["items"]), top)
check("admin: All can read and edit another account's file", a.call("read", path="bob/hello.txt", disk="all")["text"] == "bob's file" and a.call("write", path="bob/hello.txt", text="changed", disk="all")["ok"] and open(os.path.join(HOME, "bob", "hello.txt")).read() == "changed")
check("admin: All never reaches .passwd / .admins / .nas / dot names / non-accounts / home itself", all(a.call(op, path=p, disk="all", **extra)["ok"] is False for p in (".passwd", ".admins", ".nas/x", ".root_pw", "bob/.hidden", "notanaccount/x", "../etc", "bob/../.passwd") for op, extra in (("read", {}), ("write", {"text": "x"}), ("rm", {}), ("mkdir", {}))))
check("admin: All will not delete or rename an account folder itself", a.call("rm", path="bob", disk="all")["ok"] is False and a.call("mv", path="bob", to="bobby", disk="all")["ok"] is False and os.path.isdir(os.path.join(HOME, "bob")))
a.close()

# ---- the messenger port
for method, path, body in (("GET", "/", b""), ("GET", "/ws", b""), ("POST", "/federation/message", b"junk"), ("POST", "/federation/open", b"{" * 5000), ("GET", "/federation/verify?id=a&h=b", b""),
                           ("GET", "/federation/verify?id=%s&h=%s" % (b"A" * 5000, b"b" * 5000) if False else "/federation/verify?id=zz&h=zz", b""), ("PUT", "/federation/message", b"x"), ("GET", "/main.py", b"")):
    req = ("%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % (method, path, len(body))).encode() + body
    r = http(CP, req)
    check("messenger port: %s %s gives a plain refusal, no page, no crash" % (method, path[:30]), (status(r) in (0, 400, 403, 404, 405, 413) or (status(r) == 200 and b'"ok":false' in r.replace(b" ", b""))) and b"<html" not in r.lower(), r[:80])
r = http(WP, b"POST /federation/message HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
check("browser port: /federation/* is closed while chat_port is set", status(r) == 404, r[:60])

# ============================================================================================ the text port
def text_session(script, timeout=8):
    s = conn(TP, timeout)
    out = b""
    try:
        s.sendall(b"\xff\xfb\x18\xff\xfd\x01")
        for item in script:
            time.sleep(0.15)
            s.sendall(item)
        s.settimeout(1.5)
        end = time.time() + timeout
        while time.time() < end:
            try:
                chunk = s.recv(8192)
            except socket.timeout:
                break
            except (ConnectionError, OSError):
                break
            if not chunk:
                break
            out += chunk
    except (ConnectionError, OSError):
        pass
    finally:
        s.close()
    return out


out = text_session([b"bob\r\n", b"pw-secret-1\r\n", b"whoami\r\n", b"ls ../ann\r\n", b"cat ../.passwd\r\n", b"cd /\r\n", b"cat /etc/passwd\r\n", b"exit\r\n"])
txt = out.decode("latin-1")
check("text: a normal visitor logs in and is boxed into the home folder", "bob@" in txt and "root:" not in txt and "salt" not in txt.lower(), txt[-300:])
out = text_session([b"guest\r\n", b"ls\r\n", b"rm x\r\n", b"pm flash x.py\r\n", b"write a b\r\n", b"quota\r\n", b"exit\r\n"])
txt = out.decode("latin-1")
check("text: 'guest' starts a read-only visit (write commands do not exist)", "Welcome, guest" in txt and ("unknown" in txt.lower() or "not found" in txt.lower() or "no such" in txt.lower()), txt[-300:])
time.sleep(1.5)
check("text: the guest account is gone after the visit", not [n for n in core.Terminal().users if n.startswith("guest")])
out = text_session([os.urandom(5000) + b"\r\n" for _ in range(3)])
out = text_session([b"\xff\xfa" + b"\xff" * 2000, b"\xff\xfb\x01" * 3000, b"x" * 200000])
alive = text_session([b"bob\r\n", b"pw-secret-1\r\n", b"whoami\r\n", b"exit\r\n"])
check("text: telnet floods and a 200 kB line do not stop the host", b"bob@" in alive, alive[-200:])
big = b"A" * 300000
s = conn(TP, 6)
try:
    s.sendall(big)
    time.sleep(0.5)
    s.settimeout(3)
    try:
        closed = s.recv(4096) == b""
    except socket.timeout:
        closed = False
    except OSError:
        closed = True
except OSError:
    closed = True
s.close()
mid = text_session([b"bob\r\n", b"wrong-1\r\n"] * 5)
check("text: repeated wrong passwords never log in", b"bob@" not in mid)

# ============================================================================================ after the storm
alive = text_session([b"bob\r\n", b"pw-secret-1\r\n", b"whoami\r\n", b"exit\r\n"])
check("after everything: the host still serves logins", b"bob@" in alive)
w3 = WS(); h3 = w3.wait(lambda m: m.get("ev") == "hello")
check("after everything: the browser desktop still answers", h3 is not None)
w3.close()
log = open(os.path.join(HOME, ".host.log"), encoding="utf-8", errors="replace").read() if os.path.exists(os.path.join(HOME, ".host.log")) else ""
check("the host log has no Python tracebacks", "Traceback" not in log, log[-300:])
host.stop_server(admin) if hasattr(host, "stop_server") else server.stop()
time.sleep(1.0)
passwd_users = [l.split(":", 1)[0] for l in open(os.path.join(HOME, ".passwd"), encoding="utf-8") if ":" in l]
check("the account list holds only the expected accounts (no leftovers from guests)", not [u for u in passwd_users if u.startswith("guest")] and {"ann", "bob"} <= set(passwd_users), passwd_users)

os.chdir(OLD)
shutil.rmtree(D, ignore_errors=True)
failed = results.count(False)
print("\n%d checks, %d failed" % (len(results), failed))
sys.exit(1 if failed else 0)
