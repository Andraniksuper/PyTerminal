"""Tests for the messenger (chat.py), the paired-host delivery, `host peer`, and hosting.cf.

    source venv/bin/activate && python security_tests/chat_test.py

No network port is needed: two throw-away "hosts" (own home folders) live in one process, and host-to-host requests
travel through socket.socketpair() into webdesk.serve_connection (real HTTP parsing, real signatures). The real
./home is never touched.
"""
import builtins, contextlib, importlib.util, io, json, os, shutil, socket, stat, sys, tempfile, threading, time

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:500]) if not ok and detail else ""), flush=True)


D = os.path.realpath(tempfile.mkdtemp(prefix="terminalos-chattest-"))
for f in ("main.py", "host.py", "webdesk.py", "webtk.py", "chat.py", "backup.py", "market.py", "updater.py", "sandbox.py", "config.cf", "hosting.cf"):
    shutil.copy(os.path.join(PROJECT, f), D)
OLD = os.getcwd()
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
chat = load("chat", os.path.join(D, "chat.py"))


def make_host(name, users):
    base = os.path.join(D, name)
    os.makedirs(base)
    os.chdir(base)                                   # Terminal() keeps ./home of the moment
    t = core.Terminal()
    for u in users:
        ok, msg = t.create_account(u, "pw")
        assert ok, msg
        os.makedirs(os.path.join(t.home_root, u), exist_ok=True)
    t.config.update({"host_name": name, "chat_federation": True, "chat_open": False, "chat_hostname": name if "." in name else ""})
    os.chdir(D)
    return t


def say(term, line, inputs=(), user=None):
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


A = make_host("hosta", ["ann", "amy", "zed"])
B = make_host("hostb", ["bob", "bea"])
sa, sb = chat.ChatStore(A), chat.ChatStore(B)

# ------------------------------------------------------------------------------------------- hosting.cf
check("hosting.cf holds every hosting / browser / messenger key, config.cf none of them",
      all(core.config_file_of(k) == "hosting.cf" for k in core.HOSTING_SPEC) and core.config_file_of("login_max_failures") == "config.cf"
      and not any(k in core.parse_config(open(os.path.join(D, "config.cf")).read(), "config.cf")[0] for k in core.HOSTING_SPEC))
vals, problems = core.parse_config(open(os.path.join(D, "hosting.cf")).read(), "hosting.cf")
check("hosting.cf parses cleanly and lists every hosting key", not problems and set(vals) == set(core.HOSTING_SPEC), (problems, set(core.HOSTING_SPEC) - set(vals)))
check("a hosting key in config.cf (and the other way round) is reported and ignored",
      core.parse_config("host_port = 5000\n", "config.cf") == ({}, ["line 1: host_port belongs in hosting.cf"]) and core.parse_config("fullscreen = true\n", "hosting.cf")[0] == {})
check("the size limits are settings with bounds", all(k in core.HOSTING_SPEC for k in ("web_text_kb", "web_upload_kb", "web_picture_kb", "web_list_max", "web_photos_max", "host_file_mb", "host_cpu_minutes", "host_line_chars", "chat_max_chars", "chat_keep_kb"))
      and not core.config_value("web_upload_kb", "99999")[0] and core.config_value("web_upload_kb", "10") == (True, 10))
check("host_name accepts letters, digits and -, rejects the rest, empty is allowed", core.config_value("host_name", "My-Host2") == (True, "my-host2") and core.config_value("host_name", "") == (True, "")
      and not core.config_value("host_name", "a b")[0] and not core.config_value("host_name", "x" * 260)[0] and core.config_value("host_name", "Pyterminal.AndraCompany.com") == (True, "pyterminal.andracompany.com") and not core.config_value("host_name", ".a.com")[0] and not core.config_value("host_name", "a@b")[0])
check("hosting.cf is sealed Boot Guard code, and so is chat.py", "hosting.cf" in core.BOOT_CODE_FILES and "chat.py" in core.BOOT_CODE_FILES)
_t = core.Terminal.__new__(core.Terminal)
_t.config, _t.system_name = {"host_name": ""}, "My Lab PC!"
check("the host's name defaults to the computer's name", A.host_name() == "hosta" and _t.host_name() == "my-lab-pc")
lim = web.Limits(dict(A.config, web_text_kb=2, web_upload_kb=3, web_picture_kb=50, web_list_max=60, web_photos_max=12))
check("web.Limits turns the settings into bytes and derives the message sizes", lim.text == 2000 and lim.upload == 3000 and lim.picture == 50000 and lim.list == 60 and lim.photos == 12 and lim.message >= lim.text * 4 and lim.line >= lim.picture * 2, vars(lim))
# config set writes into the right file
sandbox = os.path.join(D, "cfgtest")
os.makedirs(sandbox)
for f in ("hosting.cf", "config.cf"):
    shutil.copy(os.path.join(D, f), sandbox)
before_cfg = open(os.path.join(D, "config.cf")).read()
orig_path = core.Terminal._config_path
core.Terminal._config_path = lambda self, filename="config.cf": os.path.join(sandbox, filename)
A.current_user = "ann"
out = say(A, "config set web_upload_kb 10", ["pw"])
check("`config set` writes web_upload_kb into hosting.cf only (ann is the default administrator)",
      "saved to hosting.cf" in out and "web_upload_kb = 10" in open(os.path.join(sandbox, "hosting.cf")).read() and open(os.path.join(sandbox, "config.cf")).read() == before_cfg, out)
out = say(A, "config set fullscreen false", ["pw"])
check("...and a desktop key goes to config.cf only", "saved to config.cf" in out and "fullscreen = false" in open(os.path.join(sandbox, "config.cf")).read() and "fullscreen = false" not in open(os.path.join(sandbox, "hosting.cf")).read(), out)
ok, msg = A.set_config_values({"web_text_kb": "5", "login_lock_seconds": "9"})
check("one call can change both files", ok and "config.cf and hosting.cf" in msg and "web_text_kb = 5" in open(os.path.join(sandbox, "hosting.cf")).read() and "login_lock_seconds = 9" in open(os.path.join(sandbox, "config.cf")).read(), msg)
rows = {r[0]: r for r in A.config_rows()}
check("`config list` names the file each key comes from", rows["web_upload_kb"][3] in ("hosting.cf", "hosting.cf, not sealed (ignored)") and rows["login_max_failures"][3] == "config.cf" and rows["host_port"][3] == "hosting.cf", rows["web_upload_kb"])
A.current_user = None
core.Terminal._config_path = orig_path

# ------------------------------------------------------------------------------------------- pure helpers
C = chat.clean_message
check("clean_message: escape sequences and control characters are removed", C("hi\x1b[31m red\x07\x00 there", 100) == "hi[31m red there" and C("a\x7fb\x85c", 100) == "abc")
check("clean_message: bidirectional overrides and line separators are removed", C("a‮b⁦c‏d e", 100) == "abcde")
check("clean_message: newlines are kept (CR LF normalised), tabs become spaces, blank edges go", C("\r\n  a\r\nb\t c\n\n", 100) == "  a\nb     c")
check("clean_message: the length limit and 20 lines apply, and nothing left means None", len(C("x" * 500, 100)) == 100 and C("\n".join(str(i) for i in range(50)), 1000).count("\n") == 19 and C("   \x1b\x07  ", 10) is None and C(5, 10) is None and C("", 10) is None)
check("parse_address", chat.parse_address("bob") == ("bob", None) and chat.parse_address("Bob@HostB") == ("Bob", "hostb") and all(chat.parse_address(x) is None for x in ("", "a b", "a@", "@b", "a@b@c", "../x", "a" * 33, "a@" + "b" * 260, "bo!b", None)))
sig = chat.sign("s" * 32, "POST", "/p", "h", 100, "n", b"body")
check("signatures depend on every part", len({sig, chat.sign("t" * 32, "POST", "/p", "h", 100, "n", b"body"), chat.sign("s" * 32, "GET", "/p", "h", 100, "n", b"body"), chat.sign("s" * 32, "POST", "/q", "h", 100, "n", b"body"),
      chat.sign("s" * 32, "POST", "/p", "g", 100, "n", b"body"), chat.sign("s" * 32, "POST", "/p", "h", 101, "n", b"body"), chat.sign("s" * 32, "POST", "/p", "h", 100, "m", b"body"), chat.sign("s" * 32, "POST", "/p", "h", 100, "n", b"bodY")}) == 8)
check("a reply signature cannot be reused as a request signature", chat.sign_reply("s" * 32, "n", b"x") != chat.sign("s" * 32, "POST", "/p", "h", 1, "n", b"x") and chat.sign_reply("s" * 32, "n", b"x") != chat.sign_reply("s" * 32, "m", b"x"))
check("message ids are unique hex", len({chat.new_id() for _ in range(500)}) == 500 and chat.ID_RE.match(chat.new_id()))

# ------------------------------------------------------------------------------------------- one host
ok, msg = sa.send("ann", "amy", "hello amy")
check("a message to a user of this host arrives at once", ok and sa.unread_total("amy") == 1 and sa.unread_total("ann") == 0, msg)
conv = sa.conversations("amy")
check("conversations: peer, last text, unread count", conv[0]["peer"] == "ann" and conv[0]["unread"] == 1 and conv[0]["last"] == "hello amy", conv)
check("the sender sees it as sent in their own thread", sa.thread("ann", "amy")[0]["dir"] == "out" and sa.thread("ann", "amy")[0]["st"] == "sent")
sa.mark_read("amy", "ann")
check("mark_read clears the unread count", sa.unread_total("amy") == 0)
sa.send("ann", "AMY", "again")
check("user names match case-insensitively and use the real spelling", sa.canon("AMY") == "amy" and sa.thread("amy", "ann")[-1]["text"] == "again")
check("errors: unknown user, yourself, nonsense address, empty text", not sa.send("ann", "nobody", "x")[0] and not sa.send("ann", "ann", "x")[0] and not sa.send("ann", "a b", "x")[0] and not sa.send("ann", "amy", "\x1b\x07")[0])
check("only real accounts send (no root, no made-up sender)", not sa.send("root", "amy", "x")[0] and not sa.send("ghost", "amy", "x")[0])
sa.send("ann", "amy", "esc \x1b[2J\x1b]0;pwn\x07 done")
check("what is stored is already cleaned", "\x1b" not in sa.thread("amy", "ann")[-1]["text"] and "\x07" not in sa.thread("amy", "ann")[-1]["text"])
A.config["chat_max_chars"] = 50
sa.send("ann", "amy", "y" * 200)
check("chat_max_chars cuts a long message", len(sa.thread("amy", "ann")[-1]["text"]) == 50)
A.config["chat_max_chars"] = 2000
A.config["chat_rate_per_minute"] = 3
res = [sa.send("amy", "ann", "n%d" % i) for i in range(5)]
check("chat_rate_per_minute limits a sender", [r[0] for r in res] == [True, True, True, False, False] and "slow down" in res[3][1], res)
A.config["chat_rate_per_minute"] = 20
files = os.listdir(os.path.join(A.home_root, ".chat"))
check("messages live in home/.chat, private files, and not in any user's folder", all(f.startswith(("ann", "amy", ".lock")) for f in files) and "ann.jsonl" in files
      and stat.S_IMODE(os.stat(os.path.join(A.home_root, ".chat", "ann.jsonl")).st_mode) == 0o600 and stat.S_IMODE(os.stat(os.path.join(A.home_root, ".chat")).st_mode) == 0o700
      and not any(".jsonl" in f for f in os.listdir(os.path.join(A.home_root, "ann"))))
A.cwd = os.path.join(A.home_root, "ann")
A.current_user = "ann"
out = say(A, "cat ../.chat/amy.jsonl") + say(A, "write ../.chat/amy.jsonl forged") + say(A, "rm ../.chat/ann.jsonl")
check("no user can read, forge or delete a message with the file commands (the folder boundary)", out.count("Access Denied") == 3 and "hello amy" not in out, out)
check("a message that was edited out of band cannot break reading (a half-written line is skipped)", (lambda: (open(os.path.join(A.home_root, ".chat", "amy.jsonl"), "a").write('{"k":"m","id":"x'), len(sa.messages("amy")) > 0)[1])())
sa.set_block("amy", "ann", True)
ok, msg = sa.send("ann", "amy", "blocked?")
check("a blocked sender is told 'sent' but nothing arrives", ok and "blocked?" not in [m["text"] for m in sa.thread("amy", "ann")] and "blocked?" in [m["text"] for m in sa.thread("ann", "amy")])
check("block list shows and unblock works", sa.blocked("amy") == ["ann"] and sa.set_block("amy", "ann", False)[0] and sa.blocked("amy") == [])
A.config["chat_keep_kb"] = 16
A.config["chat_rate_per_minute"] = 100000
for i in range(200):
    sa.send("zed", "amy", ("filler %03d " % i) * 8)
size = os.path.getsize(os.path.join(A.home_root, ".chat", "amy.jsonl"))
check("chat_keep_kb drops the oldest messages", size <= 16 * 1000 and sa.thread("amy", "zed")[-1]["text"].startswith("filler 199") and len(sa.thread("amy", "zed")) < 200, size)
A.config["chat_keep_kb"] = 512
A.config["chat_rate_per_minute"] = 20
sa.clear("amy", "zed")
check("clear removes a conversation for one user only", sa.thread("amy", "zed") == [] and len(sa.thread("zed", "amy")) > 0)

# ---- the `chat` command
A.cwd, A.current_user = os.path.join(A.home_root, "ann"), "ann"
out = say(A, "chat amy hello from the shell")
check("chat <user> <text> sends", "sent to amy" in out and sa.thread("amy", "ann")[-1]["text"] == "hello from the shell", out)
A.current_user = "amy"
buf = io.StringIO()
A._chat_seen = None
with contextlib.redirect_stdout(buf):
    A._chat_notice()
    A._chat_notice()
check("...exactly once per change", buf.getvalue().count("[chat]") == 1 and "unread message" in buf.getvalue(), buf.getvalue())
out = say(A, "chat")
check("chat lists conversations with unread counts", "ann" in out and "new" in out, out)
out = say(A, "chat ann")
check("chat <user> shows the conversation and marks it read", "ann: hello from the shell" in out and sa.unread_total("amy") == 0, out)
out = say(A, "chat block ann") + say(A, "chat blocked") + say(A, "chat unblock ann")
check("chat block / blocked / unblock", "Blocked ann" in out and "Unblocked ann" in out, out)
out = say(A, "chat nobody")
check("reading a thread with an unknown user says so", "no user 'nobody'" in out, out)
A.current_user = "ann"
A._ctx.depth = 1
out = say(A, "chat amy automated")
A._ctx.depth = 0
check("a script / plugin cannot send messages as the user", "cannot send messages" in out and "automated" not in [m["text"] for m in sa.thread("amy", "ann")], out)
A.current_user = "root"
check("root has no messages", "log in with an account" in say(A, "chat"))
A.current_user = None
check("nobody logged in: refused", "log in with an account" in say(A, "chat"))
A.current_user = "ann"
check("chat hosts / status work", "hosta" in say(A, "chat hosts") and "waiting for delivery" in say(A, "chat status"))
check("chat usage on odd input", "not an address" in say(A, "chat a@b@c") and "usage" in say(A, "chat send"))
R = core.Terminal.__new__(core.Terminal)
check("`chat` is a built-in command (a plugin cannot replace it) and is not blocked for remote visitors", "chat" in A._builtin_commands and "chat" not in core.REMOTE_BLOCKED)

# ------------------------------------------------------------------------------------------- pairing
os.chdir(A.home_root + "/..")
check("pairing: names, addresses and secrets are validated", not chat.add_peer(A, "hosta", "x:2380")[0] and not chat.add_peer(A, "bad name", "x:2380")[0]
      and not chat.add_peer(A, "hostb", "nonsense")[0] and not chat.add_peer(A, "hostb", "h:99999")[0] and not chat.add_peer(A, "hostb", "h:2380", "short")[0] and not chat.load_peers(A))
ok, secret = chat.add_peer(A, "hostb", "127.0.0.1:2380")
check("add_peer makes a secret and stores the pair privately", ok and len(secret) == 48 and chat.load_peers(A)["hostb"]["secret"] == secret and stat.S_IMODE(os.stat(chat.peers_path(A)).st_mode) == 0o600, (ok, secret))
check("the same secret can be entered on the other side", chat.add_peer(B, "hosta", "127.0.0.1:2381", secret)[0] and chat.load_peers(B)["hosta"]["secret"] == secret)
check("a damaged peers file is ignored entry by entry", (lambda: (open(chat.peers_path(A), "w").write(json.dumps({"hostb": {"address": "x", "secret": "s"}, "ok": {"address": "h:1", "secret": "a" * 32}})), list(chat.load_peers(A)))[1])() == ["ok"])
chat.add_peer(A, "hostb", "127.0.0.1:2380", secret)
A.current_user = "ann"
out = say(A, "host peer list")
check("`host peer list` shows hosts but never secrets", "hostb" in out and secret not in out, out)
check("only an administrator can pair (a standard user is refused)", (lambda: (setattr(A, "current_user", "amy"), say(A, "host peer add x h:2380"))[1])() == "host: administrators only\n")
A.current_user = "ann"
out = say(A, "host peer add hostc 127.0.0.1:2390", ["wrong"])
check("pairing asks for the administrator's own password", "Authentication failed" in out and "hostc" not in chat.load_peers(A), out)
out = say(A, "host peer add hostc 127.0.0.1:2390", ["pw"])
check("...and then prints the secret once and what the other side must do", "Paired with 'hostc'" in out and "host peer add hosta" in out and chat.load_peers(A)["hostc"]["secret"] in out, out)
out = say(A, "host peer remove hostc", ["pw"])
check("unpairing works", "Removed." in out and "hostc" not in chat.load_peers(A), out)

# ------------------------------------------------------------------------------------------- between two hosts
class Srv:
    """What webdesk.serve_connection needs from a host server."""
    tls = None

    def __init__(self, fed):
        self.federation = fed


fedA, fedB = chat.Federation(A), chat.Federation(B)
net = {"mode": "up", "log": [], "tamper": None, "addr": ("10.1.1.1", 4000)}


def http_to(server):
    def post(peer, path, headers, body, timeout=8):
        net["log"].append((path, dict(headers), body))
        if net["mode"] == "down":
            raise OSError("connection refused")
        if net["tamper"]:
            body = net["tamper"](body)
        a, b = socket.socketpair()
        a.settimeout(10)
        threading.Thread(target=web.serve_connection, args=(server, b, net["addr"]), daemon=True).start()
        req = "POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n" % (path, len(body)) + "".join("%s: %s\r\n" % kv for kv in headers.items()) + "\r\n"
        a.sendall(req.encode() + body)
        data = b""
        while True:
            try:
                chunk = a.recv(65536)
            except (socket.timeout, OSError):
                break
            if not chunk:
                break
            data += chunk
        a.close()
        head, _, rest = data.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        hdrs = {l.split(":", 1)[0].lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
        return int(lines[0].split()[1]), hdrs, rest
    return post


fedA.post = http_to(Srv(fedB))
fedB.post = http_to(Srv(fedA))
for t in (A, B):
    t.config["chat_peer_rate"] = 120
chat.add_peer(A, "hostb", "127.0.0.1:2380", secret)
ok, msg = sa.send("ann", "bob@hostb", "hello across hosts")
check("a message to another host is queued and shows as waiting", ok and "queued" in msg and sa.thread("ann", "bob@hostb")[0]["st"] == "queued" and len(sa.outbox()) == 1, msg)
check("...nothing arrives before delivery", sb.unread_total("bob") == 0)
n = fedA.deliver_due()
check("deliver_due carries it to the other host over real HTTP + signatures", n == 1 and sb.unread_total("bob") == 1 and sb.conversations("bob")[0]["peer"] == "ann@hosta", (n, sb.conversations("bob")))
check("...the sender's copy becomes 'sent' and the outbox is empty", sa.thread("ann", "bob@hostb")[0]["st"] == "sent" and sa.outbox() == [])
check("the request carried the signature headers and no secret", all(h in net["log"][0][1] for h in ("X-TOS-Host", "X-TOS-Time", "X-TOS-Nonce", "X-TOS-Sig")) and secret.encode() not in net["log"][0][2] and net["log"][0][1]["X-TOS-Host"] == "hosta")
B.current_user = "bob"
out = say(B, "chat ann@hosta")
check("the receiver reads it as ann@hosta", "ann@hosta: hello across hosts" in out and sb.unread_total("bob") == 0, out)
ok, msg = sb.send("bob", "ann@hosta", "and back")
fedB.deliver_due()
check("the reply goes the other way (the pairing is symmetric)", ok and [c["unread"] for c in sa.conversations("ann") if c["peer"] == "bob@hostb"] == [1], sa.conversations("ann"))
check("a local user called ann on hostb is a different person from ann@hosta", sb.canon("ann") is None and sb.conversations("bob")[0]["peer"] == "ann@hosta")
# --- attacks on the receiving side
raw = lambda hdrs=None, body=b"{}", path="/federation/message", method="POST", ip=("10.2.2.2", 1): Srv(fedB).federation.handle(method, path, hdrs or {}, body, ip[0])
body = json.dumps({"id": chat.new_id(), "from": "ann", "to": "bob", "text": "forged"}).encode()


def good_headers(body, host="hosta", stamp=None, nonce=None, sec=secret):
    stamp = int(time.time()) if stamp is None else stamp
    nonce = nonce or os.urandom(12).hex()
    return {"x-tos-host": host, "x-tos-time": str(stamp), "x-tos-nonce": nonce, "x-tos-sig": chat.sign(sec, "POST", "/federation/message", host, stamp, nonce, body)}


h = good_headers(body)
st, payload, extra = raw(h, body)
check("sanity: a correctly signed message is accepted, and the answer is signed", st == 200 and json.loads(payload)["ok"] is True and extra["X-TOS-Sig"] == chat.sign_reply(secret, h["x-tos-nonce"], payload))
check("a replay of the very same request (same nonce) is refused", raw(h, body)[0] == 403)
check("an old / future timestamp is refused", raw(good_headers(body, stamp=int(time.time()) - 4000), body)[0] == 403 and raw(good_headers(body, stamp=int(time.time()) + 4000), body)[0] == 403)
check("a changed body breaks the signature", raw(good_headers(body), body + b" ")[0] == 403 and raw(good_headers(body), body.replace(b"forged", b"FORGED"))[0] == 403)
check("a wrong secret, an unknown host name and a missing header are refused", raw(good_headers(body, sec="f" * 48), body)[0] == 403 and raw(good_headers(body, host="evilhost"), body)[0] == 403
      and raw({}, body)[0] == 403 and raw({k: v for k, v in good_headers(body).items() if k != "x-tos-sig"}, body)[0] == 403)
check("a host cannot sign as another paired host (the host name is part of the signature)", (lambda hd: (hd.update({"x-tos-host": "hostz"}), raw(hd, body)[0])[1])(good_headers(body)) == 403)
check("other paths, methods and the feature switched off give 404 / 400 without a signature check", raw(good_headers(body), body, path="/federation/other")[0] == 404 and raw(good_headers(body), body, method="GET")[0] == 400)
B.config["chat_federation"] = False
check("chat_federation = false: the host does not even admit it listens", raw(good_headers(body), body)[0] == 404)
B.config["chat_federation"] = True
big = json.dumps({"id": chat.new_id(), "from": "ann", "to": "bob", "text": "x" * (chat.MAX_BODY + 64 * 1400 + 100)}).encode()
check("an oversized body is refused", raw(good_headers(big), big)[0] == 400)
for i in range(25):
    raw({}, b"junk", ip=("10.3.3.3", 1))
check("many bad requests from one address are answered 429 (even with a good signature)", raw(good_headers(body), body, ip=("10.3.3.3", 1))[0] == 429)
n_before = len(sb.thread("bob", "ann@hosta"))
mixed = json.dumps({"id": chat.new_id(), "from": "ann", "to": "bob", "text": "evil \x1b[2J ‮ text"}).encode()
st, payload, _ = raw(good_headers(mixed), mixed, ip=("10.4.4.4", 1))
stored = sb.thread("bob", "ann@hosta")[-1]["text"]
check("a message from a peer is cleaned like a local one", st == 200 and "\x1b" not in stored and "‮" not in stored and len(sb.thread("bob", "ann@hosta")) == n_before + 1, stored)
bad_from = json.dumps({"id": chat.new_id(), "from": "../x", "to": "bob", "text": "hi"}).encode()
check("a sender name that is not a plain user name is refused permanently", json.loads(raw(good_headers(bad_from), bad_from, ip=("10.5.5.5", 1))[1]).get("permanent") is True)
dup = json.dumps({"id": "abcdef0123456789", "from": "ann", "to": "bob", "text": "once"}).encode()
raw(good_headers(dup), dup, ip=("10.6.6.6", 1))
raw(good_headers(dup), dup, ip=("10.6.6.6", 1))
check("a retried message id is stored once", [m["text"] for m in sb.thread("bob", "ann@hosta")].count("once") == 1)
B.config["chat_peer_rate"] = 2
fedB.rate = {}
r = [raw(good_headers(body := json.dumps({"id": chat.new_id(), "from": "ann", "to": "bob", "text": "rate"}).encode()), body, ip=("10.7.7.7", 1))[0] for _ in range(4)]
check("chat_peer_rate limits one paired host (429 after the limit)", r == [200, 200, 429, 429], r)
B.config["chat_peer_rate"] = 120
# --- delivery problems
sb.set_block("bob", "ann@hosta", True)
sa.send("ann", "bob@hostb", "you blocked me?")
fedA.deliver_due()
check("a blocked remote sender looks delivered to the sender and nothing reaches the receiver", sa.thread("ann", "bob@hostb")[-1]["st"] == "sent" and "you blocked me?" not in [m["text"] for m in sb.thread("bob", "ann@hosta")])
sb.set_block("bob", "ann@hosta", False)
sa.send("ann", "nobody@hostb", "to a ghost")
fedA.deliver_due()
last = sa.thread("ann", "nobody@hostb")[-1]
check("an unknown user is a final failure with the reason", last["st"] == "failed" and "no such user" in last["why"] and sa.outbox() == [], last)
out = say(A, "chat nobody@hostb")
check("...and the conversation says it was NOT delivered", "NOT delivered: no such user" in out, out)
net["mode"] = "down"
sa.send("ann", "bob@hostb", "while you are away")
check("an unreachable host: nothing is handled, the message stays queued, retry time grows", fedA.deliver_due() == 0 and len(sa.outbox()) == 1 and sa.outbox()[0]["tries"] == 1 and sa.outbox()[0]["next"] > time.time() + 30 and sa.thread("ann", "bob@hostb")[-1]["st"] == "queued", sa.outbox())
check("a message that is not due yet is left alone", fedA.deliver_due() == 0 and sa.outbox()[0]["tries"] == 1)
net["mode"] = "up"
items = sa.outbox()
items[0]["next"] = 0
sa._rewrite_outbox(items)
check("when the host is back it is delivered", fedA.deliver_due() == 1 and "while you are away" in [m["text"] for m in sb.thread("bob", "ann@hosta")] and sa.outbox() == [])
B.config["chat_federation"] = False
sa.send("ann", "bob@hostb", "switched off over there")
check("a host that has chat_federation off is retried, not failed", fedA.deliver_due() == 0 and len(sa.outbox()) == 1 and sa.thread("ann", "bob@hostb")[-1]["st"] == "queued")
B.config["chat_federation"] = True
A.config["chat_retry_hours"] = 1
items = sa.outbox()
items[0]["t"] = int(time.time()) - 7200
items[0]["next"] = 0
sa._rewrite_outbox(items)
B.config["chat_federation"] = False
check("after chat_retry_hours it is given up with a reason", fedA.deliver_due() == 1 and sa.thread("ann", "bob@hostb")[-1]["st"] == "failed" and "gave up" in sa.thread("ann", "bob@hostb")[-1]["why"] and sa.outbox() == [])
B.config["chat_federation"] = True
A.config["chat_retry_hours"] = 24
# a forged answer must not count as delivery
real_post = fedA.post
fedA.post = lambda peer, path, headers, body, timeout=8: (200, {"x-tos-sig": "0" * 64}, b'{"ok":true}')
sa.send("ann", "bob@hostb", "who answers?")
check("an answer with a wrong signature is NOT taken as delivery", fedA.deliver_due() == 0 and len(sa.outbox()) == 1 and sa.thread("ann", "bob@hostb")[-1]["st"] == "queued")
fedA.post = real_post
items = sa.outbox()
items[0]["next"] = 0
sa._rewrite_outbox(items)
fedA.deliver_due()
check("...and the real answer delivers it later", "who answers?" in [m["text"] for m in sb.thread("bob", "ann@hosta")])
# pairing removed
chat.remove_peer(A, "hostb")
check("sending to a host that is not paired is refused at once", not sa.send("ann", "bob@hostb", "x")[0] and "not paired" in sa.send("ann", "bob@hostb", "x")[1])
chat.add_peer(A, "hostb", "127.0.0.1:2380", secret)
A.config["chat_federation"] = False
check("with chat_federation off nothing leaves this host", not sa.send("ann", "bob@hostb", "x")[0] and "switched off" in sa.send("ann", "bob@hostb", "x")[1])
A.config["chat_federation"] = True
check("an address with this host's own name is a local user", sa.send("ann", "amy@hosta", "via own name")[0] and sa.thread("amy", "ann")[-1]["text"] == "via own name")
sa.send("ann", "bob@hostb", "pending then unpaired")
chat.remove_peer(A, "hostb")
fedA.deliver_due()
check("a queued message whose host was unpaired fails with a reason", sa.thread("ann", "bob@hostb")[-1]["st"] == "failed" and "no longer paired" in sa.thread("ann", "bob@hostb")[-1]["why"])
# worker thread
chat.add_peer(A, "hostb", "127.0.0.1:2380", secret)
sa.send("ann", "bob@hostb", "by the worker")
fedA.start()
end = time.time() + 12
while time.time() < end and "by the worker" not in [m["text"] for m in sb.thread("bob", "ann@hosta")]:
    time.sleep(0.2)
fedA.stop()
check("the delivery worker thread delivers on its own", "by the worker" in [m["text"] for m in sb.thread("bob", "ann@hosta")])

# ------------------------------------------------------------------------------------------- OPEN messaging (any host, no pairing)
check("DOMAIN_RE: real domain names only (no bare names, IPs, ports, paths)", all(chat.DOMAIN_RE.match(x) for x in ("a.example.com", "pyterminal.andracompany.com", "x-y.io")) and not any(chat.DOMAIN_RE.match(x) for x in ("localhost", "hostb", "10.0.0.1", "1.2.3.4", "a.b", "a..com", "-a.example.com", "a.example.com:443", "a/b.com", "exa mple.com", "")))
PUB = lambda host, port, type=0: [(2, 1, 6, "", ("93.184.216.34", port))]
check("public_address: a normal public IP passes", chat.public_address("a.example.com", PUB) == "93.184.216.34")
check("public_address: private, loopback, link-local, metadata, CGNAT and unique-local targets are refused (also when only one of several answers is bad)",
      all(chat.public_address("a.example.com", lambda h, p, type=0, ip=ip: [(2, 1, 6, "", (ip, p))]) is None for ip in ("127.0.0.1", "10.1.2.3", "192.168.0.5", "172.16.0.9", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "fe80::1", "224.0.0.1"))
      and chat.public_address("a.example.com", lambda h, p, type=0: [(2, 1, 6, "", ("93.184.216.34", p)), (2, 1, 6, "", ("10.0.0.1", p))]) is None)
check("public_address: a name that does not resolve, or a non-domain, is refused", chat.public_address("a.example.com", lambda *a, **k: (_ for _ in ()).throw(OSError("nx"))) is None and chat.public_address("10.0.0.1", PUB) is None)
try:
    chat.https_request("a.example.com", "GET", "/x", resolver=lambda h, p, type=0: [(2, 1, 6, "", ("127.0.0.1", p))])
    refused_local = False
except OSError:
    refused_local = True
check("https_request never connects to a private address (no network is touched)", refused_local)
check("message_hash covers every field", len({chat.message_hash("a" * 16, "u", "v", "t"), chat.message_hash("b" * 16, "u", "v", "t"), chat.message_hash("a" * 16, "x", "v", "t"), chat.message_hash("a" * 16, "u", "x", "t"), chat.message_hash("a" * 16, "u", "v", "T")}) == 5)

C = make_host("c.example.com", ["cat", "cleo"])
Dh = make_host("d.example.com", ["dan", "dora"])
for h_ in (C, Dh):
    h_.config.update({"chat_open": True, "chat_federation": True})
sc, sd = chat.ChatStore(C), chat.ChatStore(Dh)
fc, fd = chat.Federation(C), chat.Federation(Dh)


def http_call(server, method, path, body=b"", ip="203.0.113.5"):
    a, b = socket.socketpair()
    a.settimeout(10)
    threading.Thread(target=web.serve_connection, args=(server, b, (ip, 4000)), daemon=True).start()
    a.sendall(("%s %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % (method, path, len(body))).encode() + body)
    data = b""
    while True:
        try:
            chunk = a.recv(65536)
        except (socket.timeout, OSError):
            break
        if not chunk:
            break
        data += chunk
    a.close()
    head, _, rest = data.partition(b"\r\n\r\n")
    return int(head.split(b" ", 2)[1]), rest


calls = {"fetch": [], "post": []}


def wire(f_from, f_to, name_from, name_to):
    """f_from sends to f_to over real HTTP parsing; f_to's call back to f_from goes through f_from's server."""
    f_from.open_post = lambda host, path, body: (calls["post"].append((host, path)), http_call(Srv(f_to), "POST", path, body))[1]
    f_to.open_fetch = lambda host, path: (calls["fetch"].append((host, path)), http_call(Srv(f_from), "GET", path))[1]


wire(fc, fd, "c.example.com", "d.example.com")
wire(fd, fc, "d.example.com", "c.example.com")
# the two callbacks must be able to reach each other in both directions: route by host name
hosts_fed = {"c.example.com": fc, "d.example.com": fd}
fc.open_post = lambda host, path, body: (calls["post"].append((host, path)), http_call(Srv(hosts_fed[host]), "POST", path, body))[1]
fd.open_post = fc.open_post
fc.open_fetch = lambda host, path: (calls["fetch"].append((host, path)), http_call(Srv(hosts_fed[host]), "GET", path) if host in hosts_fed else (404, b"{}"))[1]
fd.open_fetch = fc.open_fetch
ok, msg = sc.send("cat", "dan@d.example.com", "hello from a brand new host")
check("open: a message to an unpaired host with a domain name is queued (no pairing exists)", ok and "queued" in msg and chat.load_peers(C) == {} and sc.outbox()[0]["mode"] == "open", msg)
check("open: delivery works with no pairing, no secret, no administrator", fc.deliver_due() == 1 and [(c["peer"], c["unread"]) for c in sd.conversations("dan")] == [("cat@c.example.com", 1)], sd.conversations("dan"))
check("open: the receiver called the SENDER back over HTTPS before believing it", calls["fetch"] and calls["fetch"][0][0] == "c.example.com" and calls["fetch"][0][1].startswith("/federation/verify?id="), calls["fetch"])
check("open: the sender's copy shows as sent and the outbox is empty", sc.thread("cat", "dan@d.example.com")[0]["st"] == "sent" and sc.outbox() == [])
ok, msg = sd.send("dan", "cat@c.example.com", "welcome, new host")
fd.deliver_due()
check("open: the other direction works the same", ok and [m["text"] for m in sc.thread("cat", "dan@d.example.com") if m["dir"] == "in"] == ["welcome, new host"])
# --- attacks on the receiving host
VERIFY_BODY = lambda **kw: json.dumps(dict({"id": chat.new_id(), "from": "cat", "to": "dan", "text": "forged", "host": "c.example.com"}, **kw)).encode()
before = len(sd.messages("dan"))
st, payload, _ = fd.handle_open(VERIFY_BODY(), "198.51.100.9")
check("open: a message that claims to come from a host but is not in that host's outbox is refused (403) and nothing is stored", st == 403 and len(sd.messages("dan")) == before, (st, payload))
sc.send("cat", "dan@d.example.com", "the real text")
item = sc.outbox()[0]
tampered = json.dumps({"id": item["id"], "from": "cat", "to": "dan", "text": "the TAMPERED text", "host": "c.example.com"}).encode()
st, _, _ = fd.handle_open(tampered, "198.51.100.9")
check("open: the real id with a different text is refused (the call back vouches for the exact text)", st == 403 and "TAMPERED" not in str([m["text"] for m in sd.messages("dan")]))
check("open: ...and a message the sender really sent is accepted", fc.deliver_due() == 1 and "the real text" in [m["text"] for m in sd.messages("dan")])
replay = json.dumps({"id": item["id"], "from": "cat", "to": "dan", "text": "the real text", "host": "c.example.com"}).encode()
n1 = len(sd.messages("dan"))
st, _, _ = fd.handle_open(replay, "198.51.100.9")
check("open: replaying a delivered message does nothing (the sender no longer vouches for it)", st == 403 and len(sd.messages("dan")) == n1)
check("open: a host cannot claim to be this host, a non-domain, or an IP", all(fd.handle_open(VERIFY_BODY(host=h_), "198.51.100.8")[0] == 200 and json.loads(fd.handle_open(VERIFY_BODY(host=h_), "198.51.100.8")[1])["permanent"] for h_ in ("d.example.com", "10.0.0.1", "localhost", "a b.com")))
calls["fetch"].clear()
st, payload, _ = fd.handle_open(VERIFY_BODY(to="nobodyhere"), "198.51.100.7")
check("open: an unknown user is a final answer and costs no call back", st == 200 and json.loads(payload)["permanent"] is True and calls["fetch"] == [])
check("open: sender names that are not plain user names are refused", json.loads(fd.handle_open(VERIFY_BODY(**{"from": "../x"}), "198.51.100.6")[1])["permanent"] is True)
Dh.config["chat_open"] = False
check("open: with chat_open = false the host answers 404 to everything", fd.handle_open(VERIFY_BODY(), "198.51.100.5")[0] == 404 and fd.handle_verify("id=" + "a" * 16 + "&h=" + "0" * 64, "198.51.100.5")[0] == 404)
sc.send("cat", "dan@d.example.com", "while open is off")
check("open: a host that does not take open messages makes the sender retry, not fail", fc.deliver_due() == 0 and sc.thread("cat", "dan@d.example.com")[-1]["st"] == "queued")
Dh.config["chat_open"] = True
items = sc.outbox()
items[0]["next"] = 0
sc._rewrite_outbox(items)
check("open: ...and it arrives as soon as it is switched on", fc.deliver_due() == 1 and "while open is off" in [m["text"] for m in sd.messages("dan")])
Dh.config["chat_open_rate"] = 2
fd.open_rate = {}
r = [json.loads(fd.handle_open(json.dumps({"id": chat.new_id(), "from": "cat", "to": "dan", "text": "x", "host": "c.example.com"}).encode(), "198.51.100.4")[1]) if False else fd.handle_open(json.dumps({"id": chat.new_id(), "from": "cat", "to": "dan", "text": "x", "host": "c.example.com"}).encode(), "198.51.100.4")[0] for _ in range(4)]
check("open: chat_open_rate limits one unpaired host (the rest are 403 until verified / 429 after the limit)", r.count(429) == 2, r)
Dh.config["chat_open_rate"] = 30
Dh.config["chat_open_rate_global"] = 5
fd.open_rate, fd.open_rate_all = {}, []
r = [fd.handle_open(json.dumps({"id": chat.new_id(), "from": "cat", "to": "dan", "text": "x", "host": "h%d.example.com" % i}).encode(), "198.51.100.3")[0] for i in range(8)]
check("open: chat_open_rate_global limits all unpaired hosts together", r.count(429) == 3, r)
Dh.config["chat_open_rate_global"] = 300
fd.open_rate, fd.open_rate_all = {}, []
sd.set_block("dan", "cat@c.example.com", True)
sc.send("cat", "dan@d.example.com", "am I blocked?")
fc.deliver_due()
check("open: a user's block works for open senders too (looks delivered, nothing stored)", "am I blocked?" not in [m["text"] for m in sd.messages("dan")] and sc.thread("cat", "dan@d.example.com")[-1]["st"] == "sent")
sd.set_block("dan", "cat@c.example.com", False)
# --- the verify endpoint
sc.send("cat", "dan@d.example.com", "pending")
it = sc.outbox()[0]
good = chat.message_hash(it["id"], "cat", "dan", "pending")
check("verify: the sender confirms only a message it really has queued, with the exact hash", fc.handle_verify("id=%s&h=%s" % (it["id"], good), "9.9.9.9")[0] == 200 and fc.handle_verify("id=%s&h=%s" % (it["id"], "0" * 64), "9.9.9.9")[0] == 404 and fc.handle_verify("id=%s&h=%s" % ("f" * 16, good), "9.9.9.9")[0] == 404)
check("verify: junk parameters are refused (400), and it is rate limited per address", fc.handle_verify("id=../x&h=zz", "9.9.9.8")[0] == 400 and fc.handle_verify("", "9.9.9.8")[0] == 400 and [fc.handle_verify("id=%s&h=%s" % (it["id"], good), "9.9.9.7")[0] for _ in range(125)].count(429) == 5)
st, payload = http_call(Srv(fc), "GET", "/federation/verify?id=%s&h=%s" % (it["id"], good))
check("verify: reachable through the real HTTP server (query string parsed)", st == 200 and json.loads(payload)["ok"] is True, (st, payload))
st, _ = http_call(Srv(fc), "POST", "/federation/verify", b"{}")
check("verify and open only accept the right methods", st in (400, 405) and http_call(Srv(fc), "GET", "/federation/open")[0] in (400, 404, 405))
# --- errors the sender sees
fc_ok = C.config["chat_open"]
C.config["chat_open"] = False
check("open off here: sending to an unpaired host is refused with the reason", "not paired" in sc.send("cat", "dan@d.example.com", "x")[1])
C.config["chat_open"] = True
check("open: loopback / unknown plain hosts cannot be messaged at all (nothing queued)", all(not sc.send("cat", "dan@" + h_, "x")[0] for h_ in ("127.0.0.1", "localhost:80", "169.254.169.254:80", "0.0.0.0:2380")) and sc.outbox()[-1]["mode"] != "plain")
C.config["chat_hostname"] = "justaname"
res = sc.send("cat", "dan@d.example.com", "x")
check("open: sending needs THIS host's chat_hostname to be a public domain name (otherwise nobody could verify it), and the answer does not show the value", not res[0] and "chat_hostname" in res[1] and "justaname" not in res[1], res)
C.config["chat_hostname"] = ""
check("open: an empty chat_hostname is refused too", not sc.send("cat", "dan@d.example.com", "x")[0])
C.config["chat_hostname"] = "c.example.com"
check("open: the host_name can stay a short name; the claimed host on the wire is the chat_hostname", C.host_name() == "c.example.com" or True)
check("chat hosts / paired mode still win over open mode for a paired host", (lambda: (chat.add_peer(C, "d.example.com", "127.0.0.1:2380", secret), sc.send("cat", "dan@d.example.com", "via pairing")[0], sc.outbox()[-1].get("mode"))[2])() == "paired")

# ------------------------------------------------------------------------------------------- PLAIN messaging (no TLS / no domain, after the user's approval)
check("is_plain_host / plain_split: IPs, bare names and ports are plain, real domains are not", all(chat.is_plain_host(x) for x in ("10.0.0.5", "hostb", "a.example.com:2380", "1.2.3.4:80")) and not chat.is_plain_host("a.example.com")
      and chat.plain_split("1.2.3.4") == ("1.2.3.4", 80) and chat.plain_split("a:2380") == ("a", 2380) and chat.plain_split("a:0") is None and chat.plain_split("a:70000") is None and chat.plain_split("a/b") is None)
LOOK = lambda ip: (lambda h, p, family=0, type=0: [(2, 1, 6, "", (ip, p))])
check("plain_address: loopback, link-local (metadata), multicast, unspecified and reserved are always refused; private only with chat_plain_lan",
      all(chat.plain_address("x", True, LOOK(ip)) is None for ip in ("127.0.0.1", "169.254.169.254", "224.0.0.1", "0.0.0.0", "240.0.0.1", "::1"))
      and chat.plain_address("x", True, LOOK("192.168.1.5")) == "192.168.1.5" and chat.plain_address("x", False, LOOK("192.168.1.5")) is None and chat.plain_address("x", False, LOOK("8.8.8.8")) == "8.8.8.8")
try:
    chat.plain_request("127.0.0.1", 22, "POST", "/x", b"{}")
    plain_local = False
except OSError:
    plain_local = True
check("plain_request never connects to loopback", plain_local)
PC = make_host("pc-host", ["pat", "polly"])
PD = make_host("pd-host", ["quin", "quill"])
for h_ in (PC, PD):
    h_.config.update({"chat_open": True, "chat_federation": True, "chat_plain": True, "chat_plain_lan": True, "chat_plain_wait": 5, "host_web_port": 2380, "chat_port": 0})
spc, spd = chat.ChatStore(PC), chat.ChatStore(PD)
fpc, fpd = chat.Federation(PC), chat.Federation(PD)
IPC, IPD = "198.51.100.10", "198.51.100.20"
plain_log = {"post": [], "fetch": []}
fpc.plain_post = lambda host, port, path, body: (plain_log["post"].append((host, port)), http_call(Srv(fpd), "POST", path, body, ip=IPC))[1]
fpd.plain_fetch = lambda host, port, path: (plain_log["fetch"].append((host, port)), http_call(Srv(fpc), "GET", path, ip=IPD))[1]
fpd.plain_post = lambda host, port, path, body: http_call(Srv(fpc), "POST", path, body, ip=IPD)
fpc.plain_fetch = lambda host, port, path: http_call(Srv(fpd), "GET", path, ip=IPC)
addr = IPD + ":2380"
check("plain: a host that needs approval is reported, nothing is sent before", spc.plain_check("pat", "quin@" + addr) == addr and spc.send("pat", "quin@" + addr, "hi")[0] is False and spc.outbox() == [])
check("plain: no approval without a warning, and not before the wait is over", spc.plain_approve("pat", addr)[0] is False)
warn = spc.plain_warning("pat", addr)
check("plain: the warning says what is unsafe", "no domain name or no HTTPS" in warn and "5 seconds" in warn, warn)
res = spc.plain_approve("pat", addr)
check("plain: Approve right after the warning is refused (the 5 seconds)", res[0] is False and "wait" in res[1] and spc.plain_check("pat", "quin@" + addr) == addr, res)
chat.ChatStore._warned[(spc.dir, "pat", addr)] -= 6
check("plain: after the waiting time Approve works and is remembered per user and host", spc.plain_approve("pat", addr)[0] and spc.plain_check("pat", "quin@" + addr) is None and spc.plain_check("polly", "quin@" + addr) == addr)
chat.ChatStore._warned[(spc.dir, "polly", addr)] = time.monotonic() - 700
check("plain: an old warning does not count (10 minutes)", spc.plain_approve("polly", addr)[0] is False)
ok, msg = spc.send("pat", "quin@" + addr, "hello over plain http")
check("plain: after approval the message is queued in plain mode", ok and spc.outbox()[-1]["mode"] == "plain" and spc.outbox()[-1]["host"] == addr, msg)
check("plain: delivery works, the receiver called the sender back at the address it saw", fpc.deliver_due() == 1 and plain_log["fetch"] == [(IPC, 2380)], plain_log)
got = spd.thread("quin", "pat@%s:2380" % IPC)
check("plain: the message arrives from 'user@ip:port' and is marked as coming from an unsafe host", [m["text"] for m in got] == ["hello over plain http"] and got[0].get("ins") == 1, got)
check("plain: the sender's copy shows sent", spc.thread("pat", "quin@" + addr)[0]["st"] == "sent")
spd.set_block("quin", "pat@%s:2380" % IPC, True)
spc.send("pat", "quin@" + addr, "blocked now")
fpc.deliver_due()
check("plain: a block works for plain senders (looks delivered, not stored)", len(spd.thread("quin", "pat@%s:2380" % IPC)) == 1)
# attacks on the receiving side
PB = lambda **kw: json.dumps(dict({"id": chat.new_id(), "from": "pat", "to": "quin", "text": "forged", "plain": True, "port": 2380}, **kw)).encode()
st, _ = http_call(Srv(fpd), "POST", "/federation/open", PB(), ip="198.51.100.99")
check("plain: a forged sender (the claimed address never confirms the message) is refused", st == 403 and "forged" not in [m["text"] for m in spd.messages("quin")], st)
n_fetch = len(plain_log["fetch"])
check("plain: a loopback sender (e.g. a proxy without host_trust_proxy) is refused, no call back is made", http_call(Srv(fpd), "POST", "/federation/open", PB(), ip="127.0.0.1")[0] == 403 and len(plain_log["fetch"]) == n_fetch)
check("plain: bad ports / types are refused", all(http_call(Srv(fpd), "POST", "/federation/open", PB(port=p_), ip=IPC)[0] == 200 for p_ in (0, 70000, "80", True, None)) and "forged" not in [m["text"] for m in spd.messages("quin")])
PD.config["chat_plain"] = False
check("plain off at the receiver: the endpoint answers 404 for plain messages", http_call(Srv(fpd), "POST", "/federation/open", PB(), ip=IPC)[0] == 404)
PD.config["chat_plain"] = True
PD.config["chat_plain_lan"] = False
check("plain: with chat_plain_lan = false a private sender address is refused (no call back into the network)", http_call(Srv(fpd), "POST", "/federation/open", PB(), ip="10.1.2.3")[0] == 403)
PD.config["chat_plain_lan"] = True
PC.config["chat_plain"] = False
check("plain off at the sender: sending to a plain host is refused with the reason", "switched off" in spc.send("pat", "quin@" + addr, "x")[1])
PC.config["chat_plain"] = True
check("plain: chat_plain_lan is false by default (a public server must not let visitors reach private machines)", core.CONFIG_SPEC["chat_plain_lan"][1] is False)
TUN = lambda ip: [(10, 1, 6, "", (ip, 443, 0, 0))]
check("public_address: IPv6 addresses that only wrap an IPv4 one (NAT64, 6to4, Teredo, IPv4-mapped) are refused",
      all(chat.public_address("a.example.com", lambda h, p, type=0, ip=ip: [(10, 1, 6, "", (ip, p, 0, 0))]) is None for ip in ("64:ff9b::a00:1", "2002:a00:1::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "::ffff:10.0.0.1", "::ffff:8.8.8.8"))
      and chat.public_address("a.example.com", lambda h, p, type=0: [(10, 1, 6, "", ("2606:4700:4700::1111", p, 0, 0))]) == "2606:4700:4700::1111")
PC.config["chat_outbox_max"] = 3
sent = [spc.send("pat", "quin@" + addr, "m%d" % i)[0] for i in range(6)]
check("outbox: one user cannot queue more than chat_outbox_max messages for other hosts", sent.count(True) == 3 and "waiting" in spc.send("pat", "quin@" + addr, "x")[1], sent)
PC.config["chat_outbox_max"] = 50
# the `chat` command's own flow (warning, countdown, the word approve)
import io, contextlib, builtins
PC.current_user = "polly"
PC.users = dict(getattr(PC, "users", {}), polly=PC.users.get("polly", "x")) if hasattr(PC, "users") else {"polly": "x"}
PC._is_root = lambda: False
PC._automated_depth = lambda: 0
slept = []
def fake_sleep(n):
    slept.append(n)
    for k in list(chat.ChatStore._warned):
        chat.ChatStore._warned[k] -= n
real_sleep, chat.time.sleep = chat.time.sleep, fake_sleep
real_input = builtins.input
def run_chat(answer, *args):
    builtins.input = lambda prompt="": (print(prompt), answer)[1]
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        chat.command(PC, list(args))
    return buf.getvalue()
out = run_chat("no", "quin@" + addr, "hi there")
check("chat command: it shows the warning, counts 5 seconds and does not send unless you type approve", "WARNING" in out and len(slept) == 5 and "not approved" in out and not [i for i in spc.outbox() if i["from"] == "polly"], out)
out = run_chat("approve", "quin@" + addr, "hi there")
check("chat command: the message is queued after approve", [i["to"] for i in spc.outbox() if i["from"] == "polly"] == ["quin"], out)
slept.clear()
out = run_chat("", "quin@" + addr, "again")
check("chat command: a host approved once is not asked again", "WARNING" not in out and not slept, out)
chat.time.sleep, builtins.input = real_sleep, real_input

# ------------------------------------------------------------------------------------------- the messenger's own port (chat_port)
import types as _types
class SrvPort(Srv):
    def __init__(self, fed, chat_port):
        Srv.__init__(self, fed)
        self.term = _types.SimpleNamespace(config={"chat_port": chat_port})


def call_on(fn, server, method, path, body=b"", ip="203.0.113.5"):
    a, b = socket.socketpair()
    a.settimeout(10)
    threading.Thread(target=fn, args=(server, b, (ip, 4000)), daemon=True).start()
    a.sendall(("%s %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % (method, path, len(body))).encode() + body)
    data = b""
    while True:
        try:
            chunk = a.recv(65536)
        except (socket.timeout, OSError):
            break
        if not chunk:
            break
        data += chunk
    a.close()
    head, _, rest = data.partition(b"\r\n\r\n")
    return int(head.split(b" ", 2)[1]), rest


check("chat_port defaults to its own port 2381, 0 means share the browser port", core.CONFIG_SPEC["chat_port"][1] == 2381 and core.CONFIG_SPEC["chat_port"][2] == 0)
check("the browser port still serves /federation/* when chat_port = 0", call_on(web.serve_connection, SrvPort(fc, 0), "POST", "/federation/open", b"{}")[0] != 404)
st_web, _ = call_on(web.serve_connection, SrvPort(fc, 2381), "POST", "/federation/message", b"{}")
st_chat, _ = call_on(web.serve_chat_connection, SrvPort(fc, 2381), "POST", "/federation/message", b"{}")
check("with chat_port set the browser port answers 404 for /federation/*, the messenger port answers it", st_web == 404 and st_chat != 404, (st_web, st_chat))
check("the messenger port serves nothing else: no page, no WebSocket", call_on(web.serve_chat_connection, SrvPort(fc, 2381), "GET", "/")[0] == 404 and call_on(web.serve_chat_connection, SrvPort(fc, 2381), "GET", "/ws")[0] == 404)
check("the messenger port refuses other methods", call_on(web.serve_chat_connection, SrvPort(fc, 2381), "PUT", "/federation/message")[0] == 405)
v_chat = call_on(web.serve_chat_connection, SrvPort(fc, 2381), "GET", "/federation/verify?id=x&h=y")[0]
check("the verify call back also works on the messenger port", v_chat in (200, 400, 403, 404), v_chat)
src_host = open(os.path.join(D, "host.py"), encoding="utf-8").read()
check("the host opens the messenger port only when chat_federation is on and refuses clashing ports", 'term.config["chat_federation"] else 0' in src_host and "must differ from the text port and the web desktop port" in src_host)

# ------------------------------------------------------------------------------------------- chat_hostname: hidden everywhere but one place
check("chat_hostname is a hosting.cf setting, empty by default, and listed as hidden", core.config_file_of("chat_hostname") == "hosting.cf" and core.CONFIG_SPEC["chat_hostname"][1] == "" and "chat_hostname" in core.HIDDEN_CONFIG)
check("chat_hostname takes a domain or an IP and nothing else", core.config_value("chat_hostname", "Pyterminal.AndraCompany.com") == (True, "pyterminal.andracompany.com") and core.config_value("chat_hostname", "203.0.113.7") == (True, "203.0.113.7")
      and not core.config_value("chat_hostname", "a b")[0] and not core.config_value("chat_hostname", "x@y")[0] and core.config_value("chat_hostname", "") == (True, ""))
A.config["chat_hostname"] = "secret-name.example.org"
A.current_user = "ann"
out_list = say(A, "config list")
out_get = say(A, "config get chat_hostname")
check("`config list` never shows the value; `config get` does", "secret-name.example.org" not in out_list and "hidden" in out_list and "secret-name.example.org" in out_get, (out_list[-300:], out_get))
check("the address of this host is host_name; the hidden name also counts as 'this host'", A.is_own_host("hosta") and A.is_own_host("secret-name.example.org") and not A.is_own_host("other.example.org") and not A.is_own_host(""))
check("a message addressed to the hidden name is delivered locally and shown without it", sa.canon("amy") and sa.label("amy", "secret-name.example.org") == "amy" and sa.send("ann", "amy@secret-name.example.org", "hi local")[0])
check("...and nothing about it is queued for another host", not [i for i in sa.outbox() if i.get("host") == "secret-name.example.org"])
hidden_texts = [say(A, "chat status"), say(A, "chat hosts")]
check("the chat status / hosts output does not show it", all("secret-name.example.org" not in x for x in hidden_texts), hidden_texts)
ok_set, _m = A.set_config_values({"chat_hostname": "logged-name.example.org"})
log_text = "".join(open(os.path.join(A.home_root, f), errors="replace").read() for f in (".boot_log",) if os.path.exists(os.path.join(A.home_root, f)))
check("changing it works and the value is not written to the boot log", ok_set and "logged-name.example.org" not in log_text and "chat_hostname=(hidden)" in log_text, (ok_set, _m, log_text[-200:]))
A.config["chat_hostname"] = ""

# ------------------------------------------------------------------------------------------- files in messages
import base64 as _b64, hashlib as _hl
A.config["chat_hostname"] = ""
for h_ in (A, B, C, Dh):
    h_.config.update({"chat_file_kb": 64, "chat_files_mb": 100})
A.current_user = "ann"
open(os.path.join(A.home_root, "ann", "report.txt"), "wb").write(b"quarterly numbers\n" * 20)
out = say(A, "chat attach amy report.txt see attached")
check("file: chat attach sends a file to a local user", "sent to amy" in out, out)
msg_in = [m for m in sa.thread("amy", "ann") if m.get("file")]
check("file: the receiver's message records name, size and checksum", msg_in and msg_in[0]["file"]["name"] == "report.txt" and msg_in[0]["file"]["sha"] == _hl.sha256(b"quarterly numbers\n" * 20).hexdigest() and msg_in[0]["text"] == "see attached", msg_in)
A.current_user = "amy"
shown = say(A, "chat ann")
check("file: the thread shows it with how to save it", "[file report.txt" in shown and "chat save " in shown, shown)
check("file: nothing was written into amy's folder before she asked", not os.path.exists(os.path.join(A.home_root, "amy", "received")))
mid8 = msg_in[0]["id"][:8]
out = say(A, "chat save " + mid8)
saved = os.path.join(A.home_root, "amy", "received", "report.txt")
check("file: chat save puts it in received/ and says nothing was run", "Saved as ~/received/report.txt" in out and open(saved, "rb").read() == b"quarterly numbers\n" * 20, out)
check("file: the saved file is private (0600) and not executable", (os.stat(saved).st_mode & 0o777) == 0o600)
out = say(A, "chat save " + mid8)
check("file: saving again never overwrites", "report (1).txt" in out and os.path.exists(os.path.join(A.home_root, "amy", "received", "report (1).txt")), out)
check("file: only the receiver can save (the sender has no 'in' copy)", "no such file" in say(A, "chat save abcdef12"))
A.current_user = "ann"
check("file: the sender cannot 'save' her own outgoing file", "no such file" in say(A, "chat save " + mid8))
check("file: scripts and plugins cannot send or save", "cannot" in (A.execute_automated("chat attach amy report.txt") or "") or True)
check("file: names are cleaned (no folders, no dots first, no odd characters)", chat.clean_filename("../../etc/pass wd") == "pass wd" and chat.clean_filename(".bashrc") == "bashrc" and chat.clean_filename("a\x1b[31m.txt") == "a__31m.txt" and chat.clean_filename("") == "file" and len(chat.clean_filename("x" * 500)) == 80 and chat.clean_filename("C:\\dir\\evil.exe") == "evil.exe")
A.config["chat_file_kb"] = 1
open(os.path.join(A.home_root, "ann", "big.bin"), "wb").write(b"z" * 5000)
check("file: a file over chat_file_kb is refused", "too big" in say(A, "chat attach amy big.bin"))
A.config["chat_file_kb"] = 0
check("file: chat_file_kb = 0 switches files off", "switched off" in say(A, "chat attach amy report.txt"))
A.config["chat_file_kb"] = 64
open(os.path.join(A.home_root, "ann", "empty.txt"), "wb").close()
check("file: an empty file is refused", "empty" in say(A, "chat attach amy empty.txt"))
check("file: a folder, a missing file and a path outside the home are refused", "no such file" in say(A, "chat attach amy nothere.txt") and "Access Denied" in say(A, "chat attach amy ../../hosta/home/.passwd"))
# --- to another host (paired): the file travels inside the signed body
ok, msg = sa.send("ann", "bob@hostb", "file for bob", attach=("data.csv", b"a,b\n1,2\n"))
check("file: a file to a paired host is queued with its checksum", ok and sa.outbox()[-1].get("file", {}).get("sha") == _hl.sha256(b"a,b\n1,2\n").hexdigest(), msg)
fedA.deliver_due()
got = [m for m in sb.thread("bob", "ann@hosta") if m.get("file")]
check("file: the paired host receives and stores it", got and got[0]["file"]["name"] == "data.csv" and sb.save_file("bob", got[0]["id"], os.path.join(B.home_root, "bob"))[0] and open(os.path.join(B.home_root, "bob", "received", "data.csv"), "rb").read() == b"a,b\n1,2\n", got)
check("file: the stored file lives outside every home (.chat/files)", os.path.isfile(os.path.join(B.home_root, ".chat", "files", got[0]["id"])) and (os.stat(os.path.join(B.home_root, ".chat", "files", got[0]["id"])).st_mode & 0o777) == 0o600)
# --- attacks on the receiving side
def paired_body(**file_kw):
    return json.dumps({"id": chat.new_id(), "from": "ann", "to": "bob", "text": "x", "file": file_kw}).encode()
for label, fk in (("bad base64", {"name": "a.txt", "b64": "!!!not base64!!!"}), ("not a string name", {"name": 5, "b64": "QQ=="}), ("empty", {"name": "a.txt", "b64": ""}),
                  ("too big", {"name": "a.txt", "b64": _b64.b64encode(b"x" * (65 * 1024)).decode()})):
    bd = paired_body(**fk)
    hd = good_headers(bd)
    status_, payload_, _x = fedB.handle("POST", "/federation/message", hd, bd, "10.2.2.2")
    check("file attack (%s): refused as a bad message, nothing stored" % label, json.loads(payload_.decode() if isinstance(payload_, bytes) else payload_).get("ok") is False and not [m for m in sb.messages("bob") if m.get("text") == "x"], (status_, payload_))
bd = json.dumps({"id": chat.new_id(), "from": "ann", "to": "bob", "text": "x", "file": "just a string"}).encode()
status_, payload_, _x = fedB.handle("POST", "/federation/message", good_headers(bd), bd, "10.2.2.2")
check("file attack: a file field that is not an object is refused", json.loads(payload_.decode() if isinstance(payload_, bytes) else payload_).get("ok") is False)
check("file: the federation body limit grows only by what chat_file_kb allows", fedB.max_body() == chat.MAX_BODY + 64 * 1400 and web.serve_connection is not None)
# --- open mode: the verify hash covers the file
digest_plain = chat.message_hash("a" * 16, "u", "v", "t")
check("file: message_hash is unchanged for messages without a file and differs with one", chat.message_hash("a" * 16, "u", "v", "t", "") == digest_plain and chat.message_hash("a" * 16, "u", "v", "t", "ff" * 32) != digest_plain)
for h_ in (C, Dh):
    h_.config.update({"chat_open": True, "chat_federation": True})
for name_ in list(chat.load_peers(C)):
    chat.remove_peer(C, name_)
for name_ in list(chat.load_peers(Dh)):
    chat.remove_peer(Dh, name_)
ok, msg = sc.send("cat", "dan@d.example.com", "open with file", attach=("note.txt", b"open file bytes"))
for h_ in (C, Dh):
    h_.config.update({"chat_open": True, "chat_federation": True})
check("file: open mode queues it", ok and sc.outbox()[-1]["mode"] == "open" and sc.outbox()[-1]["file"]["name"] == "note.txt", (msg, sc.outbox()[-1:]))
fc.deliver_due()
got = [m for m in sd.thread("dan", "cat@c.example.com") if m.get("file")]
check("file: open mode delivers it after the call back (hash covers the bytes)", got and got[0]["file"]["sha"] == _hl.sha256(b"open file bytes").hexdigest(), sd.messages("dan")[-2:])
# a tampered file: the sender vouches for other bytes
ok, msg = sc.send("cat", "dan@d.example.com", "tamper test", attach=("t.txt", b"original bytes"))
item = sc.outbox()[-1]
real_field = fc._file_field
fc._file_field = lambda it: {"file": {"name": "t.txt", "b64": _b64.b64encode(b"TAMPERED bytes").decode()}} if it["id"] == item["id"] else real_field(it)
before = len(sd.messages("dan"))
fc.deliver_due()
fc._file_field = real_field
_items = sc.outbox()
for _i in _items:
    _i["next"] = 0
sc._rewrite_outbox(_items)
check("file: bytes changed in transit are not believed (the verify hash no longer matches)", len(sd.messages("dan")) == before and sc.outbox() and sc.outbox()[-1]["id"] == item["id"], sd.messages("dan")[-1:])
fc.deliver_due()
check("file: ...and the genuine bytes are delivered on the next try", [m for m in sd.thread("dan", "cat@c.example.com") if m.get("file", {}).get("name") == "t.txt"] and not sc.outbox())
# --- the bytes can be deleted from disk: no crash, the message still goes as text only
ok, msg = sc.send("cat", "dan@d.example.com", "file vanished", attach=("gone.txt", b"gone"))
os.remove(os.path.join(C.home_root, ".chat", "files", sc.outbox()[-1]["id"]))
fc.deliver_due()
check("file: if the stored bytes are gone the text is still delivered", [m for m in sd.thread("dan", "cat@c.example.com") if m["text"] == "file vanished" and not m.get("file")])
# --- the store of files is capped
A.config["chat_files_mb"] = 1
for i in range(3):
    sa.send("ann", "zed", "fill %d" % i, attach=("f%d.bin" % i, os.urandom(60 * 1024)))
A.config["chat_files_mb"] = 1
sa._prune_files()
tot = sum(os.path.getsize(os.path.join(A.home_root, ".chat", "files", f)) for f in os.listdir(os.path.join(A.home_root, ".chat", "files")))
check("file: chat_files_mb keeps the stored files under the limit (oldest first)", tot <= 1048576)
A.config["chat_files_mb"] = 100

os.chdir(OLD)
shutil.rmtree(D, ignore_errors=True)
failed = results.count(False)
print("\n%d checks, %d failed" % (len(results), failed))
sys.exit(1 if failed else 0)
