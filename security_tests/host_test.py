"""Tests for shared hosting (host.py + the remote mode of main.py).

    source venv/bin/activate && python security_tests/host_test.py

No network port is needed: connections are made with socket.socketpair() and each one starts a REAL child process
(`main.py --session`) in a throw-away copy of the project. The one check that uses a real TCP port skips itself
where binding is not allowed. The real ./home is never touched.
"""
import builtins, contextlib, importlib.util, io, json, os, shutil, socket, sys, tempfile, threading, time

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:400]) if not ok and detail else ""), flush=True)


D = os.path.realpath(tempfile.mkdtemp(prefix="terminalos-hosttest-"))
for f in ("main.py", "host.py", "webdesk.py", "webtk.py", "chat.py", "backup.py", "market.py", "updater.py", "sandbox.py", "hosting.cf"):
    shutil.copy(os.path.join(PROJECT, f), D)
os.makedirs(os.path.join(D, "home"))
OLD = os.getcwd()
os.chdir(D)
sys.path.insert(0, D)
os.environ["CANARY_SECRET"] = "must-not-reach-visitors"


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


admin = core.Terminal()
make_user(admin, "ann")          # the first account is the default administrator
make_user(admin, "bob")
make_user(admin, "carl")
admin._enter_user("ann")
OK_PLUGIN = '''
import os
register_command("ping", lambda a: print("PONG from the approved plugin"), "answers pong")
register_command("envkeys", lambda a: print("ENV:" + ",".join(sorted(os.environ))), "show env")
register_command("limits", lambda a: print("FSIZE:%d" % __import__("resource").getrlimit(__import__("resource").RLIMIT_FSIZE)[0]), "limits")
register_command("addapp", lambda a: print("APP:%s" % register_app("X", lambda w: None)), "tries an app")
register_command("gui", lambda a: print("rejected"), "x")
print("approved plugin loaded; request_gui ->", request_gui("hello"))
'''
open(os.path.join(HOME, "ann", "okplug.py"), "w").write(OK_PLUGIN)
open(os.path.join(HOME, "bob", "evil.py"), "w").write('register_command("pwn", lambda a: print("PWNED"), "x")\nopen("pwned.txt","w").write("x")')
open(os.path.join(HOME, "bob", "x.py"), "w").write("print('hi from run')")

# ------------------------------------------------------------------------------------------- pure helpers
F = host.TelnetFilter
f = F()
check("telnet filter: plain text passes", f.feed(b"hello\n") == b"hello\n")
check("telnet filter: CR LF and CR NUL become one newline", F().feed(b"a\r\nb\r\x00c\rd") == b"a\nb\nc\nd")
check("telnet filter: negotiation (IAC DO ECHO, IAC WILL 1) and subnegotiation are removed", F().feed(b"\xff\xfd\x01hi\xff\xfb\x18\xff\xfa\x18\x00xterm\xff\xf0!") == b"hi!")
check("telnet filter: IAC IAC is a literal 255", F().feed(b"a\xff\xffb") == b"a\xffb")
check("telnet filter: escape sequences and control characters are dropped", F().feed(b"a\x1b[31mb\x03c\x7fd\te") == b"a[31mbcd\te")
f = F()
out = f.feed(b"ab\xff") + f.feed(b"\xfd\x01cd") + f.feed(b"\r") + f.feed(b"\nx")
check("telnet filter: sequences split across packets", out == b"abcd\nx", out)
check("telnet filter: knows when the client speaks telnet (nc does not)", F().feed(b"x") == b"x" and not F().saw_iac and (lambda g: (g.feed(b"\xff\xfb\x01"), g.saw_iac)[1])(F()))
check("to_telnet: newlines become CR LF, existing CR LF is not doubled, 255 is escaped", host.to_telnet(b"a\nb\r\nc\xff") == b"a\r\nb\r\nc\xff\xff")

# ------------------------------------------------------------------------------------------- remote Terminal (in this process)
R = core.Terminal(remote=True)
check("a remote terminal has no run / sandbox / edit / pip / surf / gui / sudo / root / login / admin commands",
      not (set(core.REMOTE_BLOCKED) & set(R.commands)), sorted(set(core.REMOTE_BLOCKED) & set(R.commands)))
check("...but keeps the everyday ones", all(c in R.commands for c in ("ls", "cd", "cat", "write", "mkdir", "rm", "passwd", "who", "commands", "pm", "logout", "exit", "help")))
check("the blocked names stay reserved (a plugin cannot register 'run' or 'root')", all(n in R._builtin_commands for n in ("run", "root", "sudo", "gui")))
out = say(R, "run x.py")
check("a blocked command says so instead of 'not found'", "not available in a remote session" in out, out)
R._enter_user("bob")
check("the remote user's folder and prompt work", R.cwd == os.path.join(HOME, "bob") and R.prompt().startswith("bob@"), R.prompt())
check("an unknown command is still 'not found'", "command not found" in say(R, "nonsense"))
out = say(R, "pm flash evil.py")
check("pm flash of the visitor's OWN file is refused", "not an approved plugin" in out and "pwn" not in R.commands and not os.path.exists(os.path.join(HOME, "bob", "pwned.txt")), out)
check("pm run / pin / remove / restore / audit are not available remotely", all("only 'pm flash" in say(R, "pm " + s) for s in ("pin evil.py", "remove evil.py", "restore", "audit", "unpin x")))
check("path tricks are not approved names either", all("not an approved plugin" in say(R, "pm flash " + n) for n in ("../ann/okplug.py", "/etc/passwd.py", "okplug.py")))
check("the visitor cannot read the administrator's folder", "outside" in say(R, "cat ../ann/okplug.py").lower() or "denied" in say(R, "cat ../ann/okplug.py").lower() or "no such" in say(R, "cat ../ann/okplug.py").lower())

# ---- approving (a local administrator, with their own password)
check("a remote visitor has no `host` command at all", "not available in a remote session" in say(R, "host approve okplug.py"))
bob_local = core.Terminal()
bob_local._enter_user("bob")
check("a standard user cannot use `host` at all", "administrators only" in say(bob_local, "host status"))
out = say(admin, "host approve okplug.py", ["wrong"])
check("approve asks for the administrator's own password", "Authentication failed" in out and not admin.approved_host_plugins(), out)
out = say(admin, "host approve okplug.py", ["pw"])
reg = admin.approved_host_plugins()
check("approve records name, real path and SHA-256", "Approved okplug.py" in out and reg["okplug.py"]["sha256"] and reg["okplug.py"]["path"].endswith("ann/okplug.py") and not reg["okplug.py"]["autoload"], out)
check("the approved list is a private file", (os.stat(os.path.join(HOME, core.HOST_PLUGINS_FILE)).st_mode & 0o777) == 0o600)
check("a script / plugin cannot approve things (the answer must come from the keyboard)", "cannot start or stop" in (lambda: (setattr(admin._ctx, "depth", 1), say(admin, "host approve okplug.py"), setattr(admin._ctx, "depth", 0))[1])())
with contextlib.redirect_stdout(io.StringIO()):
    outside = host.approve_plugin(admin, "../bob/x.py")
check("approving a file outside your own folder is refused", outside[0] is False and "x.py" not in admin.approved_host_plugins(), outside)
check("approving a bad plugin name is refused", host.approve_plugin(admin, "bad name!.py")[0] is False and host.approve_plugin(admin, "missing.py")[0] is False)

out = say(R, "pm flash okplug.py")
check("the visitor can flash the approved plugin by name", "registered new command(s)" in out and "ping" in R.commands and "PONG" in say(R, "ping"), out)
check("...request_gui is False and register_app does nothing remotely", "request_gui -> False" in out and "APP:False" in say(R, "addapp") and not R.gui_apps)
check("...a plugin still cannot take over a built-in name (gui)", "rejected command name 'gui'" in out and "gui" not in R.commands)
check("pm list shows approved plugins", "okplug.py" in say(R, "pm list") and "loaded" in say(R, "pm list"))
open(os.path.join(HOME, "ann", "okplug.py"), "a").write("\n# tampered\n")
R._clear_plugin_commands(); R._plugin_manager.flashed_via_pm.clear()
out = say(R, "pm flash okplug.py")
check("an approved plugin that was changed afterwards is refused", "changed since it was approved" in out and "ping" not in R.commands, out)
open(os.path.join(HOME, "ann", "okplug.py"), "w").write(OK_PLUGIN)
check("...and works again after the administrator approves the new version", "Approved" in say(admin, "host approve okplug.py autoload", ["pw"]) and admin.approved_host_plugins()["okplug.py"]["autoload"])
R._clear_plugin_commands(); R.current_user = None
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    R._enter_user("carl")
check("autoload: approved plugins marked autoload are loaded at remote login", "Approved plugins loaded: okplug.py" in buf.getvalue() and "ping" in R.commands, buf.getvalue())
say(admin, "host unapprove okplug.py")
check("unapprove removes it", "okplug.py" not in admin.approved_host_plugins())
check("`host approved` lists nothing then", "No plugin is approved" in say(admin, "host approved"))

# ---- the remote session loop (login prompts) in this process
def session(inputs, config=None):
    t = core.Terminal(remote=True)
    if config:
        t.config.update(config)
    it = iter(inputs)
    old = builtins.input
    builtins.input = lambda prompt="": next(it)
    buf = io.StringIO()
    try:
        with contextlib.redirect_stdout(buf):
            t.remote_session()
    except StopIteration:
        pass
    finally:
        builtins.input = old
    return t, buf.getvalue()

t, out = session(["bob", "pw", "whoami", "exit"])
check("remote login with the normal account, then the shell, then disconnect", "bob" in out and "Goodbye." in out, out)
t, out = session(["bob", "x", "bob", "y", "bob", "z", "bob", "pw"])
check("three wrong passwords disconnect (no fourth try)", out.count("Authentication failed") == 3 and "Too many failed logins" in out and "Goodbye" not in out, out)
t, out = session(["new", "dave", "pw", "login-never"], None)
check("registering over the network is off by default", "create an account" not in out.split("\n")[1] and t.users.get("dave") is None, out)
t, out = session(["new", "dave", "davepass99", "davepass99", "dave", "davepass99", "exit"], {"host_register": True})
check("with host_register = true a visitor can create an account and log in", "Account 'dave' created" in out and "Goodbye" in out, out)
check("...a self-made account gets no Python environment (no venv folder is built)", not os.path.exists(os.path.join(HOME, "dave", "venv")) and os.path.isdir(os.path.join(HOME, "dave")))
t, out = session(["new", "erin", "short", "short", "new", "erin", "erinpass99", "different99", "exit"], {"host_register": True})
check("a short password or two different ones create nothing", "8 to 200 characters" in out and "do not match" in out and "erin" not in t.users, out)
os.environ["TERMINALOS_PEER"] = "198.51.100.7"
t, out = session(["new", "f1", "pass1234", "pass1234", "new", "f2", "pass1234", "pass1234", "new", "f3", "pass1234", "pass1234", "new", "f4", "pass1234", "pass1234", "exit"], {"host_register": True, "host_register_per_hour": 3})
check("host_register_per_hour: the 4th try from one address in an hour is refused", out.count("created") == 3 and "too many tries" in out and "f4" not in t.users, out)
del os.environ["TERMINALOS_PEER"]
t, out = session(["new", "g1", "pass1234", "pass1234", "exit"], {"host_register": True, "host_max_accounts": 1})
check("host_max_accounts: no room for more accounts is reported", "no room" in out and "g1" not in t.users, out)
os.makedirs(os.path.join(D, "empty", "home"), exist_ok=True)

# ------------------------------------------------------------------------------------------- real child processes over socketpairs
class Client:
    def __init__(self, server, n):
        self.a, b = socket.socketpair()
        self.a.settimeout(0.5)
        self.session = server.handle_connection(b, ("127.0.0.%d" % (n % 200 + 1), 40000 + n))
        self.buf = ""

    def read(self, until, timeout=20):
        end = time.time() + timeout
        while time.time() < end and until not in self.buf:
            try:
                data = self.a.recv(4096)
                if not data:
                    break
                self.buf += data.decode("utf-8", "replace")
            except socket.timeout:
                pass
            except OSError:
                break
        return until in self.buf

    def send(self, text):
        try:
            self.a.sendall(text.encode())
        except OSError:
            pass

    def close(self):
        try:
            self.a.close()
        except OSError:
            pass


def until(cond, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False

server = host.HostServer(admin)
host._SERVER[id(admin)] = server
server.bound = ("127.0.0.1", 0)
server.started = time.time()
admin.config.update({"host_max_sessions": 20, "host_per_ip": 2, "host_idle_minutes": 15})
say(admin, "host approve okplug.py", ["pw"])

c = Client(server, 1)
check("a connection starts a real session process and shows the login prompt", c.read("login: ") and "TerminalOS shared host" in c.buf, c.buf)
check("lines end in CR LF for telnet clients", "\r\n" in c.buf and "\n" not in c.buf.replace("\r\n", ""))
c.send("bob\r\n"); c.read("Password: ")
c.send("pw\r\n")
check("login works over the wire (telnet line endings)", c.read("bob@terminal:~/bob$ "), c.buf[-300:])
check("the server learns who logged in", until(lambda: server.sessions[1].user == "bob"))
until(lambda: "bob" in open(os.path.join(HOME, core.HOST_SESSIONS_FILE)).read())
sess_file = json.load(open(os.path.join(HOME, core.HOST_SESSIONS_FILE)))
check("who-file lists the session (pid, user, address)", sess_file["pid"] == os.getpid() and sess_file["sessions"][0]["user"] == "bob", sess_file)
c.buf = ""
c.send("run x.py\r\n"); c.read("$ ")
check("`run` is blocked for the visitor", "not available in a remote session" in c.buf and "hi from run" not in c.buf, c.buf)
c.buf = ""
for cmd in ("sudo ls", "root", "gui", "edit x.py", "pip list", "surf", "admin list", "rootpw status", "boot status", "config list", "sandbox", "login ann"):
    c.buf = ""
    c.send(cmd + "\r\n"); c.read("$ ")
    if "not available in a remote session" not in c.buf:
        check("blocked: " + cmd, False, c.buf)
        break
else:
    check("sudo, root, gui, edit, pip, surf, admin, rootpw, boot, config, sandbox and login are all refused", True)
c.buf = ""
c.send("write note.txt hello remote\r\n"); c.read("$ ")
c.buf = ""
c.send("cat note.txt\r\n"); c.read("$ ")
check("normal file commands work and write inside the visitor's folder", "hello remote" in c.buf and open(os.path.join(HOME, "bob", "note.txt")).read().strip() == "hello remote", c.buf)
c.buf = ""
c.send("cat ../ann/okplug.py\r\n"); c.read("$ ")
check("the visitor cannot read other people's files", "register_command" not in c.buf, c.buf)
c.buf = ""
c.send("pm flash evil.py\r\n"); c.read("$ ")
check("the visitor cannot load their own plugin", "not an approved plugin" in c.buf and not os.path.exists(os.path.join(HOME, "bob", "pwned.txt")), c.buf)
c.buf = ""
c.send("pm flash okplug.py\r\n"); c.read("$ ")
c.buf = ""
c.send("ping\r\n"); c.read("$ ")
check("the visitor can load the approved plugin", "PONG from the approved plugin" in c.buf, c.buf)
c.buf = ""
c.send("envkeys\r\n"); c.read("$ ")
check("the visitor's process has a tiny environment (no secrets of the host)", "CANARY_SECRET" not in c.buf and "ENV:" in c.buf and "SSH_AUTH_SOCK" not in c.buf, c.buf)
c.buf = ""
c.send("limits\r\n"); c.read("$ ")
check("the visitor's process has a file-size limit", "FSIZE:104857600" in c.buf, c.buf)
c.buf = ""
c.send("who\r\n"); c.read("$ ")
check("who shows the remote visitor", "bob" in c.buf and "127.0.0." in c.buf, c.buf)
check("the child's stderr / tracebacks never reach the visitor", "Traceback" not in c.buf)
pid = server.sessions[1].proc.pid
# a second connection from another address
c2 = Client(server, 2)
c2.read("login: ")
c2.send("carl\r\npw\r\n"); c2.read("carl@terminal:~/carl$ ")
check("several people can be connected at once", until(lambda: len(server.sessions) == 2 and {s.user for s in server.sessions.values()} == {"bob", "carl"}))
until(lambda: "carl" in open(os.path.join(HOME, core.HOST_SESSIONS_FILE)).read())
out = say(admin, "who")
check("`who` on the local side shows local and remote users", "ann" in out and "bob" in out and "carl" in out, out)
c2.send("exit\r\n")
check("`exit` ends the session and the process", c2.read("Goodbye.") and (time.sleep(1.2) or True) and 2 not in server.sessions)
# limits
cs = [Client(server, 10 + i) for i in range(3)]       # .11 .12 .13
for x in cs:
    x.read("login: ", 15)
extra = [Client(server, 3), Client(server, 3), Client(server, 3)]     # the same address (127.0.0.4) three times: limit is 2
extra_text = []
for x in extra:
    x.read("login: ", 10)
    extra_text.append(x.buf)
check("one address cannot hold more than host_per_ip connections", sum("Too many connections from your address" in t for t in extra_text) == 1, extra_text)
admin.config["host_max_sessions"] = len(server.sessions)
full = Client(server, 90)
full.read("full", 5)
check("the total number of sessions is limited (host_max_sessions)", "The host is full" in full.buf, full.buf)
admin.config["host_max_sessions"] = 20
full.close()
for x in extra + cs:
    x.close()
time.sleep(1.5)
# failed logins -> ban
bad = []
for i in range(2):
    x = Client(server, 50)
    x.read("login: ")
    for _ in range(3):
        x.send("bob\r\nwrong\r\n")
        time.sleep(0.2)
    x.read("Too many failed logins", 10)
    bad.append(x.buf)
    time.sleep(0.3)
    x.close()
check("three wrong passwords end the connection", "Too many failed logins" in bad[0], bad[0])
check("repeated failures from one address ban it for a while", server.banned.get("127.0.0.51", 0) > time.time(), server.banned)
x = Client(server, 50)
x.read("Try again later", 5)
check("a banned address is refused at once", "Too many failed logins from your address" in x.buf, x.buf)
x.close()
# idle and login deadline
admin.config["host_login_seconds"] = 1
host.WATCH_INTERVAL = 0.3
server._stop.clear()
threading.Thread(target=server._watchdog, daemon=True).start()
slow = Client(server, 60)
slow.read("login: ")
check("a connection that does not log in is dropped by the deadline", slow.read("Login timed out", 10), slow.buf)
admin.config["host_login_seconds"] = 60
admin.config["host_idle_minutes"] = 0.02
idle = Client(server, 61)
idle.read("login: "); idle.send("bob\r\npw\r\n"); idle.read("$ ")
check("an idle visitor is disconnected", idle.read("idle too long", 10), idle.buf[-200:])
admin.config["host_idle_minutes"] = 15
# kick
k = Client(server, 62)
k.read("login: "); k.send("carl\r\npw\r\n"); k.read("$ ")
sid = [i for i, s in server.sessions.items() if s.ip == "127.0.0.63"][0]
check("`host kick <id>` (administrator) ends a session", "ended" in say(admin, "host kick %d" % sid))
time.sleep(1.5)
check("...the connection closes and the child process is gone", sid not in server.sessions and k.session.proc.poll() is not None, (sid, k.session.proc.poll()))
# process cleanup when the visitor just disconnects
d = Client(server, 70)
d.read("login: "); d.send("bob\r\npw\r\n"); d.read("$ ")
proc = d.session.proc
d.close()
time.sleep(2.5)
check("closing the connection ends the visitor's process (no leftovers)", proc.poll() is not None and not server.sessions.get(d.session.id), proc.poll())
# the log
log = open(os.path.join(HOME, host.LOG_FILE)).read()
check("the host log records connects, logins, failures and the ban - never passwords", "login bob" in log and "failed login" in log and "BANNED" in log and "wrong" not in log and "pw2" not in log)
check("the host log is private", (os.stat(os.path.join(HOME, host.LOG_FILE)).st_mode & 0o777) == 0o600)
server.stop()
check("stopping the host ends every session and removes the who-file", not server.sessions and not os.path.exists(os.path.join(HOME, core.HOST_SESSIONS_FILE)))
check("stale who-file of a dead server is ignored", (open(os.path.join(HOME, core.HOST_SESSIONS_FILE), "w").write(json.dumps({"pid": 999999, "sessions": [{"user": "ghost", "addr": "x"}]})) or True) and "ghost" not in say(admin, "who"))
os.remove(os.path.join(HOME, core.HOST_SESSIONS_FILE))

# ------------------------------------------------------------------------------------------- a real TCP port (skips where binding is not allowed)
try:
    probe = socket.socket(); probe.bind(("127.0.0.1", 0)); probe.close(); can_bind = True
except OSError:
    can_bind = False
if not can_bind:
    print("SKIP real TCP checks: cannot bind a local port here")
else:
    server2 = host.HostServer(admin)
    host._SERVER[id(admin)] = server2
    out = say(admin, "host start 38423", ["pw"])
    check("`host start` listens on 127.0.0.1 only by default", server2.listener is not None and server2.bound == ("127.0.0.1", 38423) and "this computer only" in out, out)
    s = socket.create_connection(("127.0.0.1", 38423), timeout=10)
    s.sendall(b"\xff\xfb\x18\xff\xfd\x01")        # a telnet client's greeting
    buf = b""
    while b"login: " not in buf:
        buf += s.recv(4096)
    s.sendall(b"bob\r\npw\r\n")
    while b"bob@terminal" not in buf:
        buf += s.recv(4096)
    check("a real TCP client (with telnet negotiation) logs in", b"bob@terminal" in buf)
    s.sendall(b"exit\r\n"); s.close()
    check("`host status` lists the running host", "running on 127.0.0.1:38423" in say(admin, "host status"))
    say(admin, "host stop")
    check("`host stop` closes the port", server2.listener is None and "not running" in say(admin, "host status"))
    out = say(admin, "host start --lan")
    check("--lan is refused while config.cf does not allow it", "switched off" in out and server2.listener is None, out)
    admin.config["host_lan"] = True
    out = say(admin, "host start --lan", ["n"])
    check("--lan warns about plain text and asks first; 'n' cancels", "plain text" in out and "Cancelled" in out and server2.listener is None, out)

# ---- two processes with different copies of the account list must not undo each other (stale writes)
sa, sb = core.Terminal(), core.Terminal()                  # both loaded the same files; they stay "stale" from now on
sa.current_user = sb.current_user = "ann"                  # the default administrator may manage the others
ok1, _ = sb.create_account("stalenew", "longpassword1", venv=False)
okp, _ = sa.set_password("bob", "changed-by-A-1")
fresh = core.Terminal()
check("a stale process changing a password does not delete an account another process just made", ok1 and okp and "stalenew" in fresh.users, sorted(fresh.users))
sb.set_password("carl", "changed-by-B-2")
sa.create_account("stalenew2", "longpassword2", venv=False)
fresh = core.Terminal()
check("...nor revert a password another process just changed", fresh.verify_password("carl", "changed-by-B-2")[0] and fresh.verify_password("bob", "changed-by-A-1")[0] and "stalenew2" in fresh.users)
try:
    sa._add_account("StaleNEW", "longpassword3")          # the duplicate check itself (create_account now refuses capitals first)
    okx, mx = True, ""
except ValueError as _e:
    okx, mx = False, str(_e)
check("a name that exists only in the other process's copy is still refused (case-insensitive), after re-reading", not okx and "exists" in mx, mx)
fresh.grant_admin("stalenew")
sa.users.pop("stalenew2", None)
sa.set_password("bob", "changed-by-A-3")
check("a stale process cannot revoke an administrator or resurrect / delete accounts by saving its old copy", "stalenew" in core.Terminal().admins and "stalenew2" in core.Terminal().users)
threads = [threading.Thread(target=lambda i=i: core.Terminal().create_account("racer%d" % i, "longpassword%d" % i, venv=False)) for i in range(8)]
for t_ in threads:
    t_.start()
for t_ in threads:
    t_.join()
check("8 registrations at the same moment all survive (cross-process lock)", all(("racer%d" % i) in core.Terminal().users for i in range(8)), sorted(core.Terminal().users))
fresh.revoke_admin("stalenew")
fresh.users.pop("stalenew", None)

# ---- connection floods: the pending cap, the per-address rate and the silent text connection
class Dummy:
    spawn_args = ()
    proc = None
    def __init__(self, server, conn, addr, sid):
        self.server, self.sock, self.addr, self.id = server, conn, addr, sid
        self.ip = addr[0]
        self.user = None
        self.started = time.time()
        self.last_input = self.started
        self.why = ""
        self.ended_with = None
    def end(self, why):
        self.ended_with = why
        self.server.sessions.pop(self.id, None)
    def notify(self, text):
        pass

fl = host.HostServer(admin)
admin.config.update({"host_max_sessions": 20, "host_per_ip": 5, "host_pending_max": 2, "host_connect_per_minute": 5})
socks = []
def dummy_admit(ip):
    a, b = socket.socketpair()
    socks.extend([a, b])
    return fl.admit(b, (ip, 5000), Dummy)
s1, r1 = dummy_admit("10.9.0.1")
s2, r2 = dummy_admit("10.9.0.2")
s3, r3 = dummy_admit("10.9.0.3")
check("visitors that have not logged in are capped (host_pending_max): the third is refused", s1 and s2 and s3 is None and "busy" in (r3 or ""), (r1, r2, r3))
s1.user = "bob"                                            # one of them logs in: the place is free again
s4, r4 = dummy_admit("10.9.0.4")
check("a visitor that logged in no longer counts as pending", s4 is not None, r4)
fl.sessions.clear()
fl.connects.clear()
admin.config["host_pending_max"] = 50
results_rate = [dummy_admit("10.9.1.1") for _ in range(7)]
for sess, _r in results_rate:
    if sess:
        fl.sessions.pop(sess.id, None)
check("one address may only connect host_connect_per_minute times per minute (the 6th attempt is refused, not banned)",
      [bool(x[0]) for x in results_rate] == [True] * 5 + [False] * 2 and "Too many connection attempts" in results_rate[5][1] and fl.banned.get("10.9.1.1") is None, results_rate)
other, _r = dummy_admit("10.9.1.2")
check("... and other addresses are not affected", other is not None)
fl.sessions.clear()
quiet = Dummy(fl, None, ("10.9.2.1", 1), 901)
quiet.started = quiet.last_input = time.time() - 30
talker = Dummy(fl, None, ("10.9.2.2", 1), 902)
talker.started = time.time() - 30
talker.last_input = time.time() - 2
fl.sessions.update({901: quiet, 902: talker})
host.WATCH_INTERVAL = 0.05
fl._stop.clear()
wd = threading.Thread(target=fl._watchdog, daemon=True)
wd.start()
until(lambda: quiet.ended_with is not None, 5)
fl._stop.set()
check("a text connection that never sends anything is closed after host_pending_idle; one that talked is kept", quiet.ended_with == "sent nothing" and talker.ended_with is None, (quiet.ended_with, talker.ended_with))
for x in socks:
    x.close()

# ---- dashboard and the backup timer
admin.config.update({"host_expire_days": 30, "storage_user_mb": 5})
open(os.path.join(HOME, ".host.log"), "a").write(time.strftime("%Y-%m-%d %H:%M:%S ") + "failed login for 'x' from 1.2.3.4\n"
                                                  + time.strftime("%Y-%m-%d %H:%M:%S ") + "BANNED 1.2.3.4 for 300 s after 5 failed logins\n"
                                                  + "2001-01-01 00:00:00 failed login for 'old' from 1.2.3.4\n")
dash = say(admin, "host dashboard")
check("`host dashboard` shows sessions, storage per account, accounts, the last day of the log, plugins and backups",
      all(w in dash for w in ("SESSIONS", "STORAGE", "ACCOUNTS", "EXPIRING", "LAST 24H", "MESSAGES", "PLUGINS", "BACKUPS", "ann", "bob")), dash)
check("... it counts only the last 24 hours of the log (an entry from 2001 is not counted)",
      host._log_counts(admin, 24)["failed"] + 1 == host._log_counts(admin, 24 * 365 * 30)["failed"] and host._log_counts(admin, 24)["failed"] >= 1
      and ("%d failed logins" % host._log_counts(admin, 24)["failed"]) in dash, dash)
check("... and shows the storage limit as a percentage", "% of 5.0 MB" in dash, dash)
admin.config.update({"host_expire_days": 0, "storage_user_mb": 0})
bk = host.HostServer(admin)
bk.BACKUP_FIRST_DELAY, bk.BACKUP_EVERY = 0.05, 0.2
admin.config["host_backup_hours"] = 1
th = threading.Thread(target=bk._backup_loop, daemon=True)
th.start()
layer = core._load_backup_layer()
until(lambda: layer.list_backups(admin), 8)
rows = layer.list_backups(admin)
check("host_backup_hours: the running host makes a backup when none exists", len(rows) == 1, rows)
time.sleep(1.0)
check("... and does not make another while the newest is younger than that", len(layer.list_backups(admin)) == 1, layer.list_backups(admin))
old_file = os.path.join(layer.backup_dir(admin), rows[0][0])
os.utime(old_file, (time.time() - 7200, time.time() - 7200))
until(lambda: len(layer.list_backups(admin)) == 2, 8)
check("... but makes a new one when the newest is older", len(layer.list_backups(admin)) == 2)
bk._stop.set()
admin.config["host_backup_hours"] = 0
shutil.rmtree(layer.backup_dir(admin), ignore_errors=True)

# ---- host_expire_days: accounts nobody logs in to are removed (the place is freed)
ex = core.Terminal()
for u in ("olga", "pete", "quinn", "ruth"):
    make_user(ex, u)
os.makedirs(os.path.join(HOME, ".chat"), exist_ok=True)
for u in ("olga", "pete", "quinn", "ruth"):
    open(os.path.join(HOME, u, "mine.txt"), "w").write("data of " + u)
open(os.path.join(HOME, ".chat", "pete.jsonl"), "w").write("{}\n")
check("expiry is off by default (nothing happens)", ex.config["host_expire_days"] == 0 and ex.expire_inactive_users() == [] and "pete" in ex.users)
ex.config["host_expire_days"] = 30
check("switching it on removes nobody: every account's clock starts now", ex.expire_inactive_users() == [] and all(u in ex.users for u in ("olga", "pete", "quinn", "ruth")) and os.path.isdir(os.path.join(HOME, ".activity")))
old = time.time() - 40 * 86400
for u in ("olga", "pete", "quinn"):
    os.utime(os.path.join(HOME, ".activity", u), (old, old))
ex.note_activity("quinn")                                  # quinn logged in again
ex.current_user = None
gone = ex.expire_inactive_users()
check("accounts unused for longer than host_expire_days are removed; a recent login keeps one; the administrator is never removed",
      sorted(gone) == ["olga", "pete"] and "quinn" in ex.users and "ruth" in ex.users and "ann" in ex.users and "olga" not in core.Terminal().users, gone)
check("the removed account's folder moves to home/.expired/ with its data (host_expire_keep) and its messages are deleted",
      not os.path.exists(os.path.join(HOME, "pete")) and any(n.startswith("pete-") and os.path.isfile(os.path.join(HOME, ".expired", n, "mine.txt")) for n in os.listdir(os.path.join(HOME, ".expired")))
      and not os.path.exists(os.path.join(HOME, ".chat", "pete.jsonl")))
check("a person who registers the freed name gets an empty home", (lambda: (make_user(ex, "pete"), not os.path.exists(os.path.join(HOME, "pete", "mine.txt")))[1])())
ex.config["host_expire_keep"] = False
os.utime(os.path.join(HOME, ".activity", "quinn"), (old, old))
check("host_expire_keep = false deletes the folder", ex.expire_inactive_users() == ["quinn"] and not os.path.exists(os.path.join(HOME, "quinn")))
admin2 = core.Terminal()
admin2.config["host_expire_days"] = 1
for u in list(admin2.users):
    p = os.path.join(HOME, ".activity", u)
    if os.path.exists(p):
        os.utime(p, (old, old))
before = set(admin2.users)
admin2.expire_inactive_users()
check("administrators and the default administrator are never removed, however long ago they logged in", "ann" in admin2.users)

os.chdir(OLD)
shutil.rmtree(D, ignore_errors=True)
print("\n%d checks, %d failed" % (len(results), results.count(False)))
sys.exit(1 if False in results else 0)
