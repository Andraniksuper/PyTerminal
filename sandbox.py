"""
sandbox.py - run a plugin nobody approved in a locked-down child process.

A plugin that an administrator approved (`host approve`, by SHA-256) is trusted and runs inside TerminalOS as it
always did. Every OTHER plugin (and, on a shared host with host_user_plugins = sandbox, a visitor's own plugin) runs
here instead:

    parent (TerminalOS)                          worker (python -I -S sandbox.py --worker)
    ---------------------                        ------------------------------------------
    pm flash x.py  -- source code ------------>  exec(code) with a tiny API
    shell: `hello` -- {"call": "hello"} ------>  runs the plugin's function, its print() is sent back
    prints the output  <---- {"out": ...} ----

What the worker can do: compute, print, read the logged-in user's own folder, register commands, ask the user a
question (`input`) and run a few read-only commands (terminal_run: ls, cat, pwd, ...). What it cannot do:

  * write, create, rename, delete or change ANY file (RLIMIT_FSIZE = 0, and every write / mutating call is refused),
  * read anything outside the user's folder and the Python installation (other users, home/.passwd, the program),
  * start programs, fork, use the network, load native code (ctypes), or change its limits,
  * register GUI apps, ask for root or open permission shells (those need an approved plugin),
  * run for long or use much memory (a wall-clock deadline per call, CPU and memory limits).

HOW it is enforced (several layers, none of them perfect on its own):
  1. a separate process with a tiny environment, no inherited descriptors and limits (CPU, memory, file size, files);
  2. a Python audit hook (sys.addaudithook) inside the worker that refuses writes, programs, sockets and reads outside
     the allowed folders; it cannot be removed once installed, and the dangerous modules are made unimportable;
  3. on macOS the worker is also started under `sandbox-exec` (deny network, deny file writes, deny fork) when that works.
This is defence in depth against buggy or curious plugins, NOT a proof against a determined attacker who can run
arbitrary Python: on Linux there is no operating-system layer here (the systemd unit of the shipped host adds one).

The worker never imports main.py, so it cannot reach the Terminal object, the accounts or the key pool.
"""
import json
import os
import re
import select
import subprocess
import sys
import threading
import time

READ_ONLY_COMMANDS = frozenset({"ls", "cat", "pwd", "whoami", "date", "echo", "help", "hostname", "who", "quota", "uptime"})
BANNED_MODULES = ("ctypes", "_ctypes", "subprocess", "_posixsubprocess", "socket", "_socket", "ssl", "_ssl", "multiprocessing",
                  "_multiprocessing", "pty", "webbrowser", "resource", "sqlite3", "_sqlite3", "mmap", "http.client",
                  "urllib.request", "smtplib", "ftplib", "telnetlib", "asyncio", "xmlrpc.client", "ensurepip", "tkinter", "_tkinter")
BANNED_PREFIXES = ("ctypes.", "subprocess.", "socket.", "shutil.", "pty.", "webbrowser.", "tempfile.", "sqlite3.", "resource.",
                   "os.exec", "os.spawn", "os.posix_spawn", "os.fork", "os.system", "os.kill", "os.setuid", "os.setgid",
                   "os.setgroups", "os.chroot", "os.remove", "os.rename", "os.mkdir", "os.rmdir", "os.chmod", "os.chown",
                   "os.lchown", "os.lchmod", "os.chflags", "os.link", "os.symlink", "os.truncate", "os.utime", "os.mkfifo",
                   "os.mknod", "os.setxattr", "os.removexattr", "os.startfile", "os.nice",
                   "os.setpriority", "os.sched", "signal.", "sys.settrace", "sys.setprofile", "sys.monitoring", "syslog.",
                   "code.", "winreg.", "msvcrt.", "ctypes")
READ_CHECKED = ("os.listdir", "os.scandir", "os.chdir", "os.fwalk", "glob.glob", "os.walk")
WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_APPEND", "O_CREAT", "O_TRUNC")
MAX_MESSAGE = 1 << 20
MAX_OUTPUT = 1 << 20
OS_SANDBOX_PROFILE = ("(version 1)(allow default)(deny network*)(deny file-write*)(deny process-fork)"
                      "(allow file-write* (literal \"/dev/null\") (literal \"/dev/dtracehelper\") (regex #\"^/dev/tty\"))")


# ---------------------------------------------------------------------------------------------------------- worker side
def _worker():
    import builtins
    sys.dont_write_bytecode = True
    proto_in = os.fdopen(os.dup(0), "r", encoding="utf-8", newline="\n")
    proto_out = os.fdopen(os.dup(1), "w", encoding="utf-8", newline="\n")
    null = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(null, fd)
    send_lock, read_lock = threading.Lock(), threading.Lock()

    def send(msg):
        with send_lock:
            try:
                proto_out.write(json.dumps(msg) + "\n")
                proto_out.flush()
            except (OSError, ValueError):
                os._exit(0)

    def recv():
        with read_lock:
            line = proto_in.readline()
        if not line:
            os._exit(0)
        return json.loads(line)

    class Out:
        encoding = "utf-8"

        def write(self, text):
            text = str(text)
            if text:
                send({"t": "out", "v": text})
            return len(text)

        def flush(self):
            pass

        def isatty(self):
            return False

    out = Out()
    sys.stdout = sys.stderr = out
    first = recv()
    if first.get("t") != "load":
        os._exit(2)
    home = os.path.realpath(first["home"])
    name = str(first.get("name", "plugin"))
    limits = first.get("limits", {})
    _set_limits(limits)
    commands = {}
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name)[:60].lstrip(".") or "plugin"

    def register_command(cname, handler, help_text=None):
        if not isinstance(cname, str) or not cname or not cname.isascii() or not cname.isalnum() or not callable(handler):
            print("rejected command name %r (letters and digits only, and a function)" % (cname,))
            return
        commands[cname.lower()] = handler
        send({"t": "reg", "name": cname, "help": None if help_text is None else str(help_text)[:300]})

    def denied(what):
        def f(*a, **k):
            print("%s needs an approved plugin (it is not available in the plugin sandbox)." % what)
            return False
        return f

    def terminal_run(line):
        send({"t": "run", "line": str(line)[:1000]})
        reply = recv()
        return str(reply.get("v", "")) if reply.get("t") == "result" else ""

    def user_home():
        return home

    def plugin_dir(shared=False):
        base = os.path.join(os.path.dirname(home), ".plugin_shared") if shared else os.path.join(home, ".plugin_data")
        return os.path.join(base, safe)

    def resolve_path(p):
        target = os.path.realpath(os.path.join(home, str(p)))
        if target == home or target.startswith(home + os.sep):
            return target
        print("Access Denied: path is outside your home directory.")
        return None

    def ask(prompt=""):
        send({"t": "ask", "v": str(prompt)[:300]})
        reply = recv()
        if reply.get("t") == "eof":
            raise EOFError
        return str(reply.get("v", ""))

    granted = set(first.get("perms", []))

    def data_call(op, name="", text=""):
        send({"t": "data", "op": op, "name": str(name)[:80], "text": str(text)[:1 << 19]})
        reply = recv()
        if reply.get("t") != "result" or reply.get("err"):
            raise OSError(str(reply.get("err", "no answer"))[:200])
        return str(reply.get("v", ""))

    def no_data(*a, **k):
        raise OSError("this plugin was not allowed to keep data (permission own-data)")

    def register_app_refused(*a, **k):
        print("register_app: apps for sandboxed plugins are not available yet (an approved plugin can have apps).")
        return False

    builtins.input = ask
    _install_guard(home)
    namespace = {"register_command": register_command, "register_app": register_app_refused if "apps" in granted else denied("register_app"),
                 "request_gui": denied("request_gui"),
                 "require_root": denied("require_root"), "terminal_run": terminal_run, "key_list": [], "user_home": user_home,
                 "plugin_dir": plugin_dir, "resolve_path": resolve_path, "__name__": "plugin", "__builtins__": builtins,
                 "save_data": (lambda name, text: data_call("write", name, text)) if "own-data" in granted else no_data,
                 "load_data": (lambda name: data_call("read", name)) if "own-data" in granted else no_data,
                 "delete_data": (lambda name: data_call("delete", name)) if "own-data" in granted else no_data,
                 "list_data": (lambda: [n for n in data_call("list").split("\n") if n]) if "own-data" in granted else no_data}
    try:
        os.chdir(home)
        exec(compile(first.get("code", ""), name, "exec"), namespace)
        send({"t": "loaded"})
    except BaseException as e:                                 # the plugin's own start-up failed
        send({"t": "loaded", "err": "%s: %s" % (type(e).__name__, e)})
    while True:
        msg = recv()
        if msg.get("t") != "call":
            continue
        handler = commands.get(str(msg.get("cmd", "")).lower())
        try:
            if handler is None:
                print("no such command in this plugin")
            else:
                handler([str(a) for a in msg.get("args", [])][:200])
        except BaseException as e:
            print("plugin error: %s: %s" % (type(e).__name__, e))
        send({"t": "done"})


def _set_limits(limits):
    try:
        import resource
    except ImportError:
        return
    for kind, soft in (("RLIMIT_FSIZE", 0), ("RLIMIT_CORE", 0), ("RLIMIT_CPU", int(limits.get("cpu", 120))),
                       ("RLIMIT_NOFILE", 64), ("RLIMIT_AS", int(limits.get("memory_mb", 256)) << 20)):
        try:
            res = getattr(resource, kind)
            _old_soft, hard = resource.getrlimit(res)
            if hard != resource.RLIM_INFINITY and soft > hard:
                soft = hard
            resource.setrlimit(res, (soft, soft))
        except (ValueError, OSError, AttributeError):
            pass                                              # not every system supports every limit


def _install_guard(home):
    """After this nothing can undo it: the audit hook stays for the life of the process."""
    prefixes = {os.path.realpath(p) for p in (sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix) if p}
    try:
        import sysconfig
        prefixes.update(os.path.realpath(p) for p in sysconfig.get_paths().values() if p)
    except Exception:
        pass
    allowed = tuple(sorted(prefixes | {home, os.path.realpath(os.devnull), "/dev/urandom", "/dev/random",
                                       "/usr/share/zoneinfo", "/etc/localtime", "/private/etc/localtime"}))
    write_mask = 0
    for flag in WRITE_FLAGS:
        write_mask |= getattr(os, flag, 0)
    for module in BANNED_MODULES:
        sys.modules[module] = None                            # `import x` now raises ImportError
    realpath = os.path.realpath
    fsdecode = os.fsdecode

    def readable(path):
        try:
            real = realpath(fsdecode(path))
        except (TypeError, ValueError, OSError):
            return False
        return any(real == a or real.startswith(a + "/") for a in allowed)

    def hook(event, args):
        if event == "open":
            path, mode, flags = args
            if isinstance(path, int):
                return
            if (isinstance(flags, int) and flags & write_mask) or (isinstance(mode, str) and any(c in mode for c in "wax+")):
                raise PermissionError("plugin sandbox: plugins cannot write files")
            if not readable(path):
                raise PermissionError("plugin sandbox: that path is outside your folder")
            return
        if event == "import":
            where = str(args[1] or "")
            if str(args[0]) in BANNED_MODULES or any(
                    s in os.path.basename(where) for s in ("_ctypes", "_socket", "_posixsubprocess", "_multiprocessing", "_ssl")):
                raise ImportError("plugin sandbox: the module '%s' is not available to a sandboxed plugin" % args[0])
            return
        if event in READ_CHECKED:
            if args and args[0] is not None and not isinstance(args[0], int) and not readable(args[0]):
                raise PermissionError("plugin sandbox: that path is outside your folder")
            return
        for bad in BANNED_PREFIXES:
            if event.startswith(bad):
                raise PermissionError("plugin sandbox: %s is not allowed" % event)

    sys.addaudithook(hook)


# ---------------------------------------------------------------------------------------------------------- parent side
_LIVE = set()
_LIVE_LOCK = threading.Lock()
_OS_SANDBOX = {"ok": None}                  # None = not tried yet, True / False after the first start


def _clean(text):
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", str(text))


def os_sandbox_available():
    return sys.platform == "darwin" and os.path.exists("/usr/bin/sandbox-exec")


def close_all():
    with _LIVE_LOCK:
        workers = list(_LIVE)
    for w in workers:
        w.close()


import atexit
atexit.register(close_all)


class SandboxedPlugin:
    """One worker process for one plugin file of the logged-in user."""

    def __init__(self, term, source, code, home, granted=frozenset()):
        self.term, self.source, self.code, self.home = term, source, code, home
        self.granted = frozenset(p for p in granted if p in ("own-data", "apps"))        # what the person allowed AND the sandbox can enforce
        self.proc = None
        self.buf = b""
        self.lock = threading.RLock()
        self.dead = ""
        self.commands = []
        self.layers = "audit hook + limits"

    # ---- life cycle
    def _argv(self, use_os):
        worker = os.path.abspath(__file__)
        argv = [sys.executable, "-I", "-S", "-B", worker, "--worker"]
        if use_os:
            argv = ["/usr/bin/sandbox-exec", "-p", OS_SANDBOX_PROFILE] + argv
        return argv

    def _spawn(self, use_os):
        env = {"PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8", "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"}
        self.proc = subprocess.Popen(self._argv(use_os), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     cwd=self.home, env=env, close_fds=True, start_new_session=True)
        self.buf = b""

    def start(self):
        """Load the plugin in a fresh worker. Returns (ok, error text). Commands it registered are in self.commands."""
        if os.name == "nt":
            return False, "the plugin sandbox needs macOS or Linux; on Windows switch it off to run plugins (commands sandbox off)"
        cfg = self.term.config
        limits = {"cpu": max(10, int(cfg.get("sandbox_call_seconds", 20)) * 6), "memory_mb": int(cfg.get("sandbox_memory_mb", 256))}
        want_os = os_sandbox_available() and _OS_SANDBOX["ok"] is not False
        for use_os in ([True, False] if want_os else [False]):
            try:
                self._spawn(use_os)
            except OSError as e:
                return False, "could not start the sandbox (%s)" % (e.strerror or type(e).__name__)
            self._send({"t": "load", "code": self.code, "name": self.source, "home": self.home, "limits": limits, "perms": sorted(self.granted)})
            ok, err = self._pump(float(cfg.get("sandbox_call_seconds", 20)), loading=True)
            if use_os and self.dead and not self.commands and "start" in self.dead:
                _OS_SANDBOX["ok"] = False                      # the OS sandbox does not work here: use the other layers only
                self._kill()
                self.dead = ""
                continue
            if use_os:
                _OS_SANDBOX["ok"] = True
                self.layers = "audit hook + limits + operating-system sandbox"
            with _LIVE_LOCK:
                _LIVE.add(self)
            return ok, err
        return False, "could not start the sandbox"

    def _send(self, msg):
        try:
            self.proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
            self.proc.stdin.flush()
        except (OSError, ValueError):
            self.dead = self.dead or "the sandbox process ended"

    def _kill(self):
        proc, self.proc = self.proc, None
        if proc is None:
            return
        try:
            os.killpg(proc.pid, 9)
        except (OSError, AttributeError):
            try:
                proc.kill()
            except OSError:
                pass
        for pipe in (proc.stdin, proc.stdout):
            try:
                pipe.close()
            except (OSError, AttributeError):
                pass
        try:
            proc.wait(timeout=2)
        except Exception:
            pass

    def close(self):
        with self.lock:
            self.dead = self.dead or "closed"
            self._kill()
        with _LIVE_LOCK:
            _LIVE.discard(self)

    # ---- talking to the worker
    def _readmsg(self, deadline):
        """The next message of the worker, or None when the deadline passes / the process ends."""
        while b"\n" not in self.buf:
            if self.proc is None:
                return None
            wait = deadline - time.monotonic()
            if wait <= 0:
                return None
            ready, _, _ = select.select([self.proc.stdout], [], [], min(wait, 0.5))
            if not ready:
                if self.proc.poll() is not None and not select.select([self.proc.stdout], [], [], 0)[0]:
                    return None
                continue
            chunk = os.read(self.proc.stdout.fileno(), 65536)
            if not chunk:
                return None
            self.buf += chunk
            if len(self.buf) > MAX_MESSAGE and b"\n" not in self.buf:
                return {"t": "toobig"}
        line, _, self.buf = self.buf.partition(b"\n")
        try:
            msg = json.loads(line.decode("utf-8", "replace"))
            return msg if isinstance(msg, dict) else {}
        except ValueError:
            return {}

    def _pump(self, seconds, loading=False):
        """Handle the worker's messages until it is done with the load / the call. Returns (ok, error text)."""
        deadline = time.monotonic() + seconds
        written = 0
        while True:
            msg = self._readmsg(deadline)
            if msg is None:
                timed_out = self.proc is not None and self.proc.poll() is None
                self.dead = "it ran too long and was stopped" if timed_out else "the sandbox process ended"
                if loading and not timed_out:
                    self.dead = "failed to start"
                self._kill()
                return False, self.dead
            kind = msg.get("t")
            if kind == "out":
                text = _clean(msg.get("v", ""))
                written += len(text)
                if written <= MAX_OUTPUT:
                    sys.stdout.write(text)
                elif written - len(text) <= MAX_OUTPUT:
                    sys.stdout.write("\n[output cut: too much]\n")
            elif kind == "reg":
                self._register(msg)
            elif kind == "ask":
                try:
                    answer = input("[plugin sandbox] " + _clean(msg.get("v", "")))
                    self._send({"t": "line", "v": answer})
                except (EOFError, KeyboardInterrupt):
                    self._send({"t": "eof"})
                deadline = time.monotonic() + seconds          # waiting for the person does not use up the plugin's time
            elif kind == "run":
                self._send({"t": "result", "v": self._run_readonly(str(msg.get("line", "")))})
            elif kind == "data":
                self._send(dict({"t": "result"}, **self._data_op(msg)))
            elif kind == "loaded":
                return (not msg.get("err")), msg.get("err") or ""
            elif kind == "done":
                return True, ""
            elif kind == "toobig":
                self.dead = "it sent too much data and was stopped"
                self._kill()
                return False, self.dead

    def _register(self, msg):
        name = str(msg.get("name", "")).lower()
        if name and name.isascii() and name.isalnum() and name not in self.commands:
            self.commands.append(name)
            hook = getattr(self, "on_register", None)
            if hook:
                hook(name, msg.get("help"))

    # ---- own-data: the worker cannot write; it asks, and THIS process checks the grant, the name, the size and the quota again
    DATA_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,59}$")

    def _data_dir(self):
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", self.source)[:60].lstrip(".") or "plugin"
        return os.path.join(self.home, ".plugin_data", safe)

    def _data_op(self, msg):
        """One own-data request of the worker -> {"v": text} or {"err": reason}. Never trusts the worker."""
        if "own-data" not in self.granted:
            return {"err": "this plugin was not allowed to keep data (permission own-data)"}
        op, name = str(msg.get("op", "")), str(msg.get("name", ""))
        folder = self._data_dir()
        cfg = self.term.config
        max_bytes = int(cfg.get("sandbox_data_kb", 256)) * 1024
        max_files = int(cfg.get("sandbox_data_files", 40))
        try:
            real_home = os.path.realpath(self.home)
            if op == "list":
                names = sorted(n for n in os.listdir(folder) if self.DATA_NAME.match(n) and os.path.isfile(os.path.join(folder, n))) if os.path.isdir(folder) else []
                return {"v": "\n".join(names[:max_files])}
            if not self.DATA_NAME.match(name):
                return {"err": "a data file name is letters, digits, _ . - (at most 60, no folders)"}
            path = os.path.join(folder, name)
            if os.path.islink(path) or os.path.islink(folder):
                return {"err": "links are not followed"}
            if op == "read":
                if not os.path.isfile(path):
                    return {"err": "no such data file"}
                with open(path, "rb") as f:
                    data = f.read(max_bytes + 1)
                return {"v": data[:max_bytes].decode("utf-8", "replace")}
            if op == "delete":
                if os.path.isfile(path):
                    os.remove(path)
                return {"v": ""}
            if op == "write":
                text = str(msg.get("text", ""))
                data = text.encode("utf-8")
                if len(data) > max_bytes:
                    return {"err": "a data file may hold at most %d kB" % (max_bytes // 1024)}
                os.makedirs(folder, mode=0o700, exist_ok=True)
                real = os.path.realpath(folder)
                if not real.startswith(real_home + os.sep):
                    return {"err": "outside your folder"}
                existing = [n for n in os.listdir(folder) if os.path.isfile(os.path.join(folder, n))]
                if name not in existing and len(existing) >= max_files:
                    return {"err": "at most %d data files" % max_files}
                old = os.path.getsize(path) if os.path.isfile(path) else 0
                problem = self.term.storage_problem(path, len(data) - old)
                if problem:
                    return {"err": problem}
                tmp = os.path.join(folder, ".tmp-%d" % os.getpid())
                with open(tmp, "wb") as f:
                    f.write(data)
                os.replace(tmp, path)
                return {"v": ""}
        except OSError as e:
            return {"err": e.strerror or "could not do that"}
        return {"err": "unknown data request"}

    def _run_readonly(self, line):
        try:
            first = line.split(None, 1)[0].lower() if line.strip() else ""
        except ValueError:
            first = ""
        if first not in READ_ONLY_COMMANDS:
            return "terminal_run: '%s' is not available to a sandboxed plugin (approved plugins can run any command)\n" % _clean(first)[:30]
        try:
            return self.term.execute_automated(line, capture=True) or ""
        except Exception as e:
            return "terminal_run: %s\n" % type(e).__name__

    def call(self, name, args):
        """Run one command of the plugin; its output is printed as it arrives."""
        with self.lock:
            if self.dead or self.proc is None:
                print("This sandboxed plugin has stopped (%s). Load it again with: pm flash %s" % (self.dead or "closed", self.source))
                return
            self._send({"t": "call", "cmd": name, "args": list(args)})
            if self.dead:
                print("This sandboxed plugin has stopped (%s). Load it again with: pm flash %s" % (self.dead, self.source))
                return
            ok, err = self._pump(float(self.term.config.get("sandbox_call_seconds", 20)))
            if not ok:
                print("\n[plugin sandbox] %s: %s" % (self.source, err))


if __name__ == "__main__" and "--worker" in sys.argv:
    _worker()
