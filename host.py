"""host.py - TerminalOS shared hosting: several people use ONE TerminalOS over the network at the same time.

This is a layer on top of main.py (like gui.py): main.py stays the only entry point, and `host` is one of its
commands. Administrators start the server at the keyboard:

    host start            listens on this computer only (127.0.0.1)         port from config.cf (host_port)
    host start --lan      listens on the network (only if config.cf says host_lan = true)
                          (with host_web = true it also opens the browser desktop of webdesk.py on host_web_port)
    host start --tls cert.pem key.pem      the same, encrypted
    host status | sessions | kick <id> | stop | log | dashboard | report | doctor
    host approve <plugin.py> [autoload]    allow a plugin of yours in remote sessions (by file hash)
    host unapprove <name> | approved

How it keeps a remote visitor away from the machine:
  * Every connection is its OWN PROCESS (`main.py --session`), started with a small environment, resource limits
    (CPU time, biggest file, open files) and its own process group. A crash or a kick ends only that one.
  * Inside it the visitor gets a Terminal with `remote=True`: no run / sandbox / edit / pip / surf / gui / sudo /
    root / login / admin commands (main.REMOTE_BLOCKED), and `pm flash` only loads plugins an administrator
    approved by SHA-256. Nothing the visitor types ever reaches the process of the person at the keyboard.
  * This server only moves bytes (telnet commands are stripped, control characters removed), and enforces:
    max sessions, per-address limit, a login deadline, an idle timeout, and a temporary ban after failed logins.
  * The wire is plain TCP unless you give --tls: passwords cross it as typed. By default it only listens on
    127.0.0.1; use --lan only on a network you trust (or reach 127.0.0.1 through an SSH tunnel).

Stdlib only; no Tk. The pure helpers (TelnetFilter, to_telnet) are unit-tested without a network.
"""
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import hashlib

import main as core

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
ECHO = 1
BAN_WINDOW = 300                   # failed logins count for this long (the limits themselves are in hosting.cf)
LOG_FILE = ".host.log"
LOG_MAX_BYTES = 200_000
WATCH_INTERVAL = 3.0               # seconds between the idle / login-deadline checks


# ------------------------------------------------------------------------------------------- byte helpers
class TelnetFilter:
    """Turns what a telnet / nc client sends into plain input for the shell: telnet commands are removed, CR LF
    and CR NUL become one newline, and control characters (escape sequences ...) are dropped. No state leaks
    between connections."""

    def __init__(self):
        self.state = 0              # 0 data, 1 saw IAC, 2 skip one option byte, 3 in a subnegotiation, 4 saw IAC in it
        self.after_cr = False
        self.saw_iac = False        # True once the client spoke telnet (nc never does: it must not be sent telnet bytes)

    def feed(self, data):
        out = bytearray()
        for b in data:
            if self.state == 0:
                if b == IAC:
                    self.state = 1
                    self.saw_iac = True
                    continue
                if self.after_cr:
                    self.after_cr = False
                    if b in (10, 0):
                        continue
                if b == 13:
                    out.append(10)
                    self.after_cr = True
                elif b == 10 or b == 9 or b >= 32 and b != 127:
                    out.append(b)
                # every other control character (ESC, backspace, ^C ...) is dropped
            elif self.state == 1:
                if b == IAC:
                    out.append(255)
                    self.state = 0
                elif b in (WILL, WONT, DO, DONT):
                    self.state = 2
                elif b == SB:
                    self.state = 3
                else:
                    self.state = 0
            elif self.state == 2:
                self.state = 0
            elif self.state == 3:
                if b == IAC:
                    self.state = 4
            elif self.state == 4:
                self.state = 0 if b == SE else 3
        return bytes(out)


def to_telnet(data):
    """What the shell printed -> bytes for a telnet / nc client: every newline becomes CR LF, 255 is doubled."""
    return data.replace(b"\r\n", b"\n").replace(bytes([IAC]), bytes([IAC, IAC])).replace(b"\n", b"\r\n")


# ------------------------------------------------------------------------------------------- the server
class Session:
    """One connection and the child process behind it."""
    spawn_args = ()                # extra arguments of `main.py --session` (the web desktop adds --web)

    def __init__(self, server, sock, addr, sid):
        self.server, self.sock, self.addr, self.id = server, sock, addr, sid
        self.ip = addr[0] if addr else "?"
        self.user = None
        self.started = time.time()
        self.last_input = time.time()
        self.proc = None
        self.ended = threading.Event()
        self.why = ""
        self._ctl_r = None
        self.filter = TelnetFilter()

    # ---- starting
    def start(self):
        threading.Thread(target=self._run, name="host-session-%d" % self.id, daemon=True).start()

    def _spawn(self):
        code_dir = self.server.code_dir
        ctl_r, ctl_w = os.pipe()
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "en_US.UTF-8", "PYTHONIOENCODING": "utf-8",
               "PYTHONDONTWRITEBYTECODE": "1", "TERMINALOS_CTL_FD": str(ctl_w),
               "TERMINALOS_PEER": str(self.ip)}

        cpu_seconds = int(self.server.cfg("host_cpu_minutes")) * 60
        file_bytes = int(self.server.cfg("host_file_mb")) << 20
        open_files = int(self.server.cfg("host_open_files"))

        def limits():                  # runs in the child before exec: the visitor's process is small and bounded
            try:
                import resource
                resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
                resource.setrlimit(resource.RLIMIT_FSIZE, (file_bytes, file_bytes))
                soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
                resource.setrlimit(resource.RLIMIT_NOFILE, (min(open_files, hard), hard))
            except Exception:
                pass
        try:
            self.proc = subprocess.Popen(
                [sys.executable, "-u", os.path.join(code_dir, "main.py"), "--session"] + list(self.spawn_args), cwd=code_dir, env=env,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, pass_fds=(ctl_w,),   # nobody reads stderr: a full pipe would freeze the visitor's process
                close_fds=True, start_new_session=True, preexec_fn=limits)
        finally:
            os.close(ctl_w)
        self._ctl_r = ctl_r

    def _run(self):
        try:
            if self.server.tls is not None:
                self.sock.settimeout(10)
                self.sock = self.server.tls.wrap_socket(self.sock, server_side=True)
            self.sock.settimeout(None)
            self._spawn()
            threading.Thread(target=self._control, daemon=True).start()
            threading.Thread(target=self._child_to_client, daemon=True).start()
            self._client_to_child()
        except (OSError, ssl.SSLError, ValueError) as e:
            self.why = self.why or "error: %s" % type(e).__name__
        finally:
            self.end(self.why or "disconnected")

    # ---- the three byte streams
    def _client_to_child(self):
        line = 0
        max_line = self.server.cfg("host_line_chars")
        while not self.ended.is_set():
            data = self.sock.recv(4096)
            if not data:
                return
            self.last_input = time.time()
            clean = self.filter.feed(data)
            keep = bytearray()
            for b in clean:
                if b == 10:
                    line = 0
                    keep.append(b)
                else:
                    line += 1
                    if line <= max_line:             # an endless line is cut, never forwarded
                        keep.append(b)
            if keep:
                self.proc.stdin.write(bytes(keep))
                self.proc.stdin.flush()

    def _child_to_client(self):
        try:
            fd = self.proc.stdout.fileno()
            while not self.ended.is_set():
                data = os.read(fd, 4096)
                if not data:
                    break
                self.sock.sendall(to_telnet(data))
        except OSError:
            pass
        self.end("session finished" if not self.why else self.why)

    def _control(self):
        """Events from the visitor's process: login / fail / logout / noecho."""
        try:
            with os.fdopen(self._ctl_r, "r", encoding="utf-8", errors="replace") as f:
                for raw in f:
                    try:
                        ev = json.loads(raw)
                    except ValueError:
                        continue
                    if not isinstance(ev, dict):
                        continue
                    kind = ev.get("event")
                    if kind == "login" and isinstance(ev.get("user"), str):
                        self.user = core._clean_text(ev["user"], 32)
                        self.server.log("login %s from %s (session %d)" % (self.user, self.ip, self.id))
                        self.server.publish()
                    elif kind == "logout":
                        self.user = None
                        self.server.publish()
                    elif kind == "fail":
                        self.server.note_failure(self.ip, core._clean_text(ev.get("user", ""), 32))
                    elif kind == "noecho":
                        self._echo(not ev.get("on"))
        except (OSError, ValueError):
            pass

    def _echo(self, client_echoes):
        if not self.filter.saw_iac:                # a plain nc client cannot hide its typing; do not send it telnet bytes
            return
        try:
            self.sock.sendall(bytes([IAC, WONT if client_echoes else WILL, ECHO]))
        except OSError:
            pass

    def notify(self, text):
        """Tell the visitor something just before the connection is closed."""
        try:
            self.sock.sendall(("\r\n" + text + "\r\n").encode())
        except OSError:
            pass

    # ---- ending
    def end(self, why="ended"):
        if self.ended.is_set():
            return
        self.ended.set()
        self.why = self.why or why
        if self.proc is not None:
            try:
                os.killpg(self.proc.pid, 15)
            except (OSError, ProcessLookupError):
                pass
            threading.Timer(2.0, self._hard_kill).start()
        try:
            self.sock.close()
        except OSError:
            pass
        self.server.session_ended(self)

    def _hard_kill(self):
        if self.proc is not None and self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, 9)
            except (OSError, ProcessLookupError):
                pass
        if self.proc is not None:
            for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                try:
                    if stream:
                        stream.close()
                except OSError:
                    pass
            try:
                self.proc.wait(timeout=1)
            except Exception:
                pass


class HostServer:
    def __init__(self, term):
        self.term = term                                   # the terminal of the person at the keyboard (config, files)
        self.code_dir = os.path.dirname(os.path.abspath(core.__file__))
        self.home_root = term.home_root
        self.listener = None
        self.web_listener = None                           # the web desktop's port (webdesk.py), or None
        self.web_bound = None
        self.web_pending = 0
        self.chat_listener = None                          # the messenger's own port (chat_port): only /federation/* (webdesk.serve_chat_connection)
        self.chat_bound = None
        self.chat_pending = 0
        self.federation = None                             # chat.Federation: messages between hosts (webdesk.py hands requests to it)
        self.tls = None
        self.sessions = {}
        self.next_id = 1
        self.lock = threading.RLock()
        self.failures = {}                                 # ip -> [times]
        self.banned = {}                                   # ip -> until
        self.connects = {}                                 # ip -> times of its connection attempts in the last minute
        self.started = None
        self.bound = None
        self._stop = threading.Event()
        self._watch = None

    # ---- limits (re-read from the sealed config every time)
    def cfg(self, key):
        return self.term.config[key]

    # ---- life cycle
    def start(self, host, port, tls_files=None, web_port=None, chat_port=None):
        if self.listener is not None:
            raise RuntimeError("the host is already running")
        if tls_files:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(tls_files[0], tls_files[1])
            self.tls = ctx
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
            sock.listen(16)
        except OSError:
            sock.close()
            raise
        sock.settimeout(1.0)
        web = None
        if web_port:
            web = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            web.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                web.bind((host, web_port))
                web.listen(16)
            except OSError:
                web.close()
                sock.close()
                raise
            web.settimeout(1.0)
        chat = None
        if chat_port:
            chat = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            chat.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                chat.bind((host, chat_port))
                chat.listen(16)
            except OSError:
                chat.close()
                if web is not None:
                    web.close()
                sock.close()
                raise
            chat.settimeout(1.0)
        self.listener, self.bound = sock, (host, sock.getsockname()[1])
        self.started = time.time()
        self._stop.clear()
        threading.Thread(target=self._accept_loop, name="host-accept", daemon=True).start()
        if web is not None:
            self.web_listener, self.web_bound = web, (host, web.getsockname()[1])
            threading.Thread(target=self._accept_loop, args=("web_listener", self._web_accept), name="host-web-accept",
                             daemon=True).start()
        if chat is not None:
            self.chat_listener, self.chat_bound = chat, (host, chat.getsockname()[1])
            threading.Thread(target=self._accept_loop, args=("chat_listener", self._chat_accept), name="host-chat-accept",
                             daemon=True).start()
        if web is not None or chat is not None:
            try:
                self.federation = core._load_chat_layer().Federation(self.term)
                if self.cfg("chat_federation"):
                    self.federation.start()                # delivers the outbox; chat_port (or the web port) receives from other hosts
            except ImportError:
                self.federation = None
        self._watch = threading.Thread(target=self._watchdog, name="host-watchdog", daemon=True)
        self._watch.start()
        threading.Thread(target=self._expire_loop, name="host-expire", daemon=True).start()
        threading.Thread(target=self._backup_loop, name="host-backup", daemon=True).start()
        threading.Thread(target=self._update_loop, name="host-update-check", daemon=True).start()
        threading.Thread(target=self._guest_loop, name="host-guests", daemon=True).start()
        self.log("server started on %s:%d%s%s" % (self.bound[0], self.bound[1], " (TLS)" if self.tls else "",
                 ", web desktop on port %d" % self.web_bound[1] if self.web_bound else "")
                 + (", messenger on port %d" % self.chat_bound[1] if self.chat_bound else ""))
        self.publish()

    def _expire_loop(self):
        """host_expire_days: now and every hour, remove accounts nobody logged in to for that long."""
        first = True
        while first or not self._stop.wait(3600):
            first = False
            try:
                if self.term.config["host_guest"] or os.path.isdir(os.path.join(self.term.home_root, core.GUEST_DIR)):
                    guests = self.term.sweep_guests()
                    if guests:
                        self.log("removed %d old guest account(s)" % len(guests))
                gone = self.term.expire_inactive_users()
            except Exception as e:
                self.log("expire check failed: %s" % type(e).__name__)
                continue
            if gone:
                self.log("removed unused accounts: %s" % ", ".join(gone))

    def _backup_loop(self):
        """host_backup_hours: make a backup (backup.py) whenever the newest one is older than that. Checked every
        10 minutes; 0 = off. The archive is as private as home/ itself (0600 in backups/, next to the code)."""
        while not self._stop.wait(self.BACKUP_FIRST_DELAY):
            try:
                hours = int(self.cfg("host_backup_hours"))
                if hours > 0:
                    layer = core._load_backup_layer()
                    rows = layer.list_backups(self.term)
                    if not rows or time.time() - rows[0][2] >= hours * 3600:
                        path, files, total = layer.create(self.term, secrets=True)
                        self.log("backup made: %s (%d files)" % (os.path.basename(path), files))
            except Exception as e:                                # a failing backup must never stop the host
                self.log("backup failed: %s" % type(e).__name__)
            if self._stop.wait(self.BACKUP_EVERY):
                return

    UPDATE_FIRST_DELAY = 60
    GUEST_SWEEP_EVERY = 120

    def _guest_loop(self):
        """Every two minutes: guest accounts of visits that are over (not connected, older than a minute) are removed."""
        while not self._stop.wait(self.GUEST_SWEEP_EVERY):
            try:
                if os.path.isdir(os.path.join(self.term.home_root, core.GUEST_DIR)):
                    gone = self.term.sweep_guests(max_age=60)
                    if gone:
                        self.log("removed %d finished guest account(s)" % len(gone))
            except Exception:
                pass

    def _update_loop(self):
        """host_update_check_hours: look at GitHub for a newer version and leave a notice file for the administrators
        (shown at their login and in `host dashboard`). It only LOOKS: installing stays an administrator's decision."""
        if self._stop.wait(self.UPDATE_FIRST_DELAY):
            return
        while True:
            try:
                hours = int(self.cfg("host_update_check_hours"))
                if hours > 0 and self.term.config["update"]:
                    layer = core._load_updater_layer()
                    rel = layer.latest()
                    data = {"version": layer.shown(rel["version"]), "sha": rel["sha"], "at": int(time.time())}
                    tmp = os.path.join(self.term.home_root, core.UPDATE_NOTICE_FILE + ".tmp%d" % os.getpid())
                    with open(tmp, "w", encoding="utf-8") as f:
                        json.dump(data, f)
                    os.replace(tmp, os.path.join(self.term.home_root, core.UPDATE_NOTICE_FILE))
            except Exception:                                      # no network / GitHub down: try again next time
                pass
            if self._stop.wait(max(3600, int(self.cfg("host_update_check_hours") or 24) * 3600)):
                return

    BACKUP_FIRST_DELAY = 5                                     # seconds after start before the first look (tests make it small)
    BACKUP_EVERY = 600

    def stop(self):
        self._stop.set()
        listener, self.listener = self.listener, None
        web, self.web_listener, self.web_bound = self.web_listener, None, None
        chat, self.chat_listener, self.chat_bound = self.chat_listener, None, None
        if self.federation is not None:
            self.federation.stop()
        for sock in (listener, web, chat):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        for s in list(self.sessions.values()):
            s.end("server stopped")
        self.log("server stopped")
        try:
            os.remove(os.path.join(self.home_root, core.HOST_SESSIONS_FILE))
        except OSError:
            pass

    # ---- connections
    def _accept_loop(self, attr="listener", handler=None):
        handler = handler or self.handle_connection
        while not self._stop.is_set():
            listener = getattr(self, attr)
            if listener is None:
                return
            try:
                conn, addr = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            handler(conn, addr)

    def _web_accept(self, conn, addr):
        """A connection to the web desktop's port: served on its own short-lived thread (see webdesk.py)."""
        with self.lock:
            if self.web_pending >= 32:
                conn.close()
                return
            self.web_pending += 1

        def serve():
            try:
                core._load_webdesk_layer().serve_connection(self, conn, addr)
            except Exception as e:                         # never let one odd connection stop the web port
                self.log("web connection error: %s" % type(e).__name__)
                try:
                    conn.close()
                except OSError:
                    pass
            finally:
                with self.lock:
                    self.web_pending -= 1
        threading.Thread(target=serve, name="host-web-conn", daemon=True).start()

    def _chat_accept(self, conn, addr):
        """A connection to the messenger's port: only /federation/* is answered (see webdesk.serve_chat_connection)."""
        with self.lock:
            if self.chat_pending >= 32:
                conn.close()
                return
            self.chat_pending += 1

        def serve():
            try:
                core._load_webdesk_layer().serve_chat_connection(self, conn, addr)
            except Exception as e:
                self.log("messenger connection error: %s" % type(e).__name__)
                try:
                    conn.close()
                except OSError:
                    pass
            finally:
                with self.lock:
                    self.chat_pending -= 1
        threading.Thread(target=serve, name="host-chat-conn", daemon=True).start()

    def admit(self, conn, addr, factory=None):
        """Apply the limits to a new visitor. Returns (session, None) or (None, reason)."""
        ip = addr[0] if addr else "?"
        with self.lock:
            now = time.time()
            reason = None
            if self.banned.get(ip, 0) > now:
                reason = "Too many failed logins from your address. Try again later."
            elif not self._connect_ok(ip, now):
                reason = "Too many connection attempts from your address. Try again in a minute."
            elif len(self.sessions) >= self.cfg("host_max_sessions"):
                reason = "The host is full. Try again later."
            elif sum(1 for s in self.sessions.values() if s.user is None) >= self.cfg("host_pending_max"):
                reason = "The host is busy right now. Try again in a minute."
            elif sum(1 for s in self.sessions.values() if s.ip == ip) >= self.cfg("host_per_ip"):
                reason = "Too many connections from your address."
            if reason is None:
                sid = self.next_id
                self.next_id += 1
                session = (factory or Session)(self, conn, addr, sid)
                self.sessions[sid] = session
        if reason is not None:
            self.log("refused %s: %s" % (ip, reason))
            return None, reason
        self.log("connect %s (session %d)%s" % (ip, session.id, " [web]" if factory else ""))
        return session, None

    def _connect_ok(self, ip, now):
        """host_connect_per_minute: remember the last minute of connection attempts of each address (bounded)."""
        times = [t for t in self.connects.get(ip, ()) if now - t < 60]
        if len(times) >= self.cfg("host_connect_per_minute"):
            self.connects[ip] = times
            return False
        times.append(now)
        self.connects[ip] = times
        if len(self.connects) > 5000:                       # forget addresses that were quiet for a minute
            for key in [k for k, v in self.connects.items() if not v or now - v[-1] >= 60]:
                del self.connects[key]
        return True

    def handle_connection(self, conn, addr):
        """Accept or refuse one connection (also used directly by tests)."""
        session, reason = self.admit(conn, addr)
        if reason is not None:
            try:
                conn.sendall((reason + "\r\n").encode())
                conn.close()
            except OSError:
                pass
            return None
        session.start()
        self.publish()
        return session

    def session_ended(self, session):
        with self.lock:
            self.sessions.pop(session.id, None)
        self.log("disconnect %s%s (session %d): %s" % (session.user or "-", " from " + session.ip, session.id, session.why))
        self.publish()
        user = session.user
        if user and user.startswith("guest") and os.path.isfile(os.path.join(self.term.home_root, core.GUEST_DIR, user)):
            # the visitor's process is killed with its connection, so the HOST removes the guest account (a moment later,
            # when the process is gone); sweep_guests() in the watchdog loop catches anything this misses
            t = threading.Timer(3.0, lambda: self.term.end_guest(user))
            t.daemon = True
            t.start()

    def note_failure(self, ip, user):
        with self.lock:
            now = time.time()
            times = [t for t in self.failures.get(ip, []) if now - t < BAN_WINDOW] + [now]
            self.failures[ip] = times
            self.log("failed login for '%s' from %s" % (user or "?", ip))
            fails, seconds = self.cfg("host_ban_failures"), self.cfg("host_ban_seconds")
            if len(times) >= fails:
                self.banned[ip] = now + seconds
                self.failures[ip] = []
                self.log("BANNED %s for %d s after %d failed logins" % (ip, seconds, fails))
                for s in list(self.sessions.values()):
                    if s.ip == ip:
                        s.end("banned")

    def _watchdog(self):
        while not self._stop.wait(WATCH_INTERVAL):
            now = time.time()
            idle = self.cfg("host_idle_minutes") * 60
            for s in list(self.sessions.values()):
                if s.user is None and now - s.started > self.cfg("host_login_seconds"):
                    s.notify("Login timed out.")
                    s.end("login timed out")
                elif (s.user is None and not s.spawn_args and s.last_input - s.started < 1
                      and now - s.started > self.cfg("host_pending_idle")):
                    s.end("sent nothing")                       # a text connection that never says anything holds a slot for nothing
                elif now - s.last_input > idle:
                    s.notify("Disconnected: idle too long.")
                    s.end("idle")
                elif s.proc is not None and s.proc.poll() is not None:
                    s.end("session process ended")

    # ---- bookkeeping shown to `who` and `host status`
    def publish(self):
        data = {"pid": os.getpid(), "port": self.bound[1] if self.bound else 0, "web_port": self.web_bound[1] if self.web_bound else 0,
                "chat_port": self.chat_bound[1] if self.chat_bound else 0,
                "started": self.started,
                "local_user": self.term.__dict__.get("_current_user"),
                "sessions": [{"id": s.id, "user": s.user, "addr": "%s:%s" % (s.ip, s.addr[1] if s.addr and len(s.addr) > 1 else "?"),
                              "since": time.strftime("%H:%M", time.localtime(s.started))}
                             for s in sorted(self.sessions.values(), key=lambda s: s.id)]}
        path = os.path.join(self.home_root, core.HOST_SESSIONS_FILE)
        try:
            with open(path + ".tmp", "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(path + ".tmp", path)
        except OSError:
            pass

    def log(self, line):
        path = os.path.join(self.home_root, LOG_FILE)
        try:
            if os.path.exists(path) and os.path.getsize(path) > LOG_MAX_BYTES:
                os.replace(path, path + ".old")
            with open(path, "a", encoding="utf-8") as f:
                f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + core._clean_text(line, 300) + "\n")
            os.chmod(path, 0o600)
        except OSError:
            pass


# ------------------------------------------------------------------------------------------- the `host` command
_SERVER = {}                        # terminal id -> HostServer (one per running TerminalOS)


def server_of(term):
    return _SERVER.get(id(term))


def approve_plugin(term, filename, autoload=False):
    """Record a plugin of the administrator as allowed in remote sessions. Returns (ok, message)."""
    base = os.path.basename(filename)
    if not re.match(r"^[A-Za-z0-9_.-]{1,60}\.py$", base):
        return False, "plugin names are letters, digits, _ . - and end in .py"
    path = term._resolve(filename)
    if path is None:
        return False, "that file is not inside your folder"
    if not os.path.isfile(path):
        return False, "file not found"
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError as e:
        return False, e.strerror
    if len(data) > 2_000_000:
        return False, "the plugin is too big"
    registry = term.approved_host_plugins()
    registry[base] = {"path": os.path.realpath(path), "sha256": hashlib.sha256(data).hexdigest(), "autoload": bool(autoload)}
    ok = _write_registry(term, registry)
    return ok, "" if ok else "could not save the list"


def _write_registry(term, registry):
    path = os.path.join(term.home_root, core.HOST_PLUGINS_FILE)
    try:
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(registry, f, indent=1)
        os.chmod(path + ".tmp", 0o600)
        os.replace(path + ".tmp", path)
        return True
    except OSError:
        return False


def command(term, args):
    """host <start|stop|status|sessions|kick|log|approve|unapprove|approved> ... (administrators only, at the keyboard)"""
    if term.remote:
        print("host: not available in a remote session")
        return
    if term.live:
        print("host: not available in a live session")
        return
    if not term.can_administer():
        print("host: administrators only")
        return
    if term._automated_depth() > 0:
        print("host: scripts, plugins and apps cannot start or stop the host")
        return
    action = args[0].lower() if args else "status"
    server = server_of(term)
    if action == "start":
        _start(term, args[1:], server)
    elif action == "stop":
        if server is None or server.listener is None:
            print("host: not running")
            return
        server.stop()
        print("Host stopped; all remote sessions were ended.")
    elif action in ("status", "sessions", "who"):
        _status(term, server)
    elif action == "kick" and len(args) == 2 and args[1].isdigit():
        s = server.sessions.get(int(args[1])) if server else None
        if s is None:
            print("host: no such session")
        else:
            s.end("kicked by an administrator")
            print("Session %s ended." % args[1])
    elif action == "log":
        _show_log(term, int(args[1]) if len(args) > 1 and args[1].isdigit() else 20)
    elif action == "approve" and len(args) in (2, 3):
        if not term._reauth("Your password (to approve a plugin for remote sessions): "):
            return
        ok, msg = approve_plugin(term, args[1], autoload=len(args) == 3 and args[2].lower() == "autoload")
        print(f"Approved {os.path.basename(args[1])} for remote sessions. Approved plugins run WITHOUT the plugin sandbox (everywhere), exactly as this file is now." if ok else f"host: {msg}")
    elif action == "unapprove" and len(args) == 2:
        registry = term.approved_host_plugins()
        if args[1] not in registry:
            print("host: that plugin is not approved")
            return
        del registry[args[1]]
        print("No longer approved." if _write_registry(term, registry) else "host: could not save the list")
    elif action == "dashboard":
        print("=== HOST DASHBOARD ===")
        print("\n".join(dashboard_lines(term, server)))
    elif action == "report":
        print("\n".join(report_lines(term, server)))
    elif action == "doctor":
        print("\n".join(doctor_lines(term, server)))
    elif action == "peer":
        _peer(term, args[1:])
    elif action == "approved":
        reg = term.approved_host_plugins()
        if not reg:
            print("No plugin is approved for remote sessions.")
        for name, e in sorted(reg.items()):
            print(f"{name:<34} {'autoload ' if e['autoload'] else ''}{e['sha256'][:12]}  {e['path']}")
    else:
        print("usage: host start [--lan] [--tls cert.pem key.pem] [port] | stop | status | dashboard | kick <id> | log [n]\n"
              "       host approve <plugin.py> [autoload] | unapprove <name> | approved\n"
              "       host peer add <name> <host:port> [secret] [--tls] [--cafile f.pem] | peer list | peer remove <name>")


def _peer(term, rest):
    """host peer add|list|remove: the other hosts this one exchanges messages with (see chat.py)."""
    try:
        chat = core._load_chat_layer()
    except ImportError as e:
        print(f"host: the messenger is not available: {e}")
        return
    sub = rest[0].lower() if rest else "list"
    if sub == "list":
        peers = chat.load_peers(term)
        print("This host is named '%s'; messages to other hosts are %s." % (term.host_name(), "on" if term.config["chat_federation"] else "off (chat_federation)"))
        for name, p in sorted(peers.items()):
            print(f"  {name:<20} {p['address']:<28} {'https' if p['tls'] else 'http (readable on the network)'}")
        if not peers:
            print("  no paired hosts. Pair one:  host peer add <their host_name> <their-address:port>")
    elif sub == "add" and len(rest) >= 3:
        name, address, tls, cafile, secret, i = rest[1], rest[2], False, "", None, 3
        while i < len(rest):
            if rest[i] == "--tls":
                tls = True
            elif rest[i] == "--cafile" and i + 1 < len(rest):
                cafile, i = term._resolve(rest[i + 1]) or "", i + 1
                tls = True
            elif secret is None and not rest[i].startswith("-"):
                secret = rest[i]
            else:
                print("host: peer add <name> <host:port> [secret] [--tls] [--cafile f.pem]")
                return
            i += 1
        if not term._reauth("Your password (to pair with a host): "):
            return
        ok, value = chat.add_peer(term, name, address, secret, tls, cafile)
        if not ok:
            print("host: " + value)
            return
        print(f"Paired with '{name.lower()}' at {address}.")
        if secret is None:
            print("The secret (give it to the other host's administrator over a channel you trust):")
            print("  " + value)
        print(f"On the other host (its host_name must be '{name.lower()}'): host peer add {term.host_name()} <this-host-address:port> <the secret>")
        print("Both hosts need chat_federation = true in hosting.cf (then: boot seal); the messenger listens on chat_port.")
    elif sub == "remove" and len(rest) == 2:
        if not term._reauth("Your password (to unpair): "):
            return
        print("Removed." if chat.remove_peer(term, rest[1]) else "host: no such host")
    else:
        print("usage: host peer add <name> <host:port> [secret] [--tls] [--cafile f.pem] | peer list | peer remove <name>")


def start_server(term, lan=False, port=None, tls=None, web=None):
    """Start the host. Asks nothing (the caller already confirmed and re-authenticated). Returns (ok, message)."""
    server = server_of(term)
    if server is not None and server.listener is not None:
        return False, "already running; stop it first"
    if lan and not term.config["host_lan"]:
        return False, ("listening on the network is switched off. An administrator can set  host_lan = true  in "
                       "config.cf (config set host_lan true, then boot seal).")
    if lan and not tls and term.config["host_require_tls"]:
        return False, ("listening on the network needs encryption (host_require_tls = true in hosting.cf): start with  "
                       "host start --lan --tls cert.pem key.pem")
    server = server or HostServer(term)
    _SERVER[id(term)] = server
    web_port = term.config["host_web_port"] if (term.config["host_web"] if web is None else web) else None
    if web_port and web_port == (port or term.config["host_port"]):
        return False, "the web desktop port (host_web_port) must differ from the text port"
    chat_port = int(term.config["chat_port"]) if term.config["chat_federation"] else 0
    if chat_port and chat_port in (port or term.config["host_port"], web_port):
        return False, "the messenger port (chat_port) must differ from the text port and the web desktop port"
    try:
        server.start("0.0.0.0" if lan else "127.0.0.1", port or term.config["host_port"], tls, web_port, chat_port or None)
    except (OSError, RuntimeError, ssl.SSLError) as e:
        return False, f"could not start: {e}"
    return True, ""


def stop_server(term):
    server = server_of(term)
    if server is None or server.listener is None:
        return False
    server.stop()
    return True


def sessions_of(term):
    """[(id, user or None, address, idle seconds)] of the running host."""
    server = server_of(term)
    if server is None or server.listener is None:
        return []
    with server.lock:
        rows = sorted(server.sessions.values(), key=lambda s: s.id)
    return [(s.id, s.user, s.ip, int(time.time() - s.last_input)) for s in rows]


def kick_session(term, sid):
    server = server_of(term)
    s = server.sessions.get(sid) if server else None
    if s is None:
        return False
    s.end("kicked by an administrator")
    return True


def _start(term, rest, server):
    lan, tls, port = False, None, None
    i = 0
    while i < len(rest):
        a = rest[i]
        if a == "--lan":
            lan = True
        elif a == "--tls" and i + 2 < len(rest):
            tls = (rest[i + 1], rest[i + 2])
            i += 2
        elif a.isdigit() and 1024 <= int(a) <= 65535:
            port = int(a)
        else:
            print("usage: host start [--lan] [--tls cert.pem key.pem] [port 1024-65535]")
            return
        i += 1
    if server is not None and server.listener is not None:
        print("host: already running; stop it first")
        return
    if (server is None or server.listener is None) and external_host(term) is not None:
        print("host: it is already running in another process (the system service?). Use  host status")
        return
    if lan and not term.config["host_lan"]:
        print("host: " + start_server(term, True)[1])
        return
    if tls:
        tls = (term._resolve(tls[0]), term._resolve(tls[1]))
        if None in tls:
            return
    if lan:
        print("WARNING: --lan lets other computers connect. Without --tls passwords cross the network as plain text.")
        if input("Listen on the network? (y/n): ").strip().lower() != "y":
            print("Cancelled.")
            return
    if not term._reauth("Your password (to start the host): "):
        return
    ok, message = start_server(term, lan, port, tls)
    if not ok:
        print("host: " + message)
        return
    server = server_of(term)
    where = "the network" if lan else "this computer only"
    print(f"TerminalOS host is up on port {server.bound[1]} ({where}{', encrypted' if tls else ''}).")
    print(f"Connect with:  nc 127.0.0.1 {server.bound[1]}   (or telnet)")
    if server.web_bound:
        print("Web desktop:   %s://127.0.0.1:%d/   (open it in a browser)" % ("https" if tls else "http", server.web_bound[1]))
    print("Remote visitors log in with their normal account. Limits: %d people, %d per address, idle %d min."
          % (term.config["host_max_sessions"], term.config["host_per_ip"], term.config["host_idle_minutes"]))
    approved = term.approved_host_plugins()
    print("Approved plugins for remote sessions: " + (", ".join(sorted(approved)) or "none (visitors can only use the built-in commands)"))


def external_host(term):
    """The host of ANOTHER process (for example the systemd service `main.py --serve`), read from the file it keeps up to
    date: {"pid", "port", "web_port", "started", "sessions": [...]} or None. A shell is its own process, so it cannot see
    that server object; the file (home/.host_sessions.json) is how they talk."""
    try:
        with open(os.path.join(term.home_root, core.HOST_SESSIONS_FILE), "r", encoding="utf-8") as f:
            data = json.load(f)
        pid = int(data["pid"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    if not isinstance(data, dict) or pid == os.getpid():
        return None
    try:
        os.kill(pid, 0)                                   # is that process alive? (signal 0 sends nothing)
    except ProcessLookupError:
        return None
    except PermissionError:
        pass
    return data


def _log_counts(term, hours=24):
    """Events of the last hours in home/.host.log: {"failed", "banned", "refused", "connects"} (reads the end of the file only)."""
    counts = {"failed": 0, "banned": 0, "refused": 0, "connects": 0}
    path = os.path.join(term.home_root, LOG_FILE)
    cutoff = time.time() - hours * 3600
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - LOG_MAX_BYTES))
            lines = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return counts
    for line in lines:
        try:
            when = time.mktime(time.strptime(line[:19], "%Y-%m-%d %H:%M:%S"))
        except ValueError:
            continue
        if when < cutoff:
            continue
        body = line[20:]
        if body.startswith("failed login"):
            counts["failed"] += 1
        elif body.startswith("BANNED"):
            counts["banned"] += 1
        elif body.startswith("refused"):
            counts["refused"] += 1
        elif body.startswith("connect "):
            counts["connects"] += 1
    return counts


def dashboard_lines(term, server=None):
    """One screen of facts for the administrator: connections, storage per account, accounts that will expire,
    the last day of the log, waiting messages, approved plugins and backups. Reads files, so it also works when
    the host runs in another process (the system service)."""
    out = []
    mb = lambda n: "%.1f MB" % (n / 1048576)
    cfg = term.config
    other = external_host(term)
    if server is not None and server.listener is not None:
        rows = [(s.id, s.user, s.ip) for s in sorted(server.sessions.values(), key=lambda s: s.id)]
        out.append("HOST     running in this process, since %s" % time.strftime("%Y-%m-%d %H:%M", time.localtime(server.started)))
    elif other is not None:
        rows = [(s.get("id"), s.get("user"), str(s.get("addr", "?")).rsplit(":", 1)[0]) for s in (other.get("sessions") or [])]
        out.append("HOST     running in another process (pid %s)" % other.get("pid"))
    else:
        rows = []
        out.append("HOST     not running")
    pending = sum(1 for r in rows if not r[1])
    out.append("SESSIONS %d of %d (%d not logged in yet, limit %d); at most %d per address"
               % (len(rows), cfg["host_max_sessions"], pending, cfg["host_pending_max"], cfg["host_per_ip"]))
    per_user, total = term.storage_limits()
    used_all = term.storage_usage(None, fresh=True)
    out.append("STORAGE  %s used%s" % (mb(used_all), (" of %s (%d%%)" % (mb(total), 100 * used_all // total)) if total else ", no total limit"))
    sizes = sorted(((term.storage_usage(u, fresh=True), u) for u in term.users), reverse=True)
    for size, user in sizes[:8]:
        pct = (" (%d%% of %s)" % (100 * size // per_user, mb(per_user))) if per_user else ""
        out.append("           %-16s %10s%s" % (user, mb(size), pct))
    if len(sizes) > 8:
        out.append("           ... and %d more accounts" % (len(sizes) - 8))
    out.append("ACCOUNTS %d of %d" % (len(term.users), cfg["host_max_accounts"]))
    days = int(cfg["host_expire_days"])
    if days > 0:
        soon = []
        for user in term.users:
            if term.is_admin(user):
                continue
            try:
                last = os.path.getmtime(os.path.join(term.home_root, core.ACTIVITY_DIR, user))
            except OSError:
                continue
            left = days - (time.time() - last) / 86400
            if left < 7:
                soon.append((left, user))
        if soon:
            out.append("EXPIRING " + ", ".join("%s (%s)" % (u, "now" if l <= 0 else "%d d" % (l + 0.999)) for l, u in sorted(soon)[:10]))
        else:
            out.append("EXPIRING nobody within 7 days (accounts unused for %d days are removed)" % days)
    else:
        out.append("EXPIRING off (host_expire_days = 0)")
    counts = _log_counts(term)
    out.append("LAST 24H %d connections, %d failed logins, %d bans, %d refused" % (counts["connects"], counts["failed"], counts["banned"], counts["refused"]))
    waiting = 0
    try:
        with open(os.path.join(term.home_root, ".chat", "outbox.jsonl"), "rb") as f:
            waiting = sum(1 for _ in f)
    except OSError:
        pass
    out.append("MESSAGES %d waiting for delivery to other hosts" % waiting)
    try:
        events = core._load_chat_layer().delivery_events(term, 200)
    except (ImportError, OSError):
        events = []
    if events:
        per = {}
        for e in events:
            row = per.setdefault(e.get("host", "?"), [0, 0])
            row[0 if e.get("status") == "sent" else 1] += 1
        out.append("DELIVERY last %d tries: %s" % (len(events), "; ".join("%s: %d sent, %d not" % (h, r[0], r[1]) for h, r in sorted(per.items())[:6])))
        for e in events[-3:]:
            if e.get("status") != "sent":
                out.append("           %s %s: %s" % (time.strftime("%H:%M", time.localtime(e.get("t", 0))), e.get("host", "?"), e.get("why", "")))
    notice = _read_update_notice(term)
    if notice:
        out.append("UPDATE   version %s is available on GitHub (type  update  at the keyboard)" % notice)
    approved = term.approved_host_plugins()
    out.append("PLUGINS  %d approved (they run without the sandbox)%s; visitors' own plugins: %s"
               % (len(approved), (": " + ", ".join(sorted(approved)[:6])) if approved else "", cfg.get("host_user_plugins", "off")))
    try:
        rows_b = core._load_backup_layer().list_backups(term)
    except ImportError:
        rows_b = []
    if rows_b:
        out.append("BACKUPS  %d, newest %s (%s)%s" % (len(rows_b), time.strftime("%Y-%m-%d %H:%M", time.localtime(rows_b[0][2])), mb(rows_b[0][1]),
                   "; automatic every %d h" % cfg["host_backup_hours"] if cfg["host_backup_hours"] else ""))
    else:
        out.append("BACKUPS  none yet (sysbackup create)")
    return out


def _status(term, server):
    if server is None or server.listener is None:
        other = external_host(term)
        if other is not None:
            print("Host: running in another process (pid %s, for example the system service) on port %s%s since %s." % (
                other["pid"], other.get("port"), ", browser desktop on port %s" % other["web_port"] if other.get("web_port") else "",
                time.strftime("%H:%M", time.localtime(other.get("started") or 0))))
            rows = other.get("sessions") or []
            if not rows:
                print("No connections.")
            else:
                print(f"{'ID':<4} {'USER':<14} {'FROM':<20} SINCE")
                for s in rows:
                    print(f"{s.get('id', '?')!s:<4} {(s.get('user') or '(logging in)'):<14} {s.get('addr', '?'):<20} {s.get('since', '')}")
            print("Stop or restart it where it runs (systemd: sudo systemctl restart terminalos); kicking needs that process.")
            return
        print("Host: not running.   Start it with: host start")
        return
    print("Host: running on %s:%d since %s" % (server.bound[0], server.bound[1], time.strftime("%H:%M", time.localtime(server.started))))
    if server.web_bound:
        print("Web desktop: %s://%s:%d/" % ("https" if server.tls else "http", server.web_bound[0], server.web_bound[1]))
    with server.lock:
        rows = sorted(server.sessions.values(), key=lambda s: s.id)
    if not rows:
        print("No connections.")
    else:
        print(f"{'ID':<4} {'USER':<14} {'FROM':<20} IDLE")
        for s in rows:
            print(f"{s.id:<4} {(s.user or '(logging in)'):<14} {s.ip:<20} {int(time.time() - s.last_input)}s")
    bans = [ip for ip, until in server.banned.items() if until > time.time()]
    if bans:
        print("Temporarily banned: " + ", ".join(bans))


def _show_log(term, count):
    try:
        with open(os.path.join(term.home_root, LOG_FILE), "r", encoding="utf-8") as f:
            lines = f.read().splitlines()[-max(1, min(count, 200)):]
        print("\n".join(lines) or "(empty)")
    except OSError:
        print("(no log yet)")


def _read_update_notice(term):
    """The version the host's daily check found, when it is newer than ours; else None."""
    try:
        with open(os.path.join(term.home_root, core.UPDATE_NOTICE_FILE), "r", encoding="utf-8") as f:
            version = str(json.load(f)["version"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return core._clean_text(version, 12) if core._version_tuple(version) > core._version_tuple(core.VERSION) else None


def report_lines(term, server=None):
    """One line per account: space used, last activity, administrator or not, connected now. Reads files only."""
    mb = lambda n: "%.1f MB" % (n / 1048576)
    per_user, total = term.storage_limits()
    connected = set()
    other = external_host(term)
    if server is not None and server.listener is not None:
        connected = {s.user for s in server.sessions.values() if s.user}
    elif other is not None:
        connected = {s.get("user") for s in (other.get("sessions") or []) if s.get("user")}
    rows = []
    for user in sorted(term.users, key=str.lower):
        try:
            last = os.path.getmtime(os.path.join(term.home_root, core.ACTIVITY_DIR, user))
        except OSError:
            last = 0
        rows.append((term.storage_usage(user, fresh=True), user, last))
    out = ["%-18s %10s %6s  %-16s %s" % ("ACCOUNT", "SPACE", "OF", "LAST ACTIVE", "NOTES")]
    now = time.time()
    for size, user, last in sorted(rows, reverse=True):
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(last)) if last else "never seen"
        notes = ["administrator"] if term.is_admin(user) else []
        if user in connected:
            notes.append("connected now")
        if last and now - last > 30 * 86400:
            notes.append("idle %d days" % ((now - last) // 86400))
        pct = ("%d%%" % (100 * size // per_user)) if per_user else "-"
        out.append("%-18s %10s %6s  %-16s %s" % (user[:18], mb(size), pct, when, ", ".join(notes)))
    used = term.storage_usage(None, fresh=True)
    out.append("%d account(s); %s used%s; Shared (virtual NAS): %s%s" % (
        len(rows), mb(used), (" of %s" % mb(total)) if total else "", mb(term.nas_usage(fresh=True)),
        (" of %s" % mb(term.config["nas_mb"] * 1048576)) if term.config["nas_mb"] else ""))
    return out


def doctor_lines(term, server=None):
    """Checks for the things that usually go wrong. [ OK ] / [WARN] / [FAIL] with what to do. Never prints secrets
    (the hidden chat_hostname included) and never opens a password file: files are only stat()ed."""
    out = []
    cfg = term.config

    def add(level, text, fix=""):
        out.append("[%s] %s%s" % ({"ok": " OK ", "warn": "WARN", "fail": "FAIL"}[level], text, ("  ->  " + fix) if fix and level != "ok" else ""))

    root = os.path.dirname(os.path.abspath(core.__file__))
    me = os.getuid() if hasattr(os, "getuid") else None
    wrong = []
    for rel in ("home", "main.py", "hosting.cf", "config.cf", "host.py"):
        path = os.path.join(root, rel)
        try:
            if me is not None and os.stat(path).st_uid != me:
                wrong.append(rel)
        except OSError:
            wrong.append(rel + " (missing)")
    add("ok" if not wrong else "fail", "files belong to the user running TerminalOS" if not wrong else "files owned by someone else or missing: " + ", ".join(wrong),
        "as root: chown -R <this user> <program folder>  (installing as root once made home/ unreadable)")
    try:
        rows, sealed_at = term.boot_status()
        bad = [n for n, st in rows if st != "OK"]
        if not sealed_at:
            add("warn", "Boot Guard has no seal yet", "an administrator runs: boot seal")
        elif bad:
            add("fail", "Boot Guard reports changes in: " + ", ".join(bad[:6]), "review `boot status`, then `boot seal` if you made the changes")
        else:
            add("ok", "Boot Guard: every sealed file matches")
    except Exception:
        add("warn", "Boot Guard status could not be read")
    add("ok" if term.config_trusted else "fail", "config.cf and hosting.cf are sealed and in force" if term.config_trusted else
        "a settings file is not sealed, so the built-in defaults are in force for it", "after reviewing: boot seal, then restart the host")
    free = 0
    try:
        free = shutil_free(term.home_root)
    except OSError:
        pass
    add("ok" if free > 2 * 1024 ** 3 else "warn", "free disk space: %.1f GB" % (free / 1024 ** 3), "free some space or move backups/ elsewhere")
    per_user, total = term.storage_limits()
    used = term.storage_usage(None, fresh=True)
    if total:
        add("ok" if used < 0.9 * total else "warn", "accounts use %.0f%% of the total storage limit" % (100 * used / total), "raise storage_total_mb or clean up (host report)")
    nas_limit, nas_used = cfg["nas_mb"] * 1048576, term.nas_usage(fresh=True)
    if nas_limit:
        add("ok" if nas_used < 0.9 * nas_limit else "warn", "Shared (virtual NAS) is %.0f%% full" % (100 * nas_used / nas_limit), "delete files in Shared or raise nas_mb")
    bad_plugins = []
    for name, e in term.approved_host_plugins().items():
        try:
            with open(e["path"], "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() != e["sha256"]:
                    bad_plugins.append(name)
        except OSError:
            bad_plugins.append(name + " (unreadable)")
    add("ok" if not bad_plugins else "warn", "every approved plugin still matches its approval" if not bad_plugins else "approved plugins that changed or cannot be read: " + ", ".join(bad_plugins), "host approve <file> again after reviewing it")
    other = external_host(term)
    running = (server is not None and server.listener is not None) or other is not None
    add("ok" if running else "warn", "the shared host is running" if running else "the shared host is not running", "host start   (or: sudo systemctl start terminalos)")

    def listening(port):
        try:
            with socket.create_connection(("127.0.0.1", int(port)), 1.5):
                return True
        except (OSError, ValueError):
            return False
    if running:
        for label, port, wanted in (("text port", cfg["host_port"], True), ("browser desktop port", cfg["host_web_port"], bool(cfg["host_web"])),
                                    ("messenger port", cfg["chat_port"], bool(cfg["chat_federation"]) and int(cfg["chat_port"]) > 0)):
            if wanted:
                add("ok" if listening(port) else "fail", "%s %s is listening" % (label, port), "check `host status` and the service log: journalctl -u terminalos")
    if cfg["chat_federation"]:
        domain = term.chat_hostname()
        if domain and "." in domain and not domain.replace(".", "").isdigit():
            try:
                status, _body = core._load_chat_layer().https_request(domain, "GET", "/federation/verify?id=doctor&h=doctor")
                add("ok" if status in (400, 403, 404) else "warn", "the public messenger route answers over HTTPS (HTTP %s)" % status,
                    "nginx should send /federation/ to the messenger port: sudo bash deploy/root_chat_port.sh")
            except Exception as e:
                add("fail", "the public messenger route is not reachable over HTTPS (%s)" % type(e).__name__, "DNS, certificate and the nginx /federation/ route (deploy/root_chat_port.sh)")
        else:
            add("warn", "open messaging has no chat_hostname (a public domain)", "config set chat_hostname <your domain>  (only paired / unsafe hosts work without it)")
    rows_b = []
    try:
        rows_b = core._load_backup_layer().list_backups(term)
    except ImportError:
        pass
    hours = int(cfg["host_backup_hours"])
    if not rows_b:
        add("warn", "no system backup exists yet", "sysbackup create   (or set host_backup_hours)")
    elif hours and time.time() - rows_b[0][2] > hours * 3600 * 3:
        add("warn", "the newest backup is older than three backup intervals", "check the host log: host log")
    else:
        add("ok", "newest backup: %s" % time.strftime("%Y-%m-%d %H:%M", time.localtime(rows_b[0][2])))
    try:
        up = core._load_updater_layer()
        add("ok" if up.UPDATE_KEY_N else "warn", "updates are checked against the project's signature" if up.UPDATE_KEY_N else "updates carry no signature check", "")
    except ImportError:
        pass
    notice = _read_update_notice(term)
    add("warn" if notice else "ok", ("version %s is available on GitHub" % notice) if notice else "no newer version is known", "update")
    if cfg["host_register"] and not (cfg["storage_user_mb"] and cfg["storage_total_mb"]):
        add("warn", "visitors can register but storage limits are not both set", "config set storage_user_mb 10 ; config set storage_total_mb 1024")
    fails = sum(1 for line in out if line.startswith("[FAIL]"))
    warns = sum(1 for line in out if line.startswith("[WARN]"))
    out.append("%d problem(s), %d warning(s)." % (fails, warns))
    return out


def shutil_free(path):
    import shutil
    return shutil.disk_usage(path).free
