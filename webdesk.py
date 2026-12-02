"""webdesk.py - the TerminalOS web desktop: visitors of the shared host use a desktop in their BROWSER.

A layer on top of main.py and host.py (like gui.py): Tk cannot be sent over the network, so this is a second front
end for the same core. When `host start` runs and config.cf says host_web = true, the host also listens on
host_web_port (HTTP; HTTPS when the host was started with --tls):

    http://127.0.0.1:2380/        the page (a menu bar, a Dock and windows: Terminal, Files, TextEdit, Photos, Settings)
    ws://127.0.0.1:2380/ws        the WebSocket that page talks to (JSON messages)

How it stays as locked down as the text hosting:
  * Every visitor is still their OWN PROCESS (`main.py --session --web`, small environment, resource limits, own
    process group). This server only moves messages: it checks that each one is a JSON object, rewrites it as one
    line and writes it to the child. The child answers with one JSON line per message.
  * The child is a `Terminal(remote=True)`: the same blocked commands (main.REMOTE_BLOCKED), plugins only when an
    administrator approved them by SHA-256, no apps from plugins, no GUI request, no first account.
  * The Files / TextEdit / Photos windows only ever name paths relative to the visitor's own home folder; the child
    resolves them with realpath, refuses `..`, hidden names, links and anything that ends outside the home, and
    limits every size.
  * The page is plain files (this module) with a strict Content-Security-Policy; everything shown (file names, shell
    output) is put into the page with textContent, never as markup.
  * A WebSocket is accepted only from the same site (Origin must match Host), only after the normal login, and it
    counts against host_max_sessions / host_per_ip / the idle and login deadlines / the failed-login ban.

Stdlib only; no Tk. The pure helpers (accept_key, encode_frame, FrameReader, parse_request) are unit-tested without
a network.
"""
import base64
import builtins
import contextlib
import hashlib
import io
import ipaddress
import json
import os
import queue
import re
import ssl
import struct
import sys
import threading
import time
import urllib.parse

import main as core
import host

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
DEFAULT_MESSAGE = 1_000_000        # default message limit of FrameReader (the server passes its own, see Limits)
MAX_HEADER = 8192
MAX_NAME = 120
PICTURE_MIME = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
                ".webp": "image/webp", ".bmp": "image/bmp"}      # no SVG: a picture must never carry scripts
SKIP_DIRS = {"venv", "__pycache__", "node_modules", "site-packages"}


class Limits:
    """Every size limit of the browser desktop, from hosting.cf (web_* keys). Derived: the biggest message a page
    may send and the biggest JSON line between the host and a visitor's process."""

    def __init__(self, cfg):
        self.text = int(cfg["web_text_kb"]) * 1000
        self.upload = int(cfg["web_upload_kb"]) * 1000
        self.picture = int(cfg["web_picture_kb"]) * 1000
        self.list = int(cfg["web_list_max"])
        self.photos = int(cfg["web_photos_max"])
        self.message = max(self.text * 4, self.upload * 2) + 16000
        self.line = max(self.picture * 2, self.text * 6, self.upload * 2) + 64000


def kb(n):
    return "%d kB" % (n // 1000) if n >= 1000 else "%d bytes" % n


# ------------------------------------------------------------------------------------------- pure helpers
def accept_key(key):
    return base64.b64encode(hashlib.sha1((key + WS_GUID).encode("ascii")).digest()).decode("ascii")


def encode_frame(payload, opcode=1):
    """One unmasked server frame."""
    data = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    n = len(data)
    head = bytes([0x80 | opcode])
    if n < 126:
        head += bytes([n])
    elif n < 65536:
        head += bytes([126]) + struct.pack(">H", n)
    else:
        head += bytes([127]) + struct.pack(">Q", n)
    return head + data


class FrameReader:
    """Turns the bytes a browser sends into (opcode, payload) messages. Client frames must be masked; fragments are
    joined; anything odd raises ValueError (the connection is then dropped)."""

    def __init__(self, limit=DEFAULT_MESSAGE):
        self.limit = limit
        self.buf = bytearray()
        self.msg = bytearray()
        self.msg_op = None

    def feed(self, data):
        self.buf += data
        out = []
        while len(self.buf) >= 2:
            b0, b1 = self.buf[0], self.buf[1]
            fin, rsv, op = b0 & 0x80, b0 & 0x70, b0 & 0x0F
            n = b1 & 0x7F
            if rsv or not b1 & 0x80:
                raise ValueError("bad frame")
            pos = 2
            if n == 126:
                if len(self.buf) < 4:
                    break
                n, pos = struct.unpack(">H", bytes(self.buf[2:4]))[0], 4
            elif n == 127:
                if len(self.buf) < 10:
                    break
                n, pos = struct.unpack(">Q", bytes(self.buf[2:10]))[0], 10
            if n > self.limit:
                raise ValueError("frame too large")
            if len(self.buf) < pos + 4 + n:
                break
            mask = bytes(self.buf[pos:pos + 4])
            body = bytes(self.buf[pos + 4:pos + 4 + n])
            del self.buf[:pos + 4 + n]
            if n:
                key = (mask * (n // 4 + 1))[:n]
                body = (int.from_bytes(body, "big") ^ int.from_bytes(key, "big")).to_bytes(n, "big")
            if op >= 8:
                if not fin or n > 125 or op not in (8, 9, 10):
                    raise ValueError("bad control frame")
                out.append((op, body))
                continue
            if op == 0:
                if self.msg_op is None:
                    raise ValueError("unexpected continuation")
            elif op in (1, 2):
                if self.msg_op is not None:
                    raise ValueError("unfinished message")
                self.msg_op = op
            else:
                raise ValueError("bad opcode")
            self.msg += body
            if len(self.msg) > self.limit:
                raise ValueError("message too large")
            if fin:
                out.append((self.msg_op, bytes(self.msg)))
                self.msg, self.msg_op = bytearray(), None
        return out


def parse_request(head):
    """Header bytes of an HTTP request -> (method, path, {lower-case header: value}). ValueError if it is not one."""
    lines = head.decode("latin-1").split("\r\n")
    m = re.match(r"^([A-Z]{3,7}) (/[^ \x00-\x20]*) HTTP/1\.[01]$", lines[0])
    if not m:
        raise ValueError("bad request line")
    headers = {}
    for line in lines[1:]:
        key, sep, value = line.partition(":")
        if not sep or not key or key != key.strip() or len(headers) > 60:
            raise ValueError("bad header")
        headers[key.lower()] = value.strip()
    path = m.group(2).split("?", 1)[0].split("#", 1)[0]
    return m.group(1), path, headers


def origin_ok(headers):
    """A browser tells which page opened the WebSocket. Only the page of this very host may (no other site's script
    can drive a visitor's session). Scripts that send no Origin (a command line client) are fine: they still need a
    password."""
    origin = headers.get("origin")
    if origin is None:
        return True
    try:
        netloc = urllib.parse.urlsplit(origin).netloc
    except ValueError:
        return False
    return bool(netloc) and netloc.lower() == headers.get("host", "").lower()


STATUS = {200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
          426: "Upgrade Required", 429: "Too Many Requests"}
SECURITY_HEADERS = ("Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; "
                    "img-src 'self' data:; connect-src 'self' ws: wss:; frame-src https: http:; base-uri 'none'; form-action 'none'; "
                    "frame-ancestors 'none'\r\n"
                    "X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\n")


def http_response(status, body=b"", ctype="text/plain; charset=utf-8", extra=None):
    if isinstance(body, str):
        body = body.encode("utf-8")
    more = "".join("%s: %s\r\n" % (k, str(v).replace("\r", "").replace("\n", "")) for k, v in (extra or {}).items())
    head = "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n%s%s\r\n" % (
        status, STATUS.get(status, "Error"), ctype, len(body), more, SECURITY_HEADERS)
    return head.encode("latin-1") + body


def routes():
    return {"/": (PAGE_HTML, "text/html; charset=utf-8"), "/app.css": (PAGE_CSS, "text/css; charset=utf-8"),
            "/app.js": (PAGE_JS, "application/javascript; charset=utf-8")}


# ------------------------------------------------------------------------------------------- the server side
def _read_head(conn):
    """(header bytes, the start of the body that came with them)."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        if len(buf) > MAX_HEADER:
            raise ValueError("header too large")
        chunk = conn.recv(2048)
        if not chunk:
            raise ValueError("closed")
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    return head, rest


def _federation(server, conn, addr, path, headers, rest):
    """A message from a paired host (chat.py). Not a visitor: it never counts as a session."""
    try:
        length = int(headers.get("content-length", ""))
    except ValueError:
        length = -1
    fed = server.federation
    if fed is None:
        conn.sendall(http_response(404))
        return
    if not 0 < length <= fed.max_body():
        conn.sendall(http_response(400))
        return
    body = rest
    while len(body) < length:
        chunk = conn.recv(4096)
        if not chunk:
            raise ValueError("closed")
        body += chunk
    status, payload, extra = fed.handle("POST", path, headers, body[:length], addr[0] if addr else "?")
    conn.sendall(http_response(status, payload, "application/json", extra))


def client_addr(server, addr, headers):
    """Behind a reverse proxy on this computer every connection comes from 127.0.0.1; with host_trust_proxy the
    visitor's real address is taken from the X-Real-IP header the proxy sets (and only from a loopback peer)."""
    if getattr(getattr(server, "term", None), "config", {}).get("host_trust_proxy") and addr and addr[0] in ("127.0.0.1", "::1"):
        real = headers.get("x-real-ip", "")
        try:
            ipaddress.ip_address(real)
            return (real, addr[1] if len(addr) > 1 else 0)
        except ValueError:
            pass
    return addr


def _federation_open(server, conn, addr, headers, rest, query=None):
    """Open messaging (chat.py): a POST of a message from any host, or a GET asking whether this host sent one."""
    fed = server.federation
    if fed is None:
        conn.sendall(http_response(404))
        return
    ip = addr[0] if addr else "?"
    if query is not None:
        status, payload, extra = fed.handle_verify(query, ip)
    else:
        try:
            length = int(headers.get("content-length", ""))
        except ValueError:
            length = -1
        if not 0 < length <= fed.max_body():
            conn.sendall(http_response(400))
            return
        body = rest
        while len(body) < length:
            chunk = conn.recv(4096)
            if not chunk:
                raise ValueError("closed")
            body += chunk
        status, payload, extra = fed.handle_open(body[:length], ip)
    conn.sendall(http_response(status, payload, "application/json", extra))


def _separate_chat_port(server):
    """Does the messenger between hosts have its own port (chat_port)? Then the browser port does not answer /federation/*."""
    try:
        return int(server.term.config["chat_port"]) > 0
    except Exception:
        return False


def _serve_federation(server, conn, addr, method, path, headers, head, rest):
    if method == "POST" and path == "/federation/message":
        _federation(server, conn, addr, path, headers, rest)
    elif method == "POST" and path == "/federation/open":
        _federation_open(server, conn, addr, headers, rest)
    elif method == "GET" and path == "/federation/verify":
        _federation_open(server, conn, addr, headers, rest, query=head.split(b"\r\n", 1)[0].decode("latin-1").split(" ")[1].partition("?")[2])
    elif path in ("/federation/message", "/federation/open", "/federation/verify"):
        conn.sendall(http_response(405))
    else:
        conn.sendall(http_response(404))


def serve_chat_connection(server, conn, addr):
    """One TCP connection to the messenger's own port (chat_port): the /federation/* routes and nothing else (no page,
    no WebSocket, no sessions). nginx sends https://<host>/federation/* here."""
    try:
        conn.settimeout(10)
        if server.tls is not None:
            conn = server.tls.wrap_socket(conn, server_side=True)
        head, rest = _read_head(conn)
        method, path, headers = parse_request(head)
        addr = client_addr(server, addr, headers)
        if path.startswith("/federation/"):
            _serve_federation(server, conn, addr, method, path, headers, head, rest)
        else:
            conn.sendall(http_response(404))
        conn.close()
    except (OSError, ssl.SSLError, ValueError):
        try:
            conn.close()
        except OSError:
            pass


def serve_connection(server, conn, addr):
    """One TCP connection to the web port: serve the page, or turn it into a visitor's session. Runs on its own
    thread; the host counts a visitor (max sessions, per address, idle ...) only once the WebSocket is open."""
    try:
        conn.settimeout(10)
        if server.tls is not None:
            conn = server.tls.wrap_socket(conn, server_side=True)
        head, rest = _read_head(conn)
        method, path, headers = parse_request(head)
        addr = client_addr(server, addr, headers)
        if path.startswith("/federation/") and not _separate_chat_port(server):
            _serve_federation(server, conn, addr, method, path, headers, head, rest)
        elif path.startswith("/federation/"):
            conn.sendall(http_response(404))             # the messenger has its own port (chat_port): not here
        elif method != "GET":
            conn.sendall(http_response(405))
        elif path == "/ws":
            _upgrade(server, conn, addr, headers)
            return
        else:
            page = routes().get(path)
            conn.sendall(http_response(404) if page is None else http_response(200, page[0], page[1]))
        conn.close()
    except (OSError, ssl.SSLError, ValueError):
        try:
            conn.close()
        except OSError:
            pass


def _upgrade(server, conn, addr, headers):
    key = headers.get("sec-websocket-key", "")
    if ("websocket" not in headers.get("upgrade", "").lower() or "upgrade" not in headers.get("connection", "").lower()
            or headers.get("sec-websocket-version") != "13" or not re.match(r"^[A-Za-z0-9+/]{22}==$", key)):
        conn.sendall(http_response(426, "This address is for the TerminalOS web desktop."))
        conn.close()
        return
    if not origin_ok(headers):
        conn.sendall(http_response(403, "This page may not talk to this host."))
        conn.close()
        return
    conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                  "Sec-WebSocket-Accept: %s\r\n\r\n" % accept_key(key)).encode("ascii"))
    session, reason = server.admit(conn, addr, WebSession)
    if reason is not None:
        try:
            conn.sendall(encode_frame(json.dumps({"ev": "refused", "why": reason})))
            conn.sendall(encode_frame(b"", 8))
            conn.close()
        except OSError:
            pass
        return
    session.start()
    server.publish()


class WebSession(host.Session):
    """A visitor in a browser: WebSocket messages <-> JSON lines of the child process."""
    spawn_args = ("--web",)

    def __init__(self, server, sock, addr, sid):
        super().__init__(server, sock, addr, sid)
        self.lim = Limits(server.term.config)
        self.reader = FrameReader(self.lim.message)
        self.send_lock = threading.Lock()

    def _run(self):
        try:
            self.sock.settimeout(None)
            self._spawn()
            threading.Thread(target=self._control, daemon=True).start()
            threading.Thread(target=self._child_to_client, daemon=True).start()
            self._client_to_child()
        except (OSError, ssl.SSLError, ValueError) as e:
            self.why = self.why or "error: %s" % type(e).__name__
        finally:
            self.end(self.why or "disconnected")

    def send_frame(self, data, opcode=1):
        with self.send_lock:
            self.sock.sendall(encode_frame(data, opcode))

    def notify(self, text):
        try:
            self.send_frame(json.dumps({"ev": "notice", "text": text}))
        except OSError:
            pass

    def _echo(self, client_echoes):
        pass                                       # the page hides password fields itself

    def _client_to_child(self):
        while not self.ended.is_set():
            data = self.sock.recv(65536)
            if not data:
                return
            for op, payload in self.reader.feed(data):
                if op == 8:
                    return
                if op == 9:
                    self.send_frame(payload, 10)
                elif op == 10:
                    continue
                elif op == 1:
                    msg = json.loads(payload.decode("utf-8"))
                    if not isinstance(msg, dict):
                        raise ValueError("not an object")
                    # Idle time (host_idle_minutes) = time since the PERSON last did something. The page's own
                    # polling (`bg`: unread badge, open Messages window) and plain pings are not the person; the page
                    # sends {"op": "ping", "active": true} when it saw a key, click, touch, wheel or mouse move.
                    if msg.get("op") == "ping":
                        if msg.get("active") is True:
                            self.last_input = time.time()
                    elif msg.get("bg") is not True:
                        self.last_input = time.time()
                    line = json.dumps(msg, ensure_ascii=True, separators=(",", ":")) + "\n"
                    self.proc.stdin.write(line.encode("ascii"))
                    self.proc.stdin.flush()
                else:
                    raise ValueError("binary messages are not used")

    def _child_to_client(self):
        try:
            stream = self.proc.stdout
            while not self.ended.is_set():
                line = stream.readline(self.lim.line)
                if not line or not line.endswith(b"\n"):
                    break
                self.send_frame(line[:-1])
        except OSError:
            pass
        self.end("session finished" if not self.why else self.why)


# ------------------------------------------------------------------------------------------- the visitor's process
class OpError(Exception):
    pass


class _Writer:
    """sys.stdout of the visitor's process: everything the shell prints becomes {"ev": "out"} messages."""
    encoding = "utf-8"
    errors = "replace"

    def __init__(self, backend):
        self.backend = backend
        self.parts = []
        self.size = 0
        self.lock = threading.Lock()

    def write(self, s):
        if not isinstance(s, str):
            s = str(s)
        with self.lock:
            self.parts.append(s)
            self.size += len(s)
            if "\n" in s or self.size > 4000:
                self._flush()
        return len(s)

    def flush(self):
        with self.lock:
            self._flush()

    def _flush(self):
        if not self.parts:
            return
        data, self.parts, self.size = "".join(self.parts), [], 0
        for i in range(0, len(data), 30000):
            self.backend.emit({"ev": "out", "data": data[i:i + 30000]})

    def isatty(self):
        return False

    def writable(self):
        return True


class WebBackend:
    """Everything the visitor's page can ask for, inside the visitor's own process."""

    def __init__(self, term):
        self.term = term
        self.lim = Limits(term.config)
        self.stdin = sys.stdin
        self.proto = os.fdopen(os.dup(1), "w", encoding="utf-8", newline="\n")
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, 1)                           # nothing but our own messages can reach the visitor
        os.close(null)
        self.out_lock = threading.Lock()
        self.inq = queue.Queue()
        self.user = None
        self.failures = 0
        self.shell = None
        self.writer = _Writer(self)
        sys.stdout = self.writer
        sys.stdin = io.StringIO("")
        builtins.input = self._input
        self.ops = {"set_lang": self.op_set_lang, "login": self.op_login, "guest": self.op_guest, "register": self.op_register, "logout": self.op_logout,
                    "line": self.op_line, "ping": self.op_ping, "ls": self.op_ls, "read": self.op_read,
                    "write": self.op_write, "mkdir": self.op_mkdir, "newfile": self.op_newfile, "rm": self.op_rm,
                    "mv": self.op_mv, "get": self.op_get, "upload": self.op_upload, "photos": self.op_photos,
                    "chat_state": self.op_chat_state, "chat_send": self.op_chat_send, "chat_block": self.op_chat_block,
                    "chat_clear": self.op_chat_clear, "chat_plain": self.op_chat_plain,
                    "chat_plain_approve": self.op_chat_plain_approve,
                    "market_list": self.op_market_list, "market_install": self.op_market_install,
                    "market_remove": self.op_market_remove, "market_load": self.op_market_load, "docs": self.op_docs,
                    "chat_save": self.op_chat_save, "notifications": self.op_notifications, "notify_clear": self.op_notify_clear, "find": self.op_find,
                    "lessons": self.op_lessons, "lesson_start": self.op_lesson_start, "trash_list": self.op_trash_list, "trash_restore": self.op_trash_restore, "versions": self.op_versions,
                    "version_restore": self.op_version_restore,
                    "perm_answer": self.op_perm_answer, "perms_list": self.op_perms_list, "perms_revoke": self.op_perms_revoke,
                    "tk_open": self.op_tk_open, "tk_event": self.op_tk_event, "tk_dialog": self.op_tk_dialog, "tk_close": self.op_tk_close}
        self.needs_login = {"set_lang", "logout", "line", "ls", "read", "write", "mkdir", "newfile", "rm", "mv", "get",
                            "upload", "photos", "chat_state", "chat_send", "chat_block", "chat_clear", "chat_plain", "chat_plain_approve",
                            "market_list", "market_install", "market_remove", "market_load", "docs", "chat_save", "notifications", "notify_clear", "find", "lessons", "lesson_start", "trash_list", "trash_restore", "versions", "version_restore",
                            "perm_answer", "perms_list", "perms_revoke", "tk_open", "tk_event", "tk_dialog", "tk_close"}
        self._store = None
        self._perm_wait, self._perm_token = {}, 0
        term.on_permission_prompt = self._permission_prompt
        self.tk = None
        term.web_apps = True                           # approved plugins may register apps: webtk.py draws them in the page

    # ---- wire
    def emit(self, obj):
        try:
            with self.out_lock:
                self.proto.write(json.dumps(obj, ensure_ascii=True, separators=(",", ":")) + "\n")
                self.proto.flush()
        except (OSError, ValueError):
            os._exit(0)                            # the host went away

    def _input(self, prompt=""):
        self.writer.flush()
        if self.tk is not None and threading.current_thread() is self.tk.thread:
            raise EOFError                             # a plugin app's code must never wait for the visitor's terminal
        text = str(prompt)
        self.emit({"ev": "ask", "prompt": text[:300], "secret": "password" in text.lower()})
        item = self.inq.get()
        if item is None:
            raise EOFError
        return item

    def serve(self):
        t = self.term
        self.emit({"ev": "hello", "computer": t.system_name, "register": bool(t.config["host_register"]) and bool(t.users),
                   "guest": bool(t.config["host_guest"]) and bool(t.users),
                   "lim": {"upload": self.lim.upload, "text": self.lim.text}})

        def ticker():                              # output printed without a newline still reaches the page
            while True:
                time.sleep(0.15)
                self.writer.flush()
        threading.Thread(target=ticker, daemon=True).start()
        try:
            while True:
                raw = self.stdin.readline(self.lim.line)
                if not raw:
                    break
                if not raw.endswith("\n"):
                    break
                self.dispatch(raw)
        except (OSError, KeyboardInterrupt):
            pass
        self.inq.put(None)
        if self.term.guest and self.user:
            self.term.end_guest(self.user)               # the visit is over: the guest account and its folder go
        return 0

    GUEST_DENIED = frozenset({"write", "mkdir", "newfile", "rm", "mv", "upload", "chat_send", "chat_block", "chat_clear", "chat_plain",
                              "chat_plain_approve", "market_install", "market_remove", "market_load", "tk_open", "chat_save", "notify_clear", "lesson_start", "trash_restore", "version_restore"})

    def dispatch(self, raw):
        try:
            msg = json.loads(raw)
        except ValueError:
            return
        if not isinstance(msg, dict):
            return
        op, mid = msg.get("op"), msg.get("id")
        fn = self.ops.get(op) if isinstance(op, str) else None
        reply = {"id": mid} if isinstance(mid, int) and not isinstance(mid, bool) else None
        if fn is None:
            if reply:
                self.emit(dict(reply, ok=False, err="unknown request"))
            return
        try:
            if op in self.needs_login and self.user is None:
                raise OpError("log in first")
            if op not in self.needs_login and op != "ping" and self.user is not None:
                raise OpError("already logged in")
            if self.term.guest and op in self.GUEST_DENIED:
                raise OpError("a guest can only look around: log in with an account to do that")
            result = fn(msg) or {}
            if reply:
                self.emit(dict(result, **dict(reply, ok=True)))
        except OpError as e:
            if reply:
                self.emit(dict(reply, ok=False, err=str(e)))
        except (OSError, UnicodeError, ValueError, TypeError, KeyError) as e:
            if reply:
                self.emit(dict(reply, ok=False, err=(e.strerror if isinstance(e, OSError) and e.strerror else "that did not work")))

    # ---- login / shell
    def _text(self, msg, key, limit, allow_empty=False):
        value = msg.get(key)
        if value is None and allow_empty:
            return ""
        if not isinstance(value, str) or len(value) > limit or "\x00" in value:
            raise OpError("invalid request")
        return value

    def op_ping(self, msg):
        return {}

    def op_login(self, msg):
        t = self.term
        name, pw = self._text(msg, "user", 40).strip(), self._text(msg, "pw", 200)
        ok, message = t.verify_password(name, pw)
        if not ok:
            self.failures += 1
            t._ctl("fail", user=core._clean_text(name, 32))
            if self.failures >= 3:
                self.emit({"ev": "refused", "why": "Too many failed logins. Disconnecting."})
                time.sleep(0.2)
                os._exit(0)
            raise OpError(message or "Authentication failed.")
        self._start_shell(name)
        return {"user": name, "computer": t.system_name, "admin": bool(t.is_admin(name)), "lang": t.user_language(name)}

    def op_guest(self, msg):
        t = self.term
        ok, who = t.start_guest()
        if not ok:
            raise OpError(who)
        self._start_shell(who)
        return {"user": who, "computer": t.system_name, "admin": False, "guest": True}

    def op_register(self, msg):
        t = self.term
        name, pw = self._text(msg, "user", 40).strip(), self._text(msg, "pw", 200)
        ok, message = t.remote_register(name, pw)
        if not ok:
            raise OpError(message)
        return self.op_login(msg)

    def _start_shell(self, name):
        t = self.term
        self.failures = 0
        self.user = name
        self.inq = queue.Queue()
        self._start_tk()                           # before the user's plugins load: `import tkinter` must already be webtk
        t._enter_user(name)
        t._ctl("login", user=name)
        self._apps_changed()
        self.writer.flush()
        self.shell = threading.Thread(target=self._shell, daemon=True, name="web-shell")
        self.shell.start()

    def _start_tk(self):
        """The Tk stand-in for plugin apps (webtk.py): `import tkinter` in an approved plugin gives it this module."""
        try:
            webtk = core._load_webtk_layer()
        except ImportError:
            return
        if self.tk is None:
            self.tk = webtk.Runtime(self.emit, self.term)
            self.term.tk_runtime = self.tk
            webtk.install(self.tk)
        self.term.on_apps_changed = self._apps_changed

    def _apps_changed(self):
        apps = []
        for name, spec in sorted(self.term.gui_apps.items(), key=lambda kv: kv[0].lower()):
            if self.term.app_enabled(name):
                apps.append({"name": name, "icon": spec["icon"], "color": spec["color"], "w": spec["size"][0], "h": spec["size"][1]})
        self.emit({"ev": "apps", "apps": apps[:30]})

    def _shell(self):
        t = self.term
        try:
            t.run_loop()
        except BaseException:
            pass
        finally:
            try:
                if self.tk is not None:
                    for wid in list(self.tk.windows):
                        self.tk.close_app(wid)
                t._clear_plugin_commands()
                self.emit({"ev": "apps", "apps": []})
            except Exception:
                pass
            t.current_user = None
            t.hostname, t.cwd = t.system_name, t.home_root
            self.writer.flush()
            self.user = None
            t._ctl("logout")
            self.emit({"ev": "loggedout"})

    def op_logout(self, msg):
        self.term.running = False
        self.inq.put(None)
        return {}

    def op_line(self, msg):
        self.inq.put(self._text(msg, "text", 4096))
        return {}

    # ---- files (paths are relative to the visitor's home, '/' separated)
    def home(self):
        return os.path.realpath(self.term._user_home(self.user))

    def disk_of(self, msg):
        disk = msg.get("disk", "user")
        if disk not in ("user", "shared", "all"):
            raise OpError("that disk does not exist")
        if disk == "all" and not self.term.can_administer():
            raise OpError("only administrators can open the All disk")
        return disk

    def disk_base(self, disk):
        base = self.term.disk_root(disk)
        if base is None:
            raise OpError("that disk is not available")
        return base

    def safe(self, rel, must_exist=None, allow_home=True, disk="user"):
        """A real path on one of the file manager's disks: 'user' (the visitor's home), 'shared' (the virtual NAS) or
        'all' (administrators: every account's folder). Relative, no dot names, no links, real path inside the disk."""
        if not isinstance(rel, str) or len(rel) > 400 or "\x00" in rel or "\\" in rel:
            raise OpError("that path is not valid")
        parts = [p for p in rel.split("/") if p not in ("", ".")]
        for p in parts:
            if p == ".." or p.startswith("."):
                raise OpError("names that start with a dot are not available here")
            if len(p) > MAX_NAME or any(ord(c) < 32 or ord(c) == 127 for c in p):
                raise OpError("that name is not valid")
        if not parts and not allow_home:
            raise OpError("that is the top folder of the disk")
        skip_at = 1 if disk == "all" else 0
        if len(parts) > skip_at and parts[skip_at] in SKIP_DIRS:
            raise OpError("that folder is not available here")
        if disk == "all" and parts and parts[0] not in self.term.users:
            raise OpError("that is not an account folder")
        home = self.disk_base(disk)
        path = os.path.join(home, *parts) if parts else home
        parent = os.path.realpath(os.path.dirname(path)) if parts else home
        if not (parent == home or parent.startswith(home + os.sep)):
            raise OpError("that is outside your folder")
        if parts and os.path.islink(path):
            raise OpError("links are not followed here")
        if os.path.lexists(path):
            real = os.path.realpath(path)
            if not (real == home or real.startswith(home + os.sep)) or not self.term.disk_allows(disk, path):
                raise OpError("that is outside your folder")
        if must_exist is True and not os.path.lexists(path):
            raise OpError("not found")
        if must_exist is False and os.path.lexists(path):
            raise OpError("that name is already used")
        return path

    def op_ls(self, msg):
        disk = self.disk_of(msg)
        path = self.safe(msg.get("path", ""), must_exist=True, disk=disk)
        if not os.path.isdir(path):
            raise OpError("not a folder")
        top = path == self.disk_base(disk) and disk == "user"
        items = []
        for name in sorted(os.listdir(path), key=str.lower):
            full = os.path.join(path, name)
            if name.startswith(".") or (top and name in SKIP_DIRS) or os.path.islink(full):
                continue
            if disk == "all" and path == self.disk_base("all") and name not in self.term.users:
                continue
            try:
                st = os.stat(full)
            except OSError:
                continue
            items.append({"n": name, "d": os.path.isdir(full), "s": st.st_size, "m": int(st.st_mtime)})
            if len(items) >= self.lim.list:
                break
        items.sort(key=lambda i: (not i["d"], i["n"].lower()))
        return {"items": items}

    def op_read(self, msg):
        path = self.safe(msg.get("path"), must_exist=True, allow_home=False, disk=self.disk_of(msg))
        if not os.path.isfile(path):
            raise OpError("not a file")
        if os.path.getsize(path) > self.lim.text:
            raise OpError("that file is too big for TextEdit (%s)" % kb(self.lim.text))
        with open(path, "rb") as f:
            data = f.read(self.lim.text + 1)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise OpError("that is not a text file")
        if "\x00" in text:
            raise OpError("that is not a text file")
        return {"text": text}

    def op_write(self, msg):
        text = msg.get("text")
        if not isinstance(text, str) or "\x00" in text:
            raise OpError("invalid request")
        path = self.safe(msg.get("path"), allow_home=False, disk=self.disk_of(msg))
        data = text.encode("utf-8")
        if len(data) > self.lim.text:
            raise OpError("the text is too big (%s)" % kb(self.lim.text))
        if os.path.lexists(path) and not os.path.isfile(path):
            raise OpError("that is a folder")
        if not os.path.isdir(os.path.dirname(path)):
            raise OpError("the folder does not exist")
        old_size = os.path.getsize(path) if os.path.isfile(path) else 0
        problem = self.term.storage_problem(path, len(data) - old_size)
        if problem:
            raise OpError(problem)
        tmp = os.path.join(os.path.dirname(path), ".tmp-web-%d" % os.getpid())
        with open(tmp, "wb") as f:
            f.write(data)
        self.term.nas_keep_version(path)
        os.replace(tmp, path)
        return {}

    def op_mkdir(self, msg):
        path = self.safe(msg.get("path"), must_exist=False, allow_home=False, disk=self.disk_of(msg))
        if not os.path.isdir(os.path.dirname(path)):
            raise OpError("the folder does not exist")
        os.mkdir(path)
        return {}

    def op_newfile(self, msg):
        path = self.safe(msg.get("path"), must_exist=False, allow_home=False, disk=self.disk_of(msg))
        if not os.path.isdir(os.path.dirname(path)):
            raise OpError("the folder does not exist")
        with open(path, "x"):
            pass
        return {}

    def op_rm(self, msg):
        path = self.safe(msg.get("path"), must_exist=True, allow_home=False, disk=self.disk_of(msg))
        if self.disk_of(msg) == "all" and len([p for p in os.path.relpath(path, self.disk_base("all")).split(os.sep) if p]) < 2:
            raise OpError("an account folder cannot be deleted here")
        if self.term.nas_trash(path):
            return {"trashed": True}
        if os.path.isdir(path):
            try:
                os.rmdir(path)
            except OSError:
                raise OpError("the folder is not empty (empty it first)")
        else:
            os.remove(path)
        return {}

    def op_notifications(self, msg):
        items = self.term.notifications()[:30]
        return {"items": [{"at": int(i.get("at", 0) or 0), "src": str(i.get("src", "?"))[:30], "text": str(i.get("text", ""))[:200]} for i in items]}

    def op_set_lang(self, msg):
        lang = self._text(msg, "lang", 8)
        if lang not in core.LANGUAGES:
            raise OpError("unknown language")
        ok, message = self.term.set_user_language(self.user, lang)
        if not ok:
            raise OpError(message)
        return {"lang": lang}

    def op_notify_clear(self, msg):
        try:
            os.remove(self.term._notify_path())
        except OSError:
            pass
        return {}

    def op_find(self, msg):
        q = self._text(msg, "q", 100)
        return {"items": self.term.search_files(q, disks=("user", "shared"))}

    def op_lessons(self, msg):
        term = self.term
        state = term._lesson_state()
        out = []
        for lid in term.lesson_files():
            les = term.load_lesson(lid)
            if not les:
                continue
            done, total = term.lesson_progress(lid)
            out.append({"id": lid, "title": les["title"], "about": les["about"], "done": done, "total": total, "steps": [st["text"] for st in les["steps"]]})
        return {"lessons": out, "current": state.get("current") if isinstance(state.get("current"), str) else None}

    def op_lesson_start(self, msg):
        lid = self._text(msg, "lesson", 60)
        if not self.term.load_lesson(lid):
            raise OpError("no such lesson")
        state = self.term._lesson_state()
        state["current"] = lid
        self.term._lesson_save(state)
        return {}

    def op_trash_list(self, msg):
        self.term.trash_cleanup()
        return {"items": [{"id": i, "name": m["rel"], "dir": bool(m.get("dir")), "by": str(m.get("by", "?")),
                           "at": int(m.get("at", 0))} for i, m in self.term.trash_items()[:200]]}

    def op_trash_restore(self, msg):
        ok, text = self.term.trash_restore(msg.get("item") if isinstance(msg.get("item"), str) else "")
        if not ok:
            raise OpError(text)
        return {"path": text}

    def op_versions(self, msg):
        path = self.safe(msg.get("path"), must_exist=True, allow_home=False, disk="shared")
        return {"versions": [{"name": n, "at": t, "by": w, "size": z} for n, t, w, z in self.term.nas_versions(path)]}

    def op_version_restore(self, msg):
        path = self.safe(msg.get("path"), must_exist=True, allow_home=False, disk="shared")
        err = self.term.nas_restore_version(path, msg.get("name") if isinstance(msg.get("name"), str) else "")
        if err:
            raise OpError(err)
        return {}

    def op_mv(self, msg):
        disk = self.disk_of(msg)
        src = self.safe(msg.get("path"), must_exist=True, allow_home=False, disk=disk)
        dst = self.safe(msg.get("to"), must_exist=False, allow_home=False, disk=disk)
        if disk == "all" and (len(os.path.relpath(src, self.disk_base("all")).split(os.sep)) < 2 or len(os.path.relpath(dst, self.disk_base("all")).split(os.sep)) < 2):
            raise OpError("an account folder cannot be renamed here")
        if not os.path.isdir(os.path.dirname(dst)):
            raise OpError("the folder does not exist")
        if os.path.isdir(src) and (dst + os.sep).startswith(src + os.sep):
            raise OpError("a folder cannot be moved into itself")
        os.rename(src, dst)
        return {}

    def op_get(self, msg):
        path = self.safe(msg.get("path"), must_exist=True, allow_home=False, disk=self.disk_of(msg))
        if not os.path.isfile(path):
            raise OpError("not a file")
        if os.path.getsize(path) > self.lim.picture:
            raise OpError("that file is too big to send (%s)" % kb(self.lim.picture))
        with open(path, "rb") as f:
            data = f.read(self.lim.picture + 1)
        mime = PICTURE_MIME.get(os.path.splitext(path)[1].lower(), "application/octet-stream")
        return {"mime": mime, "b64": base64.b64encode(data).decode("ascii")}

    def op_upload(self, msg):
        path = self.safe(msg.get("path"), must_exist=False, allow_home=False, disk=self.disk_of(msg))
        if not os.path.isdir(os.path.dirname(path)):
            raise OpError("the folder does not exist")
        try:
            data = base64.b64decode(self._text(msg, "b64", self.lim.upload * 2), validate=True)
        except ValueError:
            raise OpError("invalid upload")
        if len(data) > self.lim.upload:
            raise OpError("that file is too big to upload (%s)" % kb(self.lim.upload))
        problem = self.term.storage_problem(path, len(data))
        if problem:
            raise OpError(problem)
        with open(path, "xb") as f:
            f.write(data)
        return {}

    # ---- messages (the messenger of chat.py; the page only names a peer and a text)
    def _chat(self):
        if self._store is None:
            try:
                self._store = core._load_chat_layer().ChatStore(self.term)
            except ImportError:
                raise OpError("the messenger is not available")
        return self._store

    def _peer(self, value):
        """A conversation name the page sent -> the stored label (local users in their real spelling)."""
        chat = core._load_chat_layer()
        parsed = chat.parse_address(value) if isinstance(value, str) else None
        if parsed is None:
            raise OpError("that is not an address (user, or user@host)")
        store = self._chat()
        user, host = parsed
        if host is None or self.term.is_own_host(host):
            target = store.canon(user)
            if target is None:
                raise OpError("no user '%s' on this host" % user)
            return store.label(target, None)
        return store.label(user, host)

    def op_chat_state(self, msg):
        store, me = self._chat(), self.user
        peer = self._peer(msg["peer"]) if msg.get("peer") else None
        if peer:
            store.mark_read(me, peer)
        convs = [{"peer": c["peer"], "last": c["last"][:80], "ts": c["t"] // 1_000_000, "unread": c["unread"], "dir": c["dir"]}
                 for c in store.conversations(me)[:60]]
        thread = [{"id": m["id"], "ts": m["t"] // 1_000_000, "dir": m["dir"], "text": m["text"], "st": m.get("st", "sent"), "why": m.get("why", ""), "ins": bool(m.get("ins")),
                   "file": ({"name": str(m["file"].get("name", "file"))[:80], "size": int(m["file"].get("size", 0) or 0)} if isinstance(m.get("file"), dict) else None)}
                  for m in (store.thread(me, peer, 100) if peer else [])]
        return {"convs": convs, "thread": thread, "peer": peer, "blocked": store.blocked(me),
                "host": self.term.host_name(), "federation": bool(self.term.config["chat_federation"]),
                "max": int(self.term.config["chat_max_chars"]), "file_kb": min(int(self.term.config["chat_file_kb"]), self.lim.upload // 1024)}

    def op_chat_send(self, msg):
        peer = self._peer(msg.get("peer"))
        text = self._text(msg, "text", int(self.term.config["chat_max_chars"]) * 4, allow_empty=isinstance(msg.get("file"), dict))
        attach = None
        f = msg.get("file")
        if f is not None and not isinstance(f, dict):
            raise OpError("invalid file")
        if isinstance(f, dict):
            if not isinstance(f.get("name"), str) or not isinstance(f.get("b64"), str) or len(f["b64"]) > self.lim.upload * 2:
                raise OpError("invalid file")
            try:
                data = base64.b64decode(f["b64"], validate=True)
            except ValueError:
                raise OpError("invalid file")
            if len(data) > self.lim.upload:
                raise OpError("that file is too big (%s)" % kb(self.lim.upload))
            attach = (f["name"][:200], data)
        ok, message = self._chat().send(self.user, peer, text, attach=attach)
        if not ok:
            raise OpError(message)
        return {"msg": message}

    def op_chat_save(self, msg):
        mid = msg.get("mid")
        ok, text = self._chat().save_file(self.user, mid if isinstance(mid, str) else "", self.term._user_home(self.user))
        if not ok:
            raise OpError(text)
        return {"path": text}

    # ---- Marketplace (market.py): the page only names a plugin of the library; everything is checked there
    def _market(self):
        try:
            return core._load_market_layer()
        except ImportError:
            raise OpError("the marketplace is not available")

    def _permission_prompt(self, title, lines):
        """A sandboxed plugin asks for permissions (shell thread): the PAGE shows Allow / Deny; the answer comes back as perm_answer."""
        self._perm_token += 1
        token = self._perm_token
        box = queue.Queue()
        self._perm_wait[token] = box
        self.emit({"ev": "perm", "token": token, "title": str(title)[:200], "lines": [str(l)[:300] for l in lines[:12]]})
        try:
            return bool(box.get(timeout=300))
        except queue.Empty:
            return False
        finally:
            self._perm_wait.pop(token, None)

    def op_perm_answer(self, msg):
        box = self._perm_wait.get(msg.get("token"))
        if box is not None:
            box.put(msg.get("allow") is True)
        return {}

    def op_perms_list(self, msg):
        data = self.term._load_plugin_perms()
        return {"items": [{"name": n, "granted": e["granted"], "declared": e["declared"]} for n, e in sorted(data.items())][:60]}

    def op_perms_revoke(self, msg):
        name = self._text(msg, "name", 80)
        if not self.term.revoke_plugin_permissions(name):
            raise OpError("nothing to revoke")
        return {}

    def op_docs(self, msg):
        """The Help app: headings of the user guide, the paragraphs under one heading, or a search."""
        heading, q = msg.get("heading"), msg.get("q")
        if isinstance(heading, str) and heading:
            return {"items": [{"h": h, "t": t[:4000]} for h, t in core.docs_sections() if h == heading[:120]][:60]}
        if isinstance(q, str) and q.strip():
            return {"items": [{"h": h, "t": t[:4000]} for h, t in core.docs_search(q[:100], 12)]}
        return {"heads": core.docs_headings()[:80]}

    def op_market_list(self, msg):
        m = self._market()
        try:
            index = m.load_index(self.term)
            rec = m.read_record(self.term)
        except m.MarketError as e:
            raise OpError(str(e))
        newer = set(e["name"] for e in m.updates(self.term, index))
        have = set(v["name"] for v in rec.values())
        items = [{"name": e["name"], "version": e["version"], "author": e["author"], "description": e["description"],
                  "official": bool(e["official"]), "sandbox": bool(e["sandbox"]), "file": e["file"], "sha256": e["sha256"],
                  "commands": list(e["commands"])[:20], "apps": list(e["apps"])[:20],
                  "installed": e["name"] in have, "update": e["name"] in newer}
                 for e in m.order(index)[:200]]
        return {"items": items, "own": self.term.config["host_user_plugins"] == "sandbox"}

    def op_market_install(self, msg):
        m = self._market()
        name = self._text(msg, "name", 40)
        try:
            file, e = m.install(self.term, name, lambda lines: True)       # the page showed the details and asked first
        except m.MarketError as err:
            raise OpError(str(err))
        return {"file": file}

    def op_market_remove(self, msg):
        m = self._market()
        name = self._text(msg, "name", 40)
        try:
            files = m.remove(self.term, name)
        except m.MarketError as err:
            raise OpError(str(err))
        return {"files": files}

    def op_market_load(self, msg):
        m = self._market()
        file = self._text(msg, "file", 80)
        if not m.FILE_RE.match(file) or file not in m.read_record(self.term):
            raise OpError("that plugin was not installed from the library")
        out = self.term.execute_command("pm flash " + file, capture=True)
        return {"text": str(out or "")[:600]}

    # ---- plugin apps (webtk.py): the page only names an app, a widget and what happened to it
    def _tk(self):
        if self.tk is None:
            raise OpError("plugin apps are not available")
        return self.tk

    def op_tk_open(self, msg):
        name = self._text(msg, "app", 40)
        wid = self._tk().open_app(name, "dark" if msg.get("theme") == "dark" else "light")
        if wid is None:
            raise OpError("that app cannot be opened")
        return {"w": wid}

    def op_tk_event(self, msg):
        """A click / key / value / size from the page for one widget of one plugin app window: copied field by field."""
        clean = {}
        for key in ("w", "i"):
            v = msg.get(key)
            if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v < 1000000:
                return {}
            clean[key] = v
        if msg.get("k") not in ("ev", "click", "val", "size", "menu", "theme"):
            return {}
        clean["k"] = msg["k"]
        for key in ("x", "y", "d", "n", "kc", "sw", "sh"):
            v = msg.get(key)
            if isinstance(v, (int, float)) and not isinstance(v, bool) and abs(v) < 10000000:
                clean[key] = v
        for key, limit in (("seq", 60), ("c", 8), ("ks", 24), ("t", 8)):
            v = msg.get(key)
            if isinstance(v, str) and len(v) <= limit and "\x00" not in v:
                clean[key] = v
        v = msg.get("v")
        if isinstance(v, str) and len(v) <= 200000:
            clean["v"] = v
        elif isinstance(v, (int, float, bool)):
            clean["v"] = v
        elif isinstance(v, list) and len(v) <= 50 and all(isinstance(x, int) and not isinstance(x, bool) for x in v):
            clean["v"] = v
        self._tk().event(clean)
        return {}

    def op_tk_dialog(self, msg):
        rid = msg.get("rid")
        if not isinstance(rid, int) or isinstance(rid, bool):
            raise OpError("invalid request")
        v = msg.get("v")
        self._tk().dialog_reply(rid, v if isinstance(v, (str, bool)) or v is None else None)
        return {}

    def op_tk_close(self, msg):
        w = msg.get("w")
        if isinstance(w, int) and not isinstance(w, bool):
            self._tk().close_app(w)
        return {}

    def op_chat_plain(self, msg):
        """Does sending to this address need the user's approval of an unsafe host? If so, start the waiting time."""
        peer = self._peer(msg.get("peer"))
        store = self._chat()
        need = store.plain_check(self.user, peer)
        if not need:
            return {"need": False}
        return {"need": True, "host": need, "text": store.plain_warning(self.user, need), "wait": int(self.term.config["chat_plain_wait"])}

    def op_chat_plain_approve(self, msg):
        peer = self._peer(msg.get("peer"))
        store = self._chat()
        need = store.plain_check(self.user, peer)
        if not need:
            return {}
        ok, message = store.plain_approve(self.user, need)
        if not ok:
            raise OpError(message)
        return {}

    def op_chat_block(self, msg):
        ok, label = self._chat().set_block(self.user, self._peer(msg.get("peer")), bool(msg.get("on")))
        if not ok:
            raise OpError(label)
        return {}

    def op_chat_clear(self, msg):
        self._chat().clear(self.user, self._peer(msg.get("peer")))
        return {}

    def op_photos(self, msg):
        home = self.home()
        found, scanned = [], 0
        for dirpath, dirs, files in os.walk(home, followlinks=False):
            depth = dirpath[len(home):].count(os.sep)
            dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d not in SKIP_DIRS and depth < 4
                             and not os.path.islink(os.path.join(dirpath, d)))
            for name in sorted(files):
                scanned += 1
                if scanned > 5000:
                    return {"items": found}
                full = os.path.join(dirpath, name)
                if name.startswith(".") or os.path.splitext(name)[1].lower() not in PICTURE_MIME or os.path.islink(full):
                    continue
                try:
                    size = os.path.getsize(full)
                except OSError:
                    continue
                if size <= self.lim.picture:
                    found.append({"p": os.path.relpath(full, home).replace(os.sep, "/"), "s": size})
                    if len(found) >= self.lim.photos:
                        return {"items": found}
        return {"items": found}


def child_main(term):
    """Entry of `main.py --session --web` (started by the hosting server, never by hand)."""
    return WebBackend(term).serve()


# ------------------------------------------------------------------------------------------- the page
PAGE_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>TerminalOS</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="stylesheet" href="/app.css"></head>
<body data-theme="dark"><div id="root"></div><script src="/app.js"></script></body></html>
"""

PAGE_CSS = r"""
:root { --font: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
        --mono: ui-monospace, "SF Mono", Menlo, Consolas, monospace; }
body[data-theme="dark"] { --bg: #1e1f24; --panel: #2a2c33; --panel2: #34363e; --text: #eceef2; --dim: #9a9fab;
  --line: #3d4048; --accent: #4f8cff; --accent-text: #fff; --bar: rgba(25,26,30,.72); --shadow: 0 14px 40px rgba(0,0,0,.5);
  --term-bg: #14151a; --term-fg: #d6f5d6; }
body[data-theme="light"] { --bg: #eceef2; --panel: #ffffff; --panel2: #f1f2f5; --text: #1c1d21; --dim: #6a6f7c;
  --line: #d8dbe2; --accent: #2f6df0; --accent-text: #fff; --bar: rgba(255,255,255,.72); --shadow: 0 14px 40px rgba(0,0,0,.25);
  --term-bg: #fbfbfd; --term-fg: #16301a; }
* { box-sizing: border-box; }
html, body { margin: 0; height: 100%; overflow: hidden; font-family: var(--font); color: var(--text); background: var(--bg); font-size: 14px; }
button, input, textarea { font: inherit; color: inherit; }
#root { position: fixed; inset: 0; }

/* wallpapers */
.wp0 { background: linear-gradient(135deg, #141e30, #243b55); }
.wp1 { background: linear-gradient(135deg, #41295a, #2f0743); }
.wp2 { background: linear-gradient(135deg, #355c7d, #c06c84); }
.wp3 { background: linear-gradient(135deg, #0f2027, #2c5364); }
.wp4 { background: linear-gradient(135deg, #134e5e, #71b280); }
.wp5 { background: linear-gradient(135deg, #0f0c29, #302b63); }
.wp6 { background: linear-gradient(135deg, #2b5876, #4e4376); }
.wp7 { background: linear-gradient(135deg, #ff512f, #dd2476); }
.wp8 { background: linear-gradient(135deg, #1d976c, #93f9b9); }
.wp9 { background: linear-gradient(135deg, #232526, #414345); }
.wp10 { background: linear-gradient(135deg, #614385, #516395); }
.wp11 { background: linear-gradient(135deg, #3a1c71, #d76d77); }
.wp12 { background: linear-gradient(135deg, #0575e6, #021b79); }
.wp13 { background: linear-gradient(135deg, #cc2b5e, #753a88); }
.wp14 { background: linear-gradient(135deg, #42275a, #734b6d); }
.wp15 { background: linear-gradient(135deg, #1f4037, #99f2c8); }

/* login: a big clock like the desktop's */
.lockclock { position: absolute; top: 9%; left: 0; right: 0; text-align: center; color: #fff; text-shadow: 0 2px 14px rgba(0,0,0,.35); pointer-events: none; }
.lockclock .t { font-size: 72px; font-weight: 700; letter-spacing: -1px; }
.lockclock .d { font-size: 17px; color: #e8e8ee; margin-top: 4px; }
.lockbottom { position: absolute; bottom: 28px; left: 0; right: 0; text-align: center; color: #fff; font-size: 13px; opacity: .8; }

/* centred screens */
.screen { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center; }
.card { width: 340px; background: var(--bar); backdrop-filter: blur(24px); -webkit-backdrop-filter: blur(24px);
        border: 1px solid var(--line); border-radius: 18px; padding: 28px 26px; box-shadow: var(--shadow); text-align: center; }
.card h1 { margin: 0 0 4px; font-size: 22px; font-weight: 600; }
.card p { margin: 0 0 18px; color: var(--dim); }
.avatar { width: 72px; height: 72px; border-radius: 50%; margin: 0 auto 14px; background: var(--accent); color: var(--accent-text);
          display: flex; align-items: center; justify-content: center; font-size: 32px; font-weight: 600; }
.field { width: 100%; margin: 5px 0; padding: 10px 12px; border-radius: 10px; border: 1px solid var(--line); background: var(--panel); outline: none; }
.field:focus { border-color: var(--accent); }
.btn { padding: 8px 14px; border-radius: 9px; border: 1px solid var(--line); background: var(--panel2); cursor: pointer; }
.btn:hover { filter: brightness(1.12); }
.btn:disabled { opacity: .45; cursor: default; filter: none; }
.btn.primary { background: var(--accent); color: var(--accent-text); border-color: transparent; }
.btn.wide { width: 100%; margin-top: 8px; padding: 10px; }
.err { color: #ff6b6b; min-height: 20px; margin-top: 8px; font-size: 13px; }
.link { color: var(--accent); cursor: pointer; font-size: 13px; margin-top: 10px; display: inline-block; background: none; border: 0; }

/* desktop */
#desk { position: absolute; inset: 0; }
#bar { position: absolute; top: 0; left: 0; right: 0; height: 28px; z-index: 100000; display: flex; align-items: center; gap: 16px;
       padding: 0 12px; background: var(--bar); backdrop-filter: blur(20px); -webkit-backdrop-filter: blur(20px);
       border-bottom: 1px solid var(--line); font-size: 13px; }
#bar .grow { flex: 1; }
#bar .name { font-weight: 700; }
#bar .menu { cursor: pointer; }
#area { position: absolute; top: 28px; left: 0; right: 0; bottom: 0; overflow: hidden; }
#dock { position: absolute; bottom: 10px; left: 50%; transform: translateX(-50%); z-index: 99999; display: flex; gap: 10px;
        padding: 8px 12px; border-radius: 20px; background: var(--bar); backdrop-filter: blur(24px); -webkit-backdrop-filter: blur(24px);
        border: 1px solid var(--line); box-shadow: var(--shadow); }
.dock-item { width: 52px; text-align: center; cursor: pointer; position: relative; }
.dock-icon { width: 52px; height: 52px; border-radius: 13px; display: flex; align-items: center; justify-content: center; overflow: hidden;
             font-size: 28px; color: #fff; transition: transform .12s; }
.dock-item:hover .dock-icon { transform: translateY(-6px) scale(1.12); }
.dock-item .dot { width: 5px; height: 5px; border-radius: 50%; background: var(--text); margin: 3px auto 0; opacity: 0; }
.dock-item.running .dot { opacity: .85; }
.dock-icon svg, .tile-icon svg { display: block; width: 100%; height: 100%; }
#dock { gap: 12px; padding: 10px 14px; }
.launcher { position: absolute; top: 28px; left: 0; right: 0; bottom: 0; z-index: 99990; background: rgba(10,10,14,.62); backdrop-filter: blur(26px); -webkit-backdrop-filter: blur(26px);
            display: flex; flex-direction: column; align-items: center; padding-top: 7%; animation: lfade .16s ease-out; }
@keyframes lfade { from { opacity: 0; transform: scale(1.04); } to { opacity: 1; transform: none; } }
.launcher input { width: 280px; padding: 9px 14px; border-radius: 12px; border: 1px solid rgba(255,255,255,.25); background: rgba(255,255,255,.14); color: #fff; text-align: center; font-size: 15px; outline: none; }
.launcher input::placeholder { color: rgba(255,255,255,.6); }
.launcher .apps { display: flex; flex-wrap: wrap; justify-content: center; gap: 30px 34px; margin-top: 8%; max-width: 760px; }
.launcher .tile { width: 92px; text-align: center; cursor: pointer; color: #fff; font-size: 13px; }
.launcher .tile-icon { width: 72px; height: 72px; margin: 0 auto 8px; border-radius: 16px; overflow: hidden; transition: transform .12s; }
.launcher .tile:hover .tile-icon { transform: scale(1.1); }
.c-terminal { background: linear-gradient(145deg, #3b3e48, #14151a); } .c-files { background: linear-gradient(145deg, #5aa9ff, #2467d8); }
.c-textedit { background: linear-gradient(145deg, #ffd25a, #f09a16); } .c-photos { background: linear-gradient(145deg, #ff7eb3, #6a82fb); }
.c-help { background: linear-gradient(145deg, #7d7bff, #4b49d6); } .c-settings { background: linear-gradient(145deg, #a0a6b2, #5d6270); } .c-market { background: linear-gradient(145deg, #ffb340, #ff6a00); }
.mk { display: flex; flex: 1; min-height: 0; } .mk .mlist { width: 240px; overflow: auto; border-right: 1px solid rgba(128,128,128,.3); } .mk .mdet { flex: 1; overflow: auto; padding: 12px; }
.mk .mrow { padding: 7px 10px; cursor: pointer; border-bottom: 1px solid rgba(128,128,128,.15); } .mk .mrow.on { background: rgba(10,132,255,.25); } .mk .mrow small { display: block; opacity: .7; }
.mk .mdet h3 { margin: 0 0 6px; } .mk .mdet p { margin: 6px 0; } .mk .mdet code { word-break: break-all; font-size: 11px; }
.badge { position: absolute; top: -4px; right: 2px; min-width: 18px; height: 18px; padding: 0 5px; border-radius: 9px; background: #ff3b30; color: #fff; font-size: 11px; font-weight: 700; line-height: 18px; text-align: center; box-shadow: 0 1px 4px rgba(0,0,0,.4); }
.msgs { display: flex; flex: 1; min-height: 0; }
.msgs .convs { width: 200px; flex: none; border-right: 1px solid var(--line); background: var(--panel2); overflow: auto; }
.msgs .conv { padding: 8px 12px; cursor: pointer; border-bottom: 1px solid var(--line); }
.msgs .conv.on { background: var(--accent); color: var(--accent-text); }
.msgs .conv .who { font-weight: 600; display: flex; justify-content: space-between; gap: 6px; }
.msgs .conv .pre { font-size: 12px; color: var(--dim); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.msgs .conv.on .pre { color: var(--accent-text); opacity: .85; }
.msgs .unread { background: #ff3b30; color: #fff; border-radius: 9px; padding: 0 6px; font-size: 11px; }
.msgs .right { flex: 1; display: flex; flex-direction: column; min-width: 0; }
.msgs .thread { flex: 1; overflow: auto; padding: 10px 12px; display: flex; flex-direction: column; gap: 6px; }
.bubble { max-width: 78%; padding: 7px 11px; border-radius: 14px; white-space: pre-wrap; word-break: break-word; background: var(--panel2); align-self: flex-start; }
.bubble.me { align-self: flex-end; background: var(--accent); color: var(--accent-text); }
.bubble .meta { display: block; font-size: 11px; opacity: .7; margin-top: 3px; }
.bubble.bad .meta { color: #ff9a9a; opacity: 1; }
.composer { display: flex; gap: 6px; padding: 8px; border-top: 1px solid var(--line); background: var(--panel2); }
.composer .field { margin: 0; flex: 1; }
.c-browser { background: linear-gradient(145deg, #4cc2ff, #0a6cff); }
.webframe { flex: 1; width: 100%; border: 0; background: #fff; min-height: 0; }

/* windows */
.win { position: absolute; display: flex; flex-direction: column; background: var(--panel); border: 1px solid var(--line);
       border-radius: 11px; box-shadow: var(--shadow); overflow: hidden; }
.win.active { box-shadow: 0 18px 54px rgba(0,0,0,.55); }
.win.hidden { display: none; }
.wt { height: 32px; flex: none; display: flex; align-items: center; padding: 0 10px; gap: 8px; background: var(--panel2);
      border-bottom: 1px solid var(--line); cursor: default; user-select: none; touch-action: none; }
.wt .title { flex: 1; text-align: center; font-size: 13px; color: var(--dim); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; padding-right: 54px; }
.win.active .wt .title { color: var(--text); }
.light { width: 12px; height: 12px; border-radius: 50%; border: 0; padding: 0; cursor: pointer; }
.l-close { background: #ff5f57; } .l-min { background: #febc2e; } .l-zoom { background: #28c840; }
.win:not(.active) .light { background: #666; }
.wb { flex: 1; min-height: 0; display: flex; flex-direction: column; position: relative; }
.wr { position: absolute; right: 0; bottom: 0; width: 16px; height: 16px; cursor: nwse-resize; touch-action: none; }
#bar .bell, #bar .find { cursor: pointer; }
#bar .bell .n { background: #ff453a; color: #fff; border-radius: 9px; padding: 0 6px; font-size: 11px; margin-left: 3px; }
.hint { color: var(--dim); font-size: 12px; padding: 4px 8px; }
.step { display: flex; gap: 8px; padding: 4px 0; align-items: flex-start; }
.step.done { color: var(--dim); text-decoration: line-through; }
/* phones and narrow windows: one window at a time, full screen; a scrolling dock; finger-sized buttons */
@media (max-width: 720px) {
  #bar { gap: 10px; padding: 0 8px; font-size: 12px; }
  #bar .name { display: none; }
  #bar .name:first-child { display: inline; }
  .win { left: 0 !important; top: 0 !important; width: 100% !important; height: calc(100% - 78px) !important; border-radius: 0; }
  .wr { display: none; }
  .wt { height: 40px; }
  .light { width: 20px; height: 20px; }
  #dock { left: 0; right: 0; bottom: 0; transform: none; border-radius: 0; overflow-x: auto; justify-content: flex-start; padding: 6px 8px; gap: 8px; }
  .dock-item { flex: none; width: 56px; }
  .btn, .toolbar .btn { min-height: 38px; padding: 8px 12px; font-size: 14px; }
  .field { font-size: 16px; }
  .row { min-height: 40px; }
  .msgs, .mk { flex-direction: column; }
  .convs, .mlist { max-height: 34%; width: auto; }
}

/* terminal */
.terminal { flex: 1; min-height: 0; background: var(--term-bg); color: var(--term-fg); font-family: var(--mono); font-size: 13px; overflow: auto; padding: 8px 10px; }
.t-out .f1,.t-out .f9 { color: #ff6b6b; } .t-out .f2,.t-out .f10 { color: #5ee08a; } .t-out .f3,.t-out .f11 { color: #ffd166; }
.t-out .f4,.t-out .f12 { color: #6cb6ff; } .t-out .f5,.t-out .f13 { color: #d79bff; } .t-out .f6,.t-out .f14 { color: #5ce1e6; }
.t-out .f7,.t-out .f15 { color: #f2f2f2; } .t-out .f0,.t-out .f8 { color: #8e8e93; } .t-out .b { font-weight: 700; }
.tk-menubar { display: none; gap: 14px; padding: 4px 10px; border-bottom: 1px solid var(--line); background: var(--panel2); font-size: 13px; position: relative; flex: none; }
.tk-menu { cursor: pointer; position: relative; padding: 2px 4px; }
.tk-pop { position: absolute; top: 100%; left: 0; z-index: 50; min-width: 160px; background: var(--panel); border: 1px solid var(--line); border-radius: 8px; box-shadow: var(--shadow); padding: 4px; }
.tk-pop-item { padding: 5px 10px; border-radius: 5px; cursor: pointer; white-space: nowrap; }
.tk-pop-item:hover { background: var(--panel2); }
.tk-sep { height: 1px; background: var(--line); margin: 4px 2px; }
.tk-body { flex: 1; min-height: 0; display: flex; flex-direction: column; overflow: auto; }
.tk-root { flex: 1 1 auto; min-height: 0; display: flex; flex-direction: column; position: relative; }
.tk-frame, .tk-lf, .tk-label, .tk-check { position: relative; }
.tk-frame { display: block; }
.tk-lf { border: 1px solid var(--line); border-radius: 6px; margin: 0; padding: 6px; min-width: 0; }
.tk-label { overflow-wrap: anywhere; }
.tk-button { font: inherit; padding: 4px 12px; border: 1px solid var(--line); border-radius: 6px; background: var(--panel2); color: var(--text); cursor: pointer; }
.tk-button:disabled { opacity: .5; cursor: default; }
.tk-entry, .tk-text { font: inherit; padding: 3px 6px; border: 1px solid var(--line); border-radius: 4px; background: var(--panel); color: var(--text); outline: none; min-width: 0; }
.tk-text { resize: none; line-height: 1.35; white-space: pre; overflow: auto; font-family: Menlo, Consolas, monospace; font-size: 12px; }
.tk-list { overflow: auto; border: 1px solid var(--line); background: var(--panel); min-width: 0; }
.tk-row { padding: 2px 6px; cursor: default; white-space: pre; line-height: 1.5; }
.tk-row.on { background: #0a84ff; color: #fff; }
.tk-canvas { line-height: 0; position: relative; overflow: hidden; }
.tk-check { display: inline-flex; gap: 6px; align-items: center; }
.tk-hidden { display: none; }
.tk-error { margin: 12px; white-space: pre-wrap; color: #ff6b6b; font-size: 12px; }
.t-out { margin: 0; white-space: pre-wrap; word-break: break-word; font: inherit; }
.t-row { display: flex; align-items: baseline; }
.t-prompt { white-space: pre; }
.t-in { flex: 1; min-width: 40px; background: transparent; border: 0; outline: none; font-family: var(--mono); font-size: 13px; color: inherit; padding: 0; }

/* toolbars, lists */
.toolbar { display: flex; gap: 6px; align-items: center; padding: 6px 8px; border-bottom: 1px solid var(--line); background: var(--panel2); flex-wrap: wrap; }
.toolbar .btn { padding: 4px 10px; font-size: 13px; }
.toolbar .path { flex: 1; color: var(--dim); font-family: var(--mono); font-size: 12px; min-width: 80px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.list { flex: 1; overflow: auto; }
.row { display: flex; align-items: center; gap: 10px; padding: 5px 12px; cursor: default; border-bottom: 1px solid transparent; }
.row:hover { background: var(--panel2); }
.row.sel { background: var(--accent); color: var(--accent-text); }
.row .ico { width: 22px; text-align: center; }
.row .nm { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.row .sz, .row .dt { width: 90px; text-align: right; color: var(--dim); font-size: 12px; }
.row.sel .sz, .row.sel .dt { color: var(--accent-text); }
.empty { padding: 24px; color: var(--dim); text-align: center; }
.te { flex: 1; width: 100%; resize: none; border: 0; outline: none; padding: 10px 12px; background: var(--panel); font-family: var(--mono); font-size: 13px; line-height: 1.45; tab-size: 4; }
.status { padding: 4px 10px; font-size: 12px; color: var(--dim); border-top: 1px solid var(--line); background: var(--panel2); }
.grid { flex: 1; overflow: auto; display: flex; flex-wrap: wrap; align-content: flex-start; gap: 10px; padding: 12px; }
.tile { width: 120px; cursor: pointer; text-align: center; font-size: 12px; }
.tile .pic { width: 120px; height: 96px; border-radius: 8px; background: var(--panel2); display: flex; align-items: center; justify-content: center; overflow: hidden; color: var(--dim); }
.tile img { width: 100%; height: 100%; object-fit: cover; }
.tile span { display: block; margin-top: 4px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.viewer { flex: 1; display: flex; align-items: center; justify-content: center; background: #000; overflow: hidden; min-height: 0; }
.viewer img { max-width: 100%; max-height: 100%; object-fit: contain; }
.side { display: flex; flex: 1; min-height: 0; }
.side nav { width: 150px; border-right: 1px solid var(--line); background: var(--panel2); padding: 8px; }
.side nav .item { padding: 7px 10px; border-radius: 8px; cursor: pointer; }
.side nav .item.on { background: var(--accent); color: var(--accent-text); }
.side .pane { flex: 1; padding: 16px 20px; overflow: auto; }
.pane h3 { margin: 0 0 10px; font-size: 15px; }
.pane .line { margin: 8px 0; color: var(--dim); }
.swatches { display: flex; flex-wrap: wrap; gap: 10px; margin: 8px 0 18px; }
.sw { width: 56px; height: 36px; border-radius: 8px; cursor: pointer; border: 2px solid transparent; }
.sw.on { border-color: var(--accent); }

/* dialogs and toasts */
.modal-bg { position: fixed; inset: 0; z-index: 200000; background: rgba(0,0,0,.45); display: flex; align-items: center; justify-content: center; }
.modal { width: 360px; max-width: 92vw; background: var(--panel); border: 1px solid var(--line); border-radius: 14px; padding: 20px; box-shadow: var(--shadow); }
.modal h2 { margin: 0 0 8px; font-size: 16px; }
.modal p { margin: 0 0 10px; color: var(--dim); white-space: pre-wrap; }
.modal .buttons { display: flex; justify-content: flex-end; gap: 8px; margin-top: 14px; }
#toast { position: fixed; bottom: 86px; left: 50%; transform: translateX(-50%); z-index: 300000; background: var(--panel); border: 1px solid var(--line);
         border-radius: 10px; padding: 8px 14px; box-shadow: var(--shadow); display: none; max-width: 80vw; }
"""

PAGE_JS = r"""
"use strict";
(function () {
  var root = document.getElementById("root");

  // ---------------------------------------------------------------- DOM helpers (text only, never markup)
  // ---- languages: the table comes from main.py (I18N_RU); an English text that is not in it stays English
  var RU = __RU__;
  var LANG = "en", LANG_SET = false;
  try { var ls = localStorage.getItem("tos:lang"); if (ls === "ru" || ls === "en") { LANG = ls; LANG_SET = true; } else if (((navigator.language || "") + "").slice(0, 2) === "ru") LANG = "ru"; } catch (x) {}
  var RUPRE = Object.keys(RU).filter(function (k) { return /[ :\u2014]$/.test(k); }).sort(function (a, b) { return b.length - a.length; });
  function tr(s) {
    if (LANG !== "ru" || typeof s !== "string" || !s) return s;
    if (Object.prototype.hasOwnProperty.call(RU, s)) return RU[s];
    for (var i = 0; i < RUPRE.length; i++) { var k = RUPRE[i]; if (s.length > k.length && s.indexOf(k) === 0) return RU[k] + s.slice(k.length); }
    return s;
  }
  function setLang(l) { LANG = l === "ru" ? "ru" : "en"; LANG_SET = true; try { localStorage.setItem("tos:lang", LANG); } catch (x) {} }
  (function () {
    var d = Object.getOwnPropertyDescriptor(Node.prototype, "textContent");
    if (d && d.set) Object.defineProperty(Node.prototype, "textContent", { get: d.get, set: function (v) { d.set.call(this, typeof v === "string" ? tr(v) : v); }, configurable: true });
  })();
  function add(e, c) {
    if (c == null || c === false) return;
    if (Array.isArray(c)) { c.forEach(function (x) { add(e, x); }); return; }
    e.append(c.nodeType ? c : document.createTextNode(tr(String(c))));
  }
  function h(tag, attrs) {
    var e = document.createElement(tag);
    if (attrs) for (var k in attrs) {
      var v = attrs[k];
      if (k === "class") e.className = v;
      else if (k === "text") e.textContent = v;
      else if (k === "placeholder" || k === "title" || k === "aria-label") e.setAttribute(k, tr(v));
      else if (k.slice(0, 2) === "on") e.addEventListener(k.slice(2), v);
      else if (v === true) e.setAttribute(k, "");
      else if (v !== false && v != null) e.setAttribute(k, v);
    }
    for (var i = 2; i < arguments.length; i++) add(e, arguments[i]);
    return e;
  }
  function clear(e) { while (e.firstChild) e.removeChild(e.firstChild); }
  function btn(label, fn, cls) { return h("button", { class: "btn" + (cls ? " " + cls : ""), type: "button", onclick: fn }, label); }
  function join(a, b) { return a ? a + "/" + b : b; }
  function parent(p) { return p.split("/").slice(0, -1).join("/"); }
  function base(p) { return p.split("/").pop(); }
  function ext(n) { var i = n.lastIndexOf("."); return i < 1 ? "" : n.slice(i + 1).toLowerCase(); }
  var IMG = { png: 1, jpg: 1, jpeg: 1, gif: 1, webp: 1, bmp: 1 };
  function human(n) { if (n < 1024) return n + " B"; if (n < 1048576) return (n / 1024).toFixed(1) + " kB"; return (n / 1048576).toFixed(1) + " MB"; }
  function when(t) { var d = new Date(t * 1000); return d.toLocaleDateString([], { month: "short", day: "numeric", year: "numeric" }); }

  var toastTimer = null;
  function toast(msg) {
    var t = document.getElementById("toast");
    if (!t) { t = h("div", { id: "toast" }); document.body.append(t); }
    t.textContent = msg; t.style.display = "block";
    clearTimeout(toastTimer); toastTimer = setTimeout(function () { t.style.display = "none"; }, 3500);
  }

  // in-page dialogs (never window.prompt / confirm)
  function dialog(title, message, opts) {
    opts = opts || {};
    return new Promise(function (resolve) {
      var input = opts.input != null ? h("input", { class: "field", type: "text", value: opts.input, spellcheck: "false", autocomplete: "off" }) : null;
      var bg = h("div", { class: "modal-bg" });
      function done(v) { bg.remove(); resolve(v); }
      var ok = btn(opts.ok || "OK", function () { done(input ? input.value : true); }, "primary");
      var left = opts.delay || 0, okLabel = opts.ok || "OK";
      if (left) {
        ok.disabled = true; ok.textContent = okLabel + " (" + left + ")";
        var tick = setInterval(function () {
          left--;
          if (!bg.isConnected) { clearInterval(tick); return; }
          if (left <= 0) { clearInterval(tick); ok.disabled = false; ok.textContent = okLabel; ok.focus(); } else ok.textContent = okLabel + " (" + left + ")";
        }, 1000);
      }
      var cancel = btn(opts.cancel || "Cancel", function () { done(input ? null : false); });
      var box = h("div", { class: "modal" }, h("h2", { text: title }), message ? h("p", { text: message }) : null, input,
                  h("div", { class: "buttons" }, opts.noCancel ? null : cancel, ok));
      bg.append(box); document.body.append(bg);
      bg.addEventListener("keydown", function (e) {
        if (e.key === "Escape") done(input ? null : false);
        else if (e.key === "Enter" && !ok.disabled) done(input ? input.value : true);
      });
      (input || ok).focus(); if (input) input.select();
    });
  }
  function askText(title, label, value) { return dialog(title, label, { input: value || "" }); }
  function confirmBox(title, message, okLabel) { return dialog(title, message, { ok: okLabel || "OK" }); }

  // ---------------------------------------------------------------- connection
  var ws = null, nextId = 1, pending = {}, S = { user: null, computer: "terminalos", register: false, admin: false, ready: false, plug: [] };
  var onLoggedOut = null;
  function wsSend(o) { if (ws && ws.readyState === 1) ws.send(JSON.stringify(o)); }
  function call(op, data) {
    return new Promise(function (resolve, reject) {
      var id = nextId++, o = data || {};
      o.op = op; o.id = id;
      pending[id] = function (m) { if (m.ok) resolve(m); else reject(new Error(m.err || "that did not work")); };
      if (!ws || ws.readyState !== 1) { delete pending[id]; reject(new Error("not connected")); return; }
      ws.send(JSON.stringify(o));
    });
  }
  // The host disconnects a visitor after host_idle_minutes without activity. Only the person counts, so the page
  // tells the host when it saw one (at most every 20 s); its own polling is marked `bg` and never counts.
  var sawActivity = false;
  ["pointerdown", "pointermove", "keydown", "wheel", "touchstart"].forEach(function (n) {
    document.addEventListener(n, function () { sawActivity = true; }, { passive: true, capture: true });
  });
  setInterval(function () { if (sawActivity) { sawActivity = false; wsSend({ op: "ping", active: true }); } }, 20000);
  function connect() {
    showMessage("Connecting…");
    ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws");
    ws.onmessage = function (e) {
      var m; try { m = JSON.parse(e.data); } catch (x) { return; }
      if (typeof m.id === "number" && pending[m.id]) { var f = pending[m.id]; delete pending[m.id]; f(m); }
      else if (m.ev) onEvent(m);
    };
    ws.onclose = function () {
      Object.keys(pending).forEach(function (k) { var f = pending[k]; delete pending[k]; f({ ok: false, err: "the connection closed" }); });
      if (!S.ended) showMessage(S.why || "The connection was closed.", true);
    };
  }
  function onEvent(m) {
    if (m.ev === "hello") { S.computer = String(m.computer || "terminalos"); S.register = !!m.register; S.guestOk = !!m.guest; S.upload = (m.lim && m.lim.upload) || 350000; S.ready = true; showLogin(); }
    else if (m.ev === "out") termOut(String(m.data || ""));
    else if (m.ev === "ask") { T.ask = { prompt: String(m.prompt || ""), secret: !!m.secret }; termDirty(); }
    else if (m.ev === "loggedout") { if (onLoggedOut) onLoggedOut(); }
    else if (m.ev === "tk") tkMessage(m);
    else if (m.ev === "perm") { dialog(m.title, (m.lines || []).join("\n"), { ok: "Allow" }).then(function (ok) { call("perm_answer", { token: m.token, allow: ok === true }); }); }
    else if (m.ev === "apps") { S.plug = cleanApps(m.apps); if (launcherEl) { closeLauncher(); } refreshPluginDock(); }
    else if (m.ev === "notice") { S.why = String(m.text || ""); toast(S.why); }
    else if (m.ev === "refused") { S.why = String(m.why || "The host refused the connection."); S.ended = true; showMessage(S.why, true); }
  }
  function showMessage(text, reload) {
    clear(root);
    root.append(h("div", { class: "screen wp0" }, h("div", { class: "card" }, h("h1", { text: "TerminalOS" }), h("p", { text: text }),
      reload ? btn("Reconnect", function () { location.reload(); }, "primary wide") : null)));
  }

  // ---------------------------------------------------------------- icons: the same shapes the Tk desktop draws (gui.py draw_icon)
  var NS = "http://www.w3.org/2000/svg";
  function sv(tag, attrs) {
    var e = document.createElementNS(NS, tag);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    for (var i = 2; i < arguments.length; i++) if (arguments[i]) e.append(arguments[i]);
    return e;
  }
  function stext(str, size, fill, family) {
    var t = sv("text", { x: 28, y: 28, "text-anchor": "middle", "dominant-baseline": "central", "font-size": size, "font-weight": "bold", fill: fill, "font-family": family || "Helvetica, Arial, sans-serif" });
    t.textContent = str; return t;
  }
  function appIcon(name) {
    var svg = sv("svg", { viewBox: "0 0 56 56" });
    function base(fill, stroke) { return sv("rect", { x: 0.5, y: 0.5, width: 55, height: 55, rx: 12, fill: fill, stroke: stroke || "none" }); }
    var DOTS = ["#ff453a", "#ff9f0a", "#ffd60a", "#30d158", "#64d2ff", "#0a84ff", "#bf5af2", "#ff375f", "#ffffff"];
    if (name === "Terminal") { svg.append(base("#1c1c1e", "#5a5a60"), stext(">_", 20, "#30d158", "Menlo, monospace")); }
    else if (name === "Files") { svg.append(base("#3a8dff"), sv("rect", { x: 11, y: 16, width: 15, height: 6, fill: "#d9ecff" }), sv("rect", { x: 11, y: 21, width: 34, height: 21, fill: "#ffffff" })); }
    else if (name === "Browser") { svg.append(base("#1e90ff"), sv("circle", { cx: 28, cy: 28, r: 17, fill: "none", stroke: "#fff", "stroke-width": 2 }), sv("ellipse", { cx: 28, cy: 28, rx: 7, ry: 17, fill: "none", stroke: "#fff", "stroke-width": 2 }), sv("line", { x1: 11, y1: 28, x2: 45, y2: 28, stroke: "#fff", "stroke-width": 2 })); }
    else if (name === "Settings") { svg.append(base("#8e8e93"), stext("\u2699", 34, "#ffffff")); }
    else if (name === "Photos") {
      svg.append(base("#ffffff", "#d0d0d6"));
      for (var i = 0; i < 8; i++) { var a = i * Math.PI / 4; svg.append(sv("circle", { cx: 28 + 11 * Math.cos(a), cy: 28 + 11 * Math.sin(a), r: 7, fill: DOTS[i] })); }
    }
    else if (name === "Messages") {
      svg.append(base("#30d158"), sv("ellipse", { cx: 28, cy: 24.5, rx: 17, ry: 12.5, fill: "#ffffff" }), sv("polygon", { points: "16,34 14,46 27,36", fill: "#ffffff" }));
    }
    else if (name === "Marketplace") {
      svg.append(base("#ff8a1f"), sv("path", { d: "M17 21h22l3 22H14z", fill: "#ffffff" }), sv("path", { d: "M22 21c0-9 12-9 12 0", fill: "none", stroke: "#ffffff", "stroke-width": 3 }));
    }
    else if (name === "Help") {
      svg.append(base("#5e5ce6"), sv("text", { x: 28, y: 39, "text-anchor": "middle", "font-size": 34, "font-weight": 700, "font-family": "Helvetica, Arial, sans-serif", fill: "#ffffff" }));
      svg.lastChild.textContent = "?";
    }
    else if (name === "Launcher") {
      svg.append(base("#3a3a40", "#6a6a72"));
      for (var j = 0; j < 9; j++) svg.append(sv("circle", { cx: 28 + (j % 3 - 1) * 14, cy: 28 + (Math.floor(j / 3) - 1) * 14, r: 4.5, fill: DOTS[j] }));
    }
    else {                                       // TextEdit
      svg.append(base("#f5f5f7", "#c8c8ce"));
      for (var l = 0; l < 4; l++) svg.append(sv("line", { x1: 12, y1: 15 + l * 8, x2: l === 3 ? 34 : 44, y2: 15 + l * 8, stroke: "#8e8e93", "stroke-width": 2 }));
    }
    return svg;
  }

  // ---------------------------------------------------------------- Launcher (F4, or the first icon of the Dock)
  var launcherEl = null;
  function closeLauncher() { if (launcherEl) { launcherEl.remove(); launcherEl = null; } }
  function toggleLauncher() {
    if (launcherEl) { closeLauncher(); return; }
    var search = h("input", { type: "text", placeholder: "Search", spellcheck: "false", autocomplete: "off" });
    var grid = h("div", { class: "apps" });
    function fill() {
      clear(grid);
      var q = search.value.trim().toLowerCase();
      APPS.filter(function (a) { return !q || a.key.toLowerCase().indexOf(q) >= 0; }).forEach(function (a) {
        grid.append(h("div", { class: "tile", onclick: function (e) { e.stopPropagation(); closeLauncher(); launch(a.key); } }, h("div", { class: "tile-icon" }, appIcon(a.key)), h("div", { text: a.key })));
      });
      S.plug.filter(function (a) { return !q || a.name.toLowerCase().indexOf(q) >= 0; }).forEach(function (a) {
        grid.append(h("div", { class: "tile", title: "plugin", onclick: function (e) { e.stopPropagation(); closeLauncher(); openPluginApp(a); } }, h("div", { class: "tile-icon" }, pluginIcon(a)), h("div", { text: a.name })));
      });
    }
    search.addEventListener("input", fill);
    search.addEventListener("keydown", function (e) { if (e.key === "Enter" && grid.firstChild) grid.firstChild.click(); });
    search.addEventListener("click", function (e) { e.stopPropagation(); });
    launcherEl = h("div", { class: "launcher", onclick: closeLauncher }, search, grid);
    fill(); desk.append(launcherEl); search.focus();
  }
  document.addEventListener("keydown", function (e) {
    if (!S.user || !desk) return;
    if (e.key === "F4") { e.preventDefault(); toggleLauncher(); }
    else if (e.key === "Escape" && launcherEl) closeLauncher();
  });

  // ---------------------------------------------------------------- settings kept in this browser
  var prefs = { theme: "dark", wallpaper: 0 };
  function loadPrefs(user) {
    try { var p = JSON.parse(localStorage.getItem("tos:" + user) || "{}"); if (p.theme === "light" || p.theme === "dark") prefs.theme = p.theme; if (p.wallpaper >= 0 && p.wallpaper < 16) prefs.wallpaper = p.wallpaper | 0; } catch (x) {}
    applyTheme();
  }
  function savePrefs() { try { localStorage.setItem("tos:" + S.user, JSON.stringify(prefs)); } catch (x) {} }
  function applyTheme() { document.body.dataset.theme = prefs.theme; var d = document.getElementById("desk"); if (d) d.className = "wp" + prefs.wallpaper; if (typeof tkTheme === "function") tkTheme(); }

  function chooseLang(l) {
    call("set_lang", { lang: l }).catch(function () {}).then(function () { setLang(l); startDesktop(); });
  }

  // ---------------------------------------------------------------- login
  function showLogin(note) {
    document.body.dataset.theme = "dark";
    clear(root);
    var user = h("input", { class: "field", type: "text", placeholder: "User name", autocomplete: "username", autocapitalize: "off", spellcheck: "false" });
    var pw = h("input", { class: "field", type: "password", placeholder: "Password", autocomplete: "current-password" });
    var err = h("div", { class: "err", text: note || "" });
    var creating = false;
    var go = btn("Log in", submit, "primary wide");
    var guestBtn = h("button", { class: "link", type: "button", onclick: function () {
      err.textContent = "";
      call("guest", {}).then(function (m) { S.user = m.user; S.computer = m.computer || S.computer; S.admin = false; S.guest = true; startDesktop(); })
        .catch(function (e) { err.textContent = e.message; });
    } }, "Look around as a guest");
    var toggle = h("button", { class: "link", type: "button", onclick: function () {
      creating = !creating; go.textContent = creating ? "Create account" : "Log in"; toggle.textContent = creating ? "I already have an account" : "Create an account"; err.textContent = "";
    } }, "Create an account");
    function submit() {
      err.textContent = ""; go.disabled = true;
      call(creating ? "register" : "login", { user: user.value, pw: pw.value }).then(function (m) {
        S.user = m.user; S.computer = m.computer || S.computer; S.admin = !!m.admin; pw.value = "";
        if (!LANG_SET && m.lang) LANG = m.lang === "ru" ? "ru" : "en";
        startDesktop();
      }).catch(function (e) { err.textContent = e.message; go.disabled = false; pw.value = ""; pw.focus(); });
    }
    [user, pw].forEach(function (f) { f.addEventListener("keydown", function (e) { if (e.key === "Enter") submit(); }); });
    var lt = h("div", { class: "t" }), ld = h("div", { class: "d" });
    function lockTick() { var n = new Date(); lt.textContent = n.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false }); ld.textContent = n.toLocaleDateString([], { weekday: "long", day: "numeric", month: "long" }); }
    lockTick(); if (S.lock) clearInterval(S.lock); S.lock = setInterval(lockTick, 5000);
    root.append(h("div", { class: "screen wp0" }, h("div", { class: "lockclock" }, lt, ld), h("div", { class: "card" },
      h("div", { class: "avatar", text: "❖" }), h("h1", { text: S.computer }), h("p", { text: "Log in to this shared TerminalOS" }),
      user, pw, go, err, S.register ? toggle : null, S.guestOk ? guestBtn : null,
        h("button", { class: "link", type: "button", onclick: function () { setLang(LANG === "ru" ? "en" : "ru"); showLogin(); } }, LANG === "ru" ? "English" : "Русский")), h("div", { class: "lockbottom", text: "Shared TerminalOS \u2014 log in with your account" })));
    user.focus();
  }

  // ---------------------------------------------------------------- terminal model (survives closing the window)
  var T = { lines: [[]], row: 0, col: 0, top: 0, sty: "", saved: [0, 0], pend: "", ask: null, hist: [], views: [], raf: 0 };
  var T_ROWS = 24, T_MAXLINES = 2000, T_MAXCOLS = 400;
  function termReset() { T.lines = [[]]; T.row = 0; T.col = 0; T.top = 0; T.sty = ""; T.saved = [0, 0]; T.pend = ""; }
  function termRow(r) { while (T.lines.length <= r) T.lines.push([]); return T.lines[r]; }
  function termPut(ch) {
    if (T.col >= T_MAXCOLS) { T.row++; T.col = 0; }
    var ln = termRow(T.row);
    while (ln.length < T.col) ln.push({ c: " ", s: "" });
    ln[T.col] = { c: ch, s: T.sty }; T.col++;
  }
  function termNum(a, i, d) { var n = parseInt(a[i], 10); return isNaN(n) ? d : Math.min(n, 500); }
  function termCsi(par, fin) {
    var a = par.replace(/[?>!]/g, "").split(";"), n, ln, i;
    if (/[?>!]/.test(par) && (fin === "h" || fin === "l")) return;
    if (fin === "H" || fin === "f") { T.row = Math.min(T.top + termNum(a, 0, 1) - 1, T.top + 500); T.col = termNum(a, 1, 1) - 1; termRow(T.row); }
    else if (fin === "A") T.row = Math.max(0, T.row - Math.max(1, termNum(a, 0, 1)));
    else if (fin === "B") { T.row += Math.max(1, termNum(a, 0, 1)); termRow(T.row); }
    else if (fin === "C") T.col = Math.min(T_MAXCOLS, T.col + Math.max(1, termNum(a, 0, 1)));
    else if (fin === "D") T.col = Math.max(0, T.col - Math.max(1, termNum(a, 0, 1)));
    else if (fin === "G") T.col = Math.max(0, termNum(a, 0, 1) - 1);
    else if (fin === "J") {
      n = termNum(a, 0, 0);
      if (n === 2 || n === 3) { T.lines = [[]]; T.row = 0; T.col = 0; T.top = 0; }
      else if (n === 0) { termRow(T.row).length = Math.min(termRow(T.row).length, T.col); T.lines.length = T.row + 1; }
      else { for (i = 0; i < T.row; i++) T.lines[i] = []; ln = termRow(T.row); for (i = 0; i < T.col && i < ln.length; i++) ln[i] = { c: " ", s: "" }; }
    }
    else if (fin === "K") {
      n = termNum(a, 0, 0); ln = termRow(T.row);
      if (n === 0) ln.length = Math.min(ln.length, T.col);
      else if (n === 1) { for (i = 0; i < T.col && i < ln.length; i++) ln[i] = { c: " ", s: "" }; }
      else ln.length = 0;
    }
    else if (fin === "s") T.saved = [T.row, T.col];
    else if (fin === "u") { T.row = Math.min(T.saved[0], T.lines.length - 1); T.col = T.saved[1]; }
    else if (fin === "m") {
      if (!par) a = ["0"];
      a.forEach(function (x) {
        var c = parseInt(x, 10) || 0;
        if (c === 0) T.sty = "";
        else if (c === 1) T.sty = T.sty.replace(/ ?b\b/, "") + " b";
        else if ((c >= 30 && c <= 37) || (c >= 90 && c <= 97)) T.sty = T.sty.replace(/ ?f\d+/, "") + " f" + (c >= 90 ? c - 82 : c - 30);
        else if (c === 39) T.sty = T.sty.replace(/ ?f\d+/, "");
      });
      T.sty = T.sty.trim();
    }
  }
  function termOut(s) {
    s = T.pend + s; T.pend = "";
    var i = 0, n = s.length, ch, m;
    while (i < n) {
      ch = s[i];
      if (ch === "\x1b") {
        if (i + 1 >= n) { T.pend = s.slice(i); break; }
        if (s[i + 1] === "[") {
          m = /^[0-9;?>!]*[ -\/]*[@-~]/.exec(s.slice(i + 2, i + 40));
          if (!m) { if (n - i < 40) { T.pend = s.slice(i); break; } i += 2; continue; }
          termCsi(m[0].replace(/[ -\/]*[@-~]$/, ""), m[0].slice(-1)); i += 2 + m[0].length; continue;
        }
        i += 2; continue;
      }
      i++;
      if (ch === "\n") { T.row++; T.col = 0; termRow(T.row); }
      else if (ch === "\r") T.col = 0;
      else if (ch === "\b") T.col = Math.max(0, T.col - 1);
      else if (ch === "\t") { do { termPut(" "); } while (T.col % 8); }
      else if (ch >= " " && ch !== "\x7f") termPut(ch);
    }
    if (T.lines.length > T_MAXLINES) { var cut = T.lines.length - T_MAXLINES + 200; T.lines.splice(0, cut); T.row = Math.max(0, T.row - cut); T.top = Math.max(0, T.top - cut); T.saved[0] = Math.max(0, T.saved[0] - cut); }
    T.top = Math.max(T.top, 0);
    if (T.lines.length - T.top > T_ROWS) T.top = T.lines.length - T_ROWS;
    termDirty();
  }
  function termRender(out) {
    clear(out);
    var frag = document.createDocumentFragment();
    T.lines.forEach(function (ln, r) {
      var i = 0;
      while (i < ln.length) {
        var st = ln[i].s, txt = "";
        while (i < ln.length && ln[i].s === st) { txt += ln[i].c; i++; }
        if (st) frag.append(h("span", { class: st, text: txt })); else frag.append(document.createTextNode(txt));
      }
      if (r < T.lines.length - 1) frag.append(document.createTextNode("\n"));
    });
    out.append(frag);
  }
  function termDirty() {
    if (T.raf) return;
    T.raf = requestAnimationFrame(function () { T.raf = 0; T.views.forEach(function (v) { v.refresh(); }); });
  }
  function termSend(text) {
    var ask = T.ask; T.ask = null;
    termOut(((ask ? ask.prompt : "") + (ask && ask.secret ? "" : text) + "\n").replace(/[\x00-\x08\x0b-\x1f\x7f]/g, ""));
    wsSend({ op: "line", text: text });
    termDirty();
  }

  // ---------------------------------------------------------------- window manager
  var desk, area, dock, wins = [], Z = 10, active = null, cascade = 0, barName, dockItems = {};
  function areaSize() { return { w: area.clientWidth, h: area.clientHeight }; }
  function openWindow(app, title, w, hgt, build, opts) {
    opts = opts || {};
    var sz = areaSize();
    w = Math.min(w, sz.w - 20); hgt = Math.min(hgt, sz.h - 90);
    var win = { app: app, title: title, minimized: false, zoomed: false, beforeClose: null, onClose: null };
    var left = 40 + (cascade * 28) % 200, top = 24 + (cascade * 28) % 140; cascade++;
    var titleEl = h("div", { class: "title", text: title });
    var body = h("div", { class: "wb" });
    var el = h("div", { class: "win" },
      h("div", { class: "wt" },
        h("button", { class: "light l-close", type: "button", "aria-label": "Close", onclick: function (e) { e.stopPropagation(); closeWin(win); } }),
        h("button", { class: "light l-min", type: "button", "aria-label": "Minimise", onclick: function (e) { e.stopPropagation(); minimise(win); } }),
        h("button", { class: "light l-zoom", type: "button", "aria-label": "Zoom", onclick: function (e) { e.stopPropagation(); zoom(win); } }),
        titleEl),
      body, h("div", { class: "wr" }));
    win.el = el; win.body = body; win.titleEl = titleEl;
    win.setTitle = function (t) { win.title = t; titleEl.textContent = t; if (active === win) setBar(); };
    el.style.left = left + "px"; el.style.top = top + "px"; el.style.width = w + "px"; el.style.height = hgt + "px";
    area.append(el); wins.push(win);
    el.addEventListener("pointerdown", function () { focus(win); });
    drag(win, el.querySelector(".wt"));
    resizer(win, el.querySelector(".wr"));
    build(win, body);
    focus(win); refreshDock();
    return win;
  }
  function drag(win, bar) {
    bar.addEventListener("pointerdown", function (e) {
      if (e.target.classList.contains("light") || win.zoomed) return;
      var sx = e.clientX, sy = e.clientY, ox = win.el.offsetLeft, oy = win.el.offsetTop;
      bar.setPointerCapture(e.pointerId);
      function move(ev) {
        var sz = areaSize();
        win.el.style.left = Math.max(-win.el.offsetWidth + 80, Math.min(sz.w - 80, ox + ev.clientX - sx)) + "px";
        win.el.style.top = Math.max(0, Math.min(sz.h - 40, oy + ev.clientY - sy)) + "px";
      }
      function up() { bar.removeEventListener("pointermove", move); bar.removeEventListener("pointerup", up); bar.removeEventListener("pointercancel", up); }
      bar.addEventListener("pointermove", move); bar.addEventListener("pointerup", up); bar.addEventListener("pointercancel", up);
    });
    bar.addEventListener("dblclick", function (e) { if (!e.target.classList.contains("light")) zoom(win); });
  }
  function resizer(win, grip) {
    grip.addEventListener("pointerdown", function (e) {
      if (win.zoomed) return;
      e.stopPropagation(); focus(win);
      var sx = e.clientX, sy = e.clientY, ow = win.el.offsetWidth, oh = win.el.offsetHeight;
      grip.setPointerCapture(e.pointerId);
      function move(ev) { win.el.style.width = Math.max(300, ow + ev.clientX - sx) + "px"; win.el.style.height = Math.max(180, oh + ev.clientY - sy) + "px"; }
      function up() { grip.removeEventListener("pointermove", move); grip.removeEventListener("pointerup", up); grip.removeEventListener("pointercancel", up); }
      grip.addEventListener("pointermove", move); grip.addEventListener("pointerup", up); grip.addEventListener("pointercancel", up);
    });
  }
  function focus(win) {
    if (win.minimized) { win.minimized = false; win.el.classList.remove("hidden"); }
    wins.forEach(function (w) { w.el.classList.toggle("active", w === win); });
    win.el.style.zIndex = ++Z; active = win; setBar(); refreshDock();
    if (win.onFocus) win.onFocus();
  }
  function minimise(win) { win.minimized = true; win.el.classList.add("hidden"); if (active === win) { active = null; setBar(); } refreshDock(); }
  function zoom(win) {
    if (win.zoomed) { var g = win.geo; win.el.style.left = g[0]; win.el.style.top = g[1]; win.el.style.width = g[2]; win.el.style.height = g[3]; win.zoomed = false; return; }
    win.geo = [win.el.style.left, win.el.style.top, win.el.style.width, win.el.style.height];
    win.el.style.left = "0px"; win.el.style.top = "0px"; win.el.style.width = area.clientWidth + "px"; win.el.style.height = area.clientHeight + "px"; win.zoomed = true;
  }
  function closeWin(win, force) {
    var go = function () {
      if (win.onClose) win.onClose();
      win.el.remove(); wins = wins.filter(function (w) { return w !== win; });
      if (active === win) { active = null; var top = wins.filter(function (w) { return !w.minimized; }).pop(); if (top) focus(top); else setBar(); }
      refreshDock();
    };
    if (!force && win.beforeClose) { win.beforeClose().then(function (ok) { if (ok) go(); }); } else go();
  }
  function setBar() { barName.textContent = active ? (active.label || active.app) : "Finder"; }

  // ---------------------------------------------------------------- apps
  var APPS = [
    { key: "Terminal", cls: "c-terminal", icon: "⌨", single: true, open: openTerminal },
    { key: "Files", cls: "c-files", icon: "📁", open: function () { openFiles(""); } },
    { key: "TextEdit", cls: "c-textedit", icon: "📝", open: function () { openTextEdit(null); } },
    { key: "Browser", cls: "c-browser", icon: "\uD83C\uDF10", single: true, open: openBrowser },
    { key: "Messages", cls: "c-messages", icon: "\uD83D\uDCAC", single: true, open: openMessages },
    { key: "Photos", cls: "c-photos", icon: "🌄", single: true, open: openPhotos },
    { key: "Marketplace", cls: "c-market", icon: "\uD83D\uDECD", single: true, open: openMarketplace },
    { key: "Help", cls: "c-help", icon: "?", single: true, open: openHelp },
    { key: "Settings", cls: "c-settings", icon: "⚙", single: true, open: openSettings }
  ];
  function launch(key) {
    var app = APPS.filter(function (a) { return a.key === key; })[0];
    var mine = wins.filter(function (w) { return w.app === key; });
    if (mine.length) {
      var w = mine[mine.length - 1];
      if (w.minimized || active !== w) focus(w); else if (app.single) minimise(w); else app.open();
      return;
    }
    app.open();
  }

  function openTerminal() {
    var existing = wins.filter(function (w) { return w.app === "Terminal"; })[0];
    if (existing) { focus(existing); return existing; }
    return openWindow("Terminal", "Terminal — " + S.user + "@" + S.computer, 640, 400, function (win, body) {
      var out = h("pre", { class: "t-out" });
      var prompt = h("span", { class: "t-prompt" });
      var inp = h("input", { class: "t-in", type: "text", autocomplete: "off", spellcheck: "false", autocapitalize: "off" });
      var box = h("div", { class: "terminal" }, out, h("div", { class: "t-row" }, prompt, inp));
      var hi = -1;
      box.addEventListener("pointerup", function () { if (!String(window.getSelection())) inp.focus(); });
      inp.addEventListener("keydown", function (e) {
        if (e.key === "Enter") {
          var v = inp.value; inp.value = "";
          if (!(T.ask && T.ask.secret) && v.trim()) { T.hist.push(v); if (T.hist.length > 200) T.hist.shift(); }
          hi = -1; termSend(v); e.preventDefault();
        } else if (e.key === "ArrowUp" && T.hist.length) { hi = hi < 0 ? T.hist.length - 1 : Math.max(0, hi - 1); inp.value = T.hist[hi]; e.preventDefault(); }
        else if (e.key === "ArrowDown" && hi >= 0) { hi++; inp.value = hi >= T.hist.length ? "" : T.hist[hi]; if (hi >= T.hist.length) hi = -1; e.preventDefault(); }
      });
      var view = { refresh: function () {
        termRender(out);
        prompt.textContent = T.ask ? T.ask.prompt : "";
        inp.type = T.ask && T.ask.secret ? "password" : "text";
        box.scrollTop = box.scrollHeight;
      } };
      T.views.push(view); win.onClose = function () { T.views = T.views.filter(function (v) { return v !== view; }); };
      win.onFocus = function () { setTimeout(function () { inp.focus(); }, 0); };
      body.append(box); view.refresh(); setTimeout(function () { inp.focus(); }, 0);
    });
  }

  function openFiles(startPath, startDisk) {
    return openWindow("Files", "Files", 620, 420, function (win, body) {
      var cwd = "", sel = null, items = [], disk = startDisk || "user";
      var DISKS = [["user", "User"], ["shared", "Shared"]].concat(S.admin ? [["all", "All"]] : []);
      var diskBar = h("div", { class: "toolbar" });
      DISKS.forEach(function (d) {
        var b = btn(d[1], function () { disk = d[0]; load(""); });
        b.dataset.disk = d[0]; diskBar.append(b);
      });
      var pathEl = h("div", { class: "path" });
      var list = h("div", { class: "list" });
      var bOpen = btn("Open", function () { if (sel) openItem(sel); });
      var bRen = btn("Rename", function () { if (sel) rename(sel); });
      var bDel = btn("Delete", function () { if (sel) del(sel); });
      var bGet = btn("Download", function () { if (sel && !sel.d) download(join(cwd, sel.n), sel.n, disk); });
      var bTrash = btn("Trash", function () { openTrash(function () { load(cwd); }); });
      var bVer = btn("Versions", function () { if (sel && !sel.d) openVersions(join(cwd, sel.n), function () { load(cwd); }); });
      var tools = h("div", { class: "toolbar" },
        btn("↑ Up", function () { if (cwd) load(parent(cwd)); }), btn("New folder", newFolder), btn("New file", newFile), btn("Upload", upload),
        bOpen, bRen, bDel, bGet, bTrash, bVer, pathEl);
      function render() {
        bTrash.style.display = bVer.style.display = disk === "shared" ? "" : "none";
        bVer.disabled = !sel || sel.d;
        pathEl.textContent = (disk === "user" ? "~/" : disk === "shared" ? "Shared/" : "All/") + cwd;
        win.setTitle("Files — " + (cwd ? base(cwd) : (disk === "user" ? "Home" : disk === "shared" ? "Shared" : "All")));
        Array.prototype.forEach.call(diskBar.children, function (b) { b.style.fontWeight = b.dataset.disk === disk ? "700" : ""; });
        [bOpen, bRen, bDel].forEach(function (b) { b.disabled = !sel; }); bGet.disabled = !sel || sel.d;
        clear(list);
        if (!items.length) list.append(h("div", { class: "empty", text: "This folder is empty." }));
        items.forEach(function (it) {
          var row = h("div", { class: "row" + (sel === it ? " sel" : "") },
            h("div", { class: "ico", text: it.d ? "📁" : (IMG[ext(it.n)] ? "🖼" : "📄") }), h("div", { class: "nm", text: it.n }),
            h("div", { class: "sz", text: it.d ? "" : human(it.s) }), h("div", { class: "dt", text: when(it.m) }));
          row.addEventListener("click", function () { sel = it; render(); });
          row.addEventListener("dblclick", function () { openItem(it); });
          list.append(row);
        });
      }
      function load(p) {
        return call("ls", { path: p, disk: disk }).then(function (m) { cwd = p; items = m.items; sel = null; render(); }).catch(function (e) { toast(e.message); });
      }
      function openItem(it) {
        var p = join(cwd, it.n);
        if (it.d) load(p); else if (IMG[ext(it.n)]) openViewer(p, disk); else openTextEdit(p, disk);
      }
      function newFolder() { askText("New folder", "Name:", "").then(function (n) { if (n) call("mkdir", { path: join(cwd, n.trim()), disk: disk }).then(function () { load(cwd); }).catch(function (e) { toast(e.message); }); }); }
      function newFile() { askText("New file", "Name:", "").then(function (n) { if (n) call("newfile", { path: join(cwd, n.trim()), disk: disk }).then(function () { load(cwd); }).catch(function (e) { toast(e.message); }); }); }
      function rename(it) { askText("Rename", "New name for " + it.n + ":", it.n).then(function (n) { if (n && n.trim() !== it.n) call("mv", { path: join(cwd, it.n), to: join(cwd, n.trim()), disk: disk }).then(function () { load(cwd); }).catch(function (e) { toast(e.message); }); }); }
      function del(it) { confirmBox("Delete", disk === "shared" ? "Move " + it.n + " to the Trash of Shared?" : "Delete " + it.n + "? This cannot be undone.", disk === "shared" ? "Move to Trash" : "Delete").then(function (ok) { if (ok) call("rm", { path: join(cwd, it.n), disk: disk }).then(function () { load(cwd); }).catch(function (e) { toast(e.message); }); }); }
      function upload() {
        var f = h("input", { type: "file" });
        f.addEventListener("change", function () {
          var file = f.files[0]; if (!file) return;
          if (file.size > S.upload) { toast("That file is too big to upload (" + Math.floor(S.upload / 1000) + " kB)."); return; }
          var r = new FileReader();
          r.onload = function () {
            var bytes = new Uint8Array(r.result), s = "";
            for (var i = 0; i < bytes.length; i += 8192) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
            call("upload", { path: join(cwd, file.name), b64: btoa(s), disk: disk }).then(function () { load(cwd); }).catch(function (e) { toast(e.message); });
          };
          r.readAsArrayBuffer(file);
        });
        f.click();
      }
      body.append(diskBar, tools, list); win.reload = function () { return load(cwd); };
      load(startPath || "");
    });
  }

  function download(path, name, disk) {
    call("get", { path: path, disk: disk || "user" }).then(function (m) {
      var bin = atob(m.b64), bytes = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      var a = h("a", { href: URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" })), download: name });
      document.body.append(a); a.click(); setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    }).catch(function (e) { toast(e.message); });
  }

  function openTextEdit(path, disk) {
    disk = disk || "user";
    var dup = path && wins.filter(function (w) { return w.app === "TextEdit" && w.path === path && w.disk === disk; })[0];
    if (dup) { focus(dup); return dup; }
    return openWindow("TextEdit", "TextEdit — " + (path ? base(path) : "Untitled"), 560, 400, function (win, body) {
      var cur = path || null, dirty = false; win.disk = disk;
      var ta = h("textarea", { class: "te", spellcheck: "false" });
      var status = h("div", { class: "status", text: "" });
      function title() { win.path = cur; win.setTitle("TextEdit — " + (cur ? base(cur) : "Untitled") + (dirty ? " •" : "")); }
      function mark(d) { dirty = d; title(); }
      ta.addEventListener("input", function () { if (!dirty) mark(true); });
      ta.addEventListener("keydown", function (e) {
        if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") { e.preventDefault(); save(); }
        else if (e.key === "Tab") { e.preventDefault(); var s = ta.selectionStart; ta.setRangeText("    ", s, ta.selectionEnd, "end"); mark(true); }
      });
      function save() {
        if (!cur) return saveAs();
        return call("write", { path: cur, text: ta.value, disk: disk }).then(function () { mark(false); status.textContent = "Saved."; if (typeof refreshFiles === "function") refreshFiles(); }).catch(function (e) { status.textContent = e.message; toast(e.message); });
      }
      function saveAs() {
        return askText("Save as", "File name (in your home folder, e.g. notes/todo.txt):", cur || "").then(function (n) {
          if (!n || !n.trim()) return;
          return call("ls", { path: parent(n.trim()), disk: disk }).then(function () { return call("write", { path: n.trim(), text: ta.value, disk: disk }); })
            .then(function () { cur = n.trim(); mark(false); status.textContent = "Saved."; refreshFiles(); }).catch(function (e) { toast(e.message); });
        });
      }
      function load(p) {
        return call("read", { path: p, disk: disk }).then(function (m) { ta.value = m.text; cur = p; mark(false); status.textContent = ""; })
          .catch(function (e) { toast(e.message); status.textContent = e.message; });
      }
      function openDialog() {
        askText("Open", "File name (in your home folder):", "").then(function (n) { if (n && n.trim()) load(n.trim()); });
      }
      win.beforeClose = function () { return dirty ? confirmBox("Unsaved changes", "Close without saving?", "Close") : Promise.resolve(true); };
      body.append(h("div", { class: "toolbar" }, btn("New", function () {
        (dirty ? confirmBox("Unsaved changes", "Discard them?", "Discard") : Promise.resolve(true)).then(function (ok) { if (ok) { ta.value = ""; cur = null; mark(false); } });
      }), btn("Open…", openDialog), btn("Save", save), btn("Save as…", saveAs)), ta, status);
      if (path) load(path); else title();
      setTimeout(function () { ta.focus(); }, 0);
    });
  }
  function refreshFiles() { wins.forEach(function (w) { if (w.app === "Files" && w.reload) w.reload(); }); }

  function openViewer(path, disk) {
    return openWindow("Photos", base(path), 560, 420, function (win, body) {
      var box = h("div", { class: "viewer" });
      body.append(box); box.textContent = "Loading…";
      call("get", { path: path, disk: disk || "user" }).then(function (m) {
        clear(box); box.append(h("img", { src: "data:" + (m.mime.indexOf("image/") === 0 ? m.mime : "image/png") + ";base64," + m.b64, alt: base(path) }));
      }).catch(function (e) { box.textContent = e.message; });
    });
  }

  // The Browser runs in the VISITOR'S OWN browser: the page is shown in a sandboxed frame (or a new tab). This host
  // never fetches the page, so it costs the host nothing and it cannot be made to reach the host's network.
  function webUrl(text) {
    var t = String(text || "").trim();
    if (!t) return null;
    if (!/^[a-z][a-z0-9+.-]*:/i.test(t)) t = "https://" + t;
    var u;
    try { u = new URL(t); } catch (x) { return null; }
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    if (u.username || u.password) return null;
    var host = u.hostname.replace(/^www\./, "");
    if (host === "youtube.com" || host === "m.youtube.com") {
      if (u.pathname === "/watch" && /^[\w-]{6,20}$/.test(u.searchParams.get("v") || "")) return "https://www.youtube.com/embed/" + u.searchParams.get("v");
    } else if (host === "youtu.be" && /^\/[\w-]{6,20}$/.test(u.pathname)) {
      return "https://www.youtube.com/embed" + u.pathname;
    }
    return u.href;
  }
  function openBrowser() {
    var existing = wins.filter(function (w) { return w.app === "Browser"; })[0];
    if (existing) { focus(existing); return existing; }
    return openWindow("Browser", "Browser", 760, 480, function (win, body) {
      var addr = h("input", { class: "field", type: "text", placeholder: "Address, e.g. wikipedia.org", spellcheck: "false", autocapitalize: "off" });
      addr.style.margin = "0";
      var frame = h("iframe", { class: "webframe", title: "page", referrerpolicy: "no-referrer", allow: "autoplay; fullscreen; picture-in-picture; encrypted-media",
                                sandbox: "allow-scripts allow-same-origin allow-forms allow-popups allow-popups-to-escape-sandbox allow-presentation" });
      var note = h("div", { class: "status", text: "This page opens in YOUR browser. If it stays blank, the site does not allow being shown inside another page: use \u201cOpen in new tab\u201d." });
      var current = null;
      function go() {
        var u = webUrl(addr.value);
        if (!u) { toast("That is not a web address (http or https)."); return; }
        current = u; addr.value = u; frame.src = u; win.setTitle("Browser \u2014 " + u.replace(/^https?:\/\//, "").slice(0, 40));
      }
      function newTab() {
        var u = current || webUrl(addr.value);
        if (!u) { toast("Type an address first."); return; }
        var a = h("a", { href: u, target: "_blank", rel: "noopener noreferrer" });
        document.body.append(a); a.click(); a.remove();
      }
      addr.addEventListener("keydown", function (e) { if (e.key === "Enter") go(); });
      body.append(h("div", { class: "toolbar" }, addr, btn("Go", go, "primary"), btn("Open in new tab", newTab)), frame, note);
      addr.parentNode.firstChild.style.flex = "1";
      setTimeout(function () { addr.focus(); }, 0);
    });
  }


  // ---------------------------------------------------------------- notifications, search, lessons, trash, versions
  function openNotifications() {
    var existing = wins.filter(function (w) { return w.app === "Notifications"; })[0];
    if (existing) { focus(existing); return existing; }
    return openWindow("Notifications", "Notifications", 460, 360, function (win, body) {
      var list = h("div", { class: "list" });
      body.append(h("div", { class: "toolbar" }, btn("Clear notes", function () { call("notify_clear").then(load).catch(function (e) { toast(e.message); }); }),
        h("div", { class: "path", text: "Chat, updates and notes you saved (notify add ...)" })), list);
      function load() {
        call("notifications").then(function (m) {
          clear(list);
          if (!m.items.length) list.append(h("div", { class: "empty", text: "No notifications." }));
          m.items.forEach(function (i) {
            list.append(h("div", { class: "row" }, h("div", { class: "ico", text: i.src === "chat" ? "\u{1F4AC}" : i.src === "update" ? "\u2B07" : "\u{1F514}" }),
              h("div", { class: "nm", text: i.text }), h("div", { class: "dt", text: i.at ? new Date(i.at * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "now" })));
          });
          setBell(m.items.length);
        }).catch(function (e) { toast(e.message); });
      }
      load();
    });
  }
  var bellEl = null;
  function setBell(n) {
    if (!bellEl) return;
    clear(bellEl); bellEl.append("\u{1F514}");
    if (n > 0) bellEl.append(h("span", { class: "n", text: n > 99 ? "99+" : String(n) }));
  }
  function pollBell() {
    if (!S.user || !bellEl) return;
    call("notifications", { bg: true }).then(function (m) { setBell(m.items.length); }).catch(function () {});
  }
  function openSearch() {
    var existing = wins.filter(function (w) { return w.app === "Search"; })[0];
    if (existing) { focus(existing); return existing; }
    return openWindow("Search", "Search", 560, 400, function (win, body) {
      var q = h("input", { class: "field", type: "text", placeholder: "Search your files and Shared (names and text)", spellcheck: "false" });
      q.style.margin = "0";
      var list = h("div", { class: "list" });
      body.append(h("div", { class: "toolbar" }, q, btn("Search", go)), list);
      function go() {
        var t = q.value.trim(); if (t.length < 2) { toast("Type at least 2 letters."); return; }
        call("find", { q: t }).then(function (m) {
          clear(list);
          if (!m.items.length) list.append(h("div", { class: "empty", text: "Nothing found." }));
          m.items.forEach(function (it) {
            var row = h("div", { class: "row" }, h("div", { class: "ico", text: it.dir ? "\u{1F4C1}" : "\u{1F4C4}" }),
              h("div", { class: "nm", text: (it.disk === "shared" ? "Shared/" : "~/") + it.path + (it.kind === "text" ? ":" + it.line : "") }),
              h("div", { class: "dt", text: it.kind === "text" ? it.text : "" }));
            row.addEventListener("click", function () {
              if (it.dir) openFiles(it.path, it.disk); else if (IMG[ext(it.path)]) openViewer(it.path, it.disk); else openTextEdit(it.path, it.disk);
            });
            list.append(row);
          });
        }).catch(function (e) { toast(e.message); });
      }
      q.addEventListener("keydown", function (e) { if (e.key === "Enter") go(); });
      setTimeout(function () { q.focus(); }, 0);
    });
  }
  function openTrash(onDone) {
    var existing = wins.filter(function (w) { return w.app === "Trash"; })[0];
    if (existing) { focus(existing); return existing; }
    return openWindow("Trash", "Trash of Shared", 520, 360, function (win, body) {
      var list = h("div", { class: "list" });
      body.append(h("div", { class: "hint", text: "Files deleted from Shared wait here for a while. Restore puts one back (never over a file that exists)." }), list);
      function load() {
        call("trash_list").then(function (m) {
          clear(list);
          if (!m.items.length) list.append(h("div", { class: "empty", text: "The Trash is empty." }));
          m.items.forEach(function (it) {
            list.append(h("div", { class: "row" }, h("div", { class: "ico", text: it.dir ? "\u{1F4C1}" : "\u{1F4C4}" }), h("div", { class: "nm", text: it.name }),
              h("div", { class: "dt", text: it.by + " \u2022 " + new Date(it.at * 1000).toLocaleDateString() }),
              btn("Restore", function () { call("trash_restore", { item: it.id }).then(function (r) { toast("Restored to Shared/" + r.path); load(); if (onDone) onDone(); }).catch(function (e) { toast(e.message); }); })));
          });
        }).catch(function (e) { toast(e.message); });
      }
      load();
    });
  }
  function openVersions(path, onDone) {
    return openWindow("Versions", "Earlier versions", 520, 300, function (win, body) {
      var list = h("div", { class: "list" });
      body.append(h("div", { class: "hint", text: path }), list);
      call("versions", { path: path }).then(function (m) {
        if (!m.versions.length) list.append(h("div", { class: "empty", text: "No earlier versions of this file." }));
        m.versions.forEach(function (v) {
          list.append(h("div", { class: "row" }, h("div", { class: "nm", text: new Date(v.at * 1000).toLocaleString() }), h("div", { class: "dt", text: v.by + " \u2022 " + human(v.size) }),
            btn("Restore", function () { call("version_restore", { path: path, name: v.name }).then(function () { toast("Restored."); if (onDone) onDone(); }).catch(function (e) { toast(e.message); }); })));
        });
      }).catch(function (e) { toast(e.message); });
    });
  }

  // Messages: the messenger (conversations with users of this host, and user@host of paired hosts). The host does the
  // work (chat.py); the page only shows text with textContent and polls every 2 seconds while the window is open.
  var unreadTotal = 0;
  function setBadge(n) {
    unreadTotal = n;
    var it = dockItems["Messages"];
    if (!it) return;
    var b = it.querySelector(".badge");
    if (n > 0) { if (!b) { b = h("div", { class: "badge" }); it.append(b); } b.textContent = n > 99 ? "99+" : String(n); } else if (b) b.remove();
  }
  function pollUnread() {
    if (!S.user || wins.some(function (w) { return w.app === "Messages"; })) return;
    call("chat_state", { bg: true }).then(function (m) { setBadge(m.convs.reduce(function (a, c) { return a + c.unread; }, 0)); }).catch(function () {});
  }
  function openMessages() {
    var existing = wins.filter(function (w) { return w.app === "Messages"; })[0];
    if (existing) { focus(existing); return existing; }
    return openWindow("Messages", "Messages", 700, 460, function (win, body) {
      var peer = null, timer = null, blocked = [], maxChars = 2000, busy = false, lastSig = "", fileKb = 0;
      var list = h("div", { class: "convs" });
      var thread = h("div", { class: "thread" });
      var info = h("div", { class: "status", text: "" });
      var input = h("input", { class: "field", type: "text", placeholder: "Message", spellcheck: "true", autocomplete: "off" });
      var send = btn("Send", doSend, "primary");
      var attachBtn = btn("Attach", attach);
      var composer = h("div", { class: "composer" }, attachBtn, input, send);
      var bNew = btn("New", newChat), bBlock = btn("Block", function () { toggleBlock(); }), bDel = btn("Delete chat", delChat);
      body.append(h("div", { class: "toolbar" }, bNew, bBlock, bDel, h("div", { class: "path", text: "" })), h("div", { class: "msgs" }, list, h("div", { class: "right" }, thread, composer)), info);
      var pathEl = body.querySelector(".toolbar .path");
      function say(t) { info.textContent = t || ""; }
      function isBlocked() { return peer && blocked.some(function (b) { return b.toLowerCase() === peer.toLowerCase(); }); }
      function render(m) {
        blocked = m.blocked; maxChars = m.max; fileKb = m.file_kb || 0;
        pathEl.textContent = "This host: " + m.host + "   other hosts: " + (m.federation ? "on" : "off");
        clear(list);
        var names = m.convs.map(function (c) { return c.peer; });
        if (peer && names.indexOf(peer) < 0) list.append(convRow({ peer: peer, last: "", unread: 0 }));
        m.convs.forEach(function (c) { list.append(convRow(c)); });
        if (!m.convs.length && !peer) list.append(h("div", { class: "empty", text: "No conversations yet. Press New." }));
        var sig = JSON.stringify([peer, m.thread.map(function (t) { return [t.id, t.st]; })]);
        if (sig !== lastSig) {
          lastSig = sig; clear(thread);
          if (!peer) thread.append(h("div", { class: "empty", text: "Pick a conversation, or press New. To reach a user of another host write user@host." }));
          if (isBlocked()) thread.append(h("div", { class: "empty", text: "You blocked " + peer + "." }));
          m.thread.forEach(function (t) {
            var meta = new Date(t.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) + (t.st === "queued" ? " \u2014 waiting to be delivered" : t.st === "failed" ? " \u2014 NOT delivered: " + t.why : "") + (t.ins ? " \u2014 unsafe host (no HTTPS)" : "");
            var fileLine = null;
            if (t.file) {
              fileLine = h("div", { class: "meta" }, "\u{1F4CE} " + t.file.name + " (" + Math.max(1, Math.round(t.file.size / 1024)) + " kB) ");
              if (t.dir === "in") fileLine.append(btn("Save to my folder", function () { call("chat_save", { mid: t.id }).then(function (r) { toast("Saved as ~/" + r.path); }).catch(function (e) { toast(e.message); }); }));
            }
            thread.append(h("div", { class: "bubble" + (t.dir === "out" ? " me" : "") + (t.st === "failed" ? " bad" : "") }, t.text, fileLine, h("span", { class: "meta", text: meta })));
          });
          thread.scrollTop = thread.scrollHeight;
        }
        bBlock.textContent = isBlocked() ? "Unblock" : "Block";
        [bBlock, bDel].forEach(function (b) { b.disabled = !peer; }); send.disabled = !peer; input.disabled = !peer; attachBtn.disabled = !peer || !fileKb;
        var unread = m.convs.reduce(function (a, c) { return a + (c.peer === peer ? 0 : c.unread); }, 0);
        win.setTitle("Messages" + (unread ? " (" + unread + ")" : "")); setBadge(unread);
      }
      function convRow(c) {
        var row = h("div", { class: "conv" + (c.peer === peer ? " on" : "") },
          h("div", { class: "who" }, h("span", { text: c.peer }), c.unread && c.peer !== peer ? h("span", { class: "unread", text: String(c.unread) }) : null), h("div", { class: "pre", text: c.last }));
        row.addEventListener("click", function () { peer = c.peer; lastSig = ""; say(""); refresh(); input.focus(); });
        return row;
      }
      function refresh(auto) {
        if (busy) return; busy = true;
        call("chat_state", auto === true ? { peer: peer, bg: true } : { peer: peer }).then(render).catch(function (e) { say(e.message); if (peer) { peer = null; } }).then(function () { busy = false; });
      }
      function doSend() {
        var t = input.value; if (!peer || !t.trim()) return;
        input.value = "";
        var to = peer;
        call("chat_plain", { peer: to }).then(function (p) {
          if (!p.need) return true;
          return dialog("Unsafe host: " + p.host, p.text, { ok: "Approve", delay: p.wait + 1 }).then(function (yes) {
            return yes ? call("chat_plain_approve", { peer: to }).then(function () { return true; }) : false;
          });
        }).then(function (go) {
          if (!go) { input.value = t; return; }
          return call("chat_send", { peer: to, text: t }).then(function () { say(""); lastSig = ""; refresh(); });
        }).catch(function (e) { say(e.message); input.value = t; });
      }
      function attach() {
        if (!peer) return;
        var f = h("input", { type: "file" });
        f.addEventListener("change", function () {
          var file = f.files[0]; if (!file) return;
          if (file.size > fileKb * 1024) { say(fileKb ? "That file is too big (" + fileKb + " kB at most)." : "Files in messages are switched off."); return; }
          var r = new FileReader(), to = peer;
          r.onload = function () {
            var bytes = new Uint8Array(r.result), s = "";
            for (var i = 0; i < bytes.length; i += 8192) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
            call("chat_send", { peer: to, text: input.value, file: { name: file.name, b64: btoa(s) } }).then(function () { input.value = ""; say("File sent."); lastSig = ""; refresh(); }).catch(function (e) { say(e.message); });
          };
          r.readAsArrayBuffer(file);
        });
        f.click();
      }
      function newChat() {
        askText("New message", "To (user, or user@host):", "").then(function (n) {
          if (!n || !n.trim()) return;
          call("chat_state", { peer: n.trim() }).then(function (m) { peer = m.peer; lastSig = ""; say(""); render(m); input.focus(); }).catch(function (e) { say(e.message); toast(e.message); });
        });
      }
      function toggleBlock() { if (peer) call("chat_block", { peer: peer, on: !isBlocked() }).then(function () { lastSig = ""; refresh(); }).catch(function (e) { say(e.message); }); }
      function delChat() {
        if (!peer) return;
        confirmBox("Delete conversation", "Remove the conversation with " + peer + " from your messages? (The other person keeps theirs.)", "Delete").then(function (ok) {
          if (ok) call("chat_clear", { peer: peer }).then(function () { peer = null; lastSig = ""; refresh(); }).catch(function (e) { say(e.message); });
        });
      }
      input.addEventListener("keydown", function (e) { if (e.key === "Enter") doSend(); });
      win.onClose = function () { clearInterval(timer); };
      timer = setInterval(function () { refresh(true); }, 2000);
      refresh();
    });
  }

  function openHelp() {
    var existing = wins.filter(function (w) { return w.app === "Help"; })[0];
    if (existing) { focus(existing); return existing; }
    return openWindow("Help", "Help", 720, 440, function (win, body) {
      var list = h("div", { class: "mlist" }), det = h("div", { class: "mdet" });
      var q = h("input", { class: "field", type: "text", placeholder: "Search the guide, e.g. quota or backup", spellcheck: "false" });
      q.style.margin = "0";
      body.append(h("div", { class: "toolbar" }, q, btn("Search", search), btn("Lessons", lessons)), h("div", { class: "mk" }, list, det));
      function lessons() {
        call("lessons").then(function (m) {
          clear(det);
          if (!m.lessons.length) { det.append(h("div", { class: "empty", text: "There are no lessons on this computer." })); return; }
          m.lessons.forEach(function (l) {
            det.append(h("h3", { text: l.title + "  (" + l.done + "/" + l.total + ")" }), h("p", { text: l.about }));
            l.steps.forEach(function (t, i) { det.append(h("div", { class: "step" + (i < l.done ? " done" : "") }, h("span", { text: i < l.done ? "\u2611" : "\u2610" }), h("span", { text: t }))); });
            det.append(btn(m.current === l.id ? "Check my progress" : "Start", function () { (m.current === l.id ? Promise.resolve() : call("lesson_start", { lesson: l.id })).then(lessons).catch(function (e) { toast(e.message); }); }));
          });
        }).catch(function (e) { toast(e.message); });
      }
      function show(items) {
        clear(det);
        if (!items.length) { det.append(h("div", { class: "empty", text: "Nothing found." })); return; }
        items.forEach(function (it) { det.append(h("h3", { text: it.h }), h("p", { text: it.t, style: "white-space: pre-wrap" })); });
        det.scrollTop = 0;
      }
      function search() {
        var t = q.value.trim(); if (!t) return;
        call("docs", { q: t }).then(function (m) { show(m.items || []); }).catch(function (e) { toast(e.message); });
      }
      q.addEventListener("keydown", function (e) { if (e.key === "Enter") search(); });
      call("docs", {}).then(function (m) {
        if (!(m.heads || []).length) { det.append(h("div", { class: "empty", text: "The user guide is not installed next to the program." })); return; }
        (m.heads || []).forEach(function (hd) {
          var row = h("div", { class: "mrow", text: hd });
          row.addEventListener("click", function () { call("docs", { heading: hd }).then(function (r) { show(r.items || []); }).catch(function (e) { toast(e.message); }); });
          list.append(row);
        });
        det.append(h("div", { class: "empty", text: "Pick a chapter on the left, or search." }));
      }).catch(function (e) { toast(e.message); });
      setTimeout(function () { q.focus(); }, 0);
    });
  }

  function openMarketplace() {
    var existing = wins.filter(function (w) { return w.app === "Marketplace"; })[0];
    if (existing) { focus(existing); return existing; }
    return openWindow("Marketplace", "Marketplace", 720, 440, function (win, body) {
      var items = [], sel = null, busy = false;
      var list = h("div", { class: "mlist" }), det = h("div", { class: "mdet" });
      var info = h("div", { class: "status", text: "" });
      body.append(h("div", { class: "toolbar" }, btn("Refresh", load), h("div", { class: "path", text: "Plugins from the public library. Official ones are starred." })), h("div", { class: "mk" }, list, det), info);
      function say(t) { info.textContent = t || ""; }
      function find(n) { return items.filter(function (i) { return i.name === n; })[0]; }
      function render() {
        clear(list);
        if (!items.length) list.append(h("div", { class: "empty", text: "Nothing loaded." }));
        items.forEach(function (it) {
          var row = h("div", { class: "mrow" + (it.name === sel ? " on" : "") }, (it.official ? "\u2605 " : "") + it.name + (it.official ? " (Official)" : ""),
            h("small", { text: it.version + (it.installed ? (it.update ? " \u2014 update available" : " \u2014 installed") : "") }));
          row.addEventListener("click", function () { sel = it.name; render(); });
          list.append(row);
        });
        clear(det);
        var it = find(sel);
        if (!it) { det.append(h("div", { class: "empty", text: "Pick a plugin." })); return; }
        det.append(h("h3", { text: (it.official ? "\u2605 " : "") + it.name + (it.official ? " (Official)" : "") }),
          h("p", { text: it.description }), h("p", { text: "Version " + it.version + " by " + it.author }),
          h("p", { text: "Commands: " + (it.commands.join(", ") || "-") + "    Apps: " + (it.apps.join(", ") || "-") }),
          h("p", {}, "SHA-256: ", h("code", { text: it.sha256 })),
          h("p", { text: it.official && !it.sandbox ? "Official: runs inside TerminalOS without the sandbox." : "Runs in the plugin sandbox (read-only, no network)." }));
        var bar = h("div", {});
        if (!it.installed || it.update) bar.append(btn(it.update ? "Update" : "Install", function () { install(it); }, "primary"), " ");
        if (it.installed) bar.append(btn("Load", function () { load1(it); }), " ", btn("Remove", function () { remove(it); }));
        det.append(bar);
      }
      function load() {
        if (busy) return; busy = true; say("Loading\u2026");
        call("market_list").then(function (m) { items = m.items; if (!find(sel)) sel = items.length ? items[0].name : null; say(m.own ? "" : "This host does not let visitors load plugins, so installing is off."); render(); })
          .catch(function (e) { items = []; render(); say(e.message); }).then(function () { busy = false; });
      }
      function install(it) {
        confirmBox((it.update ? "Update " : "Install ") + it.name + "?", it.name + " " + it.version + " by " + it.author + "\n" + it.description + "\nfile: " + it.file + "\nsha256: " + it.sha256 +
          "\n" + (it.official && !it.sandbox ? "Official: it will run inside TerminalOS, without the sandbox." : "It will run in the plugin sandbox."), it.update ? "Update" : "Install").then(function (ok) {
          if (!ok) return;
          say("Downloading\u2026");
          call("market_install", { name: it.name }).then(function () { say("Installed " + it.name + ". Press Load to use it."); toast("Installed " + it.name); load(); }).catch(function (e) { say(e.message); toast(e.message); });
        });
      }
      function load1(it) {
        call("market_load", { file: it.file }).then(function (m) { say(m.text.trim() || "Loaded."); }).catch(function (e) { say(e.message); });
      }
      function remove(it) {
        confirmBox("Remove " + it.name + "?", "Delete " + it.file + " from your folder?", "Remove").then(function (ok) {
          if (ok) call("market_remove", { name: it.name }).then(function () { say("Removed."); load(); }).catch(function (e) { say(e.message); });
        });
      }
      load();
    });
  }

  function openPhotos() {
    var existing = wins.filter(function (w) { return w.app === "Photos" && w.isLibrary; })[0];
    if (existing) { focus(existing); return existing; }
    return openWindow("Photos", "Photos", 600, 440, function (win, body) {
      win.isLibrary = true;
      var grid = h("div", { class: "grid" });
      var queue = [], busy = 0;
      function pump() {
        while (busy < 2 && queue.length) {
          (function (job) {
            busy++;
            call("get", { path: job.p }).then(function (m) { clear(job.pic); job.pic.append(h("img", { src: "data:" + m.mime + ";base64," + m.b64, alt: base(job.p) })); })
              .catch(function () { job.pic.textContent = "?"; }).then(function () { busy--; pump(); });
          })(queue.shift());
        }
      }
      var obs = "IntersectionObserver" in window ? new IntersectionObserver(function (entries) {
        entries.forEach(function (en) { if (en.isIntersecting) { obs.unobserve(en.target); queue.push(en.target._job); pump(); } });
      }, { root: grid }) : null;
      body.append(h("div", { class: "toolbar" }, btn("Refresh", load), h("div", { class: "path", text: "Pictures in your folder (png, jpg, gif, webp, bmp)" })), grid);
      function load() {
        clear(grid); queue = [];
        call("photos").then(function (m) {
          if (!m.items.length) { grid.append(h("div", { class: "empty", text: "No pictures yet. Upload some from Files." })); return; }
          m.items.forEach(function (it) {
            var pic = h("div", { class: "pic", text: "…" });
            var tile = h("div", { class: "tile" }, pic, h("span", { text: base(it.p) }));
            tile._job = { p: it.p, pic: pic };
            tile.addEventListener("click", function () { openViewer(it.p); });
            grid.append(tile);
            if (obs) obs.observe(tile); else { queue.push(tile._job); }
          });
          pump();
        }).catch(function (e) { grid.append(h("div", { class: "empty", text: e.message })); });
      }
      load();
    });
  }

  function openSettings() {
    var existing = wins.filter(function (w) { return w.app === "Settings"; })[0];
    if (existing) { focus(existing); return existing; }
    return openWindow("Settings", "Settings", 520, 380, function (win, body) {
      var pane = h("div", { class: "pane" }), nav = h("nav"), tab = "Appearance";
      var tabs = ["Appearance", "Account", "Plugins", "About"];
      function render() {
        clear(nav); clear(pane);
        tabs.forEach(function (t) { nav.append(h("div", { class: "item" + (t === tab ? " on" : ""), text: t, onclick: function () { tab = t; render(); } })); });
        if (tab === "Appearance") {
          pane.append(h("h3", { text: "Theme" }), h("div", {}, btn("Dark", function () { prefs.theme = "dark"; applyTheme(); savePrefs(); }, prefs.theme === "dark" ? "primary" : ""),
            " ", btn("Light", function () { prefs.theme = "light"; applyTheme(); savePrefs(); }, prefs.theme === "light" ? "primary" : "")));
          var sw = h("div", { class: "swatches" });
          for (var i = 0; i < 16; i++) (function (n) { sw.append(h("div", { class: "sw wp" + n + (prefs.wallpaper === n ? " on" : ""), onclick: function () { prefs.wallpaper = n; applyTheme(); savePrefs(); render(); } })); })(i);
          pane.append(h("h3", { text: "Wallpaper" }), sw, h("div", { class: "line", text: "These choices are kept in this browser." }));
          pane.append(h("h3", { text: "Language" }), h("div", {}, btn("English", function () { chooseLang("en"); }, LANG === "en" ? "primary" : ""),
            " ", btn("Русский", function () { chooseLang("ru"); }, LANG === "ru" ? "primary" : "")));
        } else if (tab === "Account") {
          pane.append(h("h3", { text: S.user }), h("div", { class: "line", text: "Computer: " + S.computer }),
            h("div", { class: "line", text: S.admin ? "Administrator (administration is only possible on the computer itself)." : "Standard account" }),
            btn("Change password…", function () { focus(openTerminal()); termSend("passwd"); }),
            " ", btn("Log out", logout));
        } else if (tab === "Plugins") {
          pane.append(h("h3", { text: "Plugin permissions" }), h("div", { class: "line", text: "What you allowed sandboxed plugins to do. A plugin asks the first time you load it; revoking stops it." }));
          var holder = h("div", {}); pane.append(holder);
          call("perms_list", {}).then(function (m) {
            if (!m.items.length) holder.append(h("div", { class: "empty", text: "You have not answered any permission question yet." }));
            m.items.forEach(function (it) {
              holder.append(h("div", { class: "line" }, h("b", { text: it.name }), " \u2014 " + (it.granted.join(", ") || "nothing allowed") + "  ",
                btn("Revoke", function () { call("perms_revoke", { name: it.name }).then(function () { render(); }).catch(function (e) { toast(e.message); }); })));
            });
          }).catch(function (e) { toast(e.message); });
        } else {
          pane.append(h("h3", { text: "TerminalOS web desktop" }), h("div", { class: "line", text: "You are connected to " + S.computer + " over the network. Your files and commands live on that computer; this page only shows them." }),
            h("div", { class: "line", text: "Commands that change the system, run code or start programs are not available in shared sessions." }));
        }
      }
      body.append(h("div", { class: "side" }, nav, pane)); render();
    });
  }

  // ---------------------------------------------------------------- plugin apps (webtk.py)
  // An approved plugin's app runs on the host; the host sends what it builds (widgets, options, how they are packed) as small
  // messages and this code draws them with DOM elements: text only through textContent, colours and sizes checked, nothing is
  // evaluated. Clicks, keys and typed values go back to the app as small messages.
  var TK = { wins: {}, buf: {}, bufN: 0 };
  var TK_SANS = "-apple-system, 'Segoe UI', Helvetica, Arial, sans-serif", TK_MONO = "Menlo, Consolas, 'Courier New', monospace";
  var TK_COLOR = /^(#[0-9a-fA-F]{3,8}|[A-Za-z]{3,25})$/;
  var TK_KEYSYM = { Enter: "Return", Escape: "Escape", Backspace: "BackSpace", Tab: "Tab", " ": "space", ArrowUp: "Up", ArrowDown: "Down", ArrowLeft: "Left", ArrowRight: "Right",
    Delete: "Delete", Home: "Home", End: "End", PageUp: "Prior", PageDown: "Next", Shift: "Shift_L", Control: "Control_L", Alt: "Alt_L", Meta: "Meta_L" };
  function tkColor(v) { return typeof v === "string" && TK_COLOR.test(v) ? v : ""; }
  function tkNum(v, lo, hi, d) { v = Number(v); return isFinite(v) ? Math.max(lo, Math.min(hi, v)) : d; }
  function tkSend(st, id, k, extra) {
    var m = { op: "tk_event", w: st.id, i: id, k: k };
    for (var key in extra) m[key] = extra[key];
    wsSend(m);
  }
  function tkFont(s, f) {
    if (!f || !f.length) { s.fontFamily = ""; s.fontSize = ""; s.fontWeight = ""; s.fontStyle = ""; return; }
    var fam = String(f[0]), size = tkNum(f[1], -200, 200, 12), style = String(f[2] || "");
    s.fontFamily = /courier|menlo|mono|consolas|monaco/i.test(fam) ? TK_MONO : TK_SANS;
    s.fontSize = Math.abs(size || 12) + "px";
    s.fontWeight = /bold/.test(style) ? "700" : "";
    s.fontStyle = /italic/.test(style) ? "italic" : "";
    s.textDecoration = /underline/.test(style) ? "underline" : "";
  }
  function tkSub(st, id) { return st.widgets[id] || null; }

  function tkCreate(st, id, kind, parentId, opts) {
    if (st.widgets[id] || Object.keys(st.widgets).length > 700) return;
    var W = { id: id, kind: kind, st: st, opts: {}, kids: [], geom: null, gseq: 0, binds: {}, listen: {}, gcfg: { c: {}, r: {} }, parent: parentId ? tkSub(st, parentId) : null, items: {}, propagate: true };
    var el;
    if (kind === "Label") el = h("div", { class: "tk-label" });
    else if (kind === "Button") el = h("button", { class: "tk-button", type: "button" });
    else if (kind === "Entry") el = h("input", { class: "tk-entry", type: "text", spellcheck: "false", autocomplete: "off" });
    else if (kind === "Text") el = h("textarea", { class: "tk-text", spellcheck: "false" });
    else if (kind === "Listbox") el = h("div", { class: "tk-list" });
    else if (kind === "Canvas") { el = h("div", { class: "tk-canvas" }); W.svg = sv("svg", { width: 200, height: 200 }); el.append(W.svg); }
    else if (kind === "Checkbutton" || kind === "Radiobutton") {
      W.inp = h("input", { type: kind === "Checkbutton" ? "checkbox" : "radio" }); W.cap = h("span", {});
      el = h("label", { class: "tk-check" }, W.inp, W.cap);
      W.inp.addEventListener("change", function () { tkSend(st, id, "val", { v: !!W.inp.checked }); });
    }
    else if (kind === "Scale") { el = h("input", { class: "tk-scale", type: "range" }); el.addEventListener("input", function () { tkSend(st, id, "val", { v: Number(el.value) }); }); }
    else if (kind === "Scrollbar") { el = h("div", { class: "tk-hidden" }); }
    else if (kind === "LabelFrame") { el = h("fieldset", { class: "tk-lf" }); W.legend = h("legend", {}); el.append(W.legend); }
    else { kind = "Frame"; W.kind = kind; el = h("div", { class: parentId ? "tk-frame" : "tk-root" }); }
    W.el = el; W.box = el; el.dataset.tk = String(id);
    st.widgets[id] = W;
    if (W.parent) W.parent.kids.push(W); else { st.root = W; st.body.append(el); }
    if (kind === "Button") el.addEventListener("click", function () { tkSend(st, id, "click", {}); });
    if (kind === "Entry") el.addEventListener("input", function () { tkSend(st, id, "val", { v: el.value }); });
    if (kind === "Text") {
      var timer = 0;
      el.addEventListener("input", function () { clearTimeout(timer); timer = setTimeout(function () { tkSend(st, id, "val", { v: el.value }); }, 120); });
      el.addEventListener("blur", function () { clearTimeout(timer); tkSend(st, id, "val", { v: el.value }); });
    }
    if (kind === "Listbox") {
      W.items = []; W.sel = [];
      el.addEventListener("click", function (e) {
        var t = e.target; while (t && t !== el && !(t.dataset && t.dataset.row !== undefined)) t = t.parentNode;
        if (!t || t === el) return;
        W.sel = [Number(t.dataset.row)]; tkList(W); tkSend(st, id, "val", { v: W.sel });
      });
    }
    if (kind === "Canvas" || !parentId) tkWatch(W);
    tkConfig(W, opts || {});
  }

  function tkWatch(W) {
    if (W.ro || typeof ResizeObserver === "undefined") return;
    var last = "";
    W.ro = new ResizeObserver(function () {
      var w = Math.round(W.el.clientWidth), hh = Math.round(W.el.clientHeight), key = w + "x" + hh;
      if (key !== last) { last = key; tkSend(W.st, W.id, "size", { sw: w, sh: hh }); }
    });
    W.ro.observe(W.el);
  }

  function tkConfig(W, o) {
    for (var k in o) W.opts[k] = o[k];
    if (o.propagate !== undefined) W.propagate = !!o.propagate;
    tkStyle(W, o);
  }

  function tkStyle(W, changed) {
    var o = W.opts, el = W.el, s = el.style, kind = W.kind;
    var bg = tkColor(o.bg), fg = tkColor(o.fg), fnt = o.font;
    if (kind === "Scrollbar") return;
    s.background = bg; s.color = fg; tkFont(s, fnt);
    var padx = o.padx, pady = o.pady;
    if (kind === "Label") padx = padx === undefined ? 1 : padx, pady = pady === undefined ? 1 : pady;
    if (padx !== undefined || pady !== undefined) s.padding = (pady || 0) + "px " + (padx || 0) + "px";
    if (kind === "Label" || kind === "Button") {
      if (changed === undefined || "text" in changed || "textvariable" in changed) el.textContent = o.text === undefined ? "" : String(o.text);
      var a = o.anchor && o.anchor !== "center" ? String(o.anchor) : "";      // "center" contains the letters n and e
      s.textAlign = a.indexOf("w") >= 0 ? "left" : a.indexOf("e") >= 0 ? "right" : (o.justify === "left" ? "left" : o.justify === "right" ? "right" : "center");
      s.whiteSpace = "pre-wrap";
      if (o.wraplength > 0) s.maxWidth = Math.min(2000, o.wraplength) + "px"; else s.maxWidth = "";
      s.cursor = /hand|pointer/.test(String(o.cursor || "")) ? "pointer" : "";
      if (kind === "Button") { el.disabled = o.state === "disabled"; if (!bg) s.background = ""; }
    }
    if (kind === "Label" || kind === "Button" || kind === "Entry") {
      if (o.width > 0) s.width = "calc(" + Math.min(300, o.width) + "ch + " + (kind === "Entry" ? 16 : (padx === undefined ? (kind === "Button" ? 26 : 2) : padx * 2 + (kind === "Button" ? 2 : 0))) + "px)"; else s.width = "";
    }
    if (kind === "Frame" || kind === "LabelFrame" || kind === "Canvas") {
      s.width = o.width > 0 ? Math.min(3000, o.width) + "px" : ""; s.height = o.height > 0 ? Math.min(3000, o.height) + "px" : "";
    }
    if (kind === "Entry") {
      el.type = o.show ? "password" : "text";
      var want = o.text === undefined ? "" : String(o.text);
      if (el.value !== want && (changed === undefined || "text" in changed)) el.value = want;
      el.readOnly = o.state === "disabled" || o.state === "readonly";
      s.caretColor = tkColor(o.insertbackground);
    }
    if (kind === "Text") {
      if (changed === undefined || "text" in changed) { if (el.value !== String(o.text || "")) el.value = String(o.text || ""); }
      el.readOnly = o.state === "disabled";
      el.wrap = o.wrap === "none" ? "off" : "soft";
      s.width = o.width > 0 ? "calc(" + Math.min(300, o.width) + "ch + 20px)" : "";
      s.height = o.height > 0 ? "calc(" + Math.min(200, o.height) + " * 1.35em + 14px)" : "";
      s.caretColor = tkColor(o.insertbackground);
    }
    if (kind === "Listbox") {
      s.width = o.width > 0 ? "calc(" + Math.min(300, o.width) + "ch + 20px)" : ""; s.height = o.height > 0 ? "calc(" + Math.min(200, o.height) + " * 1.5em + 6px)" : "";
      if (changed === undefined || "items" in changed) { W.items = (o.items || []).map(String); W.sel = (o.sel || []).map(Number); tkList(W); }
    }
    if (kind === "Canvas") {
      W.svg.setAttribute("width", o.width > 0 ? Math.min(3000, o.width) : 200); W.svg.setAttribute("height", o.height > 0 ? Math.min(3000, o.height) : 200);
      s.width = ""; s.height = "";
    }
    if (kind === "LabelFrame") W.legend.textContent = o.text === undefined ? "" : String(o.text);
    if (kind === "Checkbutton" || kind === "Radiobutton") {
      W.cap.textContent = o.text === undefined ? "" : String(o.text);
      if (o.checked !== undefined && o.checked !== null) W.inp.checked = !!o.checked;
      W.inp.disabled = o.state === "disabled";
    }
    if (kind === "Scale") {
      el.min = o.from_ === undefined ? 0 : o.from_; el.max = o.to === undefined ? 100 : o.to; el.step = o.resolution > 0 ? o.resolution : 1;
      if (o.text_value !== undefined && o.text_value !== null) el.value = o.text_value;
      el.style.width = o.length > 0 ? Math.min(2000, o.length) + "px" : "";
    }
    if (kind === "Frame" || kind === "Label" || kind === "Entry" || kind === "Text" || kind === "Listbox" || kind === "LabelFrame") {
      var bd = o.bd, hl = o.highlightthickness, hc = tkColor(o.highlightbackground);
      if ((bd > 0 && o.relief && o.relief !== "flat") || hl > 0) s.border = "1px solid " + (hc || "rgba(128,128,128,.55)"); else s.border = "";
    }
  }

  function tkList(W) {
    clear(W.el);
    W.items.forEach(function (t, i) {
      var r = h("div", { class: "tk-row" + (W.sel.indexOf(i) >= 0 ? " on" : ""), text: t }); r.dataset.row = String(i); W.el.append(r);
    });
  }

  // ---- layout: pack / grid / place. Every change marks the container; one pass per frame rebuilds it.
  function tkDirty(W) {
    if (!W) return;
    W.st.dirty = W.st.dirty || {}; W.st.dirty[W.id] = W;
    if (W.st.raf) return;
    W.st.raf = requestAnimationFrame(function () {
      var st = W.st; st.raf = 0; var d = st.dirty; st.dirty = {};
      var active = document.activeElement;
      Object.keys(d).forEach(function (k) { if (st.widgets[k]) tkLayout(d[k]); });
      if (active && active.isConnected && document.activeElement !== active) { try { active.focus(); } catch (x) {} }
    });
  }
  function tkSetGeom(W, mgr, o) {
    if (mgr === "none") { W.geom = null; if (W.el.parentNode) W.el.remove(); }
    else { W.geom = { mgr: mgr, o: o || {}, seq: ++W.st.gseq }; }
    tkDirty(W.parent);
  }
  function tkSides(k) { var s = k.geom.o.side; return s === "left" || s === "right" ? "h" : "v"; }
  function tkMargin(el, o) {
    var px = o.padx || [0, 0], py = o.pady || [0, 0];
    el.style.margin = py[0] + "px " + px[1] + "px " + py[1] + "px " + px[0] + "px";
    if (o.ipadx || o.ipady) el.style.padding = (o.ipady || 0) + "px " + (o.ipadx || 0) + "px";
  }
  function tkResetKid(el) {
    var s = el.style; s.position = ""; s.left = ""; s.top = ""; s.transform = ""; s.flex = ""; s.alignSelf = ""; s.justifySelf = ""; s.gridColumn = ""; s.gridRow = ""; s.margin = ""; s.minWidth = ""; s.minHeight = "";
  }
  function tkLayout(C) {
    var host = C.box, kids = C.kids.filter(function (k) { return k.geom; }).sort(function (a, b) { return a.geom.seq - b.geom.seq; });
    C.kids.forEach(function (k) { if (k.geom === null && k.el.parentNode === host) k.el.remove(); });
    Array.prototype.slice.call(host.childNodes).forEach(function (n) { if (n !== C.legend && n !== C.svg) host.removeChild(n); });
    host.style.display = ""; host.style.flexDirection = ""; host.style.gridTemplateColumns = ""; host.style.gridTemplateRows = ""; host.style.position = "";
    if (!kids.length) return;
    kids.forEach(function (k) { tkResetKid(k.el); });
    var grid = kids.filter(function (k) { return k.geom.mgr === "grid"; }), pack = kids.filter(function (k) { return k.geom.mgr === "pack"; }), place = kids.filter(function (k) { return k.geom.mgr === "place"; });
    if (grid.length) tkGrid(C, host, grid);
    else if (pack.length) tkPack(host, pack);
    if (place.length) {
      host.style.position = "relative";
      place.forEach(function (k) {
        var o = k.geom.o, s = k.el.style; s.position = "absolute";
        s.left = o.relx !== undefined ? (o.relx * 100) + "%" : (o.x || 0) + "px"; s.top = o.rely !== undefined ? (o.rely * 100) + "%" : (o.y || 0) + "px";
        if (o.width) s.width = o.width + "px"; if (o.height) s.height = o.height + "px";
        if (o.relwidth !== undefined) s.width = (o.relwidth * 100) + "%"; if (o.relheight !== undefined) s.height = (o.relheight * 100) + "%";
        var an = o.anchor || "nw", ctr = an === "center", has = function (ch) { return !ctr && an.indexOf(ch) >= 0; };   // "center" contains the letters n and e
        s.transform = "translate(" + (has("e") ? "-100%" : ctr || an === "n" || an === "s" ? "-50%" : "0") + "," + (has("s") ? "-100%" : ctr || an === "e" || an === "w" ? "-50%" : "0") + ")";
        host.append(k.el);
      });
    }
  }
  function tkCross(el, o, axis) {
    var fill = o.fill || "none", an = o.anchor || "center", s = el.style;
    var has = function (ch) { return an !== "center" && an.indexOf(ch) >= 0; };      // "center" contains the letters n and e
    var stretch = axis === "v" ? (fill === "x" || fill === "both") : (fill === "y" || fill === "both");
    if (stretch) s.alignSelf = "stretch";
    else if (axis === "v") s.alignSelf = has("w") ? "flex-start" : has("e") ? "flex-end" : "center";
    else s.alignSelf = has("n") ? "flex-start" : has("s") ? "flex-end" : "center";
  }
  function tkItem(k, axis) {
    var o = k.geom.o, el = k.el, fill = o.fill || "none";
    tkMargin(el, o); tkCross(el, o, axis);
    if (o.expand) {
      var mainFill = axis === "v" ? (fill === "y" || fill === "both") : (fill === "x" || fill === "both");
      if (mainFill) { el.style.flex = "1 1 0"; el.style.minWidth = "0"; el.style.minHeight = "0"; return el; }
      var slot = h("div", { class: "tk-slot" }); slot.style.flex = "1 1 0"; slot.style.display = "flex"; slot.style.alignItems = "center"; slot.style.justifyContent = "center"; slot.style.minWidth = "0"; slot.style.minHeight = "0";
      if (axis === "v") { slot.style.flexDirection = "row"; } else { slot.style.flexDirection = "column"; }
      el.style.alignSelf = ""; slot.append(el); return slot;
    }
    el.style.flexShrink = "0";
    return el;
  }
  function tkPack(host, kids) {
    host.style.display = "flex";
    var axes = kids.map(tkSides), same = axes.every(function (a) { return a === axes[0]; });
    if (same) {
      var axis = axes[0], first = [], last = [], grows = false;
      host.style.flexDirection = axis === "v" ? "column" : "row";
      kids.forEach(function (k) { var sd = k.geom.o.side; if (sd === "bottom" || sd === "right") last.unshift(k); else first.push(k); if (k.geom.o.expand) grows = true; });
      first.forEach(function (k) { host.append(tkItem(k, axis)); });
      if (last.length && !grows) { var sp = h("div", {}); sp.style.flex = "1 1 0"; host.append(sp); }
      last.forEach(function (k) { host.append(tkItem(k, axis)); });
      return;
    }
    var k0 = kids[0], rest = kids.slice(1), side = k0.geom.o.side, ax = tkSides(k0), el = tkItem(k0, ax);
    host.style.flexDirection = ax === "v" ? "column" : "row";
    var cav = h("div", { class: "tk-cav" }); cav.style.flex = "1 1 0"; cav.style.minWidth = "0"; cav.style.minHeight = "0";
    if (side === "top" || side === "left") { host.append(el); host.append(cav); } else { host.append(cav); host.append(el); }
    if (rest.length) tkPack(cav, rest);
  }
  function tkGrid(C, host, kids) {
    host.style.display = "grid"; host.style.justifyContent = "start"; host.style.alignContent = "start";
    var maxc = 0, maxr = 0;
    kids.forEach(function (k) { var o = k.geom.o; maxc = Math.max(maxc, (o.column || 0) + (o.columnspan || 1)); maxr = Math.max(maxr, (o.row || 0) + (o.rowspan || 1)); });
    function track(cfg, n) {
      var out = [];
      for (var i = 0; i < n; i++) { var c = cfg[i] || {}; out.push(c.w > 0 ? "minmax(" + (c.m || 0) + "px, " + c.w + "fr)" : (c.m ? "minmax(" + c.m + "px, auto)" : "auto")); }
      return out.join(" ");
    }
    host.style.gridTemplateColumns = track(C.gcfg.c, maxc); host.style.gridTemplateRows = track(C.gcfg.r, maxr);
    if (Object.keys(C.gcfg.c).some(function (i) { return C.gcfg.c[i].w > 0; })) host.style.justifyContent = "stretch";
    if (Object.keys(C.gcfg.r).some(function (i) { return C.gcfg.r[i].w > 0; })) host.style.alignContent = "stretch";
    kids.forEach(function (k) {
      var o = k.geom.o, s = k.el.style, st = String(o.sticky || "");
      tkMargin(k.el, o);
      s.gridColumn = ((o.column || 0) + 1) + " / span " + (o.columnspan || 1); s.gridRow = ((o.row || 0) + 1) + " / span " + (o.rowspan || 1);
      s.justifySelf = st.indexOf("e") >= 0 && st.indexOf("w") >= 0 ? "stretch" : st.indexOf("w") >= 0 ? "start" : st.indexOf("e") >= 0 ? "end" : "center";
      s.alignSelf = st.indexOf("n") >= 0 && st.indexOf("s") >= 0 ? "stretch" : st.indexOf("n") >= 0 ? "start" : st.indexOf("s") >= 0 ? "end" : "center";
      s.minWidth = "0"; host.append(k.el);
    });
  }

  // ---- events
  function tkSeq(seq) {
    var s = String(seq).replace(/^<+|>+$/g, ""), parts = s.split("-"), p = { type: "KeyPress", mods: [], detail: "", button: 0, double: false, motion: false, raw: seq, virtual: /^</.test(seq) && /^<</.test(seq) };
    if (p.virtual) { p.type = "Virtual"; return p; }
    var i = 0;
    while (i < parts.length && /^(Control|Shift|Alt|Meta|Command|Mod1|Mod2|Lock|Double|Triple|Any|B1|B2|B3)$/.test(parts[i])) {
      if (parts[i] === "Double" || parts[i] === "Triple") p.double = true; else if (/^B[123]$/.test(parts[i])) { p.motion = true; p.bmask = Number(parts[i][1]); } else p.mods.push(parts[i]);
      i++;
    }
    var t = parts[i]; i++;
    var rest = parts.slice(i).join("-");
    if (/^Button(Press)?$/.test(t)) { p.type = "Button"; p.button = Number(rest) || 1; }
    else if (t === "ButtonRelease") { p.type = "ButtonRelease"; p.button = Number(rest) || 1; }
    else if (/^[123]$/.test(t || "")) { p.type = "Button"; p.button = Number(t); }
    else if (t === "Motion") p.type = "Motion";
    else if (t === "MouseWheel") p.type = "Wheel";
    else if (/^(Enter|Leave|FocusIn|FocusOut|Configure)$/.test(t)) p.type = t;
    else if (t === "Key" || t === "KeyPress") { p.type = "KeyPress"; p.detail = rest; }
    else if (t === "KeyRelease") { p.type = "KeyRelease"; p.detail = rest; }
    else { p.type = "KeyPress"; p.detail = parts.slice(i - 1).join("-"); }
    if (p.motion && p.type === "Motion") p.type = "Motion";
    return p;
  }
  function tkKeysym(e) { return TK_KEYSYM[e.key] || (e.key && e.key.length === 1 ? e.key : String(e.key || "").slice(0, 20)); }
  function tkOwner(t) { while (t && !(t.dataset && t.dataset.tk !== undefined)) t = t.parentNode; return t; }
  function tkBind(W, seq) {
    var p = tkSeq(seq); W.binds[seq] = p;
    var el = W.el, st = W.st, DOM = { Button: "pointerdown", ButtonRelease: "pointerup", Motion: "pointermove", Wheel: "wheel", Enter: "mouseenter", Leave: "mouseleave", FocusIn: "focus", FocusOut: "blur", KeyPress: "keydown", KeyRelease: "keyup" };
    if (p.type === "Configure") { tkWatch(W); return; }
    var type = p.double && p.type === "Button" ? "dblclick" : DOM[p.type];
    if (!type) return;
    if (/^Key/.test(p.type) || p.type === "FocusIn" || p.type === "FocusOut") { if (!el.hasAttribute("tabindex") && !/^(Entry|Text|Button)$/.test(W.kind)) { el.tabIndex = 0; el.style.outline = "none"; } }
    if (W.listen[type]) return; W.listen[type] = true;
    var lastMove = 0;
    el.addEventListener(type, function (e) {
      if (type !== "mouseenter" && type !== "mouseleave" && type !== "focus" && type !== "blur" && tkOwner(e.target) !== el) return;
      if (type === "pointermove") { var now = Date.now(); if (now - lastMove < 40) return; lastMove = now; }
      var rect = el.getBoundingClientRect(), hit = false;
      Object.keys(W.binds).forEach(function (sq) {
        var q = W.binds[sq], ok = false;
        if (q.type === "Button") ok = (type === "dblclick" ? q.double : (type === "pointerdown" && !q.double)) && (e.button + 1 === q.button || (type === "dblclick" && q.button === 1));
        else if (q.type === "ButtonRelease") ok = type === "pointerup" && e.button + 1 === q.button;
        else if (q.type === "Motion") ok = type === "pointermove" && (!q.motion || (e.buttons & (1 << ((q.bmask || 1) - 1))));
        else if (q.type === "Wheel") ok = type === "wheel";
        else if (q.type === "Enter") ok = type === "mouseenter";
        else if (q.type === "Leave") ok = type === "mouseleave";
        else if (q.type === "FocusIn") ok = type === "focus";
        else if (q.type === "FocusOut") ok = type === "blur";
        else if (q.type === "KeyPress" || q.type === "KeyRelease") {
          if (type !== (q.type === "KeyPress" ? "keydown" : "keyup")) return;
          var ks = tkKeysym(e), need = q.mods.join(" ");
          var okd = !q.detail || q.detail.toLowerCase() === ks.toLowerCase() || q.detail === e.key;
          var hasCtl = e.ctrlKey || e.metaKey || e.altKey, needCtl = /Control|Alt|Meta|Command/.test(need);
          ok = okd && (!needCtl ? !hasCtl : (!/Control/.test(need) || e.ctrlKey) && (!/Alt/.test(need) || e.altKey) && (!/Meta|Command/.test(need) || e.metaKey)) && (!/Shift/.test(need) || e.shiftKey);
        }
        if (!ok) return;
        hit = true;
        var m = { seq: sq, x: Math.round(e.clientX - rect.left) || 0, y: Math.round(e.clientY - rect.top) || 0, n: (e.button | 0) + 1 };
        if (q.type === "Wheel") m.d = e.deltaY < 0 ? 120 : -120;
        if (/^Key/.test(q.type)) { m.c = e.key && e.key.length === 1 ? e.key : ""; m.ks = tkKeysym(e); m.kc = e.keyCode | 0; }
        tkSend(st, W.id, "ev", m);
      });
      if (hit && /^key/.test(type) && !/^(Entry|Text)$/.test(W.kind)) e.preventDefault();
    }, type === "wheel" ? { passive: true } : false);
  }

  // ---- messages from the host
  function tkApply(st, ops) {
    ops.forEach(function (op) {
      var W = typeof op[1] === "number" ? st.widgets[op[1]] : null;
      switch (op[0]) {
        case "title": if (st.win) st.win.setTitle(String(op[1]).slice(0, 60) + " — plugin"); break;
        case "error": clear(st.body); st.body.append(h("pre", { class: "tk-error", text: "This plugin app failed to start:\n" + String(op[1]).slice(-1200) })); break;
        case "create": tkCreate(st, op[1], String(op[2]), op[3] | 0, op[4] || {}); break;
        case "config": if (W) { tkConfig(W, op[2] || {}); if (op[2] && "propagate" in op[2]) tkDirty(W); } break;
        case "geom": if (W) tkSetGeom(W, String(op[2]), op[3] || {}); break;
        case "gridcfg": if (W) { var tbl = op[2] === "c" ? W.gcfg.c : W.gcfg.r; tbl[op[3] | 0] = { w: op[4] | 0, m: op[5] | 0 }; tkDirty(W); } break;
        case "bind": if (W) tkBind(W, String(op[2])); break;
        case "unbind": if (W) delete W.binds[String(op[2])]; break;
        case "focus": if (W) { try { W.el.focus(); } catch (x) {} } break;
        case "destroy": if (W) { if (W.ro) W.ro.disconnect(); W.el.remove(); if (W.parent) W.parent.kids = W.parent.kids.filter(function (k) { return k !== W; }); delete st.widgets[W.id]; tkDirty(W.parent); } break;
        case "tins": if (W && W.kind === "Text") { var v = W.el.value, a = Math.min(op[2] | 0, v.length); W.el.value = v.slice(0, a) + String(op[3]) + v.slice(a); } break;
        case "tdel": if (W && W.kind === "Text") { var v2 = W.el.value; W.el.value = v2.slice(0, op[2] | 0) + v2.slice(op[3] | 0); } break;
        case "tsee": if (W) W.el.scrollTop = W.el.scrollHeight; break;
        case "litems": if (W) { W.items = (op[2] || []).map(String); W.sel = (op[3] || []).map(Number); tkList(W); } break;
        case "citem": if (W && W.kind === "Canvas") tkItemAdd(W, op[2], String(op[3]), op[4] || [], op[5] || {}); break;
        case "cdel": if (W && W.items[op[2]]) { W.items[op[2]].el.remove(); delete W.items[op[2]]; } break;
        case "cconf": if (W && W.items[op[2]]) { var it = W.items[op[2]]; for (var kk in op[3]) it.o[kk] = op[3][kk]; tkItemDraw(it); } break;
        case "ccoords": if (W && W.items[op[2]]) { W.items[op[2]].c = op[3] || []; tkItemDraw(W.items[op[2]]); } break;
        case "menus": tkMenus(st, op[1] || []); break;
        case "dialog": tkDialog(st, op); break;
        case "close": if (st.win) closeWin(st.win, true); break;
      }
    });
  }
  function tkItemAdd(W, iid, kind, c, o) {
    var tag = kind === "rect" ? "rect" : kind === "oval" ? "ellipse" : kind === "line" ? "polyline" : kind === "poly" ? "polygon" : "text";
    var it = { kind: kind, c: c, o: o, el: sv(tag, {}) };
    W.items[iid] = it; W.svg.append(it.el); tkItemDraw(it);
  }
  function tkItemDraw(it) {
    var e = it.el, c = it.c, o = it.o, kind = it.kind, fill = o.fill, out = o.outline;
    function col(v, d) { return v === "" ? "none" : (tkColor(v) || d); }
    function set(a, v) { e.setAttribute(a, v); }
    if (kind === "rect" && c.length >= 4) { set("x", Math.min(c[0], c[2])); set("y", Math.min(c[1], c[3])); set("width", Math.abs(c[2] - c[0])); set("height", Math.abs(c[3] - c[1])); set("fill", col(fill, "none")); set("stroke", col(out, "#000")); set("stroke-width", o.width === undefined ? 1 : o.width); }
    else if (kind === "oval" && c.length >= 4) { set("cx", (c[0] + c[2]) / 2); set("cy", (c[1] + c[3]) / 2); set("rx", Math.abs(c[2] - c[0]) / 2); set("ry", Math.abs(c[3] - c[1]) / 2); set("fill", col(fill, "none")); set("stroke", col(out, "#000")); set("stroke-width", o.width === undefined ? 1 : o.width); }
    else if (kind === "line" || kind === "poly") {
      var pts = []; for (var i = 0; i + 1 < c.length; i += 2) pts.push(c[i] + "," + c[i + 1]); set("points", pts.join(" "));
      if (kind === "line") { set("fill", "none"); set("stroke", col(fill, "#000")); } else { set("fill", col(fill, "none")); set("stroke", col(out, "none")); }
      set("stroke-width", o.width === undefined ? 1 : o.width);
    } else if (kind === "text" && c.length >= 2) {
      set("x", c[0]); set("y", c[1]); set("fill", col(fill, "#000"));
      var an = o.anchor && o.anchor !== "center" ? String(o.anchor) : ""; set("text-anchor", an.indexOf("w") >= 0 ? "start" : an.indexOf("e") >= 0 ? "end" : "middle"); set("dominant-baseline", an.indexOf("n") >= 0 ? "hanging" : an.indexOf("s") >= 0 ? "text-after-edge" : "central");
      e.textContent = o.text === undefined ? "" : String(o.text); tkFont(e.style, o.font);
    }
  }
  function tkMenus(st, menus) {
    clear(st.menubar); st.menubar.style.display = menus.length ? "flex" : "none";
    menus.forEach(function (m) {
      var title = h("span", { class: "tk-menu", text: String(m[0]) });
      title.addEventListener("click", function (e) {
        e.stopPropagation(); var old = st.menubar.querySelector(".tk-pop"); if (old) { old.remove(); return; }
        var pop = h("div", { class: "tk-pop" });
        (m[1] || []).forEach(function (it) {
          if (!it) { pop.append(h("div", { class: "tk-sep" })); return; }
          pop.append(h("div", { class: "tk-pop-item", text: String(it[0]), onclick: function () { pop.remove(); tkSend(st, 0, "menu", { n: it[1] | 0 }); } }));
        });
        title.append(pop);
        var off = function () { pop.remove(); document.removeEventListener("click", off); }; setTimeout(function () { document.addEventListener("click", off); }, 0);
      });
      st.menubar.append(title);
    });
  }
  function tkDialog(st, op) {
    var rid = op[1], kind = op[2], title = String(op[3]), msg = String(op[4]), init = String(op[5] || ""), okl = String(op[6] || "OK");
    var p = kind === "ask" ? dialog(title, msg, { input: init }) : kind === "confirm" ? dialog(title, msg, { ok: okl }) : dialog(title, msg, { ok: "OK", noCancel: true });
    p.then(function (v) { wsSend({ op: "tk_dialog", rid: rid, v: kind === "ask" ? (v === null ? null : String(v)) : !!v }); });
  }
  function tkMessage(m) {
    var st = TK.wins[m.w];
    if (!st) { if (TK.bufN < 400) { (TK.buf[m.w] = TK.buf[m.w] || []).push(m.a); TK.bufN++; } return; }
    tkApply(st, m.a);
  }
  function openPluginApp(spec) {
    var key = "plugin:" + spec.name, mine = wins.filter(function (w) { return w.app === key; });
    if (mine.length) { focus(mine[mine.length - 1]); return; }
    var st = { id: 0, widgets: {}, gseq: 0, dirty: {}, raf: 0 };
    st.win = openWindow(key, spec.name + " — plugin", spec.w, spec.h, function (win, body) {
      st.menubar = h("div", { class: "tk-menubar" }); st.menubar.style.display = "none"; st.body = h("div", { class: "tk-body" });
      st.body.style.background = prefs.theme === "dark" ? "#2c2c30" : "#f4f4f8";
      body.append(st.menubar, st.body);
      win.onClose = function () { if (st.id) { wsSend({ op: "tk_close", w: st.id }); delete TK.wins[st.id]; } };
    });
    st.win.label = spec.name + " (plugin)";
    call("tk_open", { app: spec.name, theme: prefs.theme }).then(function (m) {
      st.id = m.w; TK.wins[m.w] = st;
      var buffered = TK.buf[m.w] || []; delete TK.buf[m.w];
      buffered.forEach(function (b) { tkApply(st, b); });
    }).catch(function (e) { toast(e.message); closeWin(st.win, true); });
    setBar();
  }

  function tkTheme() {
    var panel = prefs.theme === "dark" ? "#2c2c30" : "#f4f4f8";
    Object.keys(TK.wins).forEach(function (k) {
      var st = TK.wins[k]; if (st.body) st.body.style.background = panel;
      tkSend(st, 0, "theme", { t: prefs.theme });
    });
  }
  function pluginIcon(spec) {
    var svg = sv("svg", { viewBox: "0 0 56 56" });
    svg.append(sv("rect", { x: 0.5, y: 0.5, width: 55, height: 55, rx: 12, fill: tkColor(spec.color) || "#5e5ce6" }), stext(String(spec.icon || spec.name[0]).slice(0, 2), 26, "#ffffff"));
    return svg;
  }
  function cleanApps(list) {
    var out = [];
    (Array.isArray(list) ? list : []).slice(0, 30).forEach(function (a) {
      if (a && typeof a.name === "string" && /^[A-Za-z0-9 _-]{1,20}$/.test(a.name))
        out.push({ name: a.name, icon: typeof a.icon === "string" ? a.icon.slice(0, 2) : "", color: tkColor(a.color) || "#5e5ce6", w: tkNum(a.w, 240, 2000, 560), h: tkNum(a.h, 240, 2000, 400) });
    });
    return out;
  }
  var dockPlug = {};
  function refreshPluginDock() {
    if (!dock) return;
    var open = {};
    wins.forEach(function (w) { if (w.app.indexOf("plugin:") === 0) open[w.app] = w; });
    Object.keys(dockPlug).forEach(function (k) { if (!open[k]) { dockPlug[k].remove(); delete dockPlug[k]; } });
    Object.keys(open).forEach(function (k) {
      if (dockPlug[k]) return;
      var name = k.slice(7), spec = S.plug.filter(function (a) { return a.name === name; })[0] || { name: name, color: "#5e5ce6", icon: name[0] };
      var it = h("div", { class: "dock-item running", title: name + " (plugin)", onclick: function () { var w = wins.filter(function (x) { return x.app === k; })[0]; if (w) { if (w.minimized || active !== w) focus(w); else minimise(w); } } },
        h("div", { class: "dock-icon" }, pluginIcon(spec)), h("div", { class: "dot" }));
      dockPlug[k] = it; dock.append(it);
    });
  }

  // ---------------------------------------------------------------- desktop
  function refreshDock() {
    refreshPluginDock();
    APPS.forEach(function (a) {
      var it = dockItems[a.key]; if (!it) return;
      it.classList.toggle("running", wins.some(function (w) { return w.app === a.key; }));
    });
  }
  function logout() { call("logout").catch(function () {}); }
  function startDesktop() {
    clear(root); wins = []; Z = 10; active = null; cascade = 0; dockItems = {}; launcherEl = null; dockPlug = {}; TK.wins = {}; TK.buf = {}; TK.bufN = 0;
    if (S.lock) { clearInterval(S.lock); S.lock = null; }
    loadPrefs(S.user);
    termReset(); T.ask = null; T.views = [];
    desk = h("div", { id: "desk", class: "wp" + prefs.wallpaper });
    barName = h("span", { class: "name", text: "Finder" });
    var clock = h("span", { text: "" });
    function tick() { clock.textContent = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }); }
    tick(); S.clock = setInterval(tick, 15000);
    desk.append(h("div", { id: "bar" }, h("span", { class: "name", text: "❖ " + S.computer }), barName, h("span", { class: "grow" }),
      h("span", { class: "find", title: "Search your files", text: "\u{1F50D}", onclick: openSearch }), bellEl = h("span", { class: "bell", title: "Notifications", onclick: openNotifications }),
      h("span", { text: S.user }), clock, h("span", { class: "menu", text: "Log out", onclick: logout })));
    setBell(0);
    area = h("div", { id: "area" }); desk.append(area);
    dock = h("div", { id: "dock" });
    dock.append(h("div", { class: "dock-item", title: "Launcher", onclick: toggleLauncher }, h("div", { class: "dock-icon" }, appIcon("Launcher")), h("div", { class: "dot" })));
    APPS.forEach(function (a) {
      var it = h("div", { class: "dock-item", title: a.key, onclick: function () { closeLauncher(); launch(a.key); } }, h("div", { class: "dock-icon" }, appIcon(a.key)), h("div", { class: "dot" }));
      dockItems[a.key] = it; dock.append(it);
    });
    desk.append(dock); root.append(desk);
    openTerminal();
    pollUnread(); pollBell(); if (S.unreadTimer) clearInterval(S.unreadTimer); S.unreadTimer = setInterval(function () { pollUnread(); pollBell(); }, 5000);
  }
  onLoggedOut = function () {
    clearInterval(S.clock); if (S.unreadTimer) clearInterval(S.unreadTimer); S.user = null; T.ask = null; S.plug = [];
    clear(root); showLogin("You have been logged out.");
  };

  window.addEventListener("beforeunload", function () { S.ended = true; });
  connect();
})();
"""
PAGE_JS = PAGE_JS.replace("__RU__", json.dumps(core.I18N_RU))        # the Russian texts (ASCII escapes: valid JavaScript)

