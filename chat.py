"""chat.py - the TerminalOS messenger: users talk to each other on one host, and to users of PAIRED hosts.

A layer on top of main.py (like gui.py, host.py): the `chat` command, the Messages desktop app and the host-to-host
delivery all use the one `ChatStore` below.

    chat                         your conversations (unread ones first)
    chat <user>                  read the conversation with a user of this host
    chat <user@host> <text>      send (a message to another host needs  chat_federation = true  and a paired host)
    chat block|unblock <user[@host]> | chat blocked | chat clear <user[@host]> | chat hosts | chat status

Addresses are  user  (this host) or  user@host  where host is the other host's `host_name` (hosting.cf).

Where things live (all inside ./home but OUTSIDE every user's own folder, so no user and no visitor can edit a
message, a sender name or somebody else's inbox with the file commands):
    home/.chat/<user>.jsonl        every message of that user, both directions, one JSON object per line (append-only)
    home/.chat/<user>.state.json   what the user has read, and whom they blocked
    home/.chat/outbox.jsonl        messages for other hosts waiting for delivery
    home/.host_peers.json          the paired hosts: name, address, shared secret (0600)

Between hosts (the administrators pair them first with `host peer add`, using the same secret on both sides):
    POST /federation/message on the messenger port (chat_port; with chat_port = 0 the browser port host_web_port), a JSON body, signed with HMAC-SHA256 over method,
    path, the sender's host name, a timestamp, a one-time nonce and the SHA-256 of the body. The answer is signed
    too. Replays (old timestamp, used nonce), unknown hosts, bad signatures, unknown users, blocked senders and
    too many messages are all refused. The hosts trust each other the way mail servers do: a paired host says which
    of its users wrote the message. Without --tls the text crosses the network readable (the signature protects
    against changes and forgery, not against reading).

Text only: control characters, escape sequences and bidirectional-override characters are removed from every message
(sent or received), so a message can never change what a terminal shows besides its own words.

Stdlib only; no Tk.
"""
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import threading
import time
from contextlib import contextmanager

import main as core

try:
    import fcntl
except ImportError:            # not on Windows; locking is skipped there
    fcntl = None

CHAT_DIR = ".chat"
OUTBOX_FILE = "outbox.jsonl"
PEERS_FILE = ".host_peers.json"
USER_RE = re.compile(r"^[A-Za-z0-9]{1,32}$")
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]{0,250}[a-z0-9])?$")
ADDRESS_RE = re.compile(r"^([A-Za-z0-9]{1,32})(?:@([A-Za-z0-9]([A-Za-z0-9.-]{0,250}[A-Za-z0-9])?(?::[0-9]{1,5})?))?$")
PLAIN_RE = re.compile(r"^([A-Za-z0-9]([A-Za-z0-9.-]{0,250}[A-Za-z0-9])?)(?::([0-9]{1,5}))?$")   # host[:port] of a host without TLS / domain
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")    # a public domain name (never a bare IP)
ID_RE = re.compile(r"^[0-9a-f]{8,64}$")
HOSTPORT_RE = re.compile(r"^([A-Za-z0-9.-]{1,253}|\[[0-9a-fA-F:]{2,45}\]):([0-9]{1,5})$")
MAX_LINES = 20                  # lines in one message
MAX_BODY = 16384                # biggest federation request body (plus room for a file: Federation.max_body)
FILES_DIR = "files"             # inside home/.chat: the bytes of attachments, named by message id
RECEIVED_DIR = "received"       # inside the person's home: where `chat save` puts a file
CLOCK_SKEW = 300                # seconds a signed request stays valid
FEDERATION_PATH = "/federation/message"        # between PAIRED hosts (signed with the shared secret)
OPEN_PATH = "/federation/open"                 # between any hosts (verified by a call back)
VERIFY_PATH = "/federation/verify"
BIDI = dict.fromkeys(list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A)) + [0x200E, 0x200F, 0x061C, 0xFEFF, 0x2028, 0x2029], None)


# ------------------------------------------------------------------------------------------- pure helpers
def clean_message(text, limit):
    """The text of a message with everything that could act on a terminal removed. None if nothing is left."""
    if not isinstance(text, str):
        return None
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ").translate(BIDI)
    text = "".join(c for c in text if c == "\n" or (ord(c) >= 32 and ord(c) != 127 and not 0x80 <= ord(c) <= 0x9F))
    lines = [line.rstrip() for line in text.split("\n")]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    if len(lines) > MAX_LINES:
        lines = lines[:MAX_LINES]
    text = "\n".join(lines)[:limit]
    return text or None


def sign(secret, method, path, host, stamp, nonce, body):
    """Hex HMAC-SHA256 of one request: what the receiving host recomputes."""
    material = "\n".join((method, path, host, str(stamp), nonce, hashlib.sha256(body).hexdigest())).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), material, hashlib.sha256).hexdigest()


def sign_reply(secret, nonce, body):
    return hmac.new(secret.encode("utf-8"), ("REPLY\n" + nonce + "\n" + hashlib.sha256(body).hexdigest()).encode("utf-8"),
                    hashlib.sha256).hexdigest()


def new_id():
    return "%x%s" % (time.time_ns(), secrets.token_hex(4))


def parse_address(text):
    """'bob' or 'bob@host' -> (user, host or None), or None when it is not an address."""
    m = ADDRESS_RE.match(text.strip()) if isinstance(text, str) else None
    if not m:
        return None
    return m.group(1), (m.group(2).lower() if m.group(2) else None)


_TUNNELS = [ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", "::ffff:0:0/96", "100::/64")]


def _tunnel_address(ip):
    """IPv6 addresses that only wrap an IPv4 address (NAT64, 6to4, Teredo, IPv4-mapped): they can point at a private
    machine although they look global."""
    return ip.version == 6 and (ip.ipv4_mapped is not None or any(ip in net for net in _TUNNELS))


def public_address(host, resolver=socket.getaddrinfo):
    """The IP a public domain name points to, or None when the name is not a real public domain or ANY address it
    resolves to is private, loopback, link-local, multicast or otherwise not global. Open messaging only ever
    connects to such addresses, so it cannot be used to reach machines inside a network."""
    if not isinstance(host, str) or not DOMAIN_RE.match(host):
        return None
    try:
        infos = resolver(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        return None
    first = None
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            return None
        if (not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified or ip.is_loopback
                or ip.is_link_local or ip.is_private or _tunnel_address(ip)):
            return None
        first = first or str(ip)
    return first


def https_request(host, method, path, body=b"", timeout=8, resolver=socket.getaddrinfo):
    """One HTTPS request to a public domain name on port 443: the certificate must be valid for that name (system
    trust store), the connection goes to the address checked by public_address, no redirects, the answer is cut at
    4 kB. Returns (status, body bytes). Raises OSError."""
    ip = public_address(host, resolver)
    if ip is None:
        raise OSError("%s is not a public host" % host[:60])
    ctx = ssl.create_default_context()
    raw = socket.create_connection((ip, 443), timeout=timeout)
    try:
        conn = ctx.wrap_socket(raw, server_hostname=host)
    except (ssl.SSLError, OSError) as e:
        raw.close()
        raise OSError("no valid HTTPS certificate for %s (%s)" % (host[:60], type(e).__name__))
    try:
        head = ("%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nUser-Agent: TerminalOS-federation\r\n"
                "Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (method, path, host, len(body)))
        conn.sendall(head.encode("ascii") + body)
        data = b""
        while len(data) < 8192:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
    finally:
        conn.close()
    first, _, rest = data.partition(b"\r\n\r\n")
    try:
        status = int(first.split(b" ", 2)[1])
    except (IndexError, ValueError):
        raise OSError("no valid answer")
    return status, rest[:4096]


def plain_split(host):
    """'192.168.1.5:2380' -> ('192.168.1.5', 2380); port 80 when none is given. None when it is not a plain host."""
    m = PLAIN_RE.match(host) if isinstance(host, str) else None
    if not m:
        return None
    port = int(m.group(3)) if m.group(3) else 80
    return (m.group(1).lower(), port) if 1 <= port <= 65535 else None


def is_plain_host(host):
    """True when a host in an address cannot use open (HTTPS) messaging: an IP address, a name without dots, or any
    host with an explicit port."""
    if not isinstance(host, str):
        return False
    if ":" in host:
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return not DOMAIN_RE.match(host)


def plain_address(host, lan, resolver=socket.getaddrinfo, port=80):
    """The IPv4 address a plain host points to, or None when ANY address of it is loopback, link-local, multicast,
    reserved, unspecified or (when `lan` is false) private. Connections go to this checked address only."""
    if not isinstance(host, str) or not PLAIN_RE.match(host):
        return None
    try:
        infos = resolver(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except OSError:
        return None
    first = None
    for info in infos:
        try:
            ip = ipaddress.ip_address(info[4][0])
        except ValueError:
            return None
        if ip.version != 4 or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return None
        if ip.is_private and not lan:
            return None
        first = first or str(ip)
    return first


def plain_request(host, port, method, path, body=b"", lan=True, timeout=6, resolver=socket.getaddrinfo):
    """One plain HTTP request (no TLS, no redirects) to host:port, only to an address plain_address accepts. The
    answer is cut at 4 kB. Returns (status, body bytes). Raises OSError."""
    ip = plain_address(host, lan, resolver, port)
    if ip is None:
        raise OSError("%s is not a reachable plain host" % str(host)[:60])
    conn = socket.create_connection((ip, port), timeout=timeout)
    try:
        head = ("%s %s HTTP/1.1\r\nHost: %s:%d\r\nConnection: close\r\nUser-Agent: TerminalOS-federation\r\n"
                "Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (method, path, host, port, len(body)))
        conn.sendall(head.encode("ascii") + body)
        data = b""
        while len(data) < 8192:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
    finally:
        conn.close()
    first, _, rest = data.partition(b"\r\n\r\n")
    try:
        status = int(first.split(b" ", 2)[1])
    except (IndexError, ValueError):
        raise OSError("no valid answer")
    return status, rest[:4096]


def clean_filename(name):
    """A harmless file name: no folders, no control characters, no leading dots, at most 80 characters."""
    name = os.path.basename(str(name).replace("\\", "/"))
    name = re.sub(r"[^A-Za-z0-9._ ()+-]", "_", name).strip(" .")[:80]
    return name or "file"


def message_hash(msg_id, from_user, to_user, text, fsha=""):
    """What a host vouches for when it is asked 'did you send this?': a hash of exactly the message (and its file)."""
    body = {"id": msg_id, "from": from_user, "to": to_user, "text": text}
    if fsha:
        body["f"] = fsha
    blob = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(blob.encode("ascii")).hexdigest()


def default_post(peer, path, headers, body, timeout=8):
    """Send one request to a peer host; returns (status, headers dict, body bytes). Raises OSError on any
    network problem. No redirects are followed, the answer is limited to 4 kB."""
    host, port = peer["address"].rsplit(":", 1)
    host = host.strip("[]")
    if peer.get("tls"):
        ctx = ssl.create_default_context(cafile=peer.get("cafile") or None)
        conn = http.client.HTTPSConnection(host, int(port), timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, int(port), timeout=timeout)
    try:
        conn.request("POST", path, body=body, headers=dict(headers, **{"Content-Type": "application/json", "Connection": "close"}))
        resp = conn.getresponse()
        data = resp.read(4097)
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data[:4096]
    except (http.client.HTTPException, ValueError) as e:
        raise OSError(str(e))
    finally:
        conn.close()


# ------------------------------------------------------------------------------------------- paired hosts
def peers_path(term):
    return os.path.join(term.home_root, PEERS_FILE)


def load_peers(term):
    try:
        with open(peers_path(term), "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    out = {}
    if isinstance(data, dict):
        for name, p in data.items():
            if (isinstance(name, str) and HOST_RE.match(name) and isinstance(p, dict) and isinstance(p.get("address"), str)
                    and HOSTPORT_RE.match(p["address"]) and isinstance(p.get("secret"), str) and len(p["secret"]) >= 32):
                out[name] = {"address": p["address"], "secret": p["secret"], "tls": bool(p.get("tls")),
                             "cafile": p.get("cafile") if isinstance(p.get("cafile"), str) else "", "added": p.get("added", 0)}
    return out


def _save_peers(term, peers):
    path = peers_path(term)
    try:
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(peers, f, indent=1)
        os.chmod(path + ".tmp", 0o600)
        os.replace(path + ".tmp", path)
        return True
    except OSError:
        return False


def add_peer(term, name, address, secret=None, tls=False, cafile=""):
    """Pair with another host. Returns (ok, secret or reason). The same name (that host's host_name) and the same
    secret must be entered on the other host, under THIS host's name."""
    name = str(name).lower()
    if not HOST_RE.match(name):
        return False, "a host name is letters, digits and - (at most 32)"
    if name == term.host_name():
        return False, "that is this host's own name; the other host needs a different host_name"
    if not isinstance(address, str) or not HOSTPORT_RE.match(address) or not 1 <= int(address.rsplit(":", 1)[1]) <= 65535:
        return False, "the address is  name-or-ip:port  (the other host's browser port, e.g. 192.168.1.5:2380)"
    if secret is None:
        secret = secrets.token_hex(24)
    elif not re.fullmatch(r"[0-9a-fA-F]{32,128}", secret):
        return False, "the secret is 32-128 hex digits (leave it out to make one)"
    peers = load_peers(term)
    peers[name] = {"address": address, "secret": secret.lower(), "tls": bool(tls), "cafile": cafile or "", "added": int(time.time())}
    return (True, secret.lower()) if _save_peers(term, peers) else (False, "could not save the list of hosts")


def remove_peer(term, name):
    peers = load_peers(term)
    if str(name).lower() not in peers:
        return False
    del peers[str(name).lower()]
    return _save_peers(term, peers)


# ------------------------------------------------------------------------------------------- the store
class ChatStore:
    def __init__(self, term):
        self.term = term
        self.dir = os.path.join(term.home_root, CHAT_DIR)

    # ---- files
    def _ensure(self):
        os.makedirs(self.dir, exist_ok=True)
        try:
            os.chmod(self.dir, 0o700)
        except OSError:
            pass

    @contextmanager
    def _lock(self):
        self._ensure()
        f = open(os.path.join(self.dir, ".lock"), "a")
        try:
            if fcntl is not None:
                fcntl.flock(f, fcntl.LOCK_EX)
            yield
        finally:
            try:
                if fcntl is not None:
                    fcntl.flock(f, fcntl.LOCK_UN)
            finally:
                f.close()

    def _path(self, user, suffix=".jsonl"):
        if not USER_RE.match(str(user)):
            raise ValueError("invalid user")
        return os.path.join(self.dir, user + suffix)

    def _records(self, path):
        out = []
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue                      # a half-written last line
                    if isinstance(rec, dict):
                        out.append(rec)
        except OSError:
            pass
        return out

    def _append(self, path, rec):
        """Add one record (caller holds the lock) and drop the oldest ones beyond chat_keep_kb."""
        line = json.dumps(rec, ensure_ascii=True, separators=(",", ":")) + "\n"
        with open(path, "a", encoding="utf-8") as f:
            f.write(line)
        os.chmod(path, 0o600)
        limit = int(self.term.config["chat_keep_kb"]) * 1000
        try:
            size = os.path.getsize(path)
        except OSError:
            return
        if size > limit:
            lines = open(path, "r", encoding="utf-8", errors="replace").read().splitlines(True)
            keep, total = [], 0
            for ln in reversed(lines):
                total += len(ln)
                if total > limit * 0.7:
                    break
                keep.append(ln)
            with open(path + ".tmp", "w", encoding="utf-8") as f:
                f.write("".join(reversed(keep)))
            os.chmod(path + ".tmp", 0o600)
            os.replace(path + ".tmp", path)

    def _state(self, user):
        try:
            with open(self._path(user, ".state.json"), "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            data = {}
        seen = data.get("seen") if isinstance(data, dict) else None
        blocked = data.get("blocked") if isinstance(data, dict) else None
        plain_ok = data.get("plain_ok") if isinstance(data, dict) else None
        return {"seen": {k: v for k, v in (seen or {}).items() if isinstance(k, str) and isinstance(v, int)},
                "blocked": [b for b in (blocked or []) if isinstance(b, str)],
                "plain_ok": [b for b in (plain_ok or []) if isinstance(b, str)][:50]}

    def _save_state(self, user, state):
        path = self._path(user, ".state.json")
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            json.dump(state, f)
        os.chmod(path + ".tmp", 0o600)
        os.replace(path + ".tmp", path)

    # ---- who exists
    def canon(self, name):
        """The real spelling of a local user name, or None. Root is not a chat user."""
        for existing in self.term.users:
            if existing.lower() == str(name).lower():
                return existing
        return None

    def local_users(self):
        return sorted(self.term.users, key=str.lower)

    def label(self, user, host):
        return user if not host or self.term.is_own_host(host) else "%s@%s" % (user, host)

    # ---- reading
    def messages(self, user):
        """Messages of a user in order, with delivery states folded in."""
        recs = self._records(self._path(user))
        msgs, by_id = [], {}
        for r in recs:
            if r.get("k") == "m" and isinstance(r.get("id"), str) and isinstance(r.get("t"), int):
                r = dict(r)
                r.setdefault("st", "sent")
                msgs.append(r)
                by_id[r["id"]] = r
            elif r.get("k") == "s" and r.get("ref") in by_id:
                by_id[r["ref"]]["st"] = str(r.get("st", ""))[:12]
                by_id[r["ref"]]["why"] = str(r.get("why", ""))[:80]
        return msgs

    def conversations(self, user):
        """[{peer, last, t, unread, count, dir}] newest first."""
        seen = self._state(user)["seen"]
        convs = {}
        for m in self.messages(user):
            c = convs.setdefault(m["peer"], {"peer": m["peer"], "last": "", "t": 0, "unread": 0, "count": 0, "dir": "in"})
            c["count"] += 1
            c["last"], c["t"], c["dir"] = m["text"] or ("[file: %s]" % m["file"].get("name", "file") if isinstance(m.get("file"), dict) else ""), m["t"], m["dir"]
            if m["dir"] == "in" and m["t"] > seen.get(m["peer"], 0):
                c["unread"] += 1
        return sorted(convs.values(), key=lambda c: c["t"], reverse=True)

    def thread(self, user, peer, limit=200):
        return [m for m in self.messages(user) if m["peer"] == peer][-limit:]

    def unread_total(self, user):
        return sum(c["unread"] for c in self.conversations(user))

    def mark_read(self, user, peer):
        with self._lock():
            state = self._state(user)
            last = max([m["t"] for m in self.messages(user) if m["peer"] == peer and m["dir"] == "in"] or [0])
            if last > state["seen"].get(peer, 0):
                state["seen"][peer] = last
                self._save_state(user, state)

    def blocked(self, user):
        return sorted(self._state(user)["blocked"])

    def set_block(self, user, address, on):
        parsed = parse_address(address)
        if parsed is None:
            return False, "not an address (user or user@host)"
        label = self.label(parsed[0], parsed[1]).lower()
        with self._lock():
            state = self._state(user)
            names = {b.lower(): b for b in state["blocked"]}
            if on:
                names[label] = label
            else:
                names.pop(label, None)
            state["blocked"] = sorted(names.values())[:200]
            self._save_state(user, state)
        return True, label

    def clear(self, user, peer):
        with self._lock():
            path = self._path(user)
            keep = [r for r in self._records(path) if r.get("peer") != peer]
            keep_ids = {r.get("id") for r in keep if r.get("k") == "m"}
            keep = [r for r in keep if r.get("k") != "s" or r.get("ref") in keep_ids]
            with open(path + ".tmp", "w", encoding="utf-8") as f:
                f.write("".join(json.dumps(r, ensure_ascii=True, separators=(",", ":")) + "\n" for r in keep))
            os.chmod(path + ".tmp", 0o600)
            os.replace(path + ".tmp", path)

    # ---- files carried by messages (kept outside every home; saved into the person's folder only when they ask)
    def file_cap(self):
        return int(self.term.config["chat_file_kb"]) * 1024

    def _file_path(self, mid):
        if not ID_RE.match(str(mid)):
            raise ValueError("invalid id")
        return os.path.join(self.dir, FILES_DIR, mid)

    def _store_file(self, mid, data):
        folder = os.path.join(self.dir, FILES_DIR)
        os.makedirs(folder, mode=0o700, exist_ok=True)
        path = self._file_path(mid)
        with open(path + ".tmp", "wb") as f:
            f.write(data)
        os.chmod(path + ".tmp", 0o600)
        os.replace(path + ".tmp", path)
        self._prune_files()

    def _prune_files(self):
        folder = os.path.join(self.dir, FILES_DIR)
        limit = int(self.term.config["chat_files_mb"]) * 1048576
        try:
            items = sorted(((e.stat().st_mtime, e.stat().st_size, e.path) for e in os.scandir(folder) if e.is_file(follow_symlinks=False)))
        except OSError:
            return
        total = sum(i[1] for i in items)
        for _, size, path in items:
            if total <= limit:
                break
            try:
                os.remove(path)
                total -= size
            except OSError:
                pass

    def attach_check(self, name, data):
        """(clean name, error). The size limit is chat_file_kb."""
        cap = self.file_cap()
        if not cap:
            return None, "files in messages are switched off (chat_file_kb in hosting.cf)"
        if not isinstance(data, (bytes, bytearray)) or not data:
            return None, "that file is empty"
        if len(data) > cap:
            return None, "that file is too big (at most %d kB)" % (cap // 1024)
        return clean_filename(name), None

    def file_meta(self, user, mid):
        """The attachment record of a RECEIVED message `mid` in `user`'s messages, or None."""
        for m in self.messages(user):
            if m["id"] == mid and m["dir"] == "in" and isinstance(m.get("file"), dict):
                return m
        return None

    def save_file(self, user, mid, home):
        """Copy a received file into <home>/received/ (never over an existing file). Returns (ok, text)."""
        m = self.file_meta(user, mid) if ID_RE.match(str(mid)) else None
        if m is None:
            return False, "no such file"
        try:
            with open(self._file_path(mid), "rb") as f:
                data = f.read(self.file_cap() + 1)
        except OSError:
            return False, "that file is no longer stored"
        if hashlib.sha256(data).hexdigest() != m["file"].get("sha"):
            return False, "the stored file does not match its checksum"
        problem = self.term.storage_problem(os.path.join(home, RECEIVED_DIR, "x"), len(data))
        if problem:
            return False, problem
        folder = os.path.join(home, RECEIVED_DIR)
        os.makedirs(folder, exist_ok=True)
        base, ext = os.path.splitext(clean_filename(m["file"].get("name", "file")))
        target, n = os.path.join(folder, base + ext), 1
        while os.path.lexists(target):
            target = os.path.join(folder, "%s (%d)%s" % (base, n, ext))
            n += 1
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return True, os.path.join(RECEIVED_DIR, os.path.basename(target))

    # ---- sending
    def rate_ok(self, user):
        limit = int(self.term.config["chat_rate_per_minute"])
        cutoff = (time.time() - 60) * 1e9
        recent = [m for m in self.messages(user)[-limit * 2 - 5:] if m["dir"] == "out" and m["t"] > cutoff]
        return len(recent) < limit

    def send(self, sender, address, text, attach=None):
        """Send as `sender` (a real user: the caller has already checked who they are). `attach` = (file name, bytes) or None.
        Returns (ok, message)."""
        cfg = self.term.config
        if self.canon(sender) != sender:
            return False, "only accounts can send messages"
        parsed = parse_address(address)
        if parsed is None:
            return False, "that is not an address (user, or user@host)"
        user, host = parsed
        text = clean_message(text, int(cfg["chat_max_chars"]))
        fmeta = None
        if attach is not None:
            fname, err = self.attach_check(attach[0], attach[1])
            if err:
                return False, err
            fmeta = {"name": fname, "size": len(attach[1]), "sha": hashlib.sha256(bytes(attach[1])).hexdigest()}
            text = text or ""
        elif text is None:
            return False, "there is nothing to send"
        if not self.rate_ok(sender):
            return False, "slow down: at most %d messages a minute" % cfg["chat_rate_per_minute"]
        mid, now = new_id(), time.time_ns()
        if host is None or self.term.is_own_host(host):
            target = self.canon(user)
            if target is None:
                return False, "no user '%s' on this host" % user
            if target == sender:
                return False, "you cannot message yourself"
            with self._lock():
                extra = {"file": fmeta} if fmeta else {}
                if fmeta:
                    self._store_file(mid, bytes(attach[1]))
                if sender.lower() not in {b.lower() for b in self._state(target)["blocked"]}:
                    self._append(self._path(target), dict({"k": "m", "id": mid, "t": now, "peer": sender, "dir": "in", "text": text}, **extra))
                self._append(self._path(sender), dict({"k": "m", "id": mid, "t": now, "peer": target, "dir": "out", "text": text, "st": "sent"}, **extra))
            return True, "sent to %s" % target
        if not cfg["chat_federation"]:
            return False, "messages to other hosts are switched off (chat_federation = true in hosting.cf)"
        mode = "paired"
        if host not in load_peers(self.term):
            if not cfg["chat_open"]:
                return False, "this host is not paired with '%s' (an administrator: host peer add)" % host
            if is_plain_host(host):
                split = plain_split(host)
                if not cfg["chat_plain"] or split is None:
                    return False, ("'%s' has no domain name / HTTPS%s" % (host, "" if cfg["chat_plain"] else
                                   " (messages to such hosts are switched off: chat_plain in hosting.cf)"))
                host = "%s:%d" % split
                if plain_address(split[0], bool(cfg["chat_plain_lan"]), port=split[1]) is None:
                    return False, "'%s' cannot be reached from here (loopback / private / not found)" % host
                if host not in {p.lower() for p in self._state(sender)["plain_ok"]}:
                    return False, "unsafe host: you have not approved '%s' yet (send again from the chat command or the Messages app and read the warning)" % host
                mode = "plain"
            else:
                if not DOMAIN_RE.match(self.term.chat_hostname()):
                    return False, ("open messaging needs this host's chat_hostname to be its public domain name "
                                   "(an administrator sets it: config set chat_hostname <domain>). Without a domain: user@ip:port")
                mode = "open"
        label = "%s@%s" % (user, host)
        with self._lock():
            if sum(1 for i in self.outbox() if i.get("from") == sender) >= int(cfg["chat_outbox_max"]):
                return False, "too many messages are still waiting for other hosts (%d); wait until they are delivered" % cfg["chat_outbox_max"]
            extra = {"file": fmeta} if fmeta else {}
            if fmeta:
                self._store_file(mid, bytes(attach[1]))
            self._append(self._path(sender), dict({"k": "m", "id": mid, "t": now, "peer": label, "dir": "out", "text": text, "st": "queued"}, **extra))
            self._append(os.path.join(self.dir, OUTBOX_FILE), dict({"id": mid, "from": sender, "to": user, "host": host, "text": text,
                                                                     "t": int(time.time()), "tries": 0, "next": 0, "mode": mode}, **extra))
        return True, "queued for %s (delivered when both hosts are running)" % label

    # ---- hosts without TLS / domain: the sending user must approve each one after reading the warning
    _warned = {}

    def plain_check(self, user, address):
        """The 'host:port' of an address that still needs the user's approval, or None (no approval needed)."""
        parsed = parse_address(address)
        cfg = self.term.config
        if parsed is None or parsed[1] is None or self.term.is_own_host(parsed[1]) or parsed[1] in load_peers(self.term):
            return None
        if not is_plain_host(parsed[1]) or not cfg["chat_plain"] or not cfg["chat_federation"] or not cfg["chat_open"]:
            return None
        split = plain_split(parsed[1])
        if split is None:
            return None
        host = "%s:%d" % split
        return None if host in {p.lower() for p in self._state(user)["plain_ok"]} else host

    def plain_warning(self, user, host):
        """Start the waiting time for `host` and return the warning text. Approve works only after chat_plain_wait seconds."""
        wait = int(self.term.config["chat_plain_wait"])
        if len(ChatStore._warned) > 200:                   # bounded: keep the newest 100
            for key in sorted(ChatStore._warned, key=ChatStore._warned.get)[:100]:
                ChatStore._warned.pop(key, None)
        ChatStore._warned[(self.dir, user, host.lower())] = time.monotonic()
        return ("WARNING: %s has no domain name or no HTTPS. Anything you send there crosses the network readable, anybody "
                "between you can change or read it, and the other host cannot prove who it is. Only continue for a host "
                "you know and trust (for example one on your own network). You can approve after %d seconds." % (host, wait))

    def plain_approve(self, user, host):
        """(ok, message). Refused unless the warning was shown at least chat_plain_wait seconds ago (and not > 10 minutes)."""
        host = host.lower()
        shown = ChatStore._warned.get((self.dir, user, host))
        wait = int(self.term.config["chat_plain_wait"])
        if shown is None:
            return False, "read the warning first"
        age = time.monotonic() - shown
        if age < wait:
            return False, "wait %d more second(s): read the warning" % (int(wait - age) + 1)
        if age > 600:
            return False, "the warning is old; read it again"
        if plain_split(host) is None:
            return False, "not a host"
        with self._lock():
            state = self._state(user)
            if host not in {p.lower() for p in state["plain_ok"]}:
                state["plain_ok"] = (state["plain_ok"] + [host])[-50:]
                self._save_state(user, state)
        ChatStore._warned.pop((self.dir, user, host), None)
        return True, "approved %s" % host

    def plain_revoke(self, user, host):
        with self._lock():
            state = self._state(user)
            state["plain_ok"] = [p for p in state["plain_ok"] if p.lower() != host.lower()]
            self._save_state(user, state)

    # ---- receiving from a paired host
    def receive_remote(self, host, from_user, to_user, text, mid, insecure=False, attach=None):
        """(ok, permanent_error_or_None). Called after the request was authenticated. `attach` = (name, bytes) already
        decoded and size-checked by parse_file()."""
        text = clean_message(text, int(self.term.config["chat_max_chars"]))
        if attach is not None:
            text = text or ""
        if text is None or not USER_RE.match(str(from_user)) or not ID_RE.match(str(mid)):
            return False, "bad message"
        fmeta = None
        if attach is not None:
            fname, err = self.attach_check(attach[0], attach[1])
            if err:
                return False, "bad message"
            fmeta = {"name": fname, "size": len(attach[1]), "sha": hashlib.sha256(bytes(attach[1])).hexdigest()}
        target = self.canon(to_user)
        if target is None:
            return False, "no such user"
        label = "%s@%s" % (from_user, host)
        with self._lock():
            if label.lower() in {b.lower() for b in self._state(target)["blocked"]}:
                return True, None                          # blocked: look delivered, drop it
            path = self._path(target)
            if any(r.get("id") == mid for r in self._records(path)[-500:]):
                return True, None                          # a retry of something already stored
            rec = {"k": "m", "id": mid, "t": time.time_ns(), "peer": label, "dir": "in", "text": text}
            if insecure:
                rec["ins"] = 1
            if fmeta:
                rec["file"] = fmeta
                self._store_file(mid, bytes(attach[1]))
            self._append(path, rec)
        return True, None

    # ---- the outbox
    def outbox(self):
        return self._records(os.path.join(self.dir, OUTBOX_FILE))

    def _rewrite_outbox(self, keep):
        path = os.path.join(self.dir, OUTBOX_FILE)
        with open(path + ".tmp", "w", encoding="utf-8") as f:
            f.write("".join(json.dumps(r, ensure_ascii=True, separators=(",", ":")) + "\n" for r in keep))
        os.chmod(path + ".tmp", 0o600)
        os.replace(path + ".tmp", path)

    def _finish(self, item, status, why=""):
        self._append(self._path(item["from"]), {"k": "s", "ref": item["id"], "st": status, "why": why})


DELIVERY_LOG = "delivery.log"                    # inside home/.chat: one JSON line per delivery try (host, mode, status, reason; never text or names)
DELIVERY_KEEP = 300


def log_delivery(term, host, mode, status, why=""):
    try:
        path = os.path.join(term.home_root, ".chat", DELIVERY_LOG)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        line = json.dumps({"t": int(time.time()), "host": str(host)[:60], "mode": str(mode)[:8], "status": str(status)[:8], "why": str(why)[:80]}) + "\n"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(line)
        if os.path.getsize(path) > 120 * 1024:                     # keep the newest DELIVERY_KEEP lines
            with open(path, "r", encoding="utf-8") as f:
                lines = f.readlines()[-DELIVERY_KEEP:]
            tmp = path + ".tmp%d" % os.getpid()
            with open(tmp, "w", encoding="utf-8") as f:
                f.writelines(lines)
            os.replace(tmp, path)
    except OSError:
        pass


def delivery_events(term, limit=200):
    try:
        with open(os.path.join(term.home_root, ".chat", DELIVERY_LOG), "r", encoding="utf-8") as f:
            lines = f.readlines()[-limit:]
    except OSError:
        return []
    out = []
    for line in lines:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict):
            out.append(e)
    return out


class Federation:
    """The host side of the messenger between hosts: delivers the outbox and answers other hosts' requests."""

    def __init__(self, term, post=default_post):
        self.term = term
        self.store = ChatStore(term)
        self.post = post
        self.lock = threading.RLock()
        self.nonces = {}                  # (host, nonce) -> expiry
        self.rate = {}                    # host -> [times]
        self.bad = {}                     # ip -> [times]
        self._stop = threading.Event()
        self._thread = None
        self.open_post = lambda host, path, body: https_request(host, "POST", path, body)       # tests replace these two
        self.open_fetch = lambda host, path: https_request(host, "GET", path)
        cfgv = lambda: bool(self.term.config["chat_plain_lan"])
        self.plain_post = lambda host, port, path, body: plain_request(host, port, "POST", path, body, lan=cfgv())      # tests replace these two
        self.plain_fetch = lambda host, port, path: plain_request(host, port, "GET", path, lan=cfgv())
        self.open_rate = {}               # claimed host -> [times]
        self.open_rate_all = []           # times, all unpaired hosts

    # ---- outgoing
    def deliver_due(self):
        """Try every message that is due. Returns how many were handled (delivered or given up)."""
        peers, now, handled = load_peers(self.term), time.time(), 0
        store = self.store
        due = [i for i in store.outbox() if i.get("next", 0) <= now]
        if not due or not self.term.config["chat_federation"]:
            return 0
        results = {}
        for item in due[:50]:
            self._drop_missing_file(item)
            if item.get("mode") == "open":
                results[item["id"]] = self._send_open(item)
                continue
            if item.get("mode") == "plain":
                results[item["id"]] = self._send_plain(item)
                continue
            peer = peers.get(item.get("host"))
            if peer is None:
                results[item["id"]] = ("failed", "this host is no longer paired with %s" % item.get("host"))
                continue
            results[item["id"]] = self._send_one(item, peer)
        retry_after = int(self.term.config["chat_retry_hours"]) * 3600
        with store._lock():
            keep = []
            for item in store.outbox():
                res = results.get(item.get("id"))
                if res is None:
                    keep.append(item)
                    continue
                status, why = res
                log_delivery(self.term, item.get("host", "?"), item.get("mode", "?"), status, why)
                if status == "sent":
                    store._finish(item, "sent")
                    handled += 1
                elif status == "failed":
                    store._finish(item, "failed", why)
                    handled += 1
                elif time.time() - item.get("t", 0) > retry_after:
                    store._finish(item, "failed", "gave up: %s" % why)
                    handled += 1
                else:
                    item["tries"] = item.get("tries", 0) + 1
                    item["next"] = time.time() + min(30 * 2 ** item["tries"], 3600)
                    keep.append(item)
            store._rewrite_outbox(keep)
        return handled

    def _send_one(self, item, peer):
        """('sent'|'failed'|'retry', why). 'failed' is final."""
        body = json.dumps(dict({"id": item["id"], "from": item["from"], "to": item["to"], "text": item["text"]}, **self._file_field(item)),
                          ensure_ascii=True, separators=(",", ":")).encode("ascii")
        stamp, nonce = int(time.time()), secrets.token_hex(12)
        me = self.term.host_name()
        headers = {"X-TOS-Host": me, "X-TOS-Time": str(stamp), "X-TOS-Nonce": nonce,
                   "X-TOS-Sig": sign(peer["secret"], "POST", FEDERATION_PATH, me, stamp, nonce, body)}
        try:
            status, rheaders, rbody = self.post(peer, FEDERATION_PATH, headers, body)
        except OSError as e:
            return "retry", "the host is not reachable (%s)" % (str(e)[:60] or "no answer")
        good = hmac.compare_digest(rheaders.get("x-tos-sig", ""), sign_reply(peer["secret"], nonce, rbody))
        if status in (403, 404):
            return "retry", "the other host does not accept this host yet (pairing or chat_federation)"
        if status != 200 or not good:
            return "retry", "no valid answer from the other host (HTTP %d)" % status
        try:
            answer = json.loads(rbody.decode("utf-8"))
        except ValueError:
            return "retry", "unreadable answer"
        if isinstance(answer, dict) and answer.get("ok") is True:
            return "sent", ""
        why = str(answer.get("err", "refused"))[:60] if isinstance(answer, dict) else "refused"
        return ("failed", why) if isinstance(answer, dict) and answer.get("permanent") else ("retry", why)

    def _send_open(self, item):
        """Deliver to ANY host: it will call this host back (VERIFY_PATH) to check that we really sent the message."""
        body = json.dumps(dict({"id": item["id"], "from": item["from"], "to": item["to"], "text": item["text"], "host": self.term.chat_hostname()}, **self._file_field(item)),
                          ensure_ascii=True, separators=(",", ":")).encode("ascii")
        try:
            status, rbody = self.open_post(item["host"], OPEN_PATH, body)
        except OSError as e:
            return "retry", "the host is not reachable (%s)" % (str(e)[:70] or "no answer")
        if status in (403, 404, 429):
            return "retry", {403: "the other host could not verify this host (is chat_hostname its public domain with valid HTTPS?)",
                             404: "the other host does not take open messages (yet)", 429: "the other host is busy"}[status]
        if status != 200:
            return "retry", "no valid answer from the other host (HTTP %d)" % status
        try:
            answer = json.loads(rbody.decode("utf-8"))
        except ValueError:
            return "retry", "unreadable answer"
        if isinstance(answer, dict) and answer.get("ok") is True:
            return "sent", ""
        why = str(answer.get("err", "refused"))[:60] if isinstance(answer, dict) else "refused"
        return ("failed", why) if isinstance(answer, dict) and answer.get("permanent") else ("retry", why)

    def _send_plain(self, item):
        """Deliver to a host without TLS / domain (the user approved it): it calls this host back at the address it sees."""
        split = plain_split(item.get("host", ""))
        if split is None or not self.term.config["chat_plain"]:
            return "failed", "messages to hosts without HTTPS are switched off"
        body = json.dumps(dict({"id": item["id"], "from": item["from"], "to": item["to"], "text": item["text"], "plain": True,
                           "port": int(self.term.config["chat_port"]) or int(self.term.config["host_web_port"])}, **self._file_field(item)), ensure_ascii=True, separators=(",", ":")).encode("ascii")
        try:
            status, rbody = self.plain_post(split[0], split[1], OPEN_PATH, body)
        except OSError as e:
            return "retry", "the host is not reachable (%s)" % (str(e)[:70] or "no answer")
        if status in (403, 404, 429):
            return "retry", {403: "the other host could not call this host back (chat_port must be reachable from it)",
                             404: "the other host does not take messages from hosts without HTTPS (chat_plain)",
                             429: "the other host is busy"}[status]
        if status != 200:
            return "retry", "no valid answer from the other host (HTTP %d)" % status
        try:
            answer = json.loads(rbody.decode("utf-8"))
        except ValueError:
            return "retry", "unreadable answer"
        if isinstance(answer, dict) and answer.get("ok") is True:
            return "sent", ""
        why = str(answer.get("err", "refused"))[:60] if isinstance(answer, dict) else "refused"
        return ("failed", why) if isinstance(answer, dict) and answer.get("permanent") else ("retry", why)

    def start(self):
        if self._thread is not None:
            return
        self._stop.clear()

        def loop():
            while not self._stop.wait(3.0):
                try:
                    self.deliver_due()
                except Exception:                            # the worker must outlive any odd file
                    pass
        self._thread = threading.Thread(target=loop, name="chat-delivery", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._thread = None

    # ---- incoming: (status, body bytes, extra headers)
    def _reply(self, status, obj, secret=None, nonce=""):
        body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        headers = {"X-TOS-Sig": sign_reply(secret, nonce, body)} if secret else {}
        return status, body, headers

    def _note_bad(self, ip):
        now = time.time()
        with self.lock:
            times = [t for t in self.bad.get(ip, []) if now - t < 60] + [now]
            self.bad[ip] = times
            if len(self.bad) > 500:
                self.bad = {k: v for k, v in self.bad.items() if v and now - v[-1] < 60}

    # ---- open messaging: an unpaired host says "this is from user@its-domain"; we check by calling that domain back
    def _open_ok(self):
        return bool(self.term.config["chat_federation"]) and bool(self.term.config["chat_open"])

    def _plain_ok(self):
        return self._open_ok() and bool(self.term.config["chat_plain"])

    def _rate_ok(self, host):
        now, cfg = time.time(), self.term.config
        with self.lock:
            mine = [t for t in self.open_rate.get(host, []) if now - t < 60]
            self.open_rate_all = [t for t in self.open_rate_all if now - t < 60]
            if len(mine) >= int(cfg["chat_open_rate"]) or len(self.open_rate_all) >= int(cfg["chat_open_rate_global"]):
                return False
            mine.append(now)
            self.open_rate[host] = mine
            self.open_rate_all.append(now)
            if len(self.open_rate) > 2000:
                self.open_rate = {k: v for k, v in self.open_rate.items() if v and now - v[-1] < 60}
        return True

    def max_body(self):
        return MAX_BODY + int(self.term.config["chat_file_kb"]) * 1400          # base64 of the biggest file, plus the JSON around it

    def parse_file(self, msg):
        """('ok', (name, bytes) or None) | ('bad', None): the optional "file" of a federation message."""
        f = msg.get("file")
        if f is None:
            return "ok", None
        cap = int(self.term.config["chat_file_kb"]) * 1024
        if not cap or not isinstance(f, dict) or not isinstance(f.get("name"), str) or not isinstance(f.get("b64"), str) or len(f["b64"]) > cap * 4 // 3 + 8:
            return "bad", None
        try:
            data = base64.b64decode(f["b64"], validate=True)
        except ValueError:
            return "bad", None
        if not data or len(data) > cap:
            return "bad", None
        return "ok", (f["name"][:200], data)

    def _drop_missing_file(self, item):
        """A message whose file bytes are gone (deleted, changed) is sent as plain text: the outbox entry loses its file
        BEFORE it is sent, so the sender's later 'did you send this?' answer matches what was sent."""
        meta = item.get("file")
        if not isinstance(meta, dict):
            item.pop("file", None)
            return
        if self._file_field(item):
            return
        item.pop("file", None)
        with self.store._lock():
            self.store._rewrite_outbox([dict((k, v) for k, v in i.items() if k != "file") if i.get("id") == item["id"] else i
                                        for i in self.store.outbox()])

    def _file_field(self, item):
        """{"file": {...}} for an outbox item that carries a file ({} when it does not or the bytes are gone)."""
        meta = item.get("file")
        if not isinstance(meta, dict):
            return {}
        try:
            with open(self.store._file_path(item["id"]), "rb") as fh:
                data = fh.read(self.store.file_cap() + 1)
        except (OSError, ValueError):
            return {}
        if hashlib.sha256(data).hexdigest() != meta.get("sha"):
            return {}
        return {"file": {"name": meta.get("name", "file"), "b64": base64.b64encode(data).decode("ascii")}}

    def handle_open(self, body, ip):
        if not (self._open_ok() or self._plain_ok()):
            return self._reply(404, {"ok": False})
        now = time.time()
        with self.lock:
            if len([t for t in self.bad.get(ip, []) if now - t < 60]) >= 20:
                return self._reply(429, {"ok": False, "err": "too many bad requests"})
        if len(body) > self.max_body():
            self._note_bad(ip)
            return self._reply(400, {"ok": False})
        try:
            msg = json.loads(body.decode("utf-8"))
        except ValueError:
            msg = None
        if isinstance(msg, dict) and msg.get("plain") is True:
            return self._handle_plain(msg, ip)
        if not self._open_ok():
            return self._reply(404, {"ok": False})
        if not isinstance(msg, dict) or not all(isinstance(msg.get(k), str) for k in ("id", "from", "to", "text", "host")):
            self._note_bad(ip)
            return self._reply(200, {"ok": False, "err": "bad message", "permanent": True})
        host = msg["host"].lower()
        if not DOMAIN_RE.match(host) or self.term.is_own_host(host) or host in load_peers(self.term) or not ID_RE.match(msg["id"]) or not USER_RE.match(msg["from"]):
            self._note_bad(ip)
            return self._reply(200, {"ok": False, "err": "bad message", "permanent": True})
        if not self._rate_ok(host):
            return self._reply(429, {"ok": False, "err": "too many messages"})
        target = self.store.canon(msg["to"])
        if target is None:
            return self._reply(200, {"ok": False, "err": "no such user", "permanent": True})
        # the claim is only believed if the claimed host confirms it over HTTPS (certificate checked for its name)
        state, attach = self.parse_file(msg)
        if state != "ok":
            self._note_bad(ip)
            return self._reply(200, {"ok": False, "err": "bad message", "permanent": True})
        digest = message_hash(msg["id"], msg["from"], msg["to"], msg["text"], hashlib.sha256(attach[1]).hexdigest() if attach else "")
        try:
            status, rbody = self.open_fetch(host, "%s?id=%s&h=%s" % (VERIFY_PATH, msg["id"], digest))
            confirmed = status == 200 and json.loads(rbody.decode("utf-8")).get("ok") is True
        except (OSError, ValueError, AttributeError):
            confirmed = False
        if not confirmed:
            self._note_bad(ip)
            return self._reply(403, {"ok": False, "err": "could not verify the sender"})
        ok, err = self.store.receive_remote(host, msg["from"], msg["to"], msg["text"], msg["id"], attach=attach)
        return self._reply(200, {"ok": True} if ok else {"ok": False, "err": err, "permanent": True})

    def _handle_plain(self, msg, ip):
        """A host without TLS / domain: we believe 'from@<its address>:<port>' only if that address answers a call back."""
        if not self._plain_ok():
            return self._reply(404, {"ok": False})
        port = msg.get("port")
        if (not all(isinstance(msg.get(k), str) for k in ("id", "from", "to", "text")) or not isinstance(port, int)
                or isinstance(port, bool) or not 1 <= port <= 65535 or not ID_RE.match(msg["id"]) or not USER_RE.match(msg["from"])):
            self._note_bad(ip)
            return self._reply(200, {"ok": False, "err": "bad message", "permanent": True})
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            addr = None
        if (addr is None or addr.version != 4 or plain_address(str(addr), bool(self.term.config["chat_plain_lan"]), port=port) is None):
            self._note_bad(ip)
            return self._reply(403, {"ok": False, "err": "could not verify the sender"})
        label_host = "%s:%d" % (addr, port)
        if label_host in load_peers(self.term) or not self._rate_ok(label_host) or not self._rate_ok("plain:" + str(addr)):
            return self._reply(429, {"ok": False, "err": "too many messages"})
        if self.store.canon(msg["to"]) is None:
            return self._reply(200, {"ok": False, "err": "no such user", "permanent": True})
        state, attach = self.parse_file(msg)
        if state != "ok":
            self._note_bad(ip)
            return self._reply(200, {"ok": False, "err": "bad message", "permanent": True})
        digest = message_hash(msg["id"], msg["from"], msg["to"], msg["text"], hashlib.sha256(attach[1]).hexdigest() if attach else "")
        try:
            status, rbody = self.plain_fetch(str(addr), port, "%s?id=%s&h=%s" % (VERIFY_PATH, msg["id"], digest))
            confirmed = status == 200 and json.loads(rbody.decode("utf-8")).get("ok") is True
        except (OSError, ValueError, AttributeError):
            confirmed = False
        if not confirmed:
            self._note_bad(ip)
            return self._reply(403, {"ok": False, "err": "could not verify the sender"})
        ok, err = self.store.receive_remote(label_host, msg["from"], msg["to"], msg["text"], msg["id"], insecure=True, attach=attach)
        return self._reply(200, {"ok": True} if ok else {"ok": False, "err": err, "permanent": True})

    def handle_verify(self, query, ip):
        """Another host asks: did you send message <id> with this hash? (Only while it is still waiting in the outbox.)"""
        if not self._open_ok():
            return self._reply(404, {"ok": False})
        now = time.time()
        with self.lock:
            times = [t for t in self.bad.get(("v", ip), []) if now - t < 60]
            if len(times) >= 120:
                return self._reply(429, {"ok": False})
            self.bad[("v", ip)] = times + [now]
        params = dict(p.split("=", 1) for p in query.split("&") if "=" in p)
        mid, digest = params.get("id", ""), params.get("h", "")
        if not ID_RE.match(mid) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            return self._reply(400, {"ok": False})
        for item in self.store.outbox():
            if item.get("id") == mid and item.get("mode") in ("open", "plain"):
                if hmac.compare_digest(message_hash(mid, item["from"], item["to"], item["text"], (item.get("file") or {}).get("sha", "") if isinstance(item.get("file"), dict) else ""), digest):
                    return self._reply(200, {"ok": True})
        return self._reply(404, {"ok": False})

    def handle(self, method, path, headers, body, ip):
        cfg = self.term.config
        if not cfg["chat_federation"] or path != FEDERATION_PATH:
            return self._reply(404, {"ok": False})
        now = time.time()
        with self.lock:
            if len([t for t in self.bad.get(ip, []) if now - t < 60]) >= 20:
                return self._reply(429, {"ok": False, "err": "too many bad requests"})
        if method != "POST" or len(body) > self.max_body():
            self._note_bad(ip)
            return self._reply(400, {"ok": False})
        host, nonce, sig = headers.get("x-tos-host", ""), headers.get("x-tos-nonce", ""), headers.get("x-tos-sig", "")
        try:
            stamp = int(headers.get("x-tos-time", ""))
        except ValueError:
            stamp = 0
        peer = load_peers(self.term).get(host) if HOST_RE.match(host) else None
        if (peer is None or abs(now - stamp) > CLOCK_SKEW or not re.fullmatch(r"[0-9a-f]{16,64}", nonce)
                or not hmac.compare_digest(sig, sign(peer["secret"], method, path, host, stamp, nonce, body))):
            self._note_bad(ip)
            return self._reply(403, {"ok": False})
        with self.lock:
            self.nonces = {k: v for k, v in self.nonces.items() if v > now}
            if (host, nonce) in self.nonces:
                self._note_bad(ip)
                return self._reply(403, {"ok": False})
            self.nonces[(host, nonce)] = now + 2 * CLOCK_SKEW
            times = [t for t in self.rate.get(host, []) if now - t < 60] + [now]
            self.rate[host] = times
            if len(times) > int(cfg["chat_peer_rate"]):
                return self._reply(429, {"ok": False, "err": "too many messages"}, peer["secret"], nonce)
        try:
            msg = json.loads(body.decode("utf-8"))
        except ValueError:
            msg = None
        if not isinstance(msg, dict) or not all(isinstance(msg.get(k), str) for k in ("id", "from", "to", "text")):
            return self._reply(200, {"ok": False, "err": "bad message", "permanent": True}, peer["secret"], nonce)
        state, attach = self.parse_file(msg)
        if state != "ok":
            return self._reply(200, {"ok": False, "err": "bad message", "permanent": True}, peer["secret"], nonce)
        ok, err = self.store.receive_remote(host, msg["from"], msg["to"], msg["text"], msg["id"], attach=attach)
        if ok:
            return self._reply(200, {"ok": True}, peer["secret"], nonce)
        return self._reply(200, {"ok": False, "err": err, "permanent": True}, peer["secret"], nonce)


# ------------------------------------------------------------------------------------------- the `chat` command
def _when(ns):
    return time.strftime("%H:%M" if time.time() - ns / 1e9 < 86400 else "%d %b %H:%M", time.localtime(ns / 1e9))


def _show_thread(term, store, peer):
    msgs = store.thread(term.current_user, peer, 20)
    if not msgs:
        print("No messages with %s yet. Send one:  chat %s <text>" % (peer, peer))
        return
    for m in msgs:
        who = "you" if m["dir"] == "out" else peer
        note = {"queued": "  (waiting to be delivered)", "failed": "  (NOT delivered: %s)" % m.get("why", "")}.get(m.get("st"), "")
        first, *rest = m["text"].split("\n")
        print("[%s] %s: %s%s%s" % (_when(m["t"]), who, first, note, "  (unsafe host)" if m.get("ins") else ""))
        for line in rest:
            print("      " + line)
        if isinstance(m.get("file"), dict):
            f = m["file"]
            print("      [file %s, %d kB%s]" % (core._clean_text(f.get("name", "file"), 80), (int(f.get("size", 0)) + 1023) // 1024,
                                                "  save it with: chat save %s" % m["id"][:8] if m["dir"] == "in" else ""))
    store.mark_read(term.current_user, peer)


def command(term, args):
    if term.current_user is None or term._is_root() or term.current_user not in term.users:
        print("chat: log in with an account first (root has no messages)")
        return
    store = ChatStore(term)
    me = term.current_user
    sub = args[0].lower() if args else ""
    if not args:
        convs = store.conversations(me)
        if not convs:
            print("No conversations yet.   chat <user> <text>   (users here: %s)" % (", ".join(u for u in store.local_users() if u != me) or "nobody else"))
            return
        for c in convs:
            first = c["last"].split("\n")[0]
            print("%-24s %-10s %s%s" % (c["peer"], "(%d new)" % c["unread"] if c["unread"] else "", "you: " if c["dir"] == "out" else "", first[:48]))
        return
    if sub in ("block", "unblock") and len(args) == 2:
        ok, msg = store.set_block(me, args[1], sub == "block")
        print(("%s %s." % ("Blocked" if sub == "block" else "Unblocked", msg)) if ok else "chat: " + msg)
        return
    if sub == "blocked" and len(args) == 1:
        print("\n".join(store.blocked(me)) or "Nobody is blocked.")
        return
    if sub == "clear" and len(args) == 2:
        parsed = parse_address(args[1])
        if parsed is None:
            print("chat: not an address")
            return
        store.clear(me, store.label(parsed[0], parsed[1]))
        print("Conversation removed (only for you).")
        return
    if sub == "hosts" and len(args) == 1:
        print("This host is named '%s'. Messages to other hosts: %s." % (term.host_name(), "on" if term.config["chat_federation"] else "off (chat_federation in hosting.cf)"))
        peers = load_peers(term)
        print("Paired hosts: " + (", ".join("%s (%s)" % (n, p["address"]) for n, p in sorted(peers.items())) or "none") + ".   Address them as user@host.")
        return
    if sub == "status" and len(args) == 1:
        mine = [i for i in store.outbox() if i.get("from") == me]
        print("%d message(s) waiting for delivery." % len(mine))
        for i in mine[:20]:
            print("  to %s@%s  tries %d" % (i["to"], i["host"], i.get("tries", 0)))
        return
    if sub == "save" and len(args) == 2:
        if term._automated_depth() > 0:
            print("chat: scripts and plugins cannot save files for you")
            return
        found = [m for m in store.messages(me) if m["id"].startswith(args[1].lower()) and isinstance(m.get("file"), dict) and m["dir"] == "in"]
        if len(args[1]) < 6 or len(found) != 1:
            print("chat: no such file (use the id shown under the message, at least 6 characters)")
            return
        ok, text = store.save_file(me, found[0]["id"], term._user_home(me))
        print(("Saved as ~/" + text + "  (it is only a file: nothing was opened or run)") if ok else "chat: " + text)
        return
    if sub == "attach" and len(args) >= 3:
        if term._automated_depth() > 0:
            print("chat: scripts and plugins cannot send messages for you")
            return
        path = term._resolve(args[2])
        if path is None:
            return
        if not os.path.isfile(path) or os.path.islink(path):
            print("chat: no such file")
            return
        try:
            with open(path, "rb") as fh:
                data = fh.read(store.file_cap() + 1)
        except OSError as e:
            print("chat: " + (e.strerror or "cannot read that file"))
            return
        ok, msg = store.send(me, args[1], " ".join(args[3:]), attach=(os.path.basename(path), data))
        print("chat: " + msg)
        return
    if sub == "send":
        args = args[1:]
    if not args:
        print("usage: chat | chat <user[@host]> | chat <user[@host]> <text> | chat attach <user[@host]> <file> [text] | chat save <id> | chat block|unblock|blocked|clear|hosts|status")
        return
    parsed = parse_address(args[0])
    if parsed is None:
        print("chat: '%s' is not an address (user, or user@host)" % core._clean_text(args[0], 40))
        return
    user, host = parsed
    if len(args) == 1:
        own = host is None or term.is_own_host(host)
        target = store.canon(user) if own else user
        if own and target is None:
            print("chat: no user '%s' on this host" % user)
            return
        _show_thread(term, store, store.label(target, host))
        return
    if term._automated_depth() > 0:
        print("chat: scripts and plugins cannot send messages for you")
        return
    need = store.plain_check(me, args[0])
    if need:
        print(store.plain_warning(me, need))
        wait = int(term.config["chat_plain_wait"])
        for left in range(wait, 0, -1):
            print("  ... %d" % left)
            time.sleep(1)
        try:
            answer = input("Type approve to allow messages to %s (anything else cancels): " % need).strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer != "approve":
            print("chat: not approved, nothing was sent.")
            return
        ok, msg = store.plain_approve(me, need)
        if not ok:
            print("chat: " + msg)
            return
    ok, msg = store.send(me, args[0], " ".join(args[1:]))
    print(("chat: " + msg) if ok else "chat: " + msg)
