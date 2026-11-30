"""
TerminalOS Marketplace (the `market` command and the Marketplace desktop app). Built in: it does not need the suite plugin.

    market [list [text]]       what the plugin library offers (official plugins first, marked  * Official)
    market info <name>         one plugin: author, version, commands, apps, SHA-256
    market install <name>      download, verify, save into your home folder (asks first)
    market update [<name>]     install newer versions of what you installed from the library
    market remove <name>       delete a plugin you installed from the library
    market installed           what you installed from the library

The library is the public GitHub repository Andraniksuper/PyTerminal-plugins. The program reads ONLY
https://raw.githubusercontent.com/Andraniksuper/PyTerminal-plugins/main/ (host, repository and branch are fixed in this
file, which Boot Guard seals; nothing in config.cf can point it somewhere else). `index.json` there lists every plugin with
its SHA-256; a download is saved only when its bytes match that hash, so a plugin cannot change between the list and the
download. No redirects are followed, answers are size-limited, text from the library is cleaned before it is shown.

Official plugins (the repository's OFFICIAL file, changed only by its maintainers) run INSIDE TerminalOS, not in the plugin
sandbox, exactly like the plugins that ship with TerminalOS, unless the plugin asks for the sandbox (`"sandbox": true` in its
plugin.json). That trust is a record in the user's own folder (`.market.json`): file name + SHA-256 of the bytes that were
installed. If the file is changed in any way it no longer matches and runs like any other plugin (sandboxed). Plugins of
everybody else are saved the same way but run in the sandbox like a plugin you wrote yourself.

Installing is done by the person at the keyboard only: never by a script, a plugin, an app or a visitor of a shared host.
"""
import hashlib
import http.client
import json
import os
import re
import ssl
import tempfile
import threading
import time

import main as core

REPO = "Andraniksuper/PyTerminal-plugins"
BRANCH = "main"
HOST = "raw.githubusercontent.com"
RECORD = ".market.json"
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,38}$")
FILE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,60}\.py$")
VERSION_RE = re.compile(r"^\d{1,6}\.\d{1,6}\.\d{1,6}$")
HANDLE_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
ITEM_RE = re.compile(r"^[A-Za-z0-9 _.-]{1,32}$")          # an app name
CMD_RE = re.compile(r"^[a-z][a-z0-9_-]{0,23}$")
INDEX_MAX = 400_000
MAX_ENTRIES = 500
_lock = threading.Lock()


class MarketError(Exception):
    pass


def clean(text, limit=200):
    """Text that came from the library: printable characters only (no escape codes, no bidi tricks)."""
    out = "".join(c for c in str(text) if c.isprintable() and c not in "‪‫‬‭‮⁦⁧⁨⁩")
    return out[:limit]


# ------------------------------------------------------------------ network (tests replace fetch_bytes)
def fetch_bytes(path, limit):
    """GET /<repo>/<branch>/<path> from the fixed host over HTTPS with the certificate checked. No redirects."""
    conn = http.client.HTTPSConnection(HOST, 443, timeout=core.FETCH_TIMEOUT_SECONDS * 3, context=ssl.create_default_context())
    try:
        conn.request("GET", "/%s/%s/%s" % (REPO, BRANCH, path), headers={"User-Agent": "TerminalOS-market", "Accept": "*/*"})
        resp = conn.getresponse()
        if resp.status != 200:
            raise MarketError("the library answered %d" % resp.status)
        data = resp.read(limit + 1)
    except (OSError, http.client.HTTPException, ssl.SSLError) as e:
        raise MarketError("cannot reach the plugin library (%s)" % (getattr(e, "strerror", None) or type(e).__name__))
    finally:
        conn.close()
    if len(data) > limit:
        raise MarketError("the library sent more than %d bytes" % limit)
    return data


def _entry(name, raw):
    """One validated index entry, or None."""
    if not isinstance(raw, dict) or not NAME_RE.match(str(name)):
        return None
    if not (VERSION_RE.match(str(raw.get("version", ""))) and HANDLE_RE.match(str(raw.get("author", "")))
            and FILE_RE.match(str(raw.get("file", ""))) and SHA_RE.match(str(raw.get("sha256", "")))):
        return None
    def names(key, rx):
        v = raw.get(key, [])
        return [str(x) for x in v[:30] if isinstance(x, str) and rx.match(x)] if isinstance(v, list) else []
    return {"name": str(name), "version": raw["version"], "author": raw["author"], "file": raw["file"], "sha256": raw["sha256"],
            "description": clean(raw.get("description", ""), 300), "commands": names("commands", CMD_RE), "apps": names("apps", ITEM_RE),
            "official": raw.get("official") is True, "sandbox": raw.get("sandbox") is True,
            "permissions": [p for p in names("permissions", ITEM_RE) if p in ("apps", "own-data", "terminal-read", "outside-sandbox")][:4]}


def load_index(term):
    """{name: entry} from the library. Raises MarketError."""
    if not term.config["market"]:
        raise MarketError("the marketplace is switched off (market = false in config.cf)")
    try:
        data = json.loads(fetch_bytes("index.json", INDEX_MAX).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise MarketError("the library's list is not valid")
    if not isinstance(data, dict):
        raise MarketError("the library's list is not valid")
    out = {}
    for name in sorted(data)[:MAX_ENTRIES]:
        e = _entry(name, data[name])
        if e:
            out[name] = e
    return out


def order(index):
    """Official plugins first, then by name."""
    return sorted(index.values(), key=lambda e: (not e["official"], e["name"]))


def label(e):
    return ("★ " if e["official"] else "  ") + e["name"] + (" (Official)" if e["official"] else "")


# ------------------------------------------------------------------ what this user installed
def _record_path(term, user):
    return os.path.join(term._user_home(user), RECORD)


def read_record(term, user=None):
    user = user or term.current_user
    if not user:
        return {}
    try:
        with open(_record_path(term, user), "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    out = {}
    if isinstance(data, dict):
        for file, v in data.items():
            if FILE_RE.match(str(file)) and isinstance(v, dict) and SHA_RE.match(str(v.get("sha256", ""))):
                out[file] = {"name": str(v.get("name", ""))[:40], "version": str(v.get("version", ""))[:20], "sha256": v["sha256"],
                             "official": v.get("official") is True, "sandbox": v.get("sandbox") is True}
    return out


def _write_record(term, user, rec):
    path = _record_path(term, user)
    fd, tmp = tempfile.mkstemp(prefix=".market.", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(rec, f, indent=1, sort_keys=True)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def is_trusted(term, file, digest):
    """True when `file` of the logged-in user is an OFFICIAL library plugin installed here with exactly these bytes and it
    did not ask for the sandbox. In a remote session the visitor's own record is not believed (they can write their
    folder): the library's live list must say the same, Official and unchanged. Never raises."""
    try:
        if not digest or not term.current_user or not FILE_RE.match(str(file)):
            return False
        e = read_record(term).get(file)
        if not (e and e["official"] and not e["sandbox"] and e["sha256"] == digest):
            return False
        if term.remote:
            if term.config["host_user_plugins"] != "sandbox":
                return False
            live = load_index_cached(term).get(e["name"])
            return bool(live and live["official"] and not live["sandbox"] and live["sha256"] == digest and live["file"] == file)
        return True
    except Exception:
        return False


_cache = {"t": 0.0, "v": None}


def load_index_cached(term, seconds=60):
    """load_index, remembered for a minute (a shared host checks it at every `pm flash`)."""
    with _lock:
        if _cache["v"] is None or time.time() - _cache["t"] > seconds:
            _cache["v"] = load_index(term)
            _cache["t"] = time.time()
        return _cache["v"]


def installed(term):
    """[(file, record)] of what the logged-in user installed, as long as the file is still there."""
    home = term._user_home(term.current_user)
    return [(f, e) for f, e in sorted(read_record(term).items()) if os.path.isfile(os.path.join(home, f))]


# ------------------------------------------------------------------ actions
def _check_person(term, what):
    if term.current_user is None:
        raise MarketError("log in first")
    if what and term._automated_depth() > 0:
        raise MarketError("scripts, plugins and apps cannot %s: the person at the keyboard does that" % what)


def describe(e):
    """Lines that tell the person what installing means (shown before the question)."""
    lines = ["%s  %s  by %s" % (label(e), e["version"], e["author"]), "  " + e["description"],
             "  commands: %s   apps: %s" % (", ".join(e["commands"]) or "-", ", ".join(e["apps"]) or "-"),
             "  file: %s   sha256: %s" % (e["file"], e["sha256"])]
    if e.get("permissions"):
        lines.append("  asks for permissions: %s (you are asked again when you load it; a wish, not a guarantee)" % ", ".join(e["permissions"]))
    if e["official"] and not e["sandbox"]:
        lines.append("  Official: it runs INSIDE TerminalOS like the built-in plugins (no sandbox) and can do what you can do.")
    elif e["official"]:
        lines.append("  Official, and it asked for the plugin sandbox, so it runs read-only in the sandbox.")
    else:
        lines.append("  Community plugin: not reviewed as official. It runs in the plugin sandbox (read-only, no programs, no network).")
    return lines


def install(term, name, confirm):
    """Download, verify and save one plugin. confirm(lines) -> bool is the person's answer. Returns (file, entry)."""
    _check_person(term, "install plugins")
    if term.remote and term.config["host_user_plugins"] != "sandbox":
        raise MarketError("this shared host does not let visitors load their own plugins (host_user_plugins = off)")
    with _lock:
        index = load_index(term)
        e = index.get(name)
        if e is None:
            raise MarketError("no plugin named '%s' in the library" % clean(name, 40))
        user = term.current_user
        home = term._user_home(user)
        target = os.path.join(home, e["file"])
        rec = read_record(term, user)
        if (os.path.lexists(target) and e["file"] not in rec) or os.path.islink(target):
            raise MarketError("%s already exists in your folder and was not installed from the library; rename it first" % e["file"])
        data = fetch_bytes("plugins/%s/%s" % (e["name"], e["file"]), int(term.config["market_max_kb"]) * 1024)
        if hashlib.sha256(data).hexdigest() != e["sha256"]:
            raise MarketError("the download does not match the library's SHA-256: nothing was saved")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            raise MarketError("the plugin is not a UTF-8 text file")
        problem = term.storage_problem(target, len(data))
        if problem:
            raise MarketError(problem)
        if not confirm(describe(e)):
            raise MarketError("cancelled")
        fd, tmp = tempfile.mkstemp(prefix=".market.", dir=home)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.chmod(tmp, 0o600)
            os.replace(tmp, target)
        except OSError as ex:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise MarketError("could not save the plugin (%s)" % (ex.strerror or "error"))
        rec[e["file"]] = {"name": e["name"], "version": e["version"], "sha256": e["sha256"], "official": e["official"], "sandbox": e["sandbox"]}
        _write_record(term, user, rec)
    return e["file"], e


def remove(term, name):
    _check_person(term, "remove plugins")
    with _lock:
        user = term.current_user
        rec = read_record(term, user)
        files = [f for f, v in rec.items() if v["name"] == name or f == name]
        if not files:
            raise MarketError("you did not install '%s' from the library" % clean(name, 40))
        home = term._user_home(user)
        for f in files:
            path = os.path.join(home, f)
            if os.path.isfile(path) and not os.path.islink(path):
                os.unlink(path)
            rec.pop(f, None)
        _write_record(term, user, rec)
    return files


def updates(term, index):
    """[entry] of installed plugins whose library version or hash differs from what is installed."""
    rec = read_record(term)
    out = []
    for f, v in rec.items():
        e = index.get(v["name"])
        if e and e["file"] == f and (e["sha256"] != v["sha256"]):
            out.append(e)
    return out


# ------------------------------------------------------------------ the `market` command
def _ask(lines):
    for line in lines:
        print(line)
    return input("Install it? [y/N] ").strip().lower() in ("y", "yes")


def command(term, args):
    sub = args[0].lower() if args else "list"
    rest = args[1:]
    try:
        _check_person(term, None)
        if sub in ("list", "search"):
            index = load_index(term)
            q = " ".join(rest).lower()
            rows = [e for e in order(index) if not q or q in e["name"] or q in e["description"].lower()]
            for e in rows:
                print("%-30s %-8s %s" % (label(e), e["version"], e["description"][:60]))
            print("%d plugin(s). `market info <name>`, `market install <name>`." % len(rows) if rows else "nothing found")
        elif sub == "info" and rest:
            e = load_index(term).get(rest[0])
            if e is None:
                raise MarketError("no plugin named '%s'" % clean(rest[0], 40))
            print("\n".join(describe(e)))
        elif sub == "install" and rest:
            f, e = install(term, rest[0], _ask)
            print("Installed %s. Load it with: pm flash %s" % (f, f))
        elif sub == "update":
            index = load_index(term)
            todo = [e for e in updates(term, index) if not rest or e["name"] == rest[0]]
            if not todo:
                print("everything is up to date")
            for e in todo:
                f, _ = install(term, e["name"], _ask)
                print("Updated %s to %s. `pm flash %s` loads it." % (f, e["version"], f))
        elif sub == "remove" and rest:
            print("Removed: " + ", ".join(remove(term, rest[0])))
        elif sub == "installed":
            rows = installed(term)
            for f, v in rows:
                print("%-30s %-8s %s%s" % (v["name"], v["version"], f, "  (Official)" if v["official"] else ""))
            if not rows:
                print("nothing installed from the library")
        else:
            print("usage: market [list [text]] | info <name> | install <name> | update [<name>] | remove <name> | installed")
    except MarketError as e:
        print("market: %s" % e)
    except EOFError:
        print("market: cancelled")
