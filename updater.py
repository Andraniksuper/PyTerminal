"""
TerminalOS updates (the `update` command). A layer on top of main.py, sealed by Boot Guard like the others.

    update                 is a newer version published? (any logged-in user)
    update install         download it, check it, replace the program files (administrators, own password)

Where from: the GitHub releases of Andraniksuper/PyTerminal (host and repository are fixed in this sealed file; nothing in
config.cf can point it elsewhere). A release must carry two assets, PyTerminal-v<version>.zip and
PyTerminal-v<version>.zip.sha256 (the zip's SHA-256 as hex). The update is applied only when the zip's hash equals the
published one, the zip passes the checks below and the version inside its main.py (VERSION) is the release's version and
newer than ours. Downloads may be redirected only to github.com / *.githubusercontent.com over HTTPS.

What it never touches: ./home (accounts and files), ./backups, the venv, config.cf and hosting.cf (your settings; new settings
get their defaults). What it does: copies every replaced file to backups/update-<old>-<time>/ first, writes each new file
next to its place and swaps it in, and puts everything back when one step fails. When Boot Guard was clean before the update,
the administrator's password also re-seals the new program files; when it was NOT clean (something was already changed), it
leaves the seal alone and says so: review, then `boot seal`.

Trust: this is the GitHub account of the project. Whoever controls it (or the release) can ship code that runs here after an
administrator confirms. Never from scripts, plugins, apps or visitors of a shared host.
"""
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import ssl
import stat
import time
import urllib.parse
import zipfile

import main as core

REPO = "Andraniksuper/PyTerminal"
API_HOST = "api.github.com"
DOWNLOAD_PREFIX = "https://github.com/%s/releases/download/" % REPO
ZIP_MAX = 25 * 1024 * 1024
SHA_MAX = 300
API_MAX = 400 * 1024
MAX_FILES = 400
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 40 * 1024 * 1024
VERSION_RE = re.compile(r"^v?(\d{1,4})(?:\.(\d{1,4}))?(?:\.(\d{1,4}))?$")
PATH_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_. -]*(/[A-Za-z0-9_][A-Za-z0-9_. -]*)*$")
SKIP_TOP = frozenset({"home", "backups", "venv", "testing", "plugins-repo"})
KEEP_FILES = frozenset({"config.cf", "hosting.cf"})         # the person's own settings are never overwritten


class UpdateError(Exception):
    pass


def _clean(text, limit):
    out = "".join(c if c in "\n " or (ord(c) >= 32 and ord(c) != 127 and not 0x200B <= ord(c) <= 0x202E and not 0x2066 <= ord(c) <= 0x2069) else " "
                  for c in str(text))
    return out[:limit]


def parse_version(text):
    m = VERSION_RE.match(str(text).strip())
    if not m:
        return None
    return tuple(int(x or 0) for x in m.groups())


def host_ok(host):
    host = (host or "").lower()
    return host in (API_HOST, "github.com") or (host.endswith(".githubusercontent.com") and host.count(".") >= 2)


def fetch(url, limit):
    """GET over HTTPS (certificate checked), following at most 4 redirects, only to GitHub hosts. Returns the body bytes."""
    for _ in range(5):
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https" or u.username or u.password or (u.port not in (None, 443)) or not host_ok(u.hostname):
            raise UpdateError("refused to contact %s" % _clean(u.hostname or "that address", 60))
        conn = http.client.HTTPSConnection(u.hostname, 443, timeout=core.FETCH_TIMEOUT_SECONDS * 6, context=ssl.create_default_context())
        try:
            conn.request("GET", (u.path or "/") + ("?" + u.query if u.query else ""),
                         headers={"User-Agent": "TerminalOS-update", "Accept": "application/vnd.github+json, */*"})
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location") or ""
                url = urllib.parse.urljoin(url, loc)
                resp.read(0)
                continue
            if resp.status != 200:
                raise UpdateError("GitHub answered %d" % resp.status)
            data = resp.read(limit + 1)
        except (OSError, http.client.HTTPException, ssl.SSLError) as e:
            raise UpdateError("cannot reach GitHub (%s)" % (getattr(e, "strerror", None) or type(e).__name__))
        finally:
            conn.close()
        if len(data) > limit:
            raise UpdateError("the download is larger than %d bytes" % limit)
        return data
    raise UpdateError("too many redirects")


def latest():
    """The newest release: {version (tuple), tag, notes, zip_url, sha_url}. Raises UpdateError."""
    try:
        data = json.loads(fetch("https://%s/repos/%s/releases/latest" % (API_HOST, REPO), API_MAX).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise UpdateError("GitHub's answer was not valid")
    if not isinstance(data, dict):
        raise UpdateError("GitHub's answer was not valid")
    tag = str(data.get("tag_name", ""))
    ver = parse_version(tag)
    if ver is None:
        raise UpdateError("the newest release has no usable version number")
    want_zip = "PyTerminal-%s.zip" % tag if tag.startswith("v") else "PyTerminal-v%s.zip" % tag
    urls = {}
    for a in data.get("assets", []) if isinstance(data.get("assets"), list) else []:
        if isinstance(a, dict) and isinstance(a.get("name"), str) and isinstance(a.get("browser_download_url"), str):
            if a["browser_download_url"].startswith(DOWNLOAD_PREFIX):
                urls[a["name"]] = a["browser_download_url"]
    if want_zip not in urls or want_zip + ".sha256" not in urls:
        raise UpdateError("release %s has no %s with a .sha256 file next to it; it will not be installed" % (_clean(tag, 20), want_zip))
    return {"version": ver, "tag": _clean(tag, 20), "notes": _clean(data.get("body", ""), 800).strip(),
            "zip_url": urls[want_zip], "sha_url": urls[want_zip + ".sha256"]}


def current():
    return parse_version(getattr(core, "VERSION", "0")) or (0, 0, 0)


def shown(ver):
    return ".".join(str(x) for x in ver)


# ------------------------------------------------------------------ the archive
def read_zip(data, new_version):
    """[(path, bytes, executable)] from a release zip after every check. Raises UpdateError."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise UpdateError("the download is not a valid zip file")
    infos = [i for i in zf.infolist()]
    if len(infos) > MAX_FILES:
        raise UpdateError("the zip has too many files")
    total = 0
    out = []
    for i in infos:
        name = i.filename
        if i.is_dir():
            continue
        if "\\" in name or name.startswith("/") or "\x00" in name or any(p in ("", "..") for p in name.split("/")):
            raise UpdateError("the zip has an unsafe file name: %s" % _clean(name, 60))
        mode = i.external_attr >> 16
        if mode & 0o170000 and stat.S_ISLNK(mode):
            raise UpdateError("the zip contains a link: %s" % _clean(name, 60))
        if mode & 0o170000 and not stat.S_ISREG(mode):
            raise UpdateError("the zip contains something that is not a plain file: %s" % _clean(name, 60))
        parts = name.split("/")
        if any(p.startswith(".") or p == "__pycache__" for p in parts) or parts[0] in SKIP_TOP:
            continue                                   # never part of an update (and `._*` / .DS_Store junk)
        if not PATH_RE.match(name):
            raise UpdateError("the zip has an unsafe file name: %s" % _clean(name, 60))
        if i.file_size > MAX_FILE_BYTES:
            raise UpdateError("%s is too large" % _clean(name, 60))
        total += i.file_size
        if total > MAX_TOTAL_BYTES:
            raise UpdateError("the zip is too large when unpacked")
        body = zf.read(i)
        if len(body) != i.file_size:
            raise UpdateError("the zip is damaged")
        out.append((name, body, bool(mode & 0o111)))
    names = [n for n, _b, _x in out]
    if len(set(n.lower() for n in names)) != len(names):
        raise UpdateError("the zip has two files with the same name")
    main = dict((n, b) for n, b, _x in out).get("main.py")
    if main is None:
        raise UpdateError("the zip has no main.py at its top level")
    m = re.search(rb'^VERSION = "([0-9.]{1,20})"', main, re.M)
    if not m or parse_version(m.group(1).decode()) != new_version:
        raise UpdateError("the zip's main.py does not carry the release's version number")
    return out


def apply(files, old_version):
    """Replace the program files. Backs every replaced file up first; puts everything back on failure.
    Returns (changed names, backup folder)."""
    root = os.path.dirname(os.path.abspath(core.__file__))
    backup = os.path.join(root, "backups", "update-%s-%s" % (shown(old_version), time.strftime("%Y%m%d-%H%M%S")))
    os.makedirs(backup, mode=0o700, exist_ok=True)
    done = []                                      # (path, existed, backup path)
    changed = []
    tmps = []
    try:
        for name, body, executable in files:
            if name in KEEP_FILES and os.path.exists(os.path.join(root, name)):
                continue
            target = os.path.join(root, *name.split("/"))
            real = os.path.realpath(os.path.dirname(target))
            if not (real == root or real.startswith(root + os.sep)) or os.path.islink(target):
                raise UpdateError("refusing to write outside the program folder: %s" % _clean(name, 60))
            if os.path.isfile(target):
                with open(target, "rb") as f:
                    if f.read() == body:
                        continue                   # unchanged
                bpath = os.path.join(backup, *name.split("/"))
                os.makedirs(os.path.dirname(bpath), exist_ok=True)
                shutil.copy2(target, bpath)
                existed = True
            else:
                existed = False
            os.makedirs(os.path.dirname(target), exist_ok=True)
            tmp = target + ".update-new"
            tmps.append(tmp)
            with open(tmp, "wb") as f:
                f.write(body)
            os.chmod(tmp, 0o755 if executable else 0o644)
            os.replace(tmp, target)
            done.append((target, existed, os.path.join(backup, *name.split("/"))))
            changed.append(name)
    except Exception as e:
        for target, existed, bpath in reversed(done):
            try:
                if existed:
                    shutil.copy2(bpath, target)
                else:
                    os.unlink(target)
            except OSError:
                pass
        for tmp in tmps:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        if isinstance(e, UpdateError):
            raise
        raise UpdateError("the update failed and was undone (%s)" % (getattr(e, "strerror", None) or type(e).__name__))
    return changed, backup


# ------------------------------------------------------------------ the command
def _guard_clean(term):
    try:
        if term.boot_alerts:
            return False
        rows, sealed_at = term.boot_status()
        return bool(sealed_at) and all(state == "OK" for _n, state in rows)
    except Exception:
        return False


def command(term, args):
    if term.remote:
        print("update: not available in a shared-host session")
        return
    if not term.config["update"]:
        print("update: switched off (update = false in config.cf)")
        return
    sub = args[0] if args else "check"
    if sub not in ("check", "install") or len(args) > 1:
        print("usage: update [check | install]")
        return
    if sub == "install":
        if not term.can_administer():
            print("update: permission denied (administrators only)")
            return
        if term._automated_depth() > 0:
            print("update: scripts, plugins and apps cannot install updates")
            return
    try:
        rel = latest()
    except UpdateError as e:
        print("update: %s" % e)
        return
    mine = current()
    print("installed: %s    newest release: %s" % (shown(mine), shown(rel["version"])))
    if rel["version"] <= mine:
        print("You are up to date.")
        return
    if rel["notes"]:
        print(rel["notes"][:600])
    if sub == "check":
        print("A newer version is available. An administrator installs it with:  update install")
        return
    try:
        answer = input("Install version %s now? Your files in ./home stay untouched, the old program files are saved first. [y/N] " % shown(rel["version"]))
    except EOFError:
        return
    if answer.strip().lower() != "y":
        print("update: cancelled")
        return
    if not term._reauth("Your password (this replaces the program files): "):
        return
    clean_seal = _guard_clean(term)
    try:
        print("downloading ...")
        data = fetch(rel["zip_url"], ZIP_MAX)
        published = fetch(rel["sha_url"], SHA_MAX).decode("ascii", "replace").strip().split()
        want = published[0].lower() if published else ""
        if not re.match(r"^[0-9a-f]{64}$", want) or hashlib.sha256(data).hexdigest() != want:
            raise UpdateError("the download does not match its published SHA-256; nothing was changed")
        files = read_zip(data, rel["version"])
        changed, backup = apply(files, mine)
    except UpdateError as e:
        print("update: %s" % e)
        return
    print("updated %d file(s) to version %s. The old files are in %s" % (len(changed), shown(rel["version"]), os.path.relpath(backup)))
    if clean_seal:
        if term.boot_seal(term.current_user):
            print("Boot Guard: the new program files are sealed.")
        else:
            print("Boot Guard could not be re-sealed: an administrator runs `boot seal`.")
    else:
        print("Boot Guard was not clean before the update, so it was NOT re-sealed. Review `boot status`, then run `boot seal`.")
    print("Restart TerminalOS to run the new version" + (" (on a shared host: restart the service too)." if term.config["host_web"] else "."))
