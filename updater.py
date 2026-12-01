"""
TerminalOS updates (the `update` command). A layer on top of main.py, sealed by Boot Guard like the others.

    update                 is a newer version published? (any logged-in user)
    update install         download it, check it, replace the program files (administrators, own password)

Where from: the SOURCE CODE of the public repository Andraniksuper/PyTerminal, branch main (not the releases). Host and
repository are fixed in this sealed file; nothing in config.cf can point it elsewhere. `update` asks GitHub for the newest
commit of main, reads the VERSION of its main.py and the CHANGELOG.md sections newer than ours, lists the commit messages since
the last update and shows all of that ("what's new") BEFORE anything is installed. `update install` downloads GitHub's archive
of exactly that commit and applies it only when every file is byte-for-byte what Git recorded in the commit's tree (blob
SHA-1 from the API), the archive passes the checks below and the version inside its main.py is the announced one. An update is
offered when the newest version is higher than ours, or equal with a different commit than the one the last install recorded
(.update_state.json). Downloads may be redirected only to github.com / codeload.github.com / *.githubusercontent.com over HTTPS.

What it never touches: ./home (accounts and files), ./backups, the venv, config.cf and hosting.cf (your settings; new settings
get their defaults). What it does: copies every replaced file to backups/update-<old>-<time>/ first, writes each new file
next to its place and swaps it in, and puts everything back when one step fails. When Boot Guard was clean before the update,
the administrator's password also re-seals the new program files; when it was NOT clean (something was already changed), it
leaves the seal alone and says so: review, then `boot seal`.

Trust: this is the GitHub account of the project. Whoever controls it (or its main branch) can ship code that runs here after an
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
RAW_PREFIX = "https://raw.githubusercontent.com/%s" % REPO
ARCHIVE_URL = "https://github.com/%s/archive/%%s.zip" % REPO
RAW_MAX = 8 * 1024 * 1024
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
BACKUP_NAME_RE = re.compile(r"^((?:update|rollback)-[0-9A-Za-z.]+)-([0-9]{8})-([0-9]{6})(?:-([0-9]{2}))?$")
BACKUP_MANIFEST = "backup-manifest.json"       # inside backups/update-*: which files were replaced and which were new
SIG_FILE = "UPDATE.sig"                       # in the repository: the project's signature over the list of every file and its Git hash
UPDATE_KEY_E = 65537
UPDATE_KEY_N = int("b3aa5abef47852095104eef7159a67b8b08e39864d7d28962dc000e1f4acb2afd0c95e6030d470f3ce8fddc9bf450cfe1dcdf3183bdfd17e6f20cbceb987a584890b42962117441f43437853b450ceffb12141513b8c8b711ac834afb038d146f557ed1be70e17206d543a1d5e579eb2b08f301eb01ae489d68d025a7e7eed31ed489666c761a84a966dcafabe15f78cf8d8b8b16a44012c0d926c33451690fbaaffa2cc6ef5125c1fea37123b1663648b25faaec1cc29c98468efe21babe11dce4cdef373bc33a0872a3764bf000b65c1e7acddf604e40b23a81a13340fdf415cad42e768f4c31fcaba430faf74d206fdaa2128276341a61a16ecad31239d36a6abddacc6bd45e23bae07f5209a8b80458391d43419c4607c124629bcaacf06ca651db26a83fc8efd3e3341819eaf44c7cdbee9c5301388438cb5b3a2c72c4d138d9f7c6c7f67b56968ae567946e5e0f79cbb48371119df235196f74066f036649170b3467e1a297d03b025c9b4057b6b71d4762066499d69b42ccce4323f65", 16)                  # the project's PUBLIC signing key (RSA 3072). 0 = updates need no signature
SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")   # DER prefix of a SHA-256 DigestInfo (PKCS#1 v1.5)
STATE_FILE = ".update_state.json"            # the commit the last `update install` installed (only for the "what's new" list)
ZIP_MAX = 25 * 1024 * 1024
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


_TEXTS = {}                                     # version tuple -> the way it was written (1.02 stays 1.02)


def parse_version(text):
    m = VERSION_RE.match(str(text).strip())
    if not m:
        return None
    ver = tuple(int(x or 0) for x in m.groups())
    _TEXTS.setdefault(ver, str(text).strip().lstrip("v"))
    return ver


def host_ok(host):
    host = (host or "").lower()
    return host in (API_HOST, "github.com", "codeload.github.com") or (host.endswith(".githubusercontent.com") and host.count(".") >= 2)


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


def _json(url, limit):
    try:
        return json.loads(fetch(url, limit).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise UpdateError("GitHub's answer was not valid")


def _subject(message, limit=110):
    return _clean(str(message).strip().split("\n", 1)[0], limit).strip()


def version_of(main_bytes):
    m = re.search(rb'^VERSION = "([0-9.]{1,20})"', main_bytes, re.M)
    return parse_version(m.group(1).decode()) if m else None


def changelog_since(text, mine):
    """The CHANGELOG.md sections (`## <version> ...`) newer than `mine`, as text."""
    out, keep = [], False
    for line in _clean(text, 60000).split("\n"):
        m = re.match(r"^##\s+v?([0-9.]{1,20})\b", line)
        if m:
            ver = parse_version(m.group(1))
            keep = ver is not None and ver > mine
        if keep:
            out.append(line.rstrip())
    return "\n".join(out).strip()[:1800]


def commit_subjects(old, new):
    """Subjects of the commits between two commits (oldest known -> newest), newest first; [] when unknown."""
    try:
        if old and old != new:
            data = _json("https://%s/repos/%s/compare/%s...%s" % (API_HOST, REPO, old, new), API_MAX * 4)
            commits = list(reversed(data.get("commits", []))) if isinstance(data, dict) else []
        else:
            data = _json("https://%s/repos/%s/commits?sha=%s&per_page=8" % (API_HOST, REPO, new), API_MAX * 2)
            commits = data if isinstance(data, list) else []
    except UpdateError:
        return []
    out = []
    for c in commits[:25]:
        msg = c.get("commit", {}).get("message", "") if isinstance(c, dict) and isinstance(c.get("commit"), dict) else ""
        if msg:
            out.append(_subject(msg))
    return out


def state():
    """What the last `update install` recorded: {commit, version} (a missing / odd file means: unknown)."""
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(core.__file__)), STATE_FILE), "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict) or not isinstance(data.get("commit"), str) or not SHA_RE.match(data["commit"]):
        return {}
    return {"commit": data["commit"]}


def save_state(sha, version):
    root = os.path.dirname(os.path.abspath(core.__file__))
    tmp = os.path.join(root, STATE_FILE + ".tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"commit": sha, "version": shown(version)}, f)
        os.replace(tmp, os.path.join(root, STATE_FILE))
    except OSError:
        pass


def latest():
    """The newest commit of the main branch: {version (tuple), sha, subject, notes, commits}. Raises UpdateError."""
    data = _json("https://%s/repos/%s/commits/main" % (API_HOST, REPO), API_MAX)
    sha = data.get("sha") if isinstance(data, dict) else None
    if not isinstance(sha, str) or not SHA_RE.match(sha):
        raise UpdateError("GitHub's answer was not valid")
    ver = version_of(fetch("%s/%s/main.py" % (RAW_PREFIX, sha), RAW_MAX))
    if ver is None:
        raise UpdateError("the newest source has no usable version number")
    try:
        notes_all = fetch("%s/%s/CHANGELOG.md" % (RAW_PREFIX, sha), 200 * 1024).decode("utf-8", "replace")
    except UpdateError:
        notes_all = ""
    old = state().get("commit")
    return {"version": ver, "sha": sha, "old": old, "notes": changelog_since(notes_all, current()),
            "commits": commit_subjects(old, sha)}


def tree_of(sha):
    """{path: (git blob sha, mode)} of a commit's files, from the API. Raises UpdateError."""
    data = _json("https://%s/repos/%s/git/trees/%s?recursive=1" % (API_HOST, REPO, sha), API_MAX * 8)
    if not isinstance(data, dict) or data.get("truncated") or not isinstance(data.get("tree"), list):
        raise UpdateError("GitHub's file list was not usable")
    out = {}
    for e in data["tree"]:
        if isinstance(e, dict) and e.get("type") in ("blob", "commit") and isinstance(e.get("path"), str):
            out[e["path"]] = (str(e.get("sha", "")), str(e.get("mode", "")), e.get("type"))
    return out


def current():
    return parse_version(getattr(core, "VERSION", "0")) or (0, 0, 0)


def shown(ver):
    return _TEXTS.get(ver) or ".".join(str(x) for x in ver)


# ------------------------------------------------------------------ the archive
def read_zip(data, new_version, tree):
    """[(path, bytes, executable)] from GitHub's archive of one commit after every check: safe names, no links, size
    limits, and every kept file must be byte-for-byte the file Git recorded in that commit's tree (`tree` from tree_of).
    Raises UpdateError."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise UpdateError("the download is not a valid zip file")
    infos = [i for i in zf.infolist()]
    if len(infos) > MAX_FILES:
        raise UpdateError("the zip has too many files")
    tops = {i.filename.split("/", 1)[0] for i in infos}
    if len(tops) != 1 or any("/" not in i.filename for i in infos):
        raise UpdateError("the zip does not have GitHub's single top folder")
    prefix = tops.pop() + "/"
    total = 0
    out = []
    for i in infos:
        name = i.filename
        if i.is_dir():
            continue
        name = name[len(prefix):]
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
        entry = tree.get(name)
        if entry is None or entry[2] != "blob" or entry[1] not in ("100644", "100755"):
            raise UpdateError("%s is not a plain file of that commit" % _clean(name, 60))
        if hashlib.sha1(b"blob %d\x00" % len(body) + body).hexdigest() != entry[0]:
            raise UpdateError("%s does not match what GitHub recorded for that commit; nothing was changed" % _clean(name, 60))
        out.append((name, body, entry[1] == "100755"))
    names = [n for n, _b, _x in out]
    if len(set(n.lower() for n in names)) != len(names):
        raise UpdateError("the zip has two files with the same name")
    main = dict((n, b) for n, b, _x in out).get("main.py")
    if main is None:
        raise UpdateError("the zip has no main.py at its top level")
    if version_of(main) != new_version:
        raise UpdateError("the zip's main.py does not carry the announced version number")
    return out


def manifest_text(tree):
    """The text the project signs: one `path<TAB>git blob sha` line per file of the commit (UPDATE.sig itself excluded), sorted."""
    return "".join("%s\t%s\n" % (path, tree[path][0]) for path in sorted(tree) if path != SIG_FILE and tree[path][2] == "blob")


def rsa_verify(text, signature_hex, n=None, e=None):
    """RSASSA-PKCS1-v1_5 / SHA-256 check with the project's public key (pure Python)."""
    n = UPDATE_KEY_N if n is None else n
    e = UPDATE_KEY_E if e is None else e
    try:
        sig = int(signature_hex, 16)
    except (TypeError, ValueError):
        return False
    k = (n.bit_length() + 7) // 8
    if not 0 < sig < n:
        return False
    em = pow(sig, e, n).to_bytes(k, "big")
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    want = b"\x00\x01" + b"\xff" * (k - len(SHA256_PREFIX) - len(digest) - 3) + b"\x00" + SHA256_PREFIX + digest
    return len(want) == k and em == want


def check_signature(sha, tree):
    """Raises UpdateError unless the commit carries the project's signature over exactly its files (no key set = no check)."""
    if not UPDATE_KEY_N:
        return
    try:
        data = json.loads(fetch("%s/%s/%s" % (RAW_PREFIX, sha, SIG_FILE), 8192).decode("utf-8"))
        sig = data.get("sig") if isinstance(data, dict) else None
    except (UpdateError, ValueError, UnicodeDecodeError):
        sig = None
    if not isinstance(sig, str) or not rsa_verify(manifest_text(tree), sig):
        raise UpdateError("this update is not signed by the project's key (or was changed after signing); nothing was changed")


def backups_list():
    root = os.path.dirname(os.path.abspath(core.__file__))
    base = os.path.join(root, "backups")
    try:
        names = [n for n in os.listdir(base) if BACKUP_NAME_RE.match(n) and os.path.isdir(os.path.join(base, n))]
    except OSError:
        return []
    def key(n):
        try:
            made = os.stat(os.path.join(base, n)).st_mtime_ns            # two backups in the same second: the later one is newer
        except OSError:
            made = 0
        return tuple(g or "" for g in BACKUP_NAME_RE.match(n).group(2, 3, 4)) + (made,)
    return sorted(names, key=key, reverse=True)


def rollback_files(name):
    """([(path, bytes, executable)], [added paths]) saved in backups/<name> by an earlier update. Raises UpdateError."""
    root = os.path.dirname(os.path.abspath(core.__file__))
    folder = os.path.join(root, "backups", name)
    if name not in backups_list():
        raise UpdateError("no such backup (see: update backups)")
    files, added = [], []
    for dirpath, dirnames, filenames in os.walk(folder):
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, folder).replace(os.sep, "/")
            if rel == BACKUP_MANIFEST or os.path.islink(full) or not os.path.isfile(full):
                continue
            parts = rel.split("/")
            if not PATH_RE.match(rel) or any(p.startswith(".") for p in parts) or parts[0] in SKIP_TOP:
                raise UpdateError("the backup holds an unexpected file: %s" % _clean(rel, 60))
            with open(full, "rb") as f:
                files.append((rel, f.read(MAX_FILE_BYTES + 1), bool(os.stat(full).st_mode & 0o111)))
    try:
        with open(os.path.join(folder, BACKUP_MANIFEST), "r", encoding="utf-8") as f:
            data = json.load(f)
        added = [a for a in data.get("added", []) if isinstance(a, str) and PATH_RE.match(a) and not any(p.startswith(".") for p in a.split("/")) and a.split("/")[0] not in SKIP_TOP and a not in KEEP_FILES]
    except (OSError, ValueError, AttributeError):
        added = []
    if any(len(b) > MAX_FILE_BYTES for _n, b, _x in files):
        raise UpdateError("the backup holds a file that is too large")
    return files, added


def apply(files, old_version, prefix="update"):
    """Replace the program files. Backs every replaced file up first; puts everything back on failure.
    Returns (changed names, backup folder)."""
    root = os.path.dirname(os.path.abspath(core.__file__))
    stamp = prefix + "-%s-%s" % (shown(old_version), time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(os.path.join(root, "backups"), exist_ok=True)
    for n in range(100):                           # two updates in the same second still get separate folders
        backup = os.path.join(root, "backups", stamp + ("-%02d" % n if n else ""))
        try:
            os.mkdir(backup, 0o700)
            break
        except FileExistsError:
            continue
    else:
        raise UpdateError("cannot make a backup folder")
    done = []                                      # (path, existed, backup path)
    changed = []
    added = []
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
            if not existed:
                added.append(name)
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
        shutil.rmtree(backup, ignore_errors=True)    # everything was put back: the copies are not needed
        if isinstance(e, UpdateError):
            raise
        raise UpdateError("the update failed and was undone (%s)" % (getattr(e, "strerror", None) or type(e).__name__))
    try:
        with open(os.path.join(backup, BACKUP_MANIFEST), "w", encoding="utf-8") as f:
            json.dump({"from": shown(old_version), "replaced": [c for c in changed if c not in added], "added": added}, f)
    except OSError:
        pass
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
    if sub not in ("check", "install", "backups", "rollback") or (sub != "rollback" and len(args) > 1) or len(args) > 2:
        print("usage: update [check | install | backups | rollback [backup name]]")
        return
    if sub == "backups":
        names = backups_list()
        print("\n".join(names) if names else "no update backups yet")
        return
    if sub == "rollback":
        return _rollback(term, args[1] if len(args) > 1 else None)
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
    print("installed: %s    newest source on GitHub: %s (commit %s)" % (shown(mine), shown(rel["version"]), rel["sha"][:7]))
    if rel["version"] < mine or (rel["version"] == mine and (rel["old"] is None or rel["old"] == rel["sha"])):
        print("You are up to date.")
        return
    print("What's new:")
    if rel["notes"]:
        print(rel["notes"])
    if rel["commits"]:
        print("Changes since %s:" % ("your last update" if rel["old"] else "the latest commits"))
        for line in rel["commits"]:
            print("  - " + line)
    if not rel["notes"] and not rel["commits"]:
        print("  (GitHub gave no description of the changes)")
    if sub == "check":
        print("A newer version is available. An administrator installs it with:  update install")
        return
    try:
        answer = input("Install version %s (commit %s) now? Your files in ./home stay untouched, the old program files are saved first. [y/N] "
                       % (shown(rel["version"]), rel["sha"][:7]))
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
        tree = tree_of(rel["sha"])
        check_signature(rel["sha"], tree)
        data = fetch(ARCHIVE_URL % rel["sha"], ZIP_MAX)
        files = read_zip(data, rel["version"], tree)
        changed, backup = apply(files, mine)
    except UpdateError as e:
        print("update: %s" % e)
        return
    save_state(rel["sha"], rel["version"])
    print("updated %d file(s) to version %s. The old files are in %s" % (len(changed), shown(rel["version"]), os.path.relpath(backup)))
    if clean_seal:
        if term.boot_seal(term.current_user):
            print("Boot Guard: the new program files are sealed.")
        else:
            print("Boot Guard could not be re-sealed: an administrator runs `boot seal`.")
    else:
        print("Boot Guard was not clean before the update, so it was NOT re-sealed. Review `boot status`, then run `boot seal`.")
    print("Restart TerminalOS to run the new version" + (" (on a shared host: restart the service too)." if term.config["host_web"] else "."))


def _rollback(term, name):
    """update rollback [name]: put the files of an earlier update's backup back (administrators, own password)."""
    if not term.can_administer():
        print("update: permission denied (administrators only)")
        return
    if term._automated_depth() > 0:
        print("update: scripts, plugins and apps cannot roll back")
        return
    names = backups_list()
    name = name or (names[0] if names else None)
    if not name:
        print("update: there is no backup to go back to")
        return
    try:
        files, added = rollback_files(name)
    except UpdateError as e:
        print("update: %s" % e)
        return
    print("Rolling back means: %d file(s) of the program are replaced by the copies in backups/%s%s." % (len(files), name, (" and %d file(s) the update added are removed" % len(added)) if added else ""))
    print("The files being replaced are saved first, so a rollback can itself be undone. Your ./home, config.cf and hosting.cf are not touched.")
    try:
        answer = input("Roll back to %s now? [y/N] " % name)
    except EOFError:
        return
    if answer.strip().lower() != "y":
        print("update: cancelled")
        return
    if not term._reauth("Your password (this replaces the program files): "):
        return
    clean_seal = _guard_clean(term)
    root = os.path.dirname(os.path.abspath(core.__file__))
    try:
        changed, backup = apply(files, current(), prefix="rollback")
        for rel in added:
            target = os.path.join(root, *rel.split("/"))
            if os.path.isfile(target) and not os.path.islink(target):
                bpath = os.path.join(backup, *rel.split("/"))
                os.makedirs(os.path.dirname(bpath), exist_ok=True)
                shutil.copy2(target, bpath)
                os.unlink(target)
                changed.append(rel)
    except UpdateError as e:
        print("update: %s" % e)
        return
    try:
        os.unlink(os.path.join(root, STATE_FILE))
    except OSError:
        pass
    print("rolled back %d file(s). The files that were replaced are in %s" % (len(changed), os.path.relpath(backup)))
    if clean_seal:
        print("Boot Guard: the restored program files are sealed." if term.boot_seal(term.current_user) else "Boot Guard could not be re-sealed: an administrator runs `boot seal`.")
    else:
        print("Boot Guard was not clean before, so it was NOT re-sealed. Review `boot status`, then run `boot seal`.")
    print("Restart TerminalOS to run the restored version.")
