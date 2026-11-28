"""
TerminalOS backups (the `sysbackup` command; the host makes them on a timer with host_backup_hours).

    sysbackup create [--no-secrets]    pack ./home into backups/terminalos-<time>.tar.gz   (administrators, own password)
    sysbackup list | info <name>       what exists / what one archive holds
    sysbackup restore <name>           put an archive back                                   (default administrator only)
    sysbackup delete <name>

A backup holds every account's files and the account / admin / root-password / seal files, so the archive is as
sensitive as ./home itself: the folder backups/ and every archive are readable by their owner only (0700 / 0600).
--no-secrets leaves the password files out (a restore then keeps the ones of the running system).
Per-user venv folders are not saved (pip rebuilds them).

Restoring never extracts blindly: the whole archive is checked first (only plain files and folders, no absolute or
`..` names, no links, bounded size and count), unpacked into a staging folder next to ./home, and only then swapped in.
The old ./home is kept as home.before-restore-<time>. Boot Guard will report that the privilege files changed:
an administrator reviews and runs `boot seal`.
"""
import io
import json
import os
import re
import shutil
import tarfile
import time

import main as core

BACKUP_DIR = "backups"                       # next to main.py, NOT inside ./home (so a backup never contains backups)
NAME_RE = re.compile(r"^terminalos-\d{8}-\d{6}(-\d+)?\.tar\.gz$")
PRIVILEGE = (".passwd", ".admins", ".root_pw", ".boot_seal")        # read under the account lock, stored as given
SKIP_TOP = {".passwd.lock", ".host_sessions.json"}                   # state of running processes
MAX_MEMBERS = 300_000
MAX_BYTES = 4 << 30
MANIFEST = "backup.json"


def backup_dir(term):
    return os.path.join(os.path.dirname(os.path.abspath(core.__file__)), BACKUP_DIR)


def _ensure_dir(term):
    path = backup_dir(term)
    os.makedirs(path, mode=0o700, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def list_backups(term):
    """[(name, size, mtime)] newest first."""
    path = backup_dir(term)
    rows = []
    try:
        for name in os.listdir(path):
            if NAME_RE.match(name):
                st = os.stat(os.path.join(path, name))
                rows.append((name, st.st_size, st.st_mtime))
    except OSError:
        pass
    return sorted(rows, key=lambda r: r[2], reverse=True)


def prune(term):
    keep = max(1, int(term.config.get("backup_keep", 7)))
    gone = []
    for name, _size, _m in list_backups(term)[keep:]:
        try:
            os.remove(os.path.join(backup_dir(term), name))
            gone.append(name)
        except OSError:
            pass
    return gone


def _privilege_bytes(term):
    """The privilege files as they are right now, read under the cross-process account lock."""
    out = {}
    with term._accounts_txn():
        for name in PRIVILEGE:
            try:
                with open(os.path.join(term.home_root, name), "rb") as f:
                    out[name] = f.read()
            except OSError:
                pass
    return out


def create(term, secrets=True):
    """Make one archive. Returns (path, files, bytes). Raises OSError / RuntimeError with a readable message."""
    folder = _ensure_dir(term)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    name, n = f"terminalos-{stamp}.tar.gz", 1
    while os.path.exists(os.path.join(folder, name)):
        n += 1
        name = f"terminalos-{stamp}-{n}.tar.gz"
    final = os.path.join(folder, name)
    part = final + ".part"
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    files = total = 0
    try:
        with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
            def clean(info):
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mode = 0o700 if info.isdir() else 0o600
                return info

            def add_bytes(arc, data):
                info = tarfile.TarInfo(arc)
                info.size = len(data)
                info.mtime = int(time.time())
                info.mode = 0o600
                tar.addfile(info, io.BytesIO(data))

            priv = _privilege_bytes(term) if secrets else {}
            home = term.home_root
            for dirpath, dirs, names in os.walk(home, topdown=True, followlinks=False):
                rel_dir = os.path.relpath(dirpath, home)
                depth = 0 if rel_dir == "." else rel_dir.count(os.sep) + 1
                dirs[:] = sorted(d for d in dirs
                                 if not os.path.islink(os.path.join(dirpath, d)) and not (depth == 1 and d == "venv"))
                if depth:
                    tar.add(dirpath, arcname="home/" + rel_dir.replace(os.sep, "/"), recursive=False, filter=clean)
                for fname in sorted(names):
                    if depth == 0 and (fname in PRIVILEGE or fname in SKIP_TOP):
                        continue
                    if fname.endswith((".tmp", ".part")):
                        continue
                    full = os.path.join(dirpath, fname)
                    if os.path.islink(full) or not os.path.isfile(full):
                        continue
                    arc = "home/" + (fname if depth == 0 else rel_dir.replace(os.sep, "/") + "/" + fname)
                    tar.add(full, arcname=arc, recursive=False, filter=clean)
                    files += 1
                    try:
                        total += os.path.getsize(full)
                    except OSError:
                        pass
            for pname, data in priv.items():
                add_bytes("home/" + pname, data)
                files += 1
            manifest = {"version": 1, "created": time.strftime("%Y-%m-%d %H:%M:%S"), "secrets": bool(secrets),
                        "files": files, "bytes": total, "computer": getattr(term, "system_name", "")}
            add_bytes(MANIFEST, json.dumps(manifest).encode())
        os.replace(part, final)
    except BaseException:
        try:
            os.remove(part)
        except OSError:
            pass
        raise
    prune(term)
    return final, files, total


def _safe_member(info):
    """Is this archive member something a restore may create? (plain file / folder, a clean relative name)."""
    name = info.name
    if name == MANIFEST:
        return info.isfile()
    if not (info.isfile() or info.isdir()):
        return False
    if (not name.startswith("home/") and name != "home") or name.startswith("/") or "\\" in name:
        return False
    if any(c in name for c in "\x00\r\n") or any(ord(c) < 32 for c in name):
        return False
    parts = name.split("/")
    return all(p not in ("", ".", "..") for p in parts)


def inspect(path):
    """Check a whole archive without extracting. Returns (manifest dict, files, bytes). Raises ValueError."""
    members = files = total = 0
    manifest = None
    try:
        with tarfile.open(path, "r:gz") as tar:
            for info in tar:
                members += 1
                if members > MAX_MEMBERS:
                    raise ValueError("the archive has too many entries")
                if not _safe_member(info):
                    raise ValueError("the archive holds something a backup never contains (%r)" % info.name[:60])
                if info.isfile():
                    files += 1
                    total += info.size
                    if total > MAX_BYTES:
                        raise ValueError("the archive is too big")
                    if info.name == MANIFEST:
                        try:
                            manifest = json.loads(tar.extractfile(info).read(65536).decode("utf-8"))
                        except (ValueError, OSError):
                            raise ValueError("the archive's manifest is damaged")
    except (tarfile.TarError, OSError, EOFError) as e:
        raise ValueError("not a readable backup archive (%s)" % type(e).__name__)
    if not isinstance(manifest, dict) or manifest.get("version") != 1:
        raise ValueError("this is not a TerminalOS backup (no manifest)")
    return manifest, files, total


def _live_sessions(term):
    """People connected to a host process of this installation right now (from home/.host_sessions.json)."""
    try:
        with open(os.path.join(term.home_root, core.HOST_SESSIONS_FILE), "r", encoding="utf-8") as f:
            data = json.load(f)
        os.kill(int(data.get("pid", 0)), 0)                 # the file of a dead host says nothing
        return len(data.get("sessions", []))
    except (OSError, ValueError, TypeError, ProcessLookupError):
        return 0


def restore(term, name):
    """Replace ./home by the archive. Returns (ok, message). The caller has already asked for the password."""
    if not NAME_RE.match(name or ""):
        return False, "give the file name from `sysbackup list` (not a path)"
    path = os.path.join(backup_dir(term), name)
    if not os.path.isfile(path) or os.path.islink(path):
        return False, "no such backup"
    try:
        manifest, files, total = inspect(path)
    except ValueError as e:
        return False, str(e)
    if _live_sessions(term):
        return False, "visitors are connected to the host; stop it first (host stop)"
    home = term.home_root
    parent = os.path.dirname(home)
    try:
        if shutil.disk_usage(parent).free < total * 1.2 + (16 << 20):
            return False, "not enough free disk space to unpack it"
    except OSError:
        pass
    stamp = time.strftime("%Y%m%d-%H%M%S")
    stage = f"{home}.restore-{stamp}-{os.getpid()}"
    old = f"{home}.before-restore-{stamp}"
    n = 1
    while os.path.exists(old):
        n += 1
        old = f"{home}.before-restore-{stamp}-{n}"
    os.makedirs(stage, mode=0o700)
    try:
        with tarfile.open(path, "r:gz") as tar:
            for info in tar:
                if info.name == MANIFEST:
                    continue
                rel = info.name[len("home/"):] if info.name != "home" else ""
                target = os.path.join(stage, *rel.split("/")) if rel else stage
                real = os.path.realpath(target)
                if real != os.path.realpath(stage) and not real.startswith(os.path.realpath(stage) + os.sep):
                    raise ValueError("an entry would leave the folder")
                if info.isdir():
                    os.makedirs(target, mode=0o700, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
                src = tar.extractfile(info)
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
                with os.fdopen(fd, "wb") as out:
                    shutil.copyfileobj(src, out, 1 << 20)
        if not manifest.get("secrets"):                     # the archive has no password files: keep this system's
            for pname in PRIVILEGE:
                src = os.path.join(home, pname)
                if os.path.isfile(src) and not os.path.exists(os.path.join(stage, pname)):
                    shutil.copy2(src, os.path.join(stage, pname))
        with term._lock:
            os.rename(home, old)
            try:
                os.rename(stage, home)
            except OSError:
                os.rename(old, home)                        # put everything back
                raise
        term._boot_log("restore", f"by {term.current_user}: {name}; old data kept as {os.path.basename(old)}")
    except (OSError, ValueError, tarfile.TarError) as e:
        shutil.rmtree(stage, ignore_errors=True)
        return False, "restore failed, nothing was changed (%s)" % (e if isinstance(e, ValueError) else type(e).__name__)
    term.users, term.admins = {}, []
    term._failed_logins.clear()
    term._load_users()
    term._load_admins()
    term._storage_cache = {}
    return True, os.path.basename(old)


def command(term, args):
    """sysbackup create [--no-secrets] | list | info <name> | restore <name> | delete <name>"""
    if term.remote:
        print("sysbackup: not available in a remote session")
        return
    if term.live:
        print("sysbackup: not available in a live session")
        return
    if not term.can_administer():
        print("sysbackup: administrators only")
        return
    if term._automated_depth() > 0:
        print("sysbackup: scripts, plugins and apps cannot make or restore backups")
        return
    action = args[0].lower() if args else "list"
    mb = lambda n: "%.2f MB" % (n / 1048576)
    if action == "create" and len(args) in (1, 2) and (len(args) == 1 or args[1] == "--no-secrets"):
        secrets = len(args) == 1
        if secrets and not term._reauth("Your password (the backup contains the account files): "):
            return
        try:
            path, files, total = create(term, secrets=secrets)
        except (OSError, RuntimeError) as e:
            print("sysbackup: could not write the backup (%s)" % (getattr(e, "strerror", None) or e))
            return
        print(f"Saved {os.path.basename(path)}: {files} files, {mb(total)} of data, {mb(os.path.getsize(path))} packed.")
        print("It is readable by you only; keep it as safe as home/ itself." if secrets else "No password files are inside.")
    elif action == "list":
        rows = list_backups(term)
        if not rows:
            print("No backups yet. Make one with: sysbackup create")
        for name, size, mtime in rows:
            print(f"{name:<36} {mb(size):>10}  {time.strftime('%Y-%m-%d %H:%M', time.localtime(mtime))}")
    elif action == "info" and len(args) == 2 and NAME_RE.match(args[1]):
        try:
            manifest, files, total = inspect(os.path.join(backup_dir(term), args[1]))
        except ValueError as e:
            print(f"sysbackup: {e}")
            return
        print(f"{args[1]}: made {manifest.get('created')} on '{manifest.get('computer')}', {files} files, {mb(total)};"
              f" password files {'included' if manifest.get('secrets') else 'NOT included'}")
    elif action == "delete" and len(args) == 2 and NAME_RE.match(args[1]):
        try:
            os.remove(os.path.join(backup_dir(term), args[1]))
            print("Deleted.")
        except OSError as e:
            print(f"sysbackup: {e.strerror}")
    elif action == "restore" and len(args) == 2:
        if not term.can_factory_reset():
            print("sysbackup: only the default administrator can restore a backup")
            return
        print("This REPLACES every account and file of this system by the backup. The current data is kept as")
        print("home.before-restore-<time> next to it, and you are logged out.")
        if not term._reauth():
            return
        if input("Type RESTORE (capital letters) to continue: ").strip() != "RESTORE":
            print("sysbackup: cancelled")
            return
        ok, result = restore(term, args[1])
        if not ok:
            print(f"sysbackup: {result}")
            return
        print(f"Restored. Your previous data is in {result}.")
        print("Boot Guard will report that the account files changed: log in as an administrator and run `boot seal`.")
        term.current_user = None
        term.running = False
    else:
        print("usage: sysbackup create [--no-secrets] | list | info <name> | restore <name> | delete <name>")
