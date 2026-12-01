#!/usr/bin/env python3
"""Pull the newest TerminalOS backup from a server to this computer (run it on your Mac).

    python3 tools/pull_backup.py claude@server.andracompany.com
    python3 tools/pull_backup.py claude@server.andracompany.com --dir ~/PyTerminal-backups --keep 10

What it does, in order:
  1. asks the server (over ssh) for the newest backups/terminalos-*.tar.gz that `sysbackup create` / host_backup_hours made,
  2. asks the server for that file's SHA-256, copies the file (scp) to a .part file here,
  3. only when the SHA-256 of the copy equals the server's, and the file really is a gzip tar, renames it into place
     (mode 0600), and deletes the oldest copies beyond --keep.
Nothing is ever unpacked or run; it only needs ssh access you already have (key login). It never sends anything but the
file names it asked for, and it never touches the server's files. Standard library only.

Restoring is a separate, deliberate step on the machine that should get the data: `sysbackup restore` (see the user guide).
"""
import argparse
import hashlib
import os
import re
import shlex
import subprocess
import sys
import tarfile

NAME_RE = re.compile(r"^terminalos-[0-9A-Za-z_.-]{1,60}\.tar\.gz$")
REMOTE_DIR_RE = re.compile(r"^[A-Za-z0-9_./~-]{1,200}$")
TARGET_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}@[A-Za-z0-9.-]{1,253}$|^[A-Za-z0-9.-]{1,253}$")


class PullError(Exception):
    pass


def run_ssh(ssh, target, command, timeout=60):
    """Run one command on the server. `ssh` is the ssh program (a list); the command is one string for the remote shell."""
    proc = subprocess.run(list(ssh) + ["-o", "BatchMode=yes", "--", target, command], capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise PullError("ssh failed: " + (proc.stderr.strip().splitlines() or ["no answer"])[-1][:200])
    return proc.stdout


def run_scp(scp, target, remote_path, local_path, timeout=900):
    proc = subprocess.run(list(scp) + ["-o", "BatchMode=yes", "-q", "--", "%s:%s" % (target, remote_path), local_path], capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise PullError("scp failed: " + (proc.stderr.strip().splitlines() or ["no answer"])[-1][:200])


def newest_remote(ssh, target, remote_dir):
    """Name of the newest backup in `remote_dir` on the server."""
    out = run_ssh(ssh, target, "ls -1t %s | head -20" % (shlex.quote(remote_dir.rstrip("/") + "/") + "terminalos-*.tar.gz"))
    names = [os.path.basename(l.strip()) for l in out.splitlines() if l.strip()]
    names = [n for n in names if NAME_RE.match(n)]
    if not names:
        raise PullError("no backups found in %s on the server (make one there with: sysbackup create)" % remote_dir)
    return names[0]


def remote_sha256(ssh, target, remote_path):
    out = run_ssh(ssh, target, "sha256sum %s 2>/dev/null || shasum -a 256 %s" % (shlex.quote(remote_path), shlex.quote(remote_path)))
    digest = (out.split() or [""])[0].lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise PullError("the server did not return a SHA-256")
    return digest


def local_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def prune(folder, keep):
    mine = sorted(n for n in os.listdir(folder) if NAME_RE.match(n))
    removed = mine[:-keep] if keep > 0 else []
    for n in removed:
        os.remove(os.path.join(folder, n))
    return removed


def pull(target, remote_dir, folder, keep, ssh=("ssh",), scp=("scp",), out=print):
    """Returns the local path of the newest backup. Raises PullError."""
    if not TARGET_RE.match(target) or not REMOTE_DIR_RE.match(remote_dir) or ".." in remote_dir.split("/"):
        raise PullError("that server or folder name is not allowed")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    name = newest_remote(ssh, target, remote_dir)
    remote_path = remote_dir.rstrip("/") + "/" + name
    digest = remote_sha256(ssh, target, remote_path)
    final = os.path.join(folder, name)
    if os.path.isfile(final) and local_sha256(final) == digest:
        out("Already have %s (checksum matches)." % name)
        prune(folder, keep)
        return final
    part = final + ".part"
    try:
        run_scp(scp, target, remote_path, part)
        if local_sha256(part) != digest:
            raise PullError("the copy does not match the server's checksum; it was discarded")
        try:
            with tarfile.open(part, "r:gz") as tf:
                tf.next()
        except (tarfile.TarError, OSError, EOFError):
            raise PullError("the file is not a valid .tar.gz; it was discarded")
        os.chmod(part, 0o600)
        os.replace(part, final)
    finally:
        if os.path.exists(part):
            os.remove(part)
    removed = prune(folder, keep)
    out("Saved %s (%d kB, SHA-256 %s...)." % (final, os.path.getsize(final) // 1024, digest[:12]))
    if removed:
        out("Removed %d older copy/copies (keeping %d)." % (len(removed), keep))
    return final


def main(argv=None):
    ap = argparse.ArgumentParser(description="Pull the newest TerminalOS backup from a server (checksum-verified).")
    ap.add_argument("server", help="user@host (the account that runs TerminalOS on the server)")
    ap.add_argument("--remote-dir", default="terminalos/backups", help="the server's backups folder (default: terminalos/backups)")
    ap.add_argument("--dir", default=os.path.expanduser("~/PyTerminal-backups"), help="where to keep the copies (default: ~/PyTerminal-backups)")
    ap.add_argument("--keep", type=int, default=7, help="copies to keep here (default 7)")
    ap.add_argument("--ssh", default="ssh", help="the ssh program (default: ssh)")
    ap.add_argument("--scp", default="scp", help="the scp program (default: scp)")
    args = ap.parse_args(argv)
    if not 1 <= args.keep <= 365:
        print("--keep must be 1-365")
        return 2
    try:
        pull(args.server, args.remote_dir, os.path.expanduser(args.dir), args.keep, shlex.split(args.ssh), shlex.split(args.scp))
    except PullError as e:
        print("pull_backup: %s" % e)
        return 1
    except (subprocess.TimeoutExpired, OSError) as e:
        print("pull_backup: %s" % e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
