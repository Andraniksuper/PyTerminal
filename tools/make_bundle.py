#!/usr/bin/env python3
"""Build the one-click download of TerminalOS: the project's tracked files + a standalone Python + a launcher.

    python tools/make_bundle.py --target mac-arm64          (also: mac-x64, windows, linux)
    python tools/make_bundle.py --target linux --python-archive some.tar.gz --out dist/x.zip     (offline / tests)

Nothing is compiled: the program stays plain .py files, so `update`, Boot Guard, the plugin sandbox and the
teaching purpose work exactly as in a normal install. The bundle only adds the official standalone Python build
(github.com/astral-sh/python-build-standalone, release pinned below, SHA-256 checked) in ./python, and a launcher
that starts `main.py` with it. The result is TerminalOS-<version>-<target>.zip with one top folder, TerminalOS/.
Standard library only. GitHub Actions (.github/workflows/bundle.yml) runs this for every target.
"""
import argparse
import hashlib
import io
import os
import re
import stat
import subprocess
import sys
import tarfile
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PBS_TAG = "20261201"
PBS_PY = "3.12.16"
PBS_URL = "https://github.com/astral-sh/python-build-standalone/releases/download/%s/%s"
# target -> (file name at the pinned release, SHA-256 published in that release's SHA256SUMS, kind of launcher)
TARGETS = {
    "mac-arm64": ("cpython-%s+%s-aarch64-apple-darwin-install_only.tar.gz" % (PBS_PY, PBS_TAG),
                  "0e261d16dc690890b864c7e4895dd353b2b90d53177822ad3c16c5949e1417c2", "mac"),
    "mac-x64": ("cpython-%s+%s-x86_64-apple-darwin-install_only.tar.gz" % (PBS_PY, PBS_TAG),
                "5f511089f588c511ed3c26bbbc1de5047dcbead229d2a715160f4dd159c0180e", "mac"),
    "windows": ("cpython-%s+%s-x86_64-pc-windows-msvc-install_only.tar.gz" % (PBS_PY, PBS_TAG),
                "67d952ecde2c1e0b8d1ccc2912944e44399a7b6d67e5d23184d63c8ae6e8f4fa", "windows"),
    "linux": ("cpython-%s+%s-x86_64-unknown-linux-gnu-install_only.tar.gz" % (PBS_PY, PBS_TAG),
              "ed82eead6b80ced86c75b6c7ecaa204e2dc4cb5b780eea0475f68414595afe55", "linux"),
}
TOP = "TerminalOS"
SKIP_PREFIXES = (".github/", "deploy/", "plugins-repo/", "testing/", "home/", "venv/")

MAC_LAUNCHER = """#!/bin/bash
# TerminalOS: double-click this file. It starts the program with the Python that is in the ./python folder.
cd "$(dirname "$0")" || exit 1
xattr -dr com.apple.quarantine . 2>/dev/null     # files from a download carry macOS's "downloaded" mark
exec ./python/bin/python3 main.py "$@"
"""
LINUX_LAUNCHER = """#!/bin/sh
# TerminalOS: run this file. It starts the program with the Python that is in the ./python folder.
cd "$(dirname "$0")" || exit 1
exec ./python/bin/python3 main.py "$@"
"""
WINDOWS_LAUNCHER = "@echo off\r\ncd /d \"%~dp0\"\r\npython\\python.exe main.py %*\r\nif errorlevel 1 pause\r\n"

README = """TerminalOS - start here
=======================

1. Unzip this download (keep the folder together; it holds your accounts and files too).
2. Start it:
@@START@@
3. The first start shows the Install screen: make your account, then log in.

Nothing else has to be installed: the Python it needs is in the "python" folder.
Your data stays in the "home" folder next to this file. To update later, type `update` inside TerminalOS.
Source code and guides: https://github.com/Andraniksuper/PyTerminal
"""
START_TEXT = {
    "mac": ('   Double-click "Start TerminalOS.command".\n'
            '   The first time macOS may say it cannot check the file: right-click it, choose Open, then Open again.\n'
            '   (Or open the Terminal app and run:  bash "Start TerminalOS.command")'),
    "windows": ('   Double-click "Start TerminalOS.bat".\n'
                '   If Windows shows "Windows protected your PC", choose More info, then Run anyway.'),
    "linux": '   Run ./start-terminalos.sh   (from a file manager: right-click, Run; or in a terminal: sh start-terminalos.sh)',
}


def tracked_files():
    out = subprocess.run(["git", "ls-files", "-z"], cwd=HERE, check=True, capture_output=True).stdout
    names = [n for n in out.decode("utf-8").split("\0") if n]
    return sorted(n for n in names if not n.startswith(SKIP_PREFIXES) and not os.path.basename(n).startswith("._"))


def version():
    with open(os.path.join(HERE, "main.py"), encoding="utf-8") as f:
        m = re.search(r'^VERSION = "([^"]+)"', f.read(), re.M)
    return m.group(1) if m else "dev"


def fetch(name, sha, cache):
    os.makedirs(cache, exist_ok=True)
    path = os.path.join(cache, name)
    if not os.path.isfile(path):
        url = PBS_URL % (PBS_TAG, name.replace("+", "%2B"))
        print("downloading", url, flush=True)
        with urllib.request.urlopen(url, timeout=120) as r, open(path + ".part", "wb") as f:
            while True:
                chunk = r.read(1 << 20)
                if not chunk:
                    break
                f.write(chunk)
        os.replace(path + ".part", path)
    return path


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def add_bytes(z, arcname, data, mode=0o644):
    info = zipfile.ZipInfo(arcname, date_time=(2026, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = (stat.S_IFREG | mode) << 16
    z.writestr(info, data)


def add_python(z, archive):
    """Copy the standalone Python (tar.gz with a top folder 'python/') into the zip, keeping modes and links."""
    count = 0
    with tarfile.open(archive, "r:gz") as tf:
        for m in tf:
            name = m.name.lstrip("./")
            if not name.startswith("python") or ".." in name.split("/") or name.startswith("/"):
                raise SystemExit("unexpected path in the Python archive: " + m.name)
            arc = TOP + "/" + name
            if m.isdir():
                continue
            if m.issym():
                info = zipfile.ZipInfo(arc, date_time=(2026, 1, 1, 0, 0, 0))
                info.external_attr = (stat.S_IFLNK | 0o755) << 16
                z.writestr(info, m.linkname)
            elif m.isfile():
                data = tf.extractfile(m).read()
                add_bytes(z, arc, data, 0o755 if m.mode & 0o111 else 0o644)
            else:
                continue
            count += 1
    return count


def build(target, archive, out):
    kind = TARGETS[target][2]
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        files = tracked_files()
        for rel in files:
            path = os.path.join(HERE, rel)
            if not os.path.isfile(path) or os.path.islink(path):
                continue
            with open(path, "rb") as f:
                add_bytes(z, TOP + "/" + rel, f.read(), 0o755 if os.access(path, os.X_OK) else 0o644)
        n = add_python(z, archive)
        if kind == "mac":
            add_bytes(z, TOP + "/Start TerminalOS.command", MAC_LAUNCHER.encode(), 0o755)
        elif kind == "linux":
            add_bytes(z, TOP + "/start-terminalos.sh", LINUX_LAUNCHER.encode(), 0o755)
        else:
            add_bytes(z, TOP + "/Start TerminalOS.bat", WINDOWS_LAUNCHER.encode())
        add_bytes(z, TOP + "/READ ME FIRST.txt", README.replace("@@START@@", START_TEXT[kind]).encode("utf-8"))
    return len(files), n


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--target", required=True, choices=sorted(TARGETS))
    ap.add_argument("--python-archive", help="use this Python tar.gz instead of downloading (its SHA-256 is not pinned then)")
    ap.add_argument("--out", help="output zip (default dist/TerminalOS-<version>-<target>.zip)")
    ap.add_argument("--cache", default=os.path.join(HERE, "dist", "cache"))
    args = ap.parse_args(argv)
    name, sha, _ = TARGETS[args.target]
    if args.python_archive:
        archive = args.python_archive
    else:
        archive = fetch(name, sha, args.cache)
        if sha256_of(archive) != sha:
            os.remove(archive)
            raise SystemExit("the downloaded Python does not match its pinned SHA-256: refusing to build")
    out = args.out or os.path.join(HERE, "dist", "TerminalOS-%s-%s.zip" % (version(), args.target))
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    nfiles, npy = build(args.target, archive, out)
    digest = sha256_of(out)
    with open(out + ".sha256", "w") as f:
        f.write(digest + "\n")
    print("built %s: %d project files + %d Python files, %.1f MB, sha256 %s" % (out, nfiles, npy, os.path.getsize(out) / 1e6, digest))
    return 0


if __name__ == "__main__":
    sys.exit(main())
