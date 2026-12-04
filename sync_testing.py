#!/usr/bin/env python3
"""Rebuild ./testing as a fresh install from git: every file the project tracks, nothing else.

    source venv/bin/activate && python sync_testing.py            (rebuild; does nothing while testing/ holds an install)
    source venv/bin/activate && python sync_testing.py --force    (wipe even an installed testing/ and rebuild it fresh)

What a git clone contains is what .gitignore does not exclude, so this copies the project minus:
.claude/, home/ (accounts and user files), venv/, __pycache__/, *.pyc, security_tests/work/, .DS_Store, ._* files,
home.backup-* folders (factory-reset backups) and testing/ itself. The old testing/ is deleted first, so anything made
while testing in it (accounts, a home/ folder, edited files) is gone: that is the point, it is "installed for the first time".

Run the app there instead of in the real project:
    source venv/bin/activate && cd testing && python main.py        (the venv python works from any folder)
It starts with an empty home/, so the installer shows up first.
Stdlib only.
"""
import fnmatch
import os
import shutil
import stat
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(HERE, "testing")
SKIP_DIRS = {".claude", "home", "venv", "__pycache__", "testing", ".git", "plugins-repo", "dist"}
SKIP_PATHS = {os.path.join("security_tests", "work")}
SKIP_FILES = ("*.pyc", ".DS_Store", "._*")
SKIP_DIR_GLOBS = ("home.backup-*",)


def skipped(rel, is_dir):
    name = os.path.basename(rel)
    if is_dir:
        return name in SKIP_DIRS or rel in SKIP_PATHS or any(fnmatch.fnmatch(name, g) for g in SKIP_DIR_GLOBS)
    return any(fnmatch.fnmatch(name, g) for g in SKIP_FILES)


def has_install():
    """True if testing/ holds an installed system (accounts) that someone is using."""
    return os.path.isfile(os.path.join(TARGET, "home", ".passwd"))


def sync(force=False):
    if has_install() and not force:
        return None                                       # a kept install: leave it alone (use --force to reset)
    if os.path.basename(TARGET) != "testing" or os.path.dirname(TARGET) != HERE:      # never delete anything else
        raise SystemExit("refusing: unexpected target " + TARGET)
    if os.path.lexists(TARGET):
        if os.path.islink(TARGET) or not os.path.isdir(TARGET):
            os.remove(TARGET)
        else:
            shutil.rmtree(TARGET)
    count = 0
    for base, dirs, files in os.walk(HERE):
        rel_base = os.path.relpath(base, HERE)
        rel_base = "" if rel_base == "." else rel_base
        dirs[:] = [d for d in dirs if not skipped(os.path.join(rel_base, d), True)]
        for d in dirs:
            os.makedirs(os.path.join(TARGET, rel_base, d), exist_ok=True)
        os.makedirs(os.path.join(TARGET, rel_base), exist_ok=True)
        for f in files:
            if skipped(os.path.join(rel_base, f), False):
                continue
            src = os.path.join(base, f)
            if os.path.islink(src):
                os.symlink(os.readlink(src), os.path.join(TARGET, rel_base, f))
            else:
                dst = os.path.join(TARGET, rel_base, f)
                shutil.copyfile(src, dst)                           # content only: no extended attributes (no ._ files)
                os.chmod(dst, stat.S_IMODE(os.stat(src).st_mode))   # keeps the executable bit (TerminalOS.app)
            count += 1
    return count


if __name__ == "__main__":
    n = sync(force="--force" in sys.argv)
    if n is None:
        print("testing/ holds an install you are using: left alone. Reset it with:  python sync_testing.py --force")
    else:
        print("testing/ rebuilt as a fresh install: %d files, no home/, no venv" % n)
    sys.exit(0)
