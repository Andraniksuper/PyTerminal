"""Sign (or check) the update manifest of the files currently staged in Git.

    git add -A && python tools/sign_update.py        writes UPDATE.sig  (then: git add UPDATE.sig)
    git add -A && python tools/sign_update.py --check  verifies UPDATE.sig against the staged files with the public key
                                                       that updater.py carries

The signature covers one line per tracked file (`path<TAB>git blob sha`, UPDATE.sig excluded): exactly what `update install`
rebuilds from GitHub's file list of a commit. The private key is an RSA key kept OUTSIDE this folder
(~/.pyterminal-update-key.pem, or the path in PYTERMINAL_UPDATE_KEY); it is only handed to `openssl`. Needs git and openssl.
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
KEY = os.environ.get("PYTERMINAL_UPDATE_KEY") or os.path.expanduser("~/.pyterminal-update-key.pem")


def staged_tree():
    out = subprocess.run(["git", "ls-files", "-s", "-z"], cwd=ROOT, capture_output=True, check=True).stdout.decode("utf-8")
    tree = {}
    for rec in out.split("\0"):
        if not rec:
            continue
        meta, path = rec.split("\t", 1)
        mode, sha, _stage = meta.split()
        if mode in ("100644", "100755"):
            tree[path] = (sha, mode, "blob")
        else:
            sys.exit("unexpected entry in the index: %s (mode %s)" % (path, mode))
    return tree


def main():
    import updater                                   # reads main.py's VERSION; fine on the real folder (nothing is started)
    text = updater.manifest_text(staged_tree())
    sig_path = os.path.join(ROOT, updater.SIG_FILE)
    if "--check" in sys.argv:
        try:
            sig = json.load(open(sig_path))["sig"]
        except (OSError, ValueError, KeyError):
            sys.exit("UPDATE.sig is missing or unreadable")
        if updater.rsa_verify(text, sig):
            print("UPDATE.sig matches the staged files")
            return
        sys.exit("UPDATE.sig does NOT match the staged files: run  python tools/sign_update.py")
    if not os.path.isfile(KEY):
        sys.exit("the signing key %s does not exist" % KEY)
    res = subprocess.run(["openssl", "dgst", "-sha256", "-sign", KEY], input=text.encode("utf-8"), capture_output=True)
    if res.returncode != 0 or not res.stdout:
        sys.exit("openssl could not sign: %s" % res.stderr.decode("utf-8", "replace")[:200])
    sig = res.stdout.hex()
    if not updater.rsa_verify(text, sig):
        sys.exit("the signature does not verify with the key in updater.py (wrong key?)")
    with open(sig_path, "w", encoding="utf-8") as f:
        json.dump({"v": 1, "sig": sig}, f)
        f.write("\n")
    print("wrote UPDATE.sig for %d files" % len(text.splitlines()))


if __name__ == "__main__":
    main()
