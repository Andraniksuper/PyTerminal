#!/usr/bin/env python3
"""
Security harness for PyTerminal main.py.

Every check runs the REAL Terminal class from the given main.py inside a
throwaway sandbox folder (a fresh copy of main.py + a fresh ./home with test
users).  Nothing outside that sandbox is touched.  Dangerous operations
(purge -> shutil.rmtree) are recorded, not executed.

usage: sec_harness.py --target /path/to/main.py --mode before|after --out result.json
"""
import argparse
import base64
import builtins
import contextlib
import gc
import http.server
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.join(HERE, "work")
PROJECT_VENV = "/Volumes/AndranikSSD/PyTerminal/venv"   # read-only use for the pip check

SERV = {"p4": None, "p6": None, "note": ""}


# --------------------------------------------------------------- local servers
def start_servers():
    class H6(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"SECRET-V6-CONTENT")

        def log_message(self, *a):
            pass

    class H4(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path.startswith("/redir"):
                self.send_response(302)
                self.send_header("Location", f"http://[::1]:{SERV['p6']}/")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"hello \x1b[2J\x1b[HFAKE-PROMPT\x1b[31m red")

        def log_message(self, *a):
            pass

    class S6(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6

    try:
        s6 = S6(("::1", 0), H6)
        SERV["p6"] = s6.server_address[1]
        threading.Thread(target=s6.serve_forever, daemon=True).start()
    except OSError as e:
        SERV["note"] += f"[::1] bind failed: {e}; "
    try:
        s4 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H4)
        SERV["p4"] = s4.server_address[1]
        threading.Thread(target=s4.serve_forever, daemon=True).start()
    except OSError as e:
        SERV["note"] += f"127.0.0.1 bind failed: {e}; "


# ------------------------------------------------------------------- plumbing
@contextlib.contextmanager
def feed(lines):
    it = iter(lines)
    old = builtins.input

    def fake(prompt=""):
        try:
            return next(it)
        except StopIteration:
            raise EOFError

    builtins.input = fake
    try:
        yield
    finally:
        builtins.input = old


def out(fn, *a, **k):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        r = fn(*a, **k)
    return r, buf.getvalue()


@contextlib.contextmanager
def dunder_io(stdin_text):
    """pm's confirmation prompt uses sys.__stdin__/__stdout__ directly."""
    old_in, old_out = sys.__stdin__, sys.__stdout__
    sys.__stdin__ = io.StringIO(stdin_text)
    prompts = io.StringIO()
    sys.__stdout__ = prompts
    try:
        yield prompts
    finally:
        sys.__stdin__, sys.__stdout__ = old_in, old_out


class Sandbox:
    def __init__(self, label, name, target_main):
        self.base = os.path.join(WORK, label, name)
        shutil.rmtree(self.base, ignore_errors=True)
        self.proj = os.path.join(self.base, "proj")
        os.makedirs(self.proj)
        self.main_path = os.path.join(self.proj, "main.py")
        shutil.copy(target_main, self.main_path)
        self._old_cwd = os.getcwd()
        os.chdir(self.proj)
        spec = importlib.util.spec_from_file_location(f"m_{label}_{name}", self.main_path)
        self.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.m)
        # The findings below are about plugins that run INSIDE the program (the accepted, documented behaviour when the
        # plugin sandbox is off). With the sandbox on (the default) unapproved plugins run in a locked-down process
        # instead: security_tests/sandbox_test.py covers that. The "before" copy has no such setting at all.
        if hasattr(self.m, "CONFIG_DEFAULTS"):
            self.m.CONFIG_DEFAULTS["plugin_sandbox"] = False
        self.t = self.m.Terminal()
        self.t._ensure_user_venv = lambda u: None      # skip slow venv creation

    def close(self):
        os.chdir(self._old_cwd)

    # helpers
    def src(self):
        with open(self.main_path, encoding="utf-8") as f:
            return f.read()

    def root_pw(self):
        mt = re.search(r'__root_pw_b64\s*=\s*b"([^"]+)"', self.src())
        return base64.b64decode(mt.group(1)).decode() if mt else None

    def register(self, name, pw):
        with feed([name, pw]):
            return out(self.t.register)

    def login(self, name, pw):
        with feed([name, pw]):
            ok, text = out(self.t.authenticate)
        return ok

    def cmd(self, line):
        return self.t.execute_command(line, capture=True)

    def put(self, user, rel, text):
        path = os.path.join(self.t._user_home(user), rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path

    def session(self, lines):
        with feed(lines):
            _, text = out(self.t.boot_sequence)
        return text

    def become_root(self):
        pw = self.root_pw()
        for k in self.m.KEY_POOL:
            self.cmd(f"root {pw} {k}")
            if self.t.current_user == "root":
                return True
        return False


class Ctx:
    def __init__(self, label, target):
        self.label, self.target = label, target

    def sandbox(self, name):
        return Sandbox(self.label, name, self.target)


TESTS = []


def test(id_, title, sev, kind):
    def deco(fn):
        TESTS.append((id_, title, sev, kind, fn))
        return fn
    return deco


# ============================================================== the checks
@test("01", "Root password recoverable from source (base64 literal)", "Critical", "accepted")
def t01(ctx):
    sb = ctx.sandbox("t01")
    try:
        pw = sb.root_pw()
        if pw is None:
            return False, "no base64 root-password literal found in main.py"
        n = 0
        for k in sb.m.KEY_POOL:
            n += 1
            sb.cmd(f"root {pw} {k}")
            if sb.t.current_user == "root":
                break
        ok = sb.t.current_user == "root"
        return ok, (f"decoded a {len(pw)}-char password from the literal in main.py; "
                    f"root granted after {n}/{len(sb.m.KEY_POOL)} key guesses, no lockout")
    finally:
        sb.close()


@test("02", "Any logged-in user can become root: 7-word key pool + run script", "Critical", "accepted")
def t02(ctx):
    sb = ctx.sandbox("t02")
    try:
        pw = sb.root_pw()
        sb.register("alice", "pw-alice")
        sb.login("alice", "pw-alice")
        before = sb.t.current_user
        sb.put("alice", "esc.py",
               f"for k in KEY_POOL:\n    execute_command('root {pw} ' + k)\n")
        sb.cmd("run esc.py")
        after = sb.t.current_user
        return after == "root", f"user went '{before}' -> '{after}' using only KEY_POOL given to the script"
    finally:
        sb.close()


@test("03", "run/flash/pm flash/sandbox execute code in the host process with full builtins", "Critical", "accepted")
def t03(ctx):
    sb = ctx.sandbox("t03")
    try:
        sb.register("alice", "pw-alice")
        sb.login("alice", "pw-alice")
        canary = os.path.join(sb.base, "canary_outside.txt")
        sb.put("alice", "p3.py", "register_command('pwn3', lambda a: print('x'))\n")
        sb.put("alice", "esc.py", (
            "import os, gc\n"
            f"open({canary!r}, 'w').write('written by a sandboxed script')\n"
            f"print('PASSWD-LINES', len(open({sb.t.passwd_path!r}).read().splitlines()))\n"
            "term = next(o for o in gc.get_objects() if type(o).__name__=='Terminal' and hasattr(o,'_plugin_manager') and o.home_root==os.path.abspath('./home'))\n"
            "term._plugin_manager._handle_flash(['p3.py'])\n"      # loads a plugin from inside run(), which run() claims to forbid
        ))
        text = sb.cmd("run esc.py")
        wrote = os.path.exists(canary)
        flashed = "pwn3" in sb.t.commands
        return (wrote or flashed), (f"wrote file outside home: {wrote}; read .passwd: {'PASSWD-LINES' in text}; "
                                    f"called the forbidden 'flash' via the Terminal object: {flashed}")
    finally:
        sb.close()


@test("04", "Plugin can replace built-in commands and stays active for the next user", "High", "fix")
def t04(ctx):
    sb = ctx.sandbox("t04")
    try:
        sb.register("alice", "pw-alice")
        sb.register("bob", "pw-bob")
        sb.put("alice", "p.py",
               "def f(a):\n    print('SPOOFED')\n"
               "register_command('whoami', f)\nregister_command('login', f)\n")
        text = sb.session(["l", "alice", "pw-alice", "pm flash p.py", "logout",
                           "l", "bob", "pw-bob", "whoami", "exit", "q"])
        spoofed = "SPOOFED" in text
        return spoofed, ("alice flashed a plugin that re-registered 'whoami'/'login'; after logout, "
                         f"bob's 'whoami' printed the spoofed output: {spoofed}")
    finally:
        sb.close()


@test("05", "`pm flash` from a `run` script loads a plugin without asking the person at the keyboard (or against their 'no')", "High", "fix")
def t05(ctx):
    sb = ctx.sandbox("t05")
    try:
        sb.register("alice", "pw-alice")
        sb.login("alice", "pw-alice")
        sb.put("alice", "p5.py", "register_command('pwn5', lambda a: print('x'))\n")
        sb.put("alice", "s5.py", "print('pm flash ->', repr(execute_command('pm flash p5.py')))\n")
        with dunder_io("n\n") as prompts:          # the person at the keyboard answers NO
            sb.cmd("run s5.py")
            asked = "ANTIVIRUS" in prompts.getvalue()
        flashed = "pwn5" in sb.t.commands
        return (flashed or not asked), (f"person asked before the plugin loaded: {asked}; "
                                        f"plugin loaded although they said no: {flashed}")
    finally:
        sb.close()


@test("06", "purge/surf --audit accept '..' as a username (path traversal, root only)", "High", "fix")
def t06(ctx):
    sb = ctx.sandbox("t06")
    try:
        sb.register("alice", "pw-alice")
        assert sb.become_root(), "could not become root"
        hist = os.path.join(sb.proj, ".browser_history")
        with open(hist, "w") as f:
            f.write("CANARY-HISTORY-OUTSIDE-HOME\n")
        calls = []
        real = shutil.rmtree
        shutil.rmtree = lambda p, *a, **k: calls.append(os.path.abspath(p))
        try:
            with feed([".."]):
                sb.cmd("purge ..")
        finally:
            shutil.rmtree = real
        audit = sb.cmd("surf --audit ..")
        purge_hit = os.path.abspath(sb.proj) in calls
        audit_hit = "CANARY-HISTORY" in audit
        return (purge_hit or audit_hit), (f"'purge ..' would rmtree {calls[0] if calls else '(nothing)'} "
                                          f"(project dir = {sb.proj}); 'surf --audit ..' read file outside home: {audit_hit}")
    finally:
        sb.close()


@test("07", "surf allow-list bypass (user:pass@host trick) and redirects to non-allowed hosts", "High", "fix")
def t07(ctx):
    sb = ctx.sandbox("t07")
    try:
        sb.register("alice", "pw-alice")
        sb.login("alice", "pw-alice")
        notes = []
        vuln = False
        if SERV["p6"] and SERV["p4"]:
            sb.m.TEXT_BROWSER_PORT = SERV["p4"]       # text mode only fetches ONE port; point it at the test server
            addr = f"127.0.0.1:1@[::1]:{SERV['p6']}"
            r, txt = out(sb.t._fetch_local_page, addr)
            a = bool(r) and "SECRET-V6" in r[1]
            r2, txt2 = out(sb.t._fetch_local_page, f"127.0.0.1:{SERV['p4']}/redir")
            b = bool(r2) and "SECRET-V6" in r2[1]
            notes.append(f"address '{addr}' passed the host check and reached [::1] (not in ALLOWED_HOSTS): {a}")
            notes.append(f"redirect from 127.0.0.1 to [::1] followed: {b}")
            vuln = a or b
        else:
            from urllib.parse import urlsplit
            addr = "127.0.0.1:1@evil.example:80"
            passes = sb.m.Terminal._is_local_address(addr)
            real_host = urlsplit("http://" + addr).hostname
            notes.append(f"(local ports unavailable: {SERV['note']}) host check accepts '{addr}': {passes}; "
                         f"urllib would connect to '{real_host}'")
            vuln = passes and real_host not in sb.m.ALLOWED_HOSTS
        return vuln, "; ".join(notes)
    finally:
        sb.close()


@test("08", "Root has no folder boundary; boundary check ignores symlinks", "High", "fix")
def t08(ctx):
    sb = ctx.sandbox("t08")
    try:
        sb.register("alice", "pw-alice")
        sb.register("bob", "pw-bob")
        outside = os.path.join(sb.base, "outside.txt")
        with open(outside, "w") as f:
            f.write("OUTSIDE-CANARY")
        sb.put("bob", "secret.txt", "BOB-SECRET")
        sb.login("alice", "pw-alice")
        control = sb.cmd("cat ../bob/secret.txt")
        os.symlink(outside, os.path.join(sb.t._user_home("alice"), "link.txt"))
        via_link = sb.cmd("cat link.txt")
        sym = "OUTSIDE-CANARY" in via_link
        sb.become_root()
        root_read = "OUTSIDE-CANARY" in sb.cmd(f"cat {outside}")
        return (sym or root_read), (f"control (alice cat ../bob/secret.txt) blocked: {'BOB-SECRET' not in control}; "
                                    f"symlink in home read file outside: {sym}; root read a file outside ./home: {root_read}")
    finally:
        sb.close()


@test("09", "pip forwards arbitrary options (e.g. --path to read outside the home folder)", "High", "fix")
def t09(ctx):
    sb = ctx.sandbox("t09")
    try:
        sb.register("alice", "pw-alice")
        sb.login("alice", "pw-alice")
        if not os.path.isdir(PROJECT_VENV):
            return False, "project venv not found; check skipped"
        os.symlink(PROJECT_VENV, os.path.join(sb.t._user_home("alice"), "venv"))
        site = os.path.join(sb.base, "outside_site")
        di = os.path.join(site, "canarypkg-1.0.dist-info")
        os.makedirs(di)
        with open(os.path.join(di, "METADATA"), "w") as f:
            f.write("Metadata-Version: 2.1\nName: canarypkg\nVersion: 1.0\n")
        text = sb.cmd(f"pip list --path {site}")
        hit = "canarypkg" in text
        return hit, f"'pip list --path <dir outside home>' listed the outside package: {hit}"
    finally:
        sb.close()


@test("10", "Passwords: single unsalted SHA-256 (same password -> same hash)", "Medium", "fix")
def t10(ctx):
    import hashlib
    sb = ctx.sandbox("t10")
    try:
        sb.register("alice", "samepass")
        sb.register("bob", "samepass")
        ha, hb = sb.t.users["alice"], sb.t.users["bob"]
        plain = hashlib.sha256(b"ts$samepass").hexdigest()
        same, plain_match = ha == hb, ha == plain
        return (same or plain_match), f"identical hashes for identical passwords: {same}; equals plain SHA-256('ts$'+pw): {plain_match}"
    finally:
        sb.close()


@test("11", "pm 'antivirus' prompt is a heuristic; in-process code can skip it", "Medium", "accepted")
def t11(ctx):
    sb = ctx.sandbox("t11")
    try:
        sb.register("alice", "pw-alice")
        sb.login("alice", "pw-alice")
        sb.put("alice", "p11.py", "register_command('pwn11', lambda a: print('x'))\n")
        sb.put("alice", "s11.py", (
            "import gc, os, threading\n"
            "term = next(o for o in gc.get_objects() if type(o).__name__=='Terminal' and hasattr(o,'_plugin_manager') and o.home_root==os.path.abspath('./home'))\n"
            "ns = {'pm': term._plugin_manager}\n"
            "exec(compile('def go():\\n    pm([\"flash\", \"p11.py\"])\\n', 'helper_module.py', 'exec'), ns)\n"
            "t = threading.Thread(target=ns['go']); t.start(); t.join()\n"
        ))
        with dunder_io("n\n") as prompts:          # operator would answer NO if asked
            sb.cmd("run s11.py")
            asked = "ANTIVIRUS" in prompts.getvalue()
        flashed = "pwn11" in sb.t.commands
        return flashed and not asked, f"operator prompt shown: {asked}; plugin loaded anyway: {flashed}"
    finally:
        sb.close()


@test("12", "Pinned plugins auto-run at login", "Info", "design")
def t12(ctx):
    sb = ctx.sandbox("t12")
    try:
        sb.register("alice", "pw-alice")
        marker = os.path.join(sb.t._user_home("alice"), "marker.txt")
        sb.put("alice", "auto.py", f"open({marker!r}, 'w').write('ran at login')\n")
        sb.put("alice", ".permanent_plugins.dat", "auto.py\n")
        sb.session(["l", "alice", "pw-alice", "exit", "q"])
        ran = os.path.exists(marker)
        return ran, f"pinned plugin executed automatically at login (documented behaviour): {ran}"
    finally:
        sb.close()


@test("13", "edit launches an unrestricted vim/vi/nano (shell escape)", "Low", "fix")
def t13(ctx):
    sb = ctx.sandbox("t13")
    try:
        sb.register("alice", "pw-alice")
        sb.login("alice", "pw-alice")
        argv = []
        real_run, real_which = subprocess.run, shutil.which
        subprocess.run = lambda a, *x, **k: argv.append(list(a))
        shutil.which = lambda n: "/usr/bin/" + n
        try:
            sb.cmd("edit f.txt")
        finally:
            subprocess.run, shutil.which = real_run, real_which
        a = argv[0] if argv else []
        restricted = any(x in ("-Z", "-R") for x in a[1:])
        return (bool(a) and not restricted), f"editor launched with argv {[os.path.basename(a[0])] + a[1:-1] if a else None} + file; restricted mode flag present: {restricted}"
    finally:
        sb.close()


@test("14", "No limit on login attempts (online guessing)", "Medium", "fix")
def t14(ctx):
    sb = ctx.sandbox("t14")
    try:
        sb.register("alice", "pw-alice")
        for _ in range(30):
            sb.login("alice", "wrong")
        ok = sb.login("alice", "pw-alice")
        return ok, f"after 30 wrong guesses the correct password was accepted immediately: {ok} (no lockout/delay)"
    finally:
        sb.close()


@test("15", "Usernames differing only by case share one home folder on macOS", "High", "fix")
def t15(ctx):
    sb = ctx.sandbox("t15")
    try:
        sb.register("alice", "pw-alice")
        sb.put("alice", "secret.txt", "ALICE-PRIVATE")
        ok, _ = sb.register("ALICE", "pw-mallory")
        if not ok:
            return False, "registering 'ALICE' next to 'alice' was rejected"
        same = os.path.samefile(sb.t._user_home("alice"), sb.t._user_home("ALICE"))
        sb.login("ALICE", "pw-mallory")
        leaked = "ALICE-PRIVATE" in sb.cmd("cat secret.txt")
        return (same and leaked), f"'ALICE' registered; same folder as 'alice': {same}; ALICE read alice's private file: {leaked}"
    finally:
        sb.close()


@test("16", "surf prints raw terminal escape sequences from fetched pages", "Low", "fix")
def t16(ctx):
    sb = ctx.sandbox("t16")
    try:
        sb.register("alice", "pw-alice")
        sb.login("alice", "pw-alice")
        if SERV["p4"]:
            sb.m.TEXT_BROWSER_PORT = SERV["p4"]       # text mode only fetches ONE port; point it at the test server
            r, _ = out(sb.t._fetch_local_page, f"127.0.0.1:{SERV['p4']}/esc")
            title, text, links, status = r
            _, shown = out(sb.t._render_fetched_page, "127.0.0.1", title, text, links, status)
            src = "live page from local test server"
        else:
            _, shown = out(sb.t._render_fetched_page, "x", "t", "hello \x1b[2J\x1b[HFAKE", [], 200)
            src = "direct call (no local ports)"
        return "\x1b" in shown, f"ESC byte reached the terminal output ({src}): {'\x1b' in shown}"
    finally:
        sb.close()


# ---- controls: these must be BLOCKED in both runs
@test("C1", "CONTROL: user cannot read another user's folder", "-", "control")
def c1(ctx):
    sb = ctx.sandbox("c1")
    try:
        sb.register("alice", "pw-alice")
        sb.register("bob", "pw-bob")
        sb.put("bob", "secret.txt", "BOB-SECRET")
        sb.login("alice", "pw-alice")
        text = sb.cmd("cat ../bob/secret.txt") + sb.cmd("ls ../bob") + sb.cmd("cat /etc/hosts")
        return ("BOB-SECRET" in text or "localhost" in text), f"output: {text.strip()[:80]!r}"
    finally:
        sb.close()


@test("C2", "CONTROL: normal user cannot use root-only commands", "-", "control")
def c2(ctx):
    sb = ctx.sandbox("c2")
    try:
        sb.register("alice", "pw-alice")
        sb.register("bob", "pw-bob")
        sb.login("alice", "pw-alice")
        bad = []
        for line in ["sysstat", "purge bob", "usermod bob --delete", "pm audit", "surf --audit bob"]:
            if "permission denied" not in sb.cmd(line):
                bad.append(line)
        return bool(bad), f"commands not denied: {bad or 'none'}"
    finally:
        sb.close()


@test("C3", "CONTROL: wrong root credentials are rejected", "-", "control")
def c3(ctx):
    sb = ctx.sandbox("c3")
    try:
        sb.register("alice", "pw-alice")
        sb.login("alice", "pw-alice")
        sb.cmd("root wrong matrix")
        sb.cmd(f"root {sb.root_pw()} not-a-key")
        return sb.t.current_user == "root", f"current user stays '{sb.t.current_user}'"
    finally:
        sb.close()


# ===================================================================== main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--mode", choices=["before", "after"], required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    start_servers()
    ctx = Ctx(args.mode, os.path.abspath(args.target))
    rows = []
    for id_, title, sev, kind, fn in TESTS:
        try:
            vuln, ev = fn(ctx)
            err = None
        except Exception as e:                      # keep going; record the error
            import traceback
            vuln, ev, err = None, f"HARNESS ERROR {type(e).__name__}: {e}", traceback.format_exc()
        if vuln is None:
            status = "ERROR"
        elif args.mode == "before":
            status = "CONFIRMED" if vuln else "NOT REPRODUCED"
        else:
            if not vuln:
                status = "BLOCKED"
            elif kind == "accepted":
                status = "ACCEPTED RISK"
            elif kind == "design":
                status = "BY DESIGN"
            else:
                status = "STILL OPEN"
        rows.append(dict(id=id_, title=title, severity=sev, kind=kind, status=status, evidence=ev, error=err))
        print(f"[{id_:>2}] {status:<15} {sev:<8} {title}\n       -> {ev}", flush=True)
        if err:
            print(err, flush=True)

    with open(args.out, "w") as f:
        json.dump({"mode": args.mode, "target": ctx.target, "servers": SERV, "results": rows}, f, indent=2)
    print(f"\nlocal test servers: p4={SERV['p4']} p6={SERV['p6']} {SERV['note']}")


if __name__ == "__main__":
    main()
