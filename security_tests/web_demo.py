"""Try the browser desktop of the shared host WITHOUT touching your real home/ (run it in your own terminal):

    source venv/bin/activate && python security_tests/web_demo.py

It copies the code into a temporary folder, makes two throw-away accounts (demo, guest2) with a random password that
it prints, starts the host there (text port 23501, browser desktop http://127.0.0.1:23502/) and stops after 25 minutes
or Ctrl-C. Everything is deleted afterwards."""
import base64, os, secrets, shutil, sys, tempfile, time

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
D = os.path.realpath(tempfile.mkdtemp(prefix="terminalos-webdemo-"))
for f in ("main.py", "host.py", "webdesk.py", "webtk.py", "chat.py", "backup.py", "market.py", "updater.py", "sandbox.py", "config.cf", "hosting.cf", "How to Use TerminalOS.txt"):
    shutil.copy(os.path.join(PROJECT, f), D)
shutil.copytree(os.path.join(PROJECT, "lessons"), os.path.join(D, "lessons"), ignore=shutil.ignore_patterns("._*"))
os.makedirs(os.path.join(D, "home"))
os.chdir(D)
sys.path.insert(0, D)
import main as core
core.Terminal._ensure_user_venv = lambda self, u: None
import host

pw = "t-" + secrets.token_hex(4)
t = core.Terminal()
t.create_account("demo", pw)
t.create_account("guest2", pw)
os.makedirs(os.path.join(D, "home", "demo", "pictures"), exist_ok=True)
open(os.path.join(D, "home", "demo", "notes.txt"), "w").write("Hello from the demo account.\nSecond line.\n")
png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")
open(os.path.join(D, "home", "demo", "pictures", "dot.png"), "wb").write(png)
shutil.copy(os.path.join(PROJECT, "optional", "suite_offical_plugin.py"), os.path.join(D, "home", "demo", "suite_offical_plugin.py"))
t._enter_user("demo")
print("suite plugin approved for visitors (loads at login):", host.approve_plugin(t, "suite_offical_plugin.py", autoload=True))
t.config["host_web_port"] = 23502
ok, msg = host.start_server(t, False, 23501, None, True)
if not ok:
    print("could not start:", msg)
    shutil.rmtree(D, ignore_errors=True)
    sys.exit(1)
srv = host.server_of(t)
print("Browser desktop:  http://127.0.0.1:%d/" % srv.web_bound[1])
print("Text host:        nc 127.0.0.1 %d" % srv.bound[1])
print("Accounts: demo and guest2, password: %s   (Ctrl-C to stop)" % pw, flush=True)
try:
    time.sleep(25 * 60)
except KeyboardInterrupt:
    pass
host.stop_server(t)
shutil.rmtree(D, ignore_errors=True)
print("stopped.")
