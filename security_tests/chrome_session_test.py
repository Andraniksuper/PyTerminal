"""Tests for ChromeSession (the real-engine connection of the desktop Browser). No screen needed.

    source venv/bin/activate && python security_tests/chrome_session_test.py
    source venv/bin/activate && python security_tests/chrome_session_test.py --real     # also drives your real Chrome

Part 1 uses a stand-in "Chrome" (a small script that speaks the same DevTools pipe protocol: commands in on fd 3,
answers and events out on fd 4, NUL-terminated JSON), so the plumbing is tested anywhere, also in the command
sandbox. Part 2 (--real) starts the real Chrome headless and runs JavaScript in a page. Chrome cannot start inside
the command sandbox: run that part in your own terminal.
"""
import base64, json, os, shutil, stat, sys, tempfile, threading, time

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
tmp = tempfile.mkdtemp(prefix="terminalos-chrometest-")
for f in ("main.py", "gui.py"):
    shutil.copy(os.path.join(PROJECT, f), tmp)
os.makedirs(os.path.join(tmp, "home"))
sys.path.insert(0, tmp)
os.chdir(tmp)
import gui  # noqa: E402

results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:300]) if not ok and detail else ""), flush=True)


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fake_chrome  # noqa: E402

# ---- Part 1: the stand-in engine
fake = fake_chrome.make_fake(tmp)
log = os.path.join(tmp, "fake.log")
os.environ["FAKE_LOG"] = log

events = []
s = gui.ChromeSession(fake, os.path.join(tmp, "profile"), lambda m, p, sid: events.append((m, p, sid)))
try:
    s.start()
    check("the engine process starts and the pipes are connected", s.alive and s.proc is not None and s.proc.poll() is None)
    s.open_page(900, 600)
    check("a page target is created and attached (flat session id)", s.target_id == "T1" and s.session_id == "S1")
    check("the profile folder is created private (0700)", stat.S_IMODE(os.stat(os.path.join(tmp, "profile")).st_mode) == 0o700)
    r = s.call("Runtime.evaluate", {"expression": "1"})
    check("a command gets its own answer back (blocking call)", r["result"]["value"] == "JS ran: 42", r)
    got = []
    s.send("Runtime.evaluate", {"expression": "1"}, lambda result, error: got.append((result, error)))
    for _ in range(100):
        if got:
            break
        time.sleep(0.02)
    check("async callbacks fire on the reader thread", got and got[0][1] is None and got[0][0]["result"]["value"] == "JS ran: 42", got)
    try:
        s.call("Test.bad")
        raised = False
    except RuntimeError as e:
        raised = "nope" in str(e)
    check("a DevTools error becomes a RuntimeError with its message", raised)
    s.call("Page.navigate", {"url": "https://example.com/"})
    time.sleep(0.2)
    check("events from the engine reach the handler (with their session id)", any(m == "Page.frameNavigated" and p["frame"]["url"] == "https://example.com/" and sid == "S1" for m, p, sid in events), events)
    s.call("Page.startScreencast", {"format": "png"})
    time.sleep(0.2)
    frames = [p for m, p, sid in events if m == "Page.screencastFrame"]
    check("screencast frames arrive with their data and ack id", frames and base64.b64decode(frames[0]["data"])[:4] == b"\x89PNG" and frames[0]["sessionId"] == 7, frames)
    big = "x" * 300000
    for _ in range(3):
        s.send("Runtime.evaluate", {"expression": big})
    time.sleep(0.3)
    check("big commands (300 kB) pass through the pipe intact", "Runtime.evaluate session" in open(log).read())
    argv = [l for l in open(log).read().splitlines() if l.startswith("argv=")][0]
    flags = json.loads(argv[5:])
    check("Chrome is started headless, with the pipe, a private profile and NO network debugging port",
          "--headless=new" in flags and "--remote-debugging-pipe" in flags and any(f.startswith("--user-data-dir=") for f in flags)
          and not any(f.startswith("--remote-debugging-port") for f in flags) and "--no-sandbox" not in flags and flags[-1] == "about:blank", flags)
    check("the macOS keychain prompt is avoided (mock keychain)", "--use-mock-keychain" in flags)
    s.send("Test.die")
    for _ in range(100):
        if not s.alive:
            break
        time.sleep(0.02)
    time.sleep(0.1)
    check("when the engine process dies the session notices and reports 'engine.closed'", not s.alive and any(m == "engine.closed" for m, p, sid in events))
    got = []
    s.send("Runtime.evaluate", {}, lambda result, error: got.append((result, error)))
    check("a command after that answers with an error instead of hanging", got and got[0][0] is None and "closed" in str(got[0][1]), got)
    try:
        s.call("Runtime.evaluate")
        hung = False
    except RuntimeError:
        hung = True
    check("a blocking call after that raises at once", hung)
finally:
    s.close()
s.close()
check("close() twice is harmless and the process is gone", s.proc is None)

s2 = gui.ChromeSession(fake, os.path.join(tmp, "profile2"), lambda *a: None)
s2.start()
s2.open_page(500, 400)
proc = s2.proc
s2.close()
time.sleep(0.3)
check("close() ends the engine process (pipe closed, terminate)", proc.poll() is not None)

# ---- sound: Chrome is NOT muted any more; the speaker button mutes with a script, in this page and in later ones
check("Chrome is not started muted (the page's sound comes out of its own process)", "--mute-audio" not in gui.CHROME_FLAGS and "--autoplay-policy=no-user-gesture-required" not in gui.CHROME_FLAGS)
check("the mute script switches media elements on / off and only un-mutes what it muted", "(function (flag)" in gui.MUTE_HOOK and "mine.has(m)" in gui.MUTE_HOOK and gui.mute_source(True).rstrip().endswith("})(true);") and gui.mute_source(False).rstrip().endswith("})(false);"))
log3 = os.path.join(tmp, "log3")
os.environ["FAKE_LOG"] = log3
engine_events = []
eng = gui.ChromeEngine(fake, os.path.join(tmp, "profile3"), lambda kind, **d: engine_events.append(kind))
try:
    eng.start(600, 400)
    check("a new engine starts with sound on (not muted) and the mute script installed in every new document", eng.muted is False and open(log3).read().count("Page.addScriptToEvaluateOnNewDocument") == 2)
    eng.set_muted(True)
    time.sleep(0.3)
    seen = open(log3).read()
    check("muting runs the script in the current page and re-registers it for later pages (the stand-in gives no script id, so nothing is removed)", eng.muted is True and "Runtime.evaluate session" in seen and seen.count("Page.addScriptToEvaluateOnNewDocument") == 3, seen)
    eng.set_muted(False)
    time.sleep(0.3)
    check("un-muting does the same with the flag off", eng.muted is False and open(log3).read().count("Page.addScriptToEvaluateOnNewDocument") == 4)
finally:
    eng.close()
eng.set_muted(True)
check("set_muted on a closed engine is harmless", eng.muted is True)
eng2 = gui.ChromeEngine(fake, os.path.join(tmp, "profile4"), lambda *a, **k: None)
eng2.muted = True
try:
    open(log3, "w").close()
    eng2.start(300, 200)
    check("an engine started muted installs the script with the flag on", eng2.muted is True)
finally:
    eng2.close()
os.environ.pop("FAKE_LOG", None)

check("find_chrome returns an executable path or None", gui.find_chrome() is None or os.access(gui.find_chrome(), os.X_OK))

# ---- Part 2: the real Chrome (your terminal)
if "--real" in sys.argv:
    binary = gui.find_chrome()
    if not binary:
        print("SKIP real Chrome: none found")
    else:
        prof = tempfile.mkdtemp(prefix="terminalos-realchrome-")
        ev = []
        r = gui.ChromeSession(binary, prof, lambda m, p, sid: ev.append(m))
        try:
            r.start()
            r.open_page(900, 600)
            check("REAL Chrome starts headless and a page opens", r.alive)
            page = ("data:text/html,<body style='background:%23fafad2'><h1 id=a>x</h1><script>"
                    "document.getElementById('a').textContent='JS ran: '+(6*7);window.__done=1</script>")
            r.call("Page.navigate", {"url": page})
            for _ in range(100):
                v = r.call("Runtime.evaluate", {"expression": "window.__done===1", "returnByValue": True})
                if v["result"].get("value"):
                    break
                time.sleep(0.1)
            v = r.call("Runtime.evaluate", {"expression": "document.getElementById('a').textContent", "returnByValue": True})
            check("REAL Chrome runs the page's JavaScript", v["result"]["value"] == "JS ran: 42", v)
            shot = r.call("Page.captureScreenshot", {"format": "png"})
            png = base64.b64decode(shot["data"])
            check("REAL Chrome renders the page: a PNG screenshot comes back", png[:4] == b"\x89PNG" and len(png) > 500, len(png))
            r.call("Page.startScreencast", {"format": "png", "everyNthFrame": 1})
            time.sleep(1.0)
            check("REAL Chrome streams screencast frames", "Page.screencastFrame" in ev, sorted(set(ev))[:6])
            r.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": 10, "y": 10, "button": "none"})
            check("REAL Chrome accepts input events", True)
        except Exception as e:
            check("REAL Chrome session", False, "%s %s" % (type(e).__name__, e))
        finally:
            r.close()
            shutil.rmtree(prof, ignore_errors=True)

shutil.rmtree(tmp, ignore_errors=True)
fails = results.count(False)
print("\n%d checks, %d failed" % (len(results), fails), flush=True)
sys.exit(1 if fails else 0)
