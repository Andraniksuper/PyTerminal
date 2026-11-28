"""Tests for FirefoxEngine and the WebSocket client behind it (no screen needed).

    source venv/bin/activate && python security_tests/firefox_session_test.py
    source venv/bin/activate && python security_tests/firefox_session_test.py --real     # also drives your real Firefox

Part 1 uses a stand-in Firefox (security_tests/fake_firefox.py: a real WebSocket server speaking WebDriver BiDi on
127.0.0.1). It needs to open a local port: if your command sandbox forbids that, run it in your own terminal.
Part 2 (--real) starts the real Firefox headless and runs JavaScript in a page.
"""
import base64, json, os, shutil, subprocess, sys, tempfile, threading, time

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
tmp = tempfile.mkdtemp(prefix="terminalos-fftest-")
for f in ("main.py", "gui.py"):
    shutil.copy(os.path.join(PROJECT, f), tmp)
os.makedirs(os.path.join(tmp, "home"))
sys.path.insert(0, tmp)
sys.path.insert(1, os.path.dirname(os.path.abspath(__file__)))
os.chdir(tmp)
import gui  # noqa: E402
import fake_firefox  # noqa: E402

results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:300]) if not ok and detail else ""), flush=True)


def wait(cond, timeout=8):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def finish():
    shutil.rmtree(tmp, ignore_errors=True)
    fails = results.count(False)
    print("\n%d checks, %d failed" % (len(results), fails), flush=True)
    sys.exit(1 if fails else 0)


# ---- the WebSocket framing, on a socket pair (needs no port, runs anywhere)
import socket, struct


def server_frame(opcode, payload, fin=True):
    n = len(payload)
    head = bytes([(0x80 if fin else 0) | opcode]) + (bytes([n]) if n < 126 else bytes([126]) + struct.pack(">H", n) if n < 65536 else bytes([127]) + struct.pack(">Q", n))
    return head + payload


def client_frame(sock):
    """Read one frame the client sent (must be masked); returns (opcode, payload)."""
    def rd(n):
        out = b""
        while len(out) < n:
            out += sock.recv(n - len(out))
        return out
    b1, b2 = rd(2)
    ln = b2 & 127
    ln = struct.unpack(">H", rd(2))[0] if ln == 126 else struct.unpack(">Q", rd(8))[0] if ln == 127 else ln
    assert b2 & 128, "client frames must be masked"
    mask = rd(4)
    return b1 & 15, bytes(b ^ mask[i % 4] for i, b in enumerate(rd(ln)))


def later(fn, *args):
    """Run a (possibly blocking) send in a thread: a socket pair has small buffers, the reader must run meanwhile."""
    t = threading.Thread(target=fn, args=args, daemon=True)
    t.start()
    return t


def ws_pair():
    a, b = socket.socketpair()
    ws = object.__new__(gui.MiniWebSocket)
    ws._struct, ws.sock, ws._buf, ws._lock = struct, a, b"", threading.Lock()
    return ws, b


ws, srv_sock = ws_pair()
for size in (5, 125, 126, 65535, 65536, 200000):
    text = "é" * (size // 2) + "x" * (size % 2)
    t = later(ws.send, text)
    op, payload = client_frame(srv_sock)
    t.join(5)
    assert op == 1 and payload.decode() == text, size
check("WebSocket client: masked text frames of every length class (7-bit, 16-bit, 64-bit, UTF-8) are correct", True)
for size in (3, 126, 70000):
    t = later(srv_sock.sendall, server_frame(1, b"q" * size))
    got = ws.recv()
    t.join(5)
    assert got == "q" * size
check("WebSocket client: reads server frames of every length class", True)
srv_sock.sendall(server_frame(1, b"hel", fin=False) + server_frame(0, b"lo"))
check("WebSocket client: joins a message split into fragments", ws.recv() == "hello")
srv_sock.sendall(server_frame(9, b"png") + server_frame(1, b"after-ping"))
check("WebSocket client: answers a ping with a pong and continues", ws.recv() == "after-ping" and client_frame(srv_sock) == (10, b"png"))
srv_sock.sendall(server_frame(8, b""))
check("WebSocket client: a close frame ends the stream (None)", ws.recv() is None)
ws.close()
ws, srv_sock = ws_pair()
srv_sock.sendall(bytes([0x81, 127]) + struct.pack(">Q", 1 << 40))
try:
    ws.recv()
    refused = False
except OSError:
    refused = True
check("WebSocket client: an absurdly big announced message is refused", refused)
ws.close()

# stale engine cleanup: only a live process whose command line names THIS profile is stopped
try:
    subprocess.run(["ps", "-p", "1", "-o", "command="], capture_output=True, timeout=5)
    HAVE_PS = True
except OSError:
    HAVE_PS = False
if not HAVE_PS:
    print("SKIP stale-engine cleanup checks: `ps` is not allowed here (run this file in your own terminal)")
else:
    prof2 = os.path.join(tmp, "profile-stale")
    os.makedirs(prof2)
    stale = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", prof2])
    gui._note_pid(prof2, stale.pid)
    gui.kill_stale_engine(prof2)
    check("a stale engine that holds the profile is stopped", wait(lambda: stale.poll() is not None))
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    gui._note_pid(prof2, other.pid)
    gui.kill_stale_engine(prof2)
    time.sleep(0.3)
    check("an unrelated process with that pid is NOT touched", other.poll() is None)
    other.kill()
    check("find_firefox returns an executable path or None", gui.find_firefox() is None or os.access(gui.find_firefox(), os.X_OK))



try:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    probe.close()
    CAN_BIND = True
except OSError:
    CAN_BIND = False
if not CAN_BIND:
    print("SKIP the engine tests: this environment does not allow opening a local port (run this file in your own terminal)")
    finish()

fake = fake_firefox.make_fake_firefox(tmp)
log = os.path.join(tmp, "ff.log")
os.environ["FAKE_LOG"] = log
events = []
emit = lambda kind, **d: events.append((kind, d))
profile = os.path.join(tmp, "profile")
ff = gui.FirefoxEngine(fake, profile, emit)
try:
    try:
        ff.start(900, 600)
        started = True
    except Exception as e:
        started = False
        print("start failed:", e)
    check("Firefox (stand-in) starts and the BiDi session opens", started and ff.alive and ff.ctx == "C1")
    text = open(log).read()
    flags = json.loads([l for l in text.splitlines() if l.startswith("argv=")][0][5:])
    check("started headless, own profile, local debugging port, no remote access flags", "--headless" in flags and "--profile" in flags and profile in flags and "--remote-debugging-port" in flags and "--no-remote" in flags, flags)
    check("the WebSocket goes to /session on 127.0.0.1", "path=/session" in text)
    check("the profile gets a user.js that turns off telemetry, updates, notification / geolocation prompts", "datareporting.policy.dataSubmissionEnabled" in open(os.path.join(profile, "user.js")).read() and 'permissions.default.geo", 2' in open(os.path.join(profile, "user.js")).read())
    check("events are subscribed and the viewport is set to the window size", "session.subscribe" in text and '"width": 900' in text and "setViewport" in text)
    check("sound is on: the mute script is installed for every new document, not muted", "script.addPreloadScript" in text and "__tosMute" in text and ff.muted is False and ff._mute_id)
    ff.set_muted(True)
    time.sleep(0.4)
    after = open(log).read()
    check("muting runs the script now, drops the old preload script and installs a new one with the flag on", ff.muted is True and after.count("script.addPreloadScript") == 2 and "script.removePreloadScript" in after and "})(true);" in after, after[-400:])
    ff.set_muted(False)
    check("the profile folder is private (0700) and records the engine pid", os.stat(profile).st_mode & 0o777 == 0o700 and os.path.exists(os.path.join(profile, ".terminalos.pid")))
    check("frames: screenshots come as PNG and the first one is announced", wait(lambda: any(k == "frame" for k, _ in events)) and base64.b64decode(ff.take_frame()[0])[:4] == b"\x89PNG")
    ff.navigate("https://example.com/"); wait(lambda: any(k == "loaded" for k, _ in events))
    kinds = [k for k, _ in events]
    check("navigate sends the command and the page events arrive (navigated, loading, loaded)", any(k == "navigated" and d["url"] == "https://example.com/" for k, d in events) and "loading" in kinds and "loaded" in kinds, events)
    check("the page title is read after loading", wait(lambda: any(k == "title" and d["text"] == "JS ran: 42" for k, d in events)))
    ff.mouse("mousePressed", 10, 20, "left", 1, 0); ff.mouse("mouseReleased", 10, 20, "left", 1, 0); ff.mouse("mouseMoved", 30, 40, "none", 0, 0)
    ff.wheel(5, 6, 120, 0); ff.key("Enter", 13, "\r"); ff.key("a", 65, "a"); ff.insert_text("hi\n"); ff.select_all(); ff.resize(700, 500)
    wait(lambda: "setViewport" in open(log).read() and '"width": 700' in open(log).read())
    text = open(log).read()
    check("mouse: pointerMove + pointerDown / pointerUp", '"pointerDown"' in text and '"pointerUp"' in text and '"pointerMove"' in text)
    check("wheel and keys are sent as input actions (Enter is the WebDriver key code)", '"scroll"' in text and '"keyDown"' in text and "\\ue007" in text)
    check("pasting types the text; select-all presses the shortcut", text.count('"keyUp"') >= 6)
    box = []
    ff.selection(lambda v: box.append(v)); wait(lambda: box)
    check("copy reads the page's selection", box == ["JS ran: 42"], box)
    ff._on_event("browsingContext.navigationStarted", {"context": "C1", "url": "file:///etc/passwd"}); wait(lambda: any(k == "blocked" for k, _ in events))
    check("a navigation to file: is stopped (back to about:blank) and reported as blocked", any(k == "blocked" and d["url"].startswith("file:") for k, d in events) and 'about:blank' in open(log).read().split("file:")[-1] or '"about:blank"' in open(log).read())
    ff._on_event("browsingContext.contextCreated", {"context": "C2", "parent": None, "url": "https://popup.example/"}); wait(lambda: any(k == "newtab" for k, _ in events))
    check("a new tab is closed and its address is opened in this window", any(k == "newtab" and d["url"] == "https://popup.example/" for k, d in events) and "browsingContext.close" in open(log).read())
    ff._on_event("browsingContext.navigationStarted", {"context": "C3", "url": "https://other.example/"}); wait(lambda: sum(1 for k, _ in events if k == "newtab") >= 2)
    check("also a navigation that starts in another context (window.open)", sum(1 for k, _ in events if k == "newtab") >= 2)
    ff._on_event("browsingContext.userPromptOpened", {"context": "C1", "type": "confirm", "message": "sure?"})
    check("JavaScript dialogs are answered automatically", wait(lambda: "handleUserPrompt" in open(log).read()) and any(k == "status" and "dialog" in d["text"] for k, d in events))
    # the WebSocket layer: masked frames in, 16-bit and 64-bit lengths out
    r = ff.call("Test.echo", {"text": "z" * 70000})
    check("a 70 kB command (64-bit length, masked) arrives intact", r["length"] == 70000, r)
    r = ff.call("Test.big", {"n": 300000})
    check("a 300 kB answer (fragment-free 64-bit frame) is read intact", len(r["data"]) == 300000)
    try:
        ff.call("Nope.nothing")
        raised = False
    except RuntimeError as e:
        raised = "no such command" in str(e)
    check("a BiDi error becomes a RuntimeError with its message", raised)
    ff.send("Test.die")
    check("when Firefox dies the engine notices and reports 'closed'", wait(lambda: not ff.alive) and wait(lambda: any(k == "closed" for k, _ in events)))
    got = []
    ff.send("script.evaluate", {}, lambda result, error: got.append((result, error)))
    check("a command after that answers with an error instead of hanging", got and got[0][0] is None, got)
finally:
    ff.close()
ff.close()
check("close() twice is harmless", ff.proc is None)

if "--real" in sys.argv:
    binary = gui.find_firefox()
    if not binary:
        print("SKIP real Firefox: none found")
    else:
        prof = tempfile.mkdtemp(prefix="terminalos-realff-")
        ev = []
        r = gui.FirefoxEngine(binary, prof, lambda kind, **d: ev.append((kind, d)))
        try:
            r.start(900, 600)
            check("REAL Firefox starts headless and the BiDi session opens", r.alive and r.ctx)
            import http.server, threading
            body = (b"<body style='background:#fafad2'><h1 id=a>x</h1><script>"
                    b"document.getElementById('a').textContent='JS ran: '+(6*7)</script>")

            class Page(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200); self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                def log_message(self, *a): pass
            srv = http.server.HTTPServer(("127.0.0.1", 0), Page)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            page = "http://127.0.0.1:%d/" % srv.server_address[1]      # the engine only lets http(s) pages stay (data: is sent back to about:blank)
            r.call("browsingContext.navigate", {"context": r.ctx, "url": page, "wait": "complete"})
            v = r.call("script.evaluate", {"expression": "document.getElementById('a').textContent", "target": {"context": r.ctx}, "awaitPromise": False})
            check("REAL Firefox runs the page's JavaScript", v["result"]["value"] == "JS ran: 42", v)
            shot = r.call("browsingContext.captureScreenshot", {"context": r.ctx, "origin": "viewport"})
            check("REAL Firefox renders: a PNG screenshot comes back", base64.b64decode(shot["data"])[:4] == b"\x89PNG")
            wait(lambda: any(k == "frame" for k, _ in ev), 10)
            check("REAL Firefox: the engine's own screenshot loop delivers frames", any(k == "frame" for k, _ in ev))
        except Exception as e:
            check("REAL Firefox session", False, "%s %s" % (type(e).__name__, e))
        finally:
            try: srv.shutdown()
            except Exception: pass
            r.close()
            shutil.rmtree(prof, ignore_errors=True)

finish()
