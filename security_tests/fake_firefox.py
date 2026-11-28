"""A stand-in for Firefox used by the tests: a real WebSocket server on 127.0.0.1 that answers the WebDriver BiDi
commands the Browser uses. Records every command in $FAKE_LOG. Started exactly like the real Firefox
(`--remote-debugging-port PORT`)."""
import base64, os, stat, sys

PNG = base64.b64encode(base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==")).decode()

ENGINE = r'''
import base64, hashlib, json, os, socket, struct, sys
args = sys.argv[1:]
port = int(args[args.index("--remote-debugging-port") + 1])
log = open(os.environ.get("FAKE_LOG", os.devnull), "a")
log.write("argv=" + json.dumps(args) + "\n"); log.flush()
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(1)
conn, _ = srv.accept()
data = b""
while b"\r\n\r\n" not in data:
    data += conn.recv(4096)
head, buf = data.split(b"\r\n\r\n", 1)
key = [l.split(":", 1)[1].strip() for l in head.decode().split("\r\n") if l.lower().startswith("sec-websocket-key")][0]
accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n" % accept).encode())
log.write("path=" + head.decode().split(" ")[1] + "\n"); log.flush()
def rd(n):
    global buf
    while len(buf) < n:
        chunk = conn.recv(1 << 20)
        if not chunk: raise SystemExit
        buf += chunk
    out, buf = buf[:n], buf[n:]
    return out
def send(obj):
    p = json.dumps(obj).encode(); n = len(p)
    h = bytes([0x81]) + (bytes([n]) if n < 126 else bytes([126]) + struct.pack(">H", n) if n < 65536 else bytes([127]) + struct.pack(">Q", n))
    conn.sendall(h + p)
def ok(mid, result=None): send({"type": "success", "id": mid, "result": result or {}})
def event(method, params): send({"type": "event", "method": method, "params": params})
while True:
    b1, b2 = rd(2); op = b1 & 15; ln = b2 & 127
    if ln == 126: ln = struct.unpack(">H", rd(2))[0]
    elif ln == 127: ln = struct.unpack(">Q", rd(8))[0]
    mask = rd(4) if b2 & 128 else None
    payload = rd(ln)
    if mask: payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    if op == 8: break
    if op != 1: continue
    msg = json.loads(payload); m, p, mid = msg["method"], msg.get("params", {}), msg["id"]
    log.write(m + " " + json.dumps(p)[:300] + "\n"); log.flush()
    if m == "session.new": ok(mid, {"sessionId": "S", "capabilities": {}})
    elif m == "browsingContext.getTree": ok(mid, {"contexts": [{"context": "C1", "url": "about:blank", "children": [], "parent": None}]})
    elif m == "browsingContext.navigate":
        ok(mid, {"navigation": "N", "url": p["url"]})
        event("browsingContext.navigationStarted", {"context": "C1", "navigation": "N", "url": p["url"]})
        event("browsingContext.load", {"context": "C1", "navigation": "N", "url": p["url"]})
    elif m == "browsingContext.captureScreenshot": ok(mid, {"data": "''' + PNG + r'''"})
    elif m == "script.evaluate": ok(mid, {"type": "success", "realm": "R", "result": {"type": "string", "value": "JS ran: 42"}})
    elif m == "script.addPreloadScript": ok(mid, {"script": "P%d" % len(open(os.environ.get("FAKE_LOG", os.devnull)).read().split("script.addPreloadScript"))})
    elif m == "script.removePreloadScript": ok(mid)
    elif m == "Test.echo": ok(mid, {"length": len(p.get("text", ""))})
    elif m == "Test.big": ok(mid, {"data": "y" * p.get("n", 100000)})
    elif m == "Test.die": os._exit(3)
    elif m in ("session.subscribe", "browsingContext.setViewport", "browsingContext.reload", "input.performActions",
               "browsingContext.close", "browsingContext.handleUserPrompt"): ok(mid)
    else: send({"type": "error", "id": mid, "error": "unknown command", "message": "no such command " + m})
'''


def make_fake_firefox(directory):
    script = os.path.join(directory, "fake_firefox_engine.py")
    open(script, "w").write(ENGINE)
    wrapper = os.path.join(directory, "fake-firefox")
    open(wrapper, "w").write('#!/bin/sh\nexec "%s" "%s" "$@"\n' % (sys.executable, script))
    os.chmod(wrapper, os.stat(wrapper).st_mode | stat.S_IXUSR)
    return wrapper
