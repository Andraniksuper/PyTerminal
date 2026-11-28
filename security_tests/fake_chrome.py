"""A stand-in for Chrome used by the tests: speaks the DevTools pipe protocol (commands on fd 3, answers and events
on fd 4, NUL-terminated JSON) without needing a real browser. Records every command in $FAKE_LOG."""
import base64, os, stat, sys

PNG = base64.b64encode(base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg=="))
FAKE = r'''
import json, os, sys
r, w = os.fdopen(3, "rb", 0), 4
log = open(os.environ.get("FAKE_LOG", os.devnull), "a")
log.write("argv=" + json.dumps(sys.argv[1:]) + "\n"); log.flush()
def out(obj): os.write(w, json.dumps(obj).encode() + b"\0")
buf = b""
while True:
    chunk = r.read(65536)
    if not chunk: break
    buf += chunk
    while b"\0" in buf:
        raw, buf = buf.split(b"\0", 1)
        msg = json.loads(raw); m = msg["method"]; sid = msg.get("sessionId")
        log.write(m + (" session" if sid else " browser") + "\n"); log.flush()
        if m == "Target.createTarget": out({"id": msg["id"], "result": {"targetId": "T1"}})
        elif m == "Target.attachToTarget": out({"id": msg["id"], "result": {"sessionId": "S1"}})
        elif m == "Runtime.evaluate": out({"id": msg["id"], "sessionId": sid, "result": {"result": {"type": "string", "value": "JS ran: 42"}}})
        elif m == "Page.captureScreenshot": out({"id": msg["id"], "sessionId": sid, "result": {"data": "''' + PNG.decode() + r'''"}})
        elif m == "Page.navigate":
            out({"id": msg["id"], "sessionId": sid, "result": {"frameId": "F"}})
            out({"method": "Page.frameNavigated", "sessionId": sid, "params": {"frame": {"id": "F", "url": msg["params"]["url"]}}})
        elif m == "Page.startScreencast":
            out({"id": msg["id"], "sessionId": sid, "result": {}})
            out({"method": "Page.screencastFrame", "sessionId": sid, "params": {"data": "''' + PNG.decode() + r'''", "sessionId": 7}})
        elif m == "Test.die": os._exit(3)
        elif m == "Test.bad": out({"id": msg["id"], "error": {"message": "nope"}})
        else: out({"id": msg["id"], "sessionId": sid, "result": {}})
'''



def make_fake(directory):
    """Write the stand-in engine into `directory`; returns the path of an executable that behaves like Chrome."""
    script = os.path.join(directory, "fake_chrome_engine.py")
    open(script, "w").write(FAKE)
    wrapper = os.path.join(directory, "fake-chrome")
    open(wrapper, "w").write('#!/bin/sh\nexec "%s" "%s" "$@"\n' % (sys.executable, script))
    os.chmod(wrapper, os.stat(wrapper).st_mode | stat.S_IXUSR)
    return wrapper
