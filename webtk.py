"""webtk.py - a stand-in for the part of tkinter that plugin apps use, for the BROWSER desktop (webdesk.py).

A plugin app (register_app) normally builds its window out of tkinter widgets. A shared-hosting visitor has no Tk, so
in a browser session the module name `tkinter` points to THIS file: the widgets here only record what the app builds
(a tree of widgets + their options + how they are packed / gridded) and send it as small JSON messages to the page,
which draws it with plain DOM elements (textContent only, colours and sizes checked). Clicks and keys go back as
messages and call the app's own callbacks.

Nothing new can run in the visitor's session through this: only plugins an administrator approved by name + SHA-256
(`host approve`) are loaded in remote sessions at all, they run in the visitor's own `main.py --session` process
(exactly like the approved plugin's commands), and the page never evaluates anything it receives.

All callbacks run on ONE thread (the "Tk thread" below), like real Tk. Limits: widgets per window, canvas items,
text size, message size. Stdlib only; no Tk needed.
"""
import heapq
import itertools
import json
import math
import os
import re
import sys
import threading
import time
import traceback
import types

MAX_WIDGETS = 600
MAX_ITEMS = 3000
MAX_TEXT = 200000
MAX_EVENTS_QUEUED = 300
MAX_BATCH = 60000
DIALOG_WAIT = 600

COLOR_RE = re.compile(r"^(#[0-9a-fA-F]{3,8}|[A-Za-z]{3,25})$")
SEQ_RE = re.compile(r"^<{1,2}[A-Za-z0-9_-]{1,40}>{1,2}$")

# the same palettes the Tk desktop gives its plugin apps (gui.CHROME / TERM_THEMES)
THEMES = {
    "dark": dict(menubar="#2b2b30", menu_fg="#f2f2f2", title_active="#3c3c42", title_inactive="#2d2d31", title_fg="#ececec",
                 title_dim="#8e8e93", border="#55555c", panel="#2c2c30", panel_fg="#f2f2f2", sub_fg="#a0a0a8", accent="#0a84ff",
                 accent_fg="#ffffff", btn="#4a4a50", btn_fg="#ffffff", dock="#3a3a40", field="#1e1e22", error="#ff6b6b",
                 dark=True, term_bg="#1e1e1e", term_fg="#d4d4d4"),
    "light": dict(menubar="#ececf0", menu_fg="#1c1c1e", title_active="#e6e6ea", title_inactive="#f3f3f5", title_fg="#1c1c1e",
                  title_dim="#8e8e93", border="#b8b8c0", panel="#f4f4f8", panel_fg="#1c1c1e", sub_fg="#5c5c64", accent="#007aff",
                  accent_fg="#ffffff", btn="#d8d8de", btn_fg="#1c1c1e", dock="#d4d4dc", field="#ffffff", error="#d32f2f",
                  dark=False, term_bg="#ffffff", term_fg="#1e1e1e"),
}

# ---- constants some apps import from tkinter
END, INSERT, CURRENT, ANCHOR = "end", "insert", "current", "anchor"
LEFT, RIGHT, TOP, BOTTOM, CENTER = "left", "right", "top", "bottom", "center"
N, S, E, W, NE, NW, SE, SW, NS, EW, NSEW = "n", "s", "e", "w", "ne", "nw", "se", "sw", "ns", "ew", "nsew"
X, Y, BOTH, NONE = "x", "y", "both", "none"
YES, NO, TRUE, FALSE = 1, 0, True, False
HORIZONTAL, VERTICAL = "horizontal", "vertical"
NORMAL, DISABLED, ACTIVE, HIDDEN = "normal", "disabled", "active", "hidden"
FLAT, RAISED, SUNKEN, GROOVE, RIDGE, SOLID = "flat", "raised", "sunken", "groove", "ridge", "solid"
WORD, CHAR, SINGLE, BROWSE, MULTIPLE, EXTENDED = "word", "char", "single", "browse", "multiple", "extended"
TkVersion = 0.0


class TclError(Exception):
    pass


# ============================================================================================ the runtime
class Runtime:
    """One per browser session: the Tk thread, the open app windows, and the line to the page."""

    def __init__(self, emit, terminal):
        self.emit_raw = emit
        self.term = terminal
        self.lock = threading.RLock()
        self.jobs = []                 # heap of (due, seq, fn)
        self.seq = itertools.count()
        self.wake = threading.Event()
        self.windows = {}
        self.next_win = itertools.count(1)
        self.dialogs = {}
        self.next_dialog = itertools.count(1)
        self.thread = None
        self.stopped = False
        self.queued_events = 0

    # ---- the thread
    def start(self):
        if self.thread is None:
            self.thread = threading.Thread(target=self._loop, name="webtk", daemon=True)
            self.thread.start()

    def stop(self):
        self.stopped = True
        self.wake.set()

    def call_soon(self, fn, delay=0.0):
        with self.lock:
            item = (time.monotonic() + max(0.0, delay), next(self.seq), fn)
            heapq.heappush(self.jobs, item)
        self.wake.set()
        return item

    def cancel(self, item):
        with self.lock:
            try:
                self.jobs.remove(item)
                heapq.heapify(self.jobs)
            except ValueError:
                pass

    def _loop(self):
        while not self.stopped:
            with self.lock:
                due = self.jobs[0][0] if self.jobs else None
            now = time.monotonic()
            if due is None or due > now:
                self.flush_all()
                self.wake.wait(timeout=None if due is None else max(0.0, due - now))
                self.wake.clear()
                continue
            with self.lock:
                if not self.jobs or self.jobs[0][0] > time.monotonic():
                    continue
                _, _, fn = heapq.heappop(self.jobs)
            try:
                fn()
            except Exception:
                self._report(traceback.format_exc())

    def _report(self, text):
        print("[plugin app] error:\n" + text[-1500:], file=sys.stderr)

    def flush_all(self):
        for win in list(self.windows.values()):
            win.flush()

    # ---- windows (called from the session's reader thread: they only queue work)
    def open_app(self, name, theme, wid=None):
        """`wid` is only given inside a plugin sandbox worker, where the parent process chose the window number."""
        spec = self.term.gui_apps.get(name)
        if not spec or not self.term.app_enabled(name):
            return None
        if len(self.windows) >= 8:
            return None
        remote = getattr(spec.get("builder"), "remote", None)
        if remote is not None:                              # a sandboxed plugin's app: the widgets live in ITS process
            wid = next(self.next_win)
            if not remote.open_window(wid, "dark" if theme == "dark" else "light", name):
                return None
            self.windows[wid] = RemoteWindow(self, wid, name, remote)
            self.start()
            return wid
        wid = wid if isinstance(wid, int) else next(self.next_win)
        win = AppWindow(self, wid, name, spec, "dark" if theme == "dark" else "light")
        self.windows[wid] = win
        self.start()
        self.call_soon(win.build)
        return wid

    def close_app(self, wid):
        self.call_soon(lambda: self._close(wid))

    def _close(self, wid):
        win = self.windows.pop(wid, None)
        if win is not None:
            win.closed = True
            win.run_close_callbacks()
            for rid, box in list(self.dialogs.items()):
                if box["win"] == wid:
                    box["value"] = None
                    box["event"].set()

    def event(self, msg):
        """A click / key / value from the page. Dropped when the app is too far behind."""
        if self.queued_events >= MAX_EVENTS_QUEUED:
            return
        self.queued_events += 1

        def run():
            self.queued_events -= 1
            win = self.windows.get(msg.get("w"))
            if win is not None and not win.closed:
                win.handle_event(msg)
        self.call_soon(run)

    def dialog_reply(self, rid, value):
        for win in list(self.windows.values()):
            if isinstance(win, RemoteWindow):
                win.remote.send_dialog(rid, value)
        box = self.dialogs.get(rid)
        if box is not None:
            box["value"] = value
            box["event"].set()

    def dialog(self, win, kind, title, message, initial="", ok="OK"):
        """Ask the person in the page and wait (on the Tk thread only) for the answer."""
        if threading.current_thread() is not self.thread:
            return None
        rid = next(self.next_dialog)
        box = {"event": threading.Event(), "value": None, "win": win.id}
        self.dialogs[rid] = box
        win.flush()
        self.emit_raw({"ev": "tk", "w": win.id, "a": [["dialog", rid, kind, str(title)[:80], str(message)[:2000], str(initial)[:400], str(ok)[:30]]]})
        box["event"].wait(DIALOG_WAIT)
        self.dialogs.pop(rid, None)
        return box["value"]


class RemoteWindow:
    """The page's window of a sandboxed plugin's app: this side only passes events on; the widgets are in the worker."""

    def __init__(self, rt, wid, name, remote):
        self.rt, self.id, self.name, self.remote = rt, wid, name, remote
        self.closed = False

    def flush(self):
        pass

    def handle_event(self, msg):
        self.remote.send_event(msg)

    def run_close_callbacks(self):
        self.remote.close_window(self.id)


def _finite(x):
    """NaN / infinity are not valid JSON (the page could not read the whole batch): replace them."""
    if isinstance(x, float):
        return x if math.isfinite(x) else 0.0
    if isinstance(x, (list, tuple)):
        return [_finite(v) for v in x]
    if isinstance(x, dict):
        return {k: _finite(v) for k, v in x.items()}
    return x


# ============================================================================================ one app window
class AppWindow:
    def __init__(self, rt, wid, name, spec, theme):
        self.rt, self.id, self.name, self.spec = rt, wid, name, spec
        self.theme_name = theme
        self.closed = False
        self.widgets = {}
        self.next_id = itertools.count(1)
        self.pending = []
        self.pending_size = 0
        self.items = 0
        self.close_callbacks, self.theme_callbacks, self.after_jobs = [], [], set()
        self.menus = {}
        self.focused = None
        self.api = WinAPI(self)
        self.root = Frame(None, _win=self, _kind_id=0)

    def build(self):
        self.send("title", self.name)
        try:
            self.spec["builder"](self.api)
        except Exception:
            self.send("error", traceback.format_exc()[-1200:])
            self.rt._report(traceback.format_exc())
        self.flush()

    # ---- messages to the page (batched)
    def send(self, *op):
        if self.closed:
            return
        self.pending.append(_finite(list(op)))
        self.pending_size += 40 + sum(len(str(x)) for x in op[1:])
        if self.pending_size > MAX_BATCH:
            self.flush()
        if threading.current_thread() is not self.rt.thread:
            self.rt.wake.set()

    def flush(self):
        if self.pending and not self.closed:
            batch, self.pending, self.pending_size = self.pending, [], 0
            self.rt.emit_raw({"ev": "tk", "w": self.id, "a": batch})

    def register(self, widget):
        if len(self.widgets) >= MAX_WIDGETS:
            raise TclError("too many widgets in one app window")
        wid = next(self.next_id)
        self.widgets[wid] = widget
        return wid

    # ---- events from the page
    def handle_event(self, msg):
        kind = msg.get("k")
        wd = self.widgets.get(msg.get("i"))
        if kind == "menu":
            cb = self.menus.get(msg.get("n"))
            if callable(cb):
                cb()
        elif kind == "theme":
            self.theme_name = "dark" if msg.get("t") == "dark" else "light"
            for cb in list(self.theme_callbacks):
                self._safe(cb)
        elif wd is not None:
            wd._from_page(msg)

    def _safe(self, fn, *a):
        try:
            return fn(*a)
        except Exception:
            self.rt._report(traceback.format_exc())

    def run_close_callbacks(self):
        for cb in list(self.close_callbacks):
            self._safe(cb)
        for job in list(self.after_jobs):
            self.rt.cancel(job)


class WinAPI:
    """What the plugin's builder receives as `win` (the same names as gui.PluginAppWindow)."""

    def __init__(self, w):
        self._w = w

    @property
    def frame(self):
        return self._w.root

    @property
    def name(self):
        return self._w.name

    @property
    def theme(self):
        return dict(THEMES[self._w.theme_name])

    @property
    def mono_font(self):
        return ("Menlo", 12)

    @property
    def user(self):
        return self._w.rt.term.current_user

    @property
    def is_admin(self):
        return False

    def set_title(self, text):
        self._w.send("title", str(text)[:60])

    def set_menus(self, menus):
        self._w.menus = {}
        out = []
        for title, items in list(menus)[:8]:
            entries = []
            for it in list(items)[:30]:
                if it is None:
                    entries.append(None)
                    continue
                n = len(self._w.menus) + 1
                self._w.menus[n] = it[1]
                entries.append([str(it[0])[:40], n])
            out.append([str(title)[:24], entries])
        self._w.send("menus", out)

    def on_theme_change(self, callback):
        self._w.theme_callbacks.append(callback)

    def on_close(self, callback):
        self._w.close_callbacks.append(callback)

    def after(self, ms, fn):
        return self._w.root.after(ms, fn)

    def run(self, command):
        term = self._w.rt.term
        try:
            return term.execute_automated(str(command), capture=True) or ""
        except EOFError:
            return "(that command needs interactive input, which win.run cannot give it)\n"

    def run_in_terminal(self, command, on_done=None):
        return False                     # no permission shells in a browser session

    def open_shell(self, reason="", on_done=None, suggest=""):
        return False

    def alert(self, title, message):
        self._w.rt.dialog(self._w, "alert", title, message)

    def confirm(self, title, message, ok_label="OK"):
        return bool(self._w.rt.dialog(self._w, "confirm", title, message, ok=ok_label))

    def ask(self, title, prompt, initial=""):
        value = self._w.rt.dialog(self._w, "ask", title, prompt, initial)
        return value if isinstance(value, str) else None

    def close(self):
        self._w.send("close")


# ============================================================================================ variables
class Variable:
    _default = ""
    _kind = "s"

    def __init__(self, master=None, value=None, name=None):
        self._value = self._default if value is None else value
        self._traces = []
        self._widgets = []
        self._coerce_in()

    def _coerce_in(self):
        pass

    def get(self):
        return self._value

    def set(self, value):
        self._value = self._clean(value)
        for w in list(self._widgets):
            w._var_changed()
        for cb in list(self._traces):
            try:
                cb(None, "", "write")
            except TypeError:
                cb()

    def _clean(self, v):
        return v

    def trace_add(self, mode, cb):
        self._traces.append(cb)
        return str(len(self._traces))

    trace = trace_variable = trace_add

    def trace_remove(self, mode, ident):
        pass


class StringVar(Variable):
    _default = ""

    def _clean(self, v):
        return str(v)[:MAX_TEXT]

    def _coerce_in(self):
        self._value = self._clean(self._value)


class IntVar(Variable):
    _default = 0

    def _clean(self, v):
        try:
            return int(float(v))
        except (TypeError, ValueError):
            raise TclError("expected integer")


class DoubleVar(Variable):
    _default = 0.0

    def _clean(self, v):
        try:
            return float(v)
        except (TypeError, ValueError):
            raise TclError("expected floating-point number")


class BooleanVar(Variable):
    _default = False

    def _clean(self, v):
        return bool(v)


class Event:
    def __init__(self, widget, msg):
        self.widget = widget
        self.type = msg.get("seq", "")
        self.x = _num(msg.get("x"))
        self.y = _num(msg.get("y"))
        self.x_root, self.y_root = self.x, self.y
        self.char = str(msg.get("c", ""))[:4]
        self.keysym = str(msg.get("ks", ""))[:20]
        self.keycode = _num(msg.get("kc"))
        self.delta = _num(msg.get("d"))
        self.num = _num(msg.get("n"))
        self.width = _num(msg.get("sw"))
        self.height = _num(msg.get("sh"))
        self.state = 0


def _num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and abs(v) < 1e7 else 0


# ============================================================================================ widgets
FONT_OPTS = ("font",)
COMMON = {"text", "bg", "background", "fg", "foreground", "font", "width", "height", "padx", "pady", "anchor", "justify", "relief",
          "bd", "borderwidth", "state", "wraplength", "textvariable", "cursor", "highlightthickness", "highlightbackground",
          "highlightcolor", "takefocus", "show", "wrap", "insertbackground", "selectbackground", "selectforeground", "activebackground",
          "activeforeground", "disabledforeground", "readonlybackground", "selectmode", "exportselection", "orient", "from_", "to",
          "resolution", "length", "value", "variable", "command", "tickinterval", "showvalue", "sliderlength", "label", "bg_", "undo",
          "spacing1", "spacing2", "spacing3", "tabs", "insertwidth", "relx", "rely", "image", "compound", "underline"}


def _clean_value(key, v):
    """Option value -> something JSON-safe and harmless, or None to drop the option."""
    if key in ("bg", "background", "fg", "foreground", "insertbackground", "selectbackground", "selectforeground", "activebackground",
               "activeforeground", "disabledforeground", "readonlybackground", "highlightbackground", "highlightcolor"):
        return v if isinstance(v, str) and COLOR_RE.match(v) else None
    if key == "font":
        if isinstance(v, str):
            parts = v.split()
            fam = parts[0] if parts else "Helvetica"
            size = int(parts[1]) if len(parts) > 1 and parts[1].lstrip("-").isdigit() else 12
            return [fam[:40], size, " ".join(parts[2:])[:30]]
        if isinstance(v, (tuple, list)) and v:
            fam = str(v[0])[:40]
            size = v[1] if len(v) > 1 and isinstance(v[1], (int, float)) and not isinstance(v[1], bool) else 12
            style = " ".join(str(x) for x in v[2:])[:30] if len(v) > 2 else ""
            return [fam, max(-200, min(200, int(size))), style]
        return None
    if key in ("width", "height", "padx", "pady", "bd", "borderwidth", "wraplength", "highlightthickness", "length", "sliderlength",
               "insertwidth", "tickinterval", "spacing1", "spacing2", "spacing3", "underline"):
        if isinstance(v, (tuple, list)):
            v = v[0] if v else 0
        try:
            return max(-10000, min(10000, int(float(v))))
        except (TypeError, ValueError):
            return None
    if key in ("from_", "to", "resolution"):
        try:
            return float(v)
        except (TypeError, ValueError):
            return None
    if key in ("text", "label", "value"):
        return str(v)[:MAX_TEXT]
    if key in ("anchor", "justify", "relief", "state", "show", "wrap", "orient", "selectmode", "cursor", "compound"):
        return str(v)[:20]
    if key in ("showvalue", "undo", "takefocus", "exportselection"):
        return bool(v)
    return None


class Misc:
    _kind = "Frame"
    _opts_allowed = COMMON

    def __init__(self, master=None, cnf=None, **kw):
        win = kw.pop("_win", None)
        kid = kw.pop("_kind_id", None)
        self._children, self._geom, self._binds, self._grid_cfg = [], None, {}, {"c": {}, "r": {}}
        self._opts, self._dead = {}, False
        self._size = (0, 0)
        self.master = master
        if win is not None:                                  # the root frame of a window
            self._win, self._parent = win, None
            self._id = win.register(self)
            self._send("create", self._id, self._kind, 0, {})
            return
        if master is None:
            raise TclError("a widget needs a parent (use win.frame or another widget)")
        self._win, self._parent = master._win, master
        self._id = self._win.register(self)
        master._children.append(self)
        opts = dict(cnf or {}, **kw)
        self._store(opts)
        self._send("create", self._id, self._kind, master._id, self._wire_opts())

    # ---- options
    def _store(self, opts):
        for k, v in opts.items():
            k = {"background": "bg", "foreground": "fg", "borderwidth": "bd"}.get(k, k)
            if k == "command":
                self._command = v if callable(v) else None
                self._opts["command"] = True
            elif k in ("textvariable", "variable"):
                if isinstance(v, Variable):
                    old = self._opts_vars.get(k) if hasattr(self, "_opts_vars") else None
                    if not hasattr(self, "_opts_vars"):
                        self._opts_vars = {}
                    self._opts_vars[k] = v
                    if self not in v._widgets:
                        v._widgets.append(self)
            elif k in self._opts_allowed or k in COMMON:
                c = _clean_value(k, v)
                if c is not None or k in ("text", "label", "value"):
                    self._opts[k] = c if c is not None else ""
        self._after_store()

    def _after_store(self):
        pass

    def _wire_opts(self):
        out = dict(self._opts)
        tv = getattr(self, "_opts_vars", {}).get("textvariable")
        if tv is not None and self._kind in ("Label", "Button", "Entry"):
            out["text"] = str(tv.get())
        return out

    def _var_changed(self):
        tv = getattr(self, "_opts_vars", {})
        if "textvariable" in tv:
            self._send("config", self._id, {"text": str(tv["textvariable"].get())})
        if "variable" in tv and self._kind in ("Checkbutton", "Radiobutton", "Scale"):
            self._send("config", self._id, {"checked": self._checked(), "text_value": self._scale_value()})

    def _checked(self):
        return None

    def _scale_value(self):
        return None

    def configure(self, cnf=None, **kw):
        opts = dict(cnf or {}, **kw)
        if not opts:
            return {}
        self._store(opts)
        sent = {}
        for k in opts:
            k = {"background": "bg", "foreground": "fg", "borderwidth": "bd"}.get(k, k)
            if k in self._opts:
                sent[k] = self._opts[k]
        tv = getattr(self, "_opts_vars", {}).get("textvariable")
        if tv is not None and "text" not in sent:
            pass
        self._send("config", self._id, sent)
        return None

    config = configure

    def cget(self, key):
        key = {"background": "bg", "foreground": "fg", "borderwidth": "bd"}.get(key, key)
        return self._opts.get(key, "")

    __getitem__ = cget

    def __setitem__(self, key, value):
        self.configure(**{key: value})

    def keys(self):
        return sorted(self._opts)

    # ---- geometry
    def _geometry(self, mgr, opts):
        clean = {}
        for k, v in opts.items():
            k = {"in_": "in", "ipadx": "ipadx", "ipady": "ipady"}.get(k, k)
            if k in ("side", "fill", "anchor", "sticky"):
                clean[k] = str(v)[:6]
            elif k in ("expand",):
                clean[k] = bool(v)
            elif k in ("padx", "pady"):
                if isinstance(v, (tuple, list)):
                    v = [int(x) for x in v[:2] if isinstance(x, (int, float))] or [0]
                    clean[k] = [max(0, min(2000, v[0])), max(0, min(2000, v[-1]))]
                elif isinstance(v, (int, float)) and not isinstance(v, bool):
                    clean[k] = [max(0, min(2000, int(v)))] * 2
            elif k in ("ipadx", "ipady", "row", "column", "rowspan", "columnspan", "x", "y", "width", "height"):
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    clean[k] = max(-10000, min(10000, int(v)))
            elif k in ("relx", "rely", "relwidth", "relheight"):
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    clean[k] = float(v)
        if mgr == "pack" and clean.get("side") not in ("left", "right", "top", "bottom"):
            clean["side"] = "top"
        self._geom = (mgr, clean)
        self._send("geom", self._id, mgr, clean)

    def pack(self, cnf=None, **kw):
        self._geometry("pack", dict(cnf or {}, **kw))

    pack_configure = pack

    def grid(self, cnf=None, **kw):
        self._geometry("grid", dict(cnf or {}, **kw))

    grid_configure = grid

    def place(self, cnf=None, **kw):
        self._geometry("place", dict(cnf or {}, **kw))

    place_configure = place

    def pack_forget(self):
        self._geom = None
        self._send("geom", self._id, "none", {})

    grid_forget = grid_remove = place_forget = forget = pack_forget

    def pack_propagate(self, flag=True):
        self._send("config", self._id, {"propagate": bool(flag)})

    grid_propagate = propagate = pack_propagate

    def grid_columnconfigure(self, index, weight=None, minsize=None, **kw):
        self._send("gridcfg", self._id, "c", int(index), int(weight or 0), int(minsize or 0))

    def grid_rowconfigure(self, index, weight=None, minsize=None, **kw):
        self._send("gridcfg", self._id, "r", int(index), int(weight or 0), int(minsize or 0))

    columnconfigure, rowconfigure = grid_columnconfigure, grid_rowconfigure

    # ---- events, timers, focus, size
    def bind(self, sequence=None, func=None, add=None):
        if not isinstance(sequence, str) or not SEQ_RE.match(sequence):
            return ""
        if func is None:
            return ""
        if add in ("+", True):
            self._binds.setdefault(sequence, []).append(func)
        else:
            self._binds[sequence] = [func]
        self._send("bind", self._id, sequence)
        return sequence

    def unbind(self, sequence, funcid=None):
        self._binds.pop(sequence, None)
        self._send("unbind", self._id, sequence)

    def bind_all(self, sequence=None, func=None, add=None):
        return self._win.root.bind(sequence, func, add)

    bind_class = lambda self, cls, sequence=None, func=None, add=None: self.bind(sequence, func, add)

    def after(self, ms, func=None, *args):
        if func is None:
            time.sleep(max(0, min(ms, 5000)) / 1000.0)
            return None
        win = self._win
        holder = {}

        def run():
            win.after_jobs.discard(holder.get("job"))
            if not win.closed and not self._dead:
                func(*args)
        job = win.rt.call_soon(run, max(0, ms) / 1000.0)
        holder["job"] = job
        win.after_jobs.add(job)
        return job

    def after_idle(self, func, *args):
        return self.after(0, func, *args)

    def after_cancel(self, job):
        if job is not None and not isinstance(job, str):
            self._win.after_jobs.discard(job)
            self._win.rt.cancel(job)

    def focus_set(self):
        self._send("focus", self._id)

    focus = focus_force = focus_set

    def winfo_width(self):
        return self._size[0] or int(self._opts.get("width", 1) or 1)

    def winfo_height(self):
        return self._size[1] or int(self._opts.get("height", 1) or 1)

    winfo_reqwidth, winfo_reqheight = winfo_width, winfo_height

    def winfo_exists(self):
        return 0 if self._dead or self._win.closed else 1

    def winfo_children(self):
        return list(self._children)

    def winfo_toplevel(self):
        return self._win.root

    def winfo_screenwidth(self):
        return 1280

    def winfo_screenheight(self):
        return 800

    def update(self):
        pass

    update_idletasks = lift = lower = tkraise = option_add = grab_set = grab_release = update

    def destroy(self):
        if self._dead:
            return
        for c in list(self._children):
            c.destroy()
        self._dead = True
        if self._parent is not None and self in self._parent._children:
            self._parent._children.remove(self)
        self._win.widgets.pop(self._id, None)
        for v in getattr(self, "_opts_vars", {}).values():
            if self in v._widgets:
                v._widgets.remove(self)
        self._send("destroy", self._id)

    def _send(self, *op):
        self._win.send(*op)

    # ---- from the page
    def _from_page(self, msg):
        k = msg.get("k")
        if k == "size":
            self._size = (int(_num(msg.get("sw"))), int(_num(msg.get("sh"))))
            self._fire("<Configure>", msg)
        elif k == "ev":
            seq = msg.get("seq")
            if isinstance(seq, str):
                self._fire(seq, msg)
        elif k == "val":
            self._set_from_page(msg.get("v"))
        elif k == "click":
            self._clicked(msg)

    def _fire(self, seq, msg):
        for fn in list(self._binds.get(seq, ())):
            try:
                r = fn(Event(self, dict(msg, seq=seq)))
            except Exception:
                self._win.rt._report(traceback.format_exc())
                continue
            if r == "break":
                break

    def _set_from_page(self, v):
        pass

    def _clicked(self, msg):
        cb = getattr(self, "_command", None)
        if callable(cb):
            self._win._safe(cb)


class Frame(Misc):
    _kind = "Frame"


LabelFrame = Labelframe = Toplevel = None          # set below (Toplevel is refused)


class Label(Misc):
    _kind = "Label"


class Button(Misc):
    _kind = "Button"

    def invoke(self):
        self._clicked({})

    def flash(self):
        pass


class Checkbutton(Misc):
    _kind = "Checkbutton"

    def _checked(self):
        v = getattr(self, "_opts_vars", {}).get("variable")
        return bool(v.get()) if v is not None else bool(getattr(self, "_on", False))

    def _set_from_page(self, v):
        var = getattr(self, "_opts_vars", {}).get("variable")
        self._on = bool(v)
        if var is not None:
            var.set(bool(v) if isinstance(var, BooleanVar) else (1 if v else 0))
        self._clicked({})

    def select(self):
        self._set_from_page(True)

    def deselect(self):
        self._set_from_page(False)

    def _wire_opts(self):
        out = Misc._wire_opts(self)
        out["checked"] = self._checked()
        return out


class Radiobutton(Misc):
    _kind = "Radiobutton"

    def _checked(self):
        var = getattr(self, "_opts_vars", {}).get("variable")
        return var is not None and str(var.get()) == str(self._opts.get("value", ""))

    def _set_from_page(self, v):
        var = getattr(self, "_opts_vars", {}).get("variable")
        if var is not None:
            val = self._opts.get("value", "")
            var.set(val if not isinstance(var, IntVar) else int(float(val or 0)))
        self._clicked({})

    def _wire_opts(self):
        out = Misc._wire_opts(self)
        out["checked"] = self._checked()
        return out


class Scale(Misc):
    _kind = "Scale"

    def _scale_value(self):
        v = getattr(self, "_opts_vars", {}).get("variable")
        return v.get() if v is not None else getattr(self, "_val", self._opts.get("from_", 0.0))

    def get(self):
        return self._scale_value()

    def set(self, v):
        self._val = v
        var = getattr(self, "_opts_vars", {}).get("variable")
        if var is not None:
            var.set(v)
        self._send("config", self._id, {"text_value": v})

    def _set_from_page(self, v):
        try:
            v = float(v)
        except (TypeError, ValueError):
            return
        self._val = v
        var = getattr(self, "_opts_vars", {}).get("variable")
        if var is not None:
            var._value = var._clean(v) if not isinstance(var, IntVar) else int(v)
        cb = getattr(self, "_command", None)
        if callable(cb):
            self._win._safe(cb, str(v if v != int(v) else int(v)))

    def _wire_opts(self):
        out = Misc._wire_opts(self)
        out["text_value"] = self._scale_value()
        return out


class Scrollbar(Misc):
    _kind = "Scrollbar"

    def set(self, *a):
        pass


class Entry(Misc):
    _kind = "Entry"

    def __init__(self, master=None, cnf=None, **kw):
        self._val = ""
        Misc.__init__(self, master, cnf, **kw)
        tv = getattr(self, "_opts_vars", {}).get("textvariable")
        if tv is not None:
            self._val = str(tv.get())

    def get(self):
        tv = getattr(self, "_opts_vars", {}).get("textvariable")
        return str(tv.get()) if tv is not None else self._val

    def _put(self, s):
        s = str(s)[:MAX_TEXT]
        self._val = s
        tv = getattr(self, "_opts_vars", {}).get("textvariable")
        if tv is not None:
            tv._value = s
            for w in tv._widgets:
                if w is not self:
                    w._var_changed()
        self._send("config", self._id, {"text": s})

    def insert(self, index, string):
        s = self.get()
        i = _idx1(index, s)
        self._put(s[:i] + str(string) + s[i:])

    def delete(self, first, last=None):
        s = self.get()
        a = _idx1(first, s)
        b = a + 1 if last is None else _idx1(last, s)
        self._put(s[:a] + s[b:])

    def icursor(self, index):
        pass

    def select_range(self, a, b):
        pass

    selection_range = select_range

    def select_clear(self):
        pass

    def _set_from_page(self, v):
        s = str(v)[:MAX_TEXT]
        self._val = s
        tv = getattr(self, "_opts_vars", {}).get("textvariable")
        if tv is not None:
            tv.set(s)

    def _wire_opts(self):
        out = Misc._wire_opts(self)
        out.setdefault("text", self._val)
        return out


def _idx1(index, s):
    if index in ("end", "END"):
        return len(s)
    if index in ("insert", "anchor"):
        return len(s)
    try:
        return max(0, min(len(s), int(index)))
    except (TypeError, ValueError):
        return len(s)


class Text(Misc):
    _kind = "Text"

    def __init__(self, master=None, cnf=None, **kw):
        self._buf = ""
        Misc.__init__(self, master, cnf, **kw)

    def _offset(self, index):
        s = self._buf
        if not isinstance(index, str):
            index = str(index)
        index = index.strip()
        if index in ("end", "end-1c", "insert", "end -1c") or index.startswith("end"):
            return len(s) - (1 if "-1c" in index else 0) if s else 0
        if index.startswith("insert"):
            return len(s)
        m = re.match(r"^(\d+)\.(\d+|end)$", index)
        if not m:
            return len(s)
        line = max(1, int(m.group(1)))
        pos = 0
        for _ in range(line - 1):
            nl = s.find("\n", pos)
            if nl < 0:
                return len(s)
            pos = nl + 1
        nl = s.find("\n", pos)
        line_end = len(s) if nl < 0 else nl
        col = line_end - pos if m.group(2) == "end" else int(m.group(2))
        return min(pos + col, line_end)

    def get(self, start="1.0", end=None):
        a = self._offset(start)
        b = len(self._buf) if end is None else self._offset(end)
        return self._buf[a:b]

    def insert(self, index, chars, *tags):
        if self._opts.get("state") == "disabled":
            return
        a = self._offset(index)
        chars = str(chars)
        if len(self._buf) + len(chars) > MAX_TEXT:
            chars = chars[:max(0, MAX_TEXT - len(self._buf))]
        self._buf = self._buf[:a] + chars + self._buf[a:]
        self._send("tins", self._id, a, chars)

    def delete(self, start, end=None):
        if self._opts.get("state") == "disabled":
            return
        a = self._offset(start)
        b = a + 1 if end is None else self._offset(end)
        if b <= a:
            return
        self._buf = self._buf[:a] + self._buf[b:]
        self._send("tdel", self._id, a, b)

    def see(self, index):
        self._send("tsee", self._id)

    def yview(self, *a):
        return (0.0, 1.0)

    xview = yview

    def yview_moveto(self, f):
        pass

    def mark_set(self, *a):
        pass

    def tag_configure(self, *a, **k):
        pass

    tag_config = tag_add = tag_remove = tag_delete = tag_bind = edit_reset = edit_modified = tag_raise = tag_configure

    def index(self, index):
        a = self._offset(index)
        head = self._buf[:a]
        return "%d.%d" % (head.count("\n") + 1, len(head) - (head.rfind("\n") + 1))

    def _set_from_page(self, v):
        self._buf = str(v)[:MAX_TEXT]

    def _wire_opts(self):
        out = Misc._wire_opts(self)
        out["text"] = self._buf
        return out


class Listbox(Misc):
    _kind = "Listbox"

    def __init__(self, master=None, cnf=None, **kw):
        self._items, self._sel = [], []
        Misc.__init__(self, master, cnf, **kw)

    def insert(self, index, *elements):
        i = len(self._items) if index in ("end", "END") else max(0, min(len(self._items), int(index)))
        for e in elements:
            if len(self._items) >= 2000:
                break
            self._items.insert(i, str(e)[:300])
            i += 1
        self._sync()

    def delete(self, first, last=None):
        a = len(self._items) if first in ("end", "END") else int(first)
        b = a if last is None else (len(self._items) - 1 if last in ("end", "END") else int(last))
        del self._items[max(0, a):max(0, b) + 1]
        self._sel = [i for i in self._sel if i < len(self._items)]
        self._sync()

    def get(self, first, last=None):
        if last is None:
            i = int(first) if first not in ("end", "END") else len(self._items) - 1
            return self._items[i] if 0 <= i < len(self._items) else ""
        a = int(first)
        b = len(self._items) - 1 if last in ("end", "END") else int(last)
        return tuple(self._items[a:b + 1])

    def size(self):
        return len(self._items)

    def curselection(self):
        return tuple(self._sel)

    def selection_set(self, first, last=None):
        a = int(first)
        b = a if last is None else int(last)
        self._sel = [i for i in range(a, b + 1) if 0 <= i < len(self._items)]
        self._sync()

    select_set = selection_set

    def selection_clear(self, first=None, last=None):
        self._sel = []
        self._sync()

    select_clear = selection_clear

    def activate(self, i):
        pass

    def see(self, i):
        pass

    def yview(self, *a):
        return (0.0, 1.0)

    def itemconfig(self, *a, **k):
        pass

    itemconfigure = itemconfig

    def _sync(self):
        self._send("litems", self._id, self._items, self._sel)

    def _set_from_page(self, v):
        if isinstance(v, list):
            self._sel = [i for i in v if isinstance(i, int) and 0 <= i < len(self._items)][:50]
            self._fire("<<ListboxSelect>>", {})

    def _wire_opts(self):
        out = Misc._wire_opts(self)
        out["items"], out["sel"] = self._items, self._sel
        return out


class Canvas(Misc):
    _kind = "Canvas"

    def __init__(self, master=None, cnf=None, **kw):
        self._items = {}
        self._next = itertools.count(1)
        Misc.__init__(self, master, cnf, **kw)

    def _make(self, kind, coords, kw):
        if self._win.items >= MAX_ITEMS:
            raise TclError("too many canvas items")
        self._win.items += 1
        iid = next(self._next)
        opts = {}
        for k, v in kw.items():
            if k in ("fill", "outline") and isinstance(v, str) and (COLOR_RE.match(v) or v == ""):
                opts[k] = v
            elif k == "width" and isinstance(v, (int, float)) and not isinstance(v, bool):
                opts[k] = max(0, min(100, float(v)))
            elif k == "text":
                opts[k] = str(v)[:500]
            elif k == "font":
                f = _clean_value("font", v)
                if f is not None:
                    opts[k] = f
            elif k in ("anchor", "justify"):
                opts[k] = str(v)[:6]
            elif k == "tags":
                opts[k] = [str(t)[:30] for t in (v if isinstance(v, (tuple, list)) else (v,))][:6]
        nums = []
        for c in coords:
            if isinstance(c, (tuple, list)):
                nums.extend(c)
            else:
                nums.append(c)
        nums = [float(c) for c in nums if isinstance(c, (int, float)) and not isinstance(c, bool)][:400]
        self._items[iid] = {"k": kind, "c": nums, "o": opts}
        self._send("citem", self._id, iid, kind, nums, opts)
        return iid

    def create_rectangle(self, *c, **kw):
        return self._make("rect", c, kw)

    def create_oval(self, *c, **kw):
        return self._make("oval", c, kw)

    def create_line(self, *c, **kw):
        return self._make("line", c, kw)

    def create_polygon(self, *c, **kw):
        return self._make("poly", c, kw)

    def create_text(self, *c, **kw):
        return self._make("text", c, kw)

    def _targets(self, what):
        if what in ("all", "ALL"):
            return list(self._items)
        if isinstance(what, int):
            return [what] if what in self._items else []
        return [i for i, it in self._items.items() if str(what) in it["o"].get("tags", [])]

    def delete(self, *what):
        for w in what:
            for iid in self._targets(w):
                self._items.pop(iid, None)
                self._win.items = max(0, self._win.items - 1)
                self._send("cdel", self._id, iid)

    def itemconfig(self, what, **kw):
        for iid in self._targets(what):
            item = self._items[iid]
            fresh = self._clean_opts(kw)
            item["o"].update(fresh)
            self._send("cconf", self._id, iid, fresh)

    itemconfigure = itemconfig

    def _clean_opts(self, kw):
        out = {}
        for k, v in kw.items():
            if k in ("fill", "outline") and isinstance(v, str) and (COLOR_RE.match(v) or v == ""):
                out[k] = v
            elif k == "text":
                out[k] = str(v)[:500]
            elif k == "width" and isinstance(v, (int, float)) and not isinstance(v, bool):
                out[k] = max(0, min(100, float(v)))
        return out

    def coords(self, what, *c):
        for iid in self._targets(what):
            if c:
                nums = [float(x) for x in (c[0] if len(c) == 1 and isinstance(c[0], (list, tuple)) else c) if isinstance(x, (int, float))][:400]
                self._items[iid]["c"] = nums
                self._send("ccoords", self._id, iid, nums)
            else:
                return list(self._items[iid]["c"])

    def move(self, what, dx, dy):
        for iid in self._targets(what):
            it = self._items[iid]
            it["c"] = [v + (dx if i % 2 == 0 else dy) for i, v in enumerate(it["c"])]
            self._send("ccoords", self._id, iid, it["c"])

    def find_all(self):
        return tuple(self._items)

    def tag_bind(self, *a, **k):
        pass

    def itemcget(self, iid, key):
        return self._items.get(iid, {}).get("o", {}).get(key, "")

    def create_image(self, *a, **k):
        raise TclError("images are not available in the browser desktop")


class LabelFrameWidget(Misc):
    _kind = "LabelFrame"


LabelFrame = Labelframe = LabelFrameWidget


class Spinbox(Entry):
    _kind = "Entry"


class _Toplevel:
    def __init__(self, *a, **k):
        raise TclError("extra windows are not available in the browser desktop")


Toplevel = _Toplevel


class Tk(_Toplevel):
    pass


class Menu(_Toplevel):
    pass


class PhotoImage:
    def __init__(self, *a, **k):
        raise TclError("images are not available in the browser desktop")


# ---- ttk and messagebox stand-ins (same widgets)
ttk = types.ModuleType("tkinter.ttk")
for _n in ("Frame", "Label", "Button", "Entry", "Checkbutton", "Radiobutton", "Scale", "Scrollbar", "Spinbox"):
    setattr(ttk, _n, globals()[_n])
ttk.LabelFrame = ttk.Labelframe = LabelFrameWidget
ttk.Style = lambda *a, **k: types.SimpleNamespace(theme_use=lambda *a, **k: None, configure=lambda *a, **k: None, map=lambda *a, **k: None)

messagebox = types.ModuleType("tkinter.messagebox")


def _msg(kind):
    def show(title="", message="", **kw):
        rt = _current_runtime()
        win = next(iter(rt.windows.values()), None) if rt else None
        if win is None:
            return None
        r = rt.dialog(win, "confirm" if kind != "info" else "alert", title, message)
        return bool(r) if kind != "info" else "ok"
    return show


messagebox.showinfo = messagebox.showwarning = messagebox.showerror = _msg("info")
messagebox.askyesno = messagebox.askokcancel = messagebox.askyesnocancel = _msg("ask")

_RT = None


def _current_runtime():
    return _RT


def install(runtime):
    """Make `import tkinter` (and tkinter.ttk / messagebox) give plugins this module in THIS process."""
    global _RT
    _RT = runtime
    me = sys.modules[__name__]
    me.__path__ = []
    sys.modules["tkinter"] = me
    sys.modules["tkinter.ttk"] = ttk
    sys.modules["tkinter.messagebox"] = messagebox
    me.ttk, me.messagebox = ttk, messagebox
    me.TkVersion = 8.6
